use crate::mmtls;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Protocol {
    Http,
    Tls,
    Mmtls,
    Tcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parse {
    Incomplete,
    Invalid,
}

pub enum Probe {
    Start {
        http: bool,
        tls: bool,
    },
    Space,
    Record {
        tls: bool,
        data: [u8; 12],
        length: usize,
    },
    Tls(usize),
    Mmtls(usize),
    Method(Option<usize>),
    Target(bool),
    Scheme,
    Resource,
    Version(usize),
    Done(Protocol),
}

impl Probe {
    pub fn new(http: bool, tls: bool) -> Self {
        Self::Start { http, tls }
    }

    pub fn candidate(&self) -> bool {
        matches!(
            self,
            Self::Resource
                | Self::Version(_)
                | Self::Record { length: 3.., .. }
                | Self::Tls(3..)
                | Self::Done(Protocol::Tls)
        )
    }

    pub fn could_be_http(&self) -> bool {
        matches!(
            self,
            Self::Start { http: true, .. }
                | Self::Space
                | Self::Method(_)
                | Self::Target(_)
                | Self::Scheme
                | Self::Resource
                | Self::Version(_)
        )
    }

    pub fn feed(&mut self, data: &[u8]) -> Option<Protocol> {
        for &byte in data {
            *self = match *self {
                Self::Start { tls, .. } if matches!(byte, 0x16 | 0x19) => {
                    let mut data = [0; 12];
                    data[0] = byte;
                    Self::Record {
                        tls,
                        data,
                        length: 1,
                    }
                }
                Self::Start { http: true, .. } | Self::Space if byte.is_ascii_whitespace() => {
                    Self::Space
                }
                Self::Start { http: true, .. } | Self::Space if token(byte) => {
                    Self::Method((byte == b'C').then_some(1))
                }
                Self::Record {
                    tls: true,
                    data,
                    length: 1,
                } if data[0] == 0x16 && byte == 3 => Self::Tls(2),
                Self::Record {
                    tls,
                    mut data,
                    length,
                } => {
                    data[length] = byte;
                    let length = length + 1;
                    match mmtls::hello(&data[..length]) {
                        Ok(length) => Self::Mmtls(length),
                        Err(Parse::Incomplete) => Self::Record { tls, data, length },
                        Err(Parse::Invalid) => Self::Done(Protocol::Tcp),
                    }
                }
                Self::Tls(position)
                    if match position {
                        2 => byte <= 3,
                        3 | 4 => true,
                        5 => byte == 1,
                        _ => false,
                    } =>
                {
                    if position == 5 {
                        Self::Done(Protocol::Tls)
                    } else {
                        Self::Tls(position + 1)
                    }
                }
                Self::Method(position) if byte == b' ' || byte == b'\t' => {
                    Self::Target(position == Some(b"CONNECT".len()))
                }
                Self::Method(position) if token(byte) => Self::Method(
                    position
                        .filter(|&index| b"CONNECT".get(index) == Some(&byte))
                        .map(|index| index + 1),
                ),
                Self::Target(connect) if byte == b' ' || byte == b'\t' => Self::Target(connect),
                Self::Target(connect)
                    if byte == b'/' || byte == b'*' || (connect && byte.is_ascii_graphic()) =>
                {
                    Self::Resource
                }
                Self::Target(_) if byte.is_ascii_alphabetic() => Self::Scheme,
                Self::Scheme if byte == b':' => Self::Resource,
                Self::Scheme if byte.is_ascii_alphanumeric() || b"+-.".contains(&byte) => {
                    Self::Scheme
                }
                Self::Resource if byte == b' ' || byte == b'\t' => Self::Version(0),
                Self::Resource if byte.is_ascii_graphic() => Self::Resource,
                Self::Version(0) if byte == b' ' || byte == b'\t' => Self::Version(0),
                Self::Version(8) if byte == b'\n' => Self::Done(Protocol::Http),
                Self::Version(position)
                    if match position {
                        0..=4 => byte == b"HTTP/"[position],
                        5 | 7 => byte.is_ascii_digit(),
                        6 => byte == b'.',
                        8 => byte == b'\r',
                        9 => byte == b'\n',
                        _ => false,
                    } =>
                {
                    if position == 9 {
                        Self::Done(Protocol::Http)
                    } else {
                        Self::Version(position + 1)
                    }
                }
                Self::Mmtls(length) => Self::Mmtls(length),
                Self::Done(protocol) => Self::Done(protocol),
                _ => Self::Done(Protocol::Tcp),
            };
            match *self {
                Self::Mmtls(_) => return Some(Protocol::Mmtls),
                Self::Done(protocol) => return Some(protocol),
                _ => {}
            }
        }
        None
    }
}

pub fn response(data: &[u8]) -> Option<Protocol> {
    if data.starts_with(b"HTTP/") {
        return Some(Protocol::Http);
    }
    if b"HTTP/".starts_with(data) {
        return None;
    }

    for (index, &byte) in data.iter().take(9).enumerate() {
        let matches = match index {
            0 => byte == 0,
            1 => byte < 0x40,
            2 => (usize::from(data[1]) * 256 + usize::from(byte)).is_multiple_of(6),
            3 => byte == 4,
            4 => byte & 1 == 0,
            5 => byte & 0x7f == 0,
            _ => byte == 0,
        };
        if !matches {
            return Some(Protocol::Tcp);
        }
    }
    (data.len() >= 9).then_some(Protocol::Http)
}

pub fn domain_split(name: &[u8]) -> Option<usize> {
    let end = name.iter().rposition(|&byte| byte == b'.')?;
    let start = name[..end]
        .iter()
        .rposition(|&byte| byte == b'.')
        .map_or(0, |value| value + 1);
    Some(start + ((end - start) / 2).max(1))
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
