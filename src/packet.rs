use std::{
    collections::HashMap,
    future::pending,
    net::{IpAddr, SocketAddr},
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};

use anyhow::{Context, Result, ensure};
use etherparse::{
    IpFragOffset, IpHeaders, IpNumber, Ipv6FragmentHeader, TcpHeader, TransportHeader, UdpSlice,
    checksum::Sum16BitWords,
};
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use tokio::{
    io::{Interest, unix::AsyncFd},
    task::JoinSet,
};
use tracing::{debug, info, warn};

use crate::{
    config::Packet,
    mmtls,
    netfilter::{self, Connection, Event, Queue, Verdict},
    protocol::{Parse, Probe, Protocol},
    quic,
    tls::{self, Records, ServerHello},
};

const GENERATED: u32 = 0x40000000;
const DISCARD: u32 = 0x08000000;
const HANDSHAKE: u32 = 0x10000000;
const ESTABLISHED: u32 = 0x20000000;
const SEQUENCE: u32 = 0x80000000;
const STATE: u32 = HANDSHAKE | ESTABLISHED;
const MASK: u32 = STATE | SEQUENCE;

#[derive(Default)]
struct Flow {
    quic: quic::State,
    hello: Option<Hello>,
    request: Option<Request>,
    position: Option<(u32, u64)>,
    layouts: Vec<Layout>,
    server: Option<ServerHello>,
    mark: u32,
    acknowledged: Option<u64>,
}

struct Hello {
    position: u64,
    data: Vec<u8>,
    packets: Vec<(u64, Vec<u8>)>,
    mark: u32,
    started: bool,
}

struct Request {
    position: u64,
    start: u64,
    header: Header,
}

enum Header {
    Request(Probe),
    Record([u8; 5], usize),
    Payload(u64),
    Name(usize),
    Value,
    Host { label: u64, split: Option<u64> },
    Line,
    End,
}

#[derive(Default)]
struct Layout {
    range: Range<u64>,
    cuts: Vec<u64>,
}

struct Frame<'a> {
    ip: IpHeaders,
    transport: TransportHeader,
    payload: &'a [u8],
}

struct Sender {
    ipv4: AsyncFd<Socket>,
    ipv6: AsyncFd<Socket>,
    identification: AtomicU32,
}

enum Action {
    Accept,
    Split { layout: Layout, offset: u64 },
    Replace(Vec<u8>),
    Fragment(Vec<Vec<u8>>, SocketAddr),
}

impl Request {
    fn new(position: u64) -> Self {
        Self {
            position,
            start: position,
            header: Header::Request(Probe::new(true, false)),
        }
    }

    fn feed(&mut self, position: u64, data: &[u8], config: &Packet) -> Layout {
        let mut layout = Layout {
            range: position..position + data.len() as u64,
            ..Layout::default()
        };
        if position > self.position {
            if matches!(self.header, Header::Payload(end) if position <= end) {
                self.position = position;
            } else {
                // Packet filtering can skip unclassified stream data.
                *self = Self::new(position);
            }
        }
        let Some(mut data) = data.get((self.position - position) as usize..) else {
            return layout;
        };
        let begin = self.position;
        let end = begin + data.len() as u64;
        if matches!(self.header, Header::Request(Probe::Done(Protocol::Tcp))) {
            self.start = begin;
            self.header = Header::Request(Probe::new(true, false));
        }
        while let Some((&byte, rest)) = data.split_first() {
            if matches!(self.header, Header::Payload(end) if self.position == end) {
                self.start = self.position;
                self.header = Header::Record([0; 5], 0);
            }
            if matches!(self.header, Header::Record(_, 0)) && !matches!(byte, 0x15..=0x19) {
                self.start = self.position;
                self.header = Header::Request(Probe::new(true, false));
            }
            let position = self.position;
            self.position += 1;
            data = rest;
            match &mut self.header {
                Header::Request(probe) => {
                    match (probe.feed(std::slice::from_ref(&byte)), &*probe) {
                        (Some(Protocol::Http), _) => {
                            if config.http {
                                layout.cuts.push(self.start + 2);
                            }
                            self.header = Header::Name(0);
                        }
                        (Some(Protocol::Mmtls), Probe::Mmtls(length)) => {
                            if config.mmtls {
                                layout.cuts.push(self.start + 2);
                            }
                            self.header = Header::Payload(self.start + *length as u64);
                        }
                        (Some(_), _) => break,
                        (None, _) => {}
                    }
                }
                Header::Record(header, length) => {
                    header[*length] = byte;
                    *length += 1;
                    match mmtls::record(&header[..*length]) {
                        Ok(length) => {
                            self.header = Header::Payload(self.start + length as u64);
                        }
                        Err(Parse::Incomplete) => {
                            if *length == 3 && config.mmtls {
                                layout.cuts.push(self.start + 2);
                            }
                        }
                        Err(Parse::Invalid) => {
                            self.header = Header::Request(Probe::Done(Protocol::Tcp));
                            break;
                        }
                    }
                }
                Header::Payload(end) => {
                    let count = (*end - self.position).min(data.len() as u64) as usize;
                    self.position += count as u64;
                    data = &data[count..];
                }
                Header::Name(0) if byte == b'\r' => self.header = Header::End,
                Header::Name(0) | Header::End if byte == b'\n' => {
                    self.start = self.position;
                    self.header = Header::Request(Probe::new(true, false));
                }
                Header::Name(index)
                    if config.http && byte.eq_ignore_ascii_case(&b"host:"[*index]) =>
                {
                    *index += 1;
                    if *index == 5 {
                        self.header = Header::Value;
                    }
                }
                Header::Name(_) | Header::Line | Header::End => {
                    self.header = if byte == b'\n' {
                        Header::Name(0)
                    } else {
                        Header::Line
                    };
                }
                Header::Value if byte == b' ' || byte == b'\t' => {}
                Header::Value => {
                    if byte == b'[' || byte == b':' || byte.is_ascii_whitespace() {
                        self.header = if byte == b'\n' {
                            Header::Name(0)
                        } else {
                            Header::Line
                        };
                    } else {
                        self.header = Header::Host {
                            label: position,
                            split: None,
                        };
                    }
                }
                Header::Host { label, split } => {
                    if byte == b':' || byte.is_ascii_whitespace() {
                        if let Some(split) = split {
                            layout.cuts.push(*split);
                        }
                        self.header = if byte == b'\n' {
                            Header::Name(0)
                        } else {
                            Header::Line
                        };
                    } else if byte == b'.' {
                        *split = Some(*label + ((position - *label) / 2).max(1));
                        *label = self.position;
                    }
                }
            }
        }
        if let Header::Request(probe) = &self.header
            && probe.candidate()
            && if matches!(probe, Probe::Record { .. }) {
                config.mmtls
            } else {
                config.http
            }
            && self.start + 2 > begin
        {
            layout.cuts.push(self.start + 2);
        }
        self.position = end;
        for &cut in &layout.cuts {
            layout.range.start = layout.range.start.min(cut.saturating_sub(1));
        }
        layout.range.end = layout.range.end.max(self.position);
        layout.normalize();
        layout
    }
}

pub async fn run(config: Option<&Packet>) -> Result<()> {
    let Some(config) = config else {
        return pending().await;
    };
    let mut queue = Queue::open(config.queue).await?;
    let sender = Sender::new()?;
    let mut flows = HashMap::<Connection, Flow>::new();
    let mut synchronizing = JoinSet::new();
    let mut resync = false;
    info!(queue = config.queue, "packet processing started");
    loop {
        if resync && synchronizing.is_empty() {
            synchronizing.spawn(netfilter::expired(flows.keys().cloned().collect()));
            resync = false;
        }
        let event = tokio::select! {
            event = queue.next() => event?,
            result = synchronizing.join_next(), if !synchronizing.is_empty() => {
                match result.expect("connection synchronization task")
                    .context("connection synchronization task failed")?
                {
                    Ok(expired) => {
                        let removed = expired.into_iter()
                            .filter(|connection| flows.remove(connection).is_some())
                            .count();
                        debug!(removed, "connection tracking synchronized");
                    }
                    Err(error) if netfilter::overflow(&error) => {
                        warn!(?error, "connection synchronization interrupted");
                        resync = true;
                    }
                    Err(error) => return Err(error.context("connection synchronization failed")),
                }
                continue;
            }
        };
        match event {
            Event::Overflow => {
                warn!(connections = flows.len(), "netfilter events lost");
                resync = true;
            }
            Event::Closed(connection) => {
                flows.remove(&connection);
            }
            Event::Packet(mut packet) => {
                let mut temporary = Flow::default();
                let tracked = packet.connection.is_some();
                let flow = match packet.connection.take() {
                    Some(connection) => flows.entry(connection).or_insert_with(|| Flow {
                        mark: packet.connection_mark & MASK,
                        ..Flow::default()
                    }),
                    None => &mut temporary,
                };
                let frame = if packet.complete {
                    match Frame::parse(packet.data.nla_payload().as_ref()) {
                        Ok(frame) => frame,
                        Err(error) => {
                            warn!(?error, "packet processing failed");
                            None
                        }
                    }
                } else {
                    None
                };
                let action = frame.as_ref().map_or(Ok(Action::Accept), |frame| {
                    process(config, &sender, flow, &packet, frame)
                });
                let action = match action {
                    Ok(action) => action,
                    Err(error) => {
                        warn!(?error, "packet processing failed");
                        Action::Accept
                    }
                };
                if tracked && flow.mark != packet.connection_mark & MASK {
                    packet.update = Some((flow.mark, MASK));
                }
                match action {
                    Action::Accept => queue.verdict(&packet, Verdict::Accept, None).await?,
                    Action::Split { layout, offset } => {
                        let verdict = match layout
                            .send(
                                frame.as_ref().expect("parsed packet"),
                                &sender,
                                offset,
                                packet.output,
                            )
                            .await
                        {
                            Ok(verdict) => verdict,
                            Err(error) => {
                                warn!(?error, "packet processing failed");
                                Verdict::Accept
                            }
                        };
                        queue.verdict(&packet, verdict, None).await?;
                    }
                    Action::Replace(data) => {
                        queue.verdict(&packet, Verdict::Accept, Some(&data)).await?;
                    }
                    Action::Fragment(fragments, destination) => {
                        // Repeating the hook confirms conntrack before the original is discarded.
                        packet.mark |= DISCARD;
                        queue.verdict(&packet, Verdict::Repeat, None).await?;
                        for fragment in fragments {
                            if let Err(error) = sender.send(&fragment, destination).await {
                                warn!(?error, "fragment transmission failed");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn process(
    config: &Packet,
    sender: &Sender,
    flow: &mut Flow,
    packet: &netfilter::Packet,
    frame: &Frame<'_>,
) -> Result<Action> {
    match &frame.transport {
        TransportHeader::Udp(_) if config.quic && !packet.reply => {
            match flow.quic.rewrite(frame.payload) {
                Some(quic::Action::Replace(payload)) => {
                    return Ok(Action::Replace(
                        frame.encode(frame.transport.clone(), &payload)?,
                    ));
                }
                Some(quic::Action::Fragment) => {
                    return Ok(Action::Fragment(
                        sender.fragment(frame, packet.checksum_ready)?,
                        frame.destination(packet.output),
                    ));
                }
                None => {}
            }
        }
        TransportHeader::Tcp(tcp) => {
            if tcp.rst {
                return Ok(Action::Accept);
            }
            if packet.reply
                && tcp.ack
                && let Some((sequence, reference)) = flow.position
            {
                let distance = i64::from(tcp.acknowledgment_number.wrapping_sub(sequence) as i32);
                if let Some(position) = reference.checked_add_signed(distance)
                    && position <= reference
                {
                    flow.acknowledged =
                        Some(flow.acknowledged.map_or(position, |old| old.max(position)));
                    if flow.request.is_some() && flow.server.is_none() && flow.hello.is_none() {
                        flow.layouts.retain(|layout| layout.range.end > position);
                        if flow.mark & STATE == HANDSHAKE && flow.layouts.is_empty() {
                            flow.mark &= !STATE;
                        }
                    }
                }
            }
            if tcp.syn {
                if !packet.reply {
                    flow.hello = None;
                    flow.request = None;
                    flow.server = None;
                    flow.position = Some((tcp.sequence_number.wrapping_add(1), 0));
                    flow.layouts.clear();
                    flow.mark = tcp.sequence_number.wrapping_add(1) & SEQUENCE;
                    flow.acknowledged = None;
                }
                return Ok(Action::Accept);
            }
            if packet.reply {
                if let Some(server) = &mut flow.server
                    && let Some(established) = server.feed(tcp.sequence_number, frame.payload)
                {
                    flow.server = None;
                    flow.hello = None;
                    flow.mark = (flow.mark & !STATE) | if established { ESTABLISHED } else { 0 };
                    debug!(established, "TLS server hello observed");
                }
                return Ok(Action::Accept);
            }
            let (sequence, reference) = flow.position.unwrap_or((tcp.sequence_number, 0));
            let delta = tcp.sequence_number.wrapping_sub(sequence);
            let distance = if delta == SEQUENCE {
                i64::from(delta)
            } else {
                i64::from(delta as i32)
            };
            let Some(position) = reference.checked_add_signed(distance) else {
                return Ok(Action::Accept);
            };
            let end = position + frame.payload.len() as u64;
            if flow.position.is_none() || end > reference {
                flow.position = Some((
                    tcp.sequence_number.wrapping_add(frame.payload.len() as u32),
                    end,
                ));
            }
            flow.mark =
                (flow.mark & !SEQUENCE) | (flow.position.expect("TCP position").0 & SEQUENCE);
            // TCP serial comparisons cover half of the sequence space.
            flow.layouts
                .retain(|layout| end.saturating_sub(layout.range.end) < (1 << 31));
            if frame.payload.is_empty() || !tcp.ack || authenticated(tcp) {
                if tcp.fin {
                    flow.hello = None;
                    flow.request = None;
                }
                return Ok(Action::Accept);
            }
            let known = flow
                .layouts
                .iter()
                .any(|layout| position < layout.range.end && end > layout.range.start);
            let mut layout = if (config.http || config.mmtls)
                && flow.hello.is_none()
                && flow.server.is_none()
                && (flow.request.is_some() || !known)
                && (!matches!(frame.payload.first(), Some(20 | 22))
                    || flow.request.as_ref().is_some_and(|request| {
                        matches!(
                            request.header,
                            Header::Record(..)
                                | Header::Payload(_)
                                | Header::Request(Probe::Record { .. })
                        )
                    })) {
                let layout = flow
                    .request
                    .get_or_insert_with(|| Request::new(position))
                    .feed(position, frame.payload, config);
                if !layout.cuts.is_empty() {
                    flow.layouts.push(Layout {
                        range: layout.range.clone(),
                        cuts: layout.cuts.clone(),
                    });
                    flow.mark = (flow.mark & !STATE) | HANDSHAKE;
                }
                layout
            } else {
                Layout {
                    range: position..end,
                    ..Layout::default()
                }
            };
            if known || !layout.cuts.is_empty() {
                layout.cuts.extend(
                    flow.layouts
                        .iter()
                        .flat_map(|layout| layout.cuts.iter().copied())
                        .filter(|&cut| cut > position && cut < end),
                );
                layout.normalize();
                return Ok(Action::Split {
                    layout,
                    offset: position,
                });
            }
            if flow.hello.is_none() && matches!(frame.payload.first(), Some(20 | 22)) {
                flow.request = None;
                flow.hello = Some(Hello {
                    position,
                    data: Vec::new(),
                    packets: Vec::new(),
                    mark: flow.mark & STATE,
                    started: false,
                });
                flow.mark = (flow.mark & !STATE) | HANDSHAKE;
            }
            if let Some(mut hello) = flow.hello.take() {
                let contiguous = hello.position + hello.data.len() as u64;
                if position > contiguous {
                    hello.packets.push((position, frame.payload.to_vec()));
                } else if end > contiguous {
                    hello
                        .data
                        .extend_from_slice(&frame.payload[(contiguous - position) as usize..]);
                }
                hello.packets.sort_by_key(|&(position, _)| position);
                let mut consumed = 0;
                for (start, data) in &hello.packets {
                    let contiguous = hello.position + hello.data.len() as u64;
                    if *start > contiguous {
                        break;
                    }
                    let offset = (contiguous - start) as usize;
                    if offset < data.len() {
                        hello.data.extend_from_slice(&data[offset..]);
                    }
                    consumed += 1;
                }
                hello.packets.drain(..consumed);
                layout.range = hello.position..hello.position + hello.data.len() as u64;
                if config.mmtls {
                    match mmtls::hello(&hello.data) {
                        Ok(_) => {
                            let mut request = Request::new(hello.position);
                            let layout = request.feed(hello.position, &hello.data, config);
                            flow.request = Some(request);
                            flow.mark = (flow.mark & !STATE) | HANDSHAKE;
                            flow.layouts.push(Layout {
                                range: layout.range.clone(),
                                cuts: layout.cuts.clone(),
                            });
                            return Ok(Action::Split {
                                layout,
                                offset: position,
                            });
                        }
                        Err(Parse::Incomplete) => {
                            if hello.data.len() >= 3 {
                                layout.cuts.push(hello.position + 2);
                            }
                            flow.hello = Some(hello);
                            return Ok(Action::Split {
                                layout,
                                offset: position,
                            });
                        }
                        Err(Parse::Invalid) => {}
                    }
                }
                layout.cuts = tls::start(&hello.data)
                    .ok()
                    .filter(|_| config.tls)
                    .map(|start| hello.position + start as u64 + 2)
                    .into_iter()
                    .collect();
                let ready = match Records::parse(&hello.data) {
                    Ok(parsed) => {
                        if !hello.started {
                            flow.server = Some(ServerHello::new(tcp.acknowledgment_number));
                            hello.started = true;
                        }
                        if config.tls
                            && let Some(split) = parsed.split
                        {
                            layout.cuts.push(hello.position + split as u64);
                        }
                        parsed.hello.ready
                    }
                    Err(Parse::Incomplete) => false,
                    Err(Parse::Invalid) => {
                        flow.mark = (flow.mark & !STATE) | hello.mark;
                        if hello.started {
                            flow.server = None;
                        }
                        layout.cuts.clear();
                        true
                    }
                };
                if ready || tcp.fin {
                    if !layout.cuts.is_empty() {
                        flow.layouts.push(Layout {
                            range: layout.range.clone(),
                            cuts: layout.cuts.clone(),
                        });
                    }
                } else {
                    flow.hello = Some(hello);
                }
                if layout.cuts.iter().any(|&cut| cut > position && cut < end) {
                    layout.normalize();
                    return Ok(Action::Split {
                        layout,
                        offset: position,
                    });
                }
                return Ok(Action::Accept);
            }
        }
        _ => {}
    }
    Ok(Action::Accept)
}

impl Frame<'_> {
    fn parse(data: &[u8]) -> Result<Option<Frame<'_>>> {
        let (ip, payload) = IpHeaders::from_slice(data)?;
        if ip.is_fragmenting_payload()
            || match &ip {
                IpHeaders::Ipv4(_, extensions) => extensions.auth.is_some(),
                IpHeaders::Ipv6(_, extensions) => extensions.auth.is_some(),
            }
        {
            return Ok(None);
        }
        let (transport, payload) = match payload.ip_number {
            IpNumber::TCP => {
                let (header, payload) = TcpHeader::from_slice(payload.payload)?;
                (TransportHeader::Tcp(header), payload)
            }
            IpNumber::UDP => {
                let udp = UdpSlice::from_slice(payload.payload)?;
                (TransportHeader::Udp(udp.to_header()), udp.payload())
            }
            _ => return Ok(None),
        };
        Ok(Some(Frame {
            ip,
            transport,
            payload,
        }))
    }

    fn encode(&self, mut transport: TransportHeader, payload: &[u8]) -> Result<Vec<u8>> {
        let mut ip = self.ip.clone();
        ip.set_payload_len(transport.header_len() + payload.len())?;
        if let TransportHeader::Udp(header) = &mut transport {
            header.length = (header.header_len() + payload.len()).try_into()?;
        }
        match &ip {
            IpHeaders::Ipv4(header, _) => transport.update_checksum_ipv4(header, payload)?,
            IpHeaders::Ipv6(header, _) => transport.update_checksum_ipv6(header, payload)?,
        }
        let mut output =
            Vec::with_capacity(ip.header_len() + transport.header_len() + payload.len());
        ip.write(&mut output)?;
        transport.write(&mut output)?;
        output.extend_from_slice(payload);
        Ok(output)
    }

    fn destination(&self, interface: u32) -> SocketAddr {
        match &self.ip {
            IpHeaders::Ipv4(header, _) => SocketAddr::new(IpAddr::from(header.destination), 0),
            IpHeaders::Ipv6(header, _) => {
                let address = header.destination_addr();
                std::net::SocketAddrV6::new(
                    address,
                    0,
                    0,
                    if address.is_unicast_link_local() {
                        interface
                    } else {
                        0
                    },
                )
                .into()
            }
        }
    }
}

impl Layout {
    fn normalize(&mut self) {
        self.cuts.sort_unstable();
        self.cuts.dedup();
    }

    async fn send(
        &self,
        frame: &Frame<'_>,
        sender: &Sender,
        offset: u64,
        interface: u32,
    ) -> Result<Verdict> {
        let TransportHeader::Tcp(original) = &frame.transport else {
            return Ok(Verdict::Accept);
        };
        let mut positions = vec![0];
        positions.extend(
            self.cuts
                .iter()
                .filter_map(|&cut| cut.checked_sub(offset))
                .filter_map(|cut| usize::try_from(cut).ok())
                .filter(|&cut| cut > 0 && cut < frame.payload.len()),
        );
        positions.push(frame.payload.len());
        positions.sort_unstable();
        positions.dedup();
        if positions.len() == 2 {
            return Ok(Verdict::Accept);
        }
        for span in positions.windows(2).rev() {
            let mut tcp = original.clone();
            tcp.sequence_number = tcp.sequence_number.wrapping_add(span[0] as u32);
            tcp.fin &= span[1] == frame.payload.len();
            tcp.psh &= span[1] == frame.payload.len();
            tcp.cwr &= span[0] == 0;
            if tcp.urg {
                tcp.urgent_pointer = tcp.urgent_pointer.saturating_sub(span[0] as u16);
                tcp.urg = tcp.urgent_pointer != 0;
            }
            sender
                .segment(frame, tcp, &frame.payload[span[0]..span[1]], interface)
                .await?;
        }
        debug!("TCP data segmented");
        Ok(Verdict::Drop)
    }
}

impl Sender {
    fn new() -> Result<Self> {
        let mut seed = [0; 4];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut seed)
            .map_err(|error| {
                anyhow::anyhow!("packet identification initialization failed: {error:?}")
            })?;
        let sockets: Result<Vec<_>> = [Domain::IPV4, Domain::IPV6]
            .into_iter()
            .map(|domain| {
                let socket = Socket::new(
                    domain,
                    Type::RAW,
                    Some(SocketProtocol::from(libc::IPPROTO_RAW)),
                )?;
                socket.set_nonblocking(true)?;
                socket.set_mark(GENERATED)?;
                if domain == Domain::IPV4 {
                    socket.set_header_included_v4(true)?;
                } else {
                    socket.set_header_included_v6(true)?;
                }
                // SAFETY: The owned socket keeps its descriptor throughout registration.
                Ok(unsafe { AsyncFd::register(socket) }?)
            })
            .collect();
        let mut sockets = sockets?.into_iter();
        Ok(Self {
            ipv4: sockets.next().expect("IPv4 socket"),
            ipv6: sockets.next().expect("IPv6 socket"),
            identification: AtomicU32::new(u32::from_be_bytes(seed)),
        })
    }

    async fn segment(
        &self,
        frame: &Frame<'_>,
        tcp: TcpHeader,
        payload: &[u8],
        interface: u32,
    ) -> Result<()> {
        let data = frame.encode(TransportHeader::Tcp(tcp), payload)?;
        self.send(&data, frame.destination(interface)).await
    }

    fn fragment(&self, frame: &Frame<'_>, checksum_ready: bool) -> Result<Vec<Vec<u8>>> {
        let mut transport = frame.transport.clone();
        let mut payload = Vec::with_capacity(transport.header_len() + frame.payload.len());
        transport.write(&mut payload)?;
        payload.extend_from_slice(frame.payload);
        if !checksum_ready {
            // The partial checksum already includes the pseudo-header sum.
            let checksum = Sum16BitWords::new()
                .add_slice(&payload)
                .to_ones_complement_with_no_zero()
                .to_be();
            match &mut transport {
                TransportHeader::Tcp(header) => header.checksum = checksum,
                TransportHeader::Udp(header) => header.checksum = checksum,
                _ => unreachable!("transport header"),
            }
            transport.write(&mut &mut payload[..])?;
        }
        let mut ip = frame.ip.clone();
        let mut data = Vec::new();
        let mut cut = frame.transport.header_len().div_ceil(8) * 8;
        let mut identification = self.identification.fetch_add(1, Ordering::Relaxed);
        match &mut ip {
            IpHeaders::Ipv4(header, _) => {
                if identification as u16 == 0 {
                    identification = self.identification.fetch_add(1, Ordering::Relaxed);
                }
                header.identification = identification as u16;
                header.dont_fragment = false;
            }
            IpHeaders::Ipv6(header, extensions) => {
                let options = if let Some(routing) = &mut extensions.routing {
                    routing.final_destination_options.take()
                } else {
                    extensions.destination_options.take()
                };
                let next = if let Some(options) = options {
                    cut += options.header_len();
                    options.write(&mut data)?;
                    IpNumber::IPV6_DESTINATION_OPTIONS
                } else {
                    frame.ip.next_header()?
                };
                extensions.fragment = Some(Ipv6FragmentHeader::new(
                    next,
                    IpFragOffset::ZERO,
                    true,
                    identification,
                ));
                header.next_header = extensions.set_next_headers(next);
            }
        }
        data.extend_from_slice(&payload);
        ensure!(cut < data.len(), "packet has no fragmentable payload");
        let mut fragments = Vec::new();
        for range in [0..cut, cut..data.len()] {
            let mut ip = ip.clone();
            let offset = IpFragOffset::try_from((range.start / 8) as u16)?;
            match &mut ip {
                IpHeaders::Ipv4(header, _) => {
                    header.fragment_offset = offset;
                    header.more_fragments = range.end < data.len();
                    if range.start != 0 {
                        let mut options = header.options.as_slice();
                        let mut copied = Vec::new();
                        while let Some(&kind) = options.first() {
                            match kind {
                                0 => break,
                                1 => options = &options[1..],
                                _ => {
                                    ensure!(options.len() >= 2, "incomplete IPv4 option");
                                    let length = usize::from(options[1]);
                                    ensure!(
                                        length >= 2 && length <= options.len(),
                                        "invalid IPv4 option"
                                    );
                                    if kind & 0x80 != 0 {
                                        copied.extend_from_slice(&options[..length]);
                                    }
                                    options = &options[length..];
                                }
                            }
                        }
                        copied.resize(copied.len().div_ceil(4) * 4, 0);
                        header.options = copied.as_slice().try_into()?;
                    }
                }
                IpHeaders::Ipv6(_, extensions) => {
                    let fragment = extensions.fragment.as_mut().expect("fragment header");
                    fragment.fragment_offset = offset;
                    fragment.more_fragments = range.end < data.len();
                }
            }
            ip.set_payload_len(range.len())?;
            let mut fragment = Vec::with_capacity(ip.header_len() + range.len());
            ip.write(&mut fragment)?;
            fragment.extend_from_slice(&data[range]);
            fragments.push(fragment);
        }
        Ok(fragments)
    }

    async fn send(&self, data: &[u8], destination: SocketAddr) -> Result<()> {
        let socket = if destination.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        let length = socket
            .async_io(Interest::WRITABLE, |socket| {
                socket.send_to(data, &destination.into())
            })
            .await?;
        ensure!(length == data.len(), "incomplete raw packet");
        Ok(())
    }
}

fn authenticated(tcp: &TcpHeader) -> bool {
    let mut options = tcp.options.as_slice();
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            19 | 29 => return true,
            _ => {
                let Some(&length) = options.get(1) else { break };
                if length < 2 {
                    break;
                }
                let Some(remaining) = options.get(usize::from(length)..) else {
                    break;
                };
                options = remaining;
            }
        }
    }
    false
}
