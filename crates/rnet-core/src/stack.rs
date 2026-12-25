//! Ties the protocols together: demultiplexing, listeners, limits, ICMP and UDP.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use crate::hash::Prf;
use crate::seq::Seq;
use crate::tcp::{Reply, State, Tcb, TcpError, TcpParams};
use crate::time::{Instant, SEC};
use crate::wire::{
    Icmp, Ipv4, Quoted, Tcp, TcpOptions, Udp, ACK, DEFAULT_TTL, IPV4_HEADER, PROTO_ICMP, PROTO_TCP, PROTO_UDP, RST,
    SYN, UDP_HEADER,
};

#[derive(Clone, Debug)]
pub struct Config {
    pub addr: Ipv4Addr,
    /// At least 576.
    pub mtu: u16,
    /// Outbound IPv4 Time-to-Live (RFC 1122 §3.2.1.7; clamped to >= 1).
    pub ttl: u8,
    /// Bytes buffered per connection in each direction.
    pub send_buffer: usize,
    pub recv_buffer: usize,
    pub max_connections: usize,
    /// Handshakes in progress. When full, the oldest is dropped for the newest.
    pub max_half_open: usize,
    /// Finished handshakes waiting for the application, per listener.
    pub max_accept_queue: usize,
    /// Bytes queued per UDP port.
    pub udp_buffer: usize,
    /// TIME-WAIT duration in microseconds.
    pub time_wait: u64,
    /// Per-connection RFC 5961 Challenge-ACK rate limit per second (isolated
    /// across connections to eliminate CVE-2016-5696 side channels).
    pub challenge_ack_limit: u32,
    /// Stay silent instead of refusing traffic to closed ports.
    pub stealth: bool,
    /// Answer pings.
    pub answer_ping: bool,
}

impl Config {
    pub fn new(addr: Ipv4Addr) -> Self {
        Config {
            addr,
            mtu: 1500,
            ttl: DEFAULT_TTL,
            send_buffer: 128 * 1024,
            recv_buffer: 128 * 1024,
            max_connections: 1024,
            max_half_open: 256,
            max_accept_queue: 128,
            udp_buffer: 64 * 1024,
            time_wait: 60 * SEC,
            challenge_ack_limit: 100,
            stealth: false,
            answer_ping: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConnId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpError {
    WouldBlock,
    TooLarge,
    NotBound,
    InUse,
    BadPort,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub received: u64,
    pub sent: u64,
    pub malformed: u64,
    pub fragments: u64,
    pub bad_address: u64,
    pub no_listener: u64,
    pub over_limit: u64,
    pub accepted: u64,
    pub retransmits: u64,
    /// UDP datagrams carrying trailing surplus bytes past `udp.length` (RFC 9868),
    /// ignored by legacy payload delivery.
    pub udp_surplus: u64,
    /// Deprecated ICMPv4 message types received and ignored without generating replies.
    pub icmp_deprecated: u64,
}

type Tuple = (u16, SocketAddrV4);

struct Conn {
    tcb: Tcb,
    scheduled: Option<Instant>,
    /// Set until the application takes the connection from its listener.
    unaccepted: bool,
}

struct UdpPort {
    queue: VecDeque<(SocketAddrV4, Vec<u8>)>,
    bytes: usize,
}

pub struct Stack {
    cfg: Config,
    prf: Prf,
    conns: BTreeMap<ConnId, Conn>,
    // Each index has at most one entry per live connection.
    dirty: BTreeSet<ConnId>,
    deadlines: BTreeSet<(Instant, ConnId)>,
    events: BTreeSet<ConnId>,
    by_tuple: BTreeMap<Tuple, ConnId>,
    half_open: BTreeSet<ConnId>,
    listeners: BTreeMap<u16, VecDeque<ConnId>>,
    udp: BTreeMap<u16, UdpPort>,
    next_id: u64,
    /// Replies that don't belong to a connection. Bounded.
    replies: VecDeque<Vec<u8>>,
    limiter: Limiter,
    scratch: Vec<u8>,
    stats: Stats,
}

const MAX_REPLIES: usize = 256;
const EPHEMERAL_FIRST: u16 = 32768;

/// Caps unbound RSTs and ICMP replies we can be made to send. The allowance
/// changes randomly each second because a fixed one can be probed to learn
/// what's open (the SAD DNS attack, CVE-2020-25705).
struct Limiter {
    window: u64,
    left: u32,
}
impl Limiter {
    fn allow(&mut self, now: Instant, prf: &mut Prf) -> bool {
        let window = now.0 / SEC + 1;
        if window != self.window {
            self.window = window;
            self.left = 100 + (prf.next() % 101) as u32;
        }
        let ok = self.left > 0;
        self.left = self.left.saturating_sub(1);
        ok
    }
}

impl Stack {
    /// `secret` must be fresh and unpredictable. It keys sequence numbers
    /// (RFC 9293 §3.4.1) and port selection (RFC 6056), which stops off-path
    /// attackers guessing them.
    pub fn new(mut cfg: Config, secret: [u8; 16]) -> Self {
        cfg.mtu = cfg.mtu.max(576);
        cfg.ttl = cfg.ttl.max(1);
        cfg.recv_buffer = cfg.recv_buffer.clamp(4096, 1 << 30);
        cfg.send_buffer = cfg.send_buffer.clamp(4096, 1 << 30);
        Stack {
            cfg,
            prf: Prf::new(secret),
            conns: BTreeMap::new(),
            dirty: BTreeSet::new(),
            deadlines: BTreeSet::new(),
            events: BTreeSet::new(),
            by_tuple: BTreeMap::new(),
            half_open: BTreeSet::new(),
            listeners: BTreeMap::new(),
            udp: BTreeMap::new(),
            next_id: 0,
            replies: VecDeque::new(),
            limiter: Limiter { window: 0, left: 0 },
            scratch: Vec::new(),
            stats: Stats::default(),
        }
    }

    pub fn stats(&self) -> Stats {
        let live: u64 = self.conns.values().map(|c| c.tcb.retransmits).sum();
        Stats { retransmits: self.stats.retransmits + live, ..self.stats }
    }
    pub fn connections(&self) -> usize {
        self.conns.len()
    }
    pub fn half_open(&self) -> usize {
        self.half_open.len()
    }

    // ---- input ----

    /// Process one IP packet from the network. Call [`Stack::poll`] afterwards
    /// (after a batch is fine) to send whatever it caused.
    pub fn receive(&mut self, now: Instant, packet: &[u8]) {
        self.stats.received += 1;
        let Ok(ip) = Ipv4::parse(packet) else {
            self.stats.malformed += 1;
            return;
        };
        let s = ip.src;
        // Reject unspecified, 0.0.0.0/8, loopback, multicast, broadcast, Class E
        // (240.0.0.0/4), and self-spoofed source addresses (RFC 1122 §3.2.1.3).
        let bad_source = s == self.cfg.addr
            || s.is_unspecified()
            || s.is_loopback()
            || s.is_multicast()
            || s.is_broadcast()
            || s.octets().first().is_some_and(|&o| o == 0 || o >= 240);
        // Exact destination match, so broadcasts can't turn us into an amplifier.
        if bad_source || ip.dst != self.cfg.addr {
            self.stats.bad_address += 1;
            return;
        }
        if ip.is_fragment {
            self.stats.fragments += 1;
            return;
        }
        let ok = match ip.proto {
            PROTO_TCP => Tcp::parse(ip.src, ip.dst, ip.payload).map(|t| self.receive_tcp(now, ip.src, &t)).is_ok(),
            PROTO_UDP => {
                Udp::parse(ip.src, ip.dst, ip.payload).map(|u| self.receive_udp(now, ip.src, &u, packet)).is_ok()
            }
            PROTO_ICMP => Icmp::parse(ip.payload).map(|i| self.receive_icmp(now, ip.src, &i)).is_ok(),
            _ => true,
        };
        if !ok {
            self.stats.malformed += 1;
        }
    }

    fn receive_tcp(&mut self, now: Instant, src: Ipv4Addr, seg: &Tcp) {
        let remote = SocketAddrV4::new(src, seg.src_port);
        let tuple = (seg.dst_port, remote);
        if let Some(id) = self.by_tuple.get(&tuple).copied() {
            let Some(c) = self.conns.get_mut(&id) else { return };
            // Everything the connection sent has been released by the application,
            // so replacing it loses nothing.
            if c.tcb.may_be_replaced_by(seg) && c.tcb.released && self.listeners.contains_key(&seg.dst_port) {
                self.remove(id);
            } else if c.tcb.state != State::Closed {
                self.dirty.insert(id);
                self.events.insert(id);
                let reply = c.tcb.on_segment(now, seg);
                // Only half-open sockets need the listener transition check.
                // Avoid looking up an established TCB twice more on every ACK.
                if c.unaccepted || reply != Reply::None {
                    self.after_segment(id, reply);
                }
                return;
            }
        }

        if seg.has(RST) {
            return;
        }
        let listening = self.listeners.get(&seg.dst_port).map(VecDeque::len);
        match listening {
            Some(waiting) if seg.has(SYN) && !seg.has(ACK) => {
                if waiting >= self.cfg.max_accept_queue || !self.make_room(true) {
                    // Drop quietly: a real client will retry.
                    self.stats.over_limit += 1;
                    return;
                }
                let tcb = Tcb::accept(self.params(now, tuple), seg);
                let id = self.insert(tuple, tcb, true);
                self.half_open.insert(id);
            }
            _ => {
                self.stats.no_listener += u64::from(listening.is_none());
                self.refuse(now, tuple, seg);
            }
        }
    }

    fn after_segment(&mut self, id: ConnId, reply: Reply) {
        let Some(c) = self.conns.get_mut(&id) else { return };
        match reply {
            Reply::None => {}
            Reply::AckNow => {
                if self.replies.len() < MAX_REPLIES {
                    let mut p = Vec::new();
                    c.tcb.write_ack(&mut p);
                    self.replies.push_back(p);
                } else {
                    // Fall back to per-connection immediate ACK in `poll` so a
                    // flooded reply queue on another connection can never suppress
                    // this connection's ACK (eliminating cross-connection leakage).
                    c.tcb.schedule_ack_now();
                }
            }
            Reply::Reset(seq) => {
                let t = &c.tcb;
                let (local, remote) = (t.local, t.remote);
                self.push_rst(local.port(), remote, seq, None);
            }
        }
        let Some(c) = self.conns.get(&id) else { return };
        if c.tcb.state != State::SynReceived && self.half_open.remove(&id) && c.tcb.state != State::Closed {
            if let Some(q) = self.listeners.get_mut(&c.tcb.local.port()) {
                q.push_back(id);
            }
        }
    }

    /// Answer a segment that belongs to no connection (RFC 9293 section 3.10.7.1).
    fn refuse(&mut self, now: Instant, (port, remote): Tuple, seg: &Tcp) {
        if self.cfg.stealth || !self.limiter.allow(now, &mut self.prf) {
            return;
        }
        if seg.has(ACK) {
            self.push_rst(port, remote, seg.ack, None);
        } else {
            self.push_rst(port, remote, Seq(0), Some(seg.seq.add(seg.seq_len())));
        }
    }

    fn push_rst(&mut self, port: u16, remote: SocketAddrV4, seq: Seq, ack: Option<Seq>) {
        if self.replies.len() >= MAX_REPLIES {
            return;
        }
        let mut p = Vec::new();
        Tcp {
            src_port: port,
            dst_port: remote.port(),
            seq,
            ack: ack.unwrap_or(Seq(0)),
            flags: if ack.is_some() { RST | ACK } else { RST },
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build_with_ttl(self.cfg.addr, *remote.ip(), self.cfg.ttl, &[], &mut p);
        self.replies.push_back(p);
    }

    fn receive_udp(&mut self, now: Instant, src: Ipv4Addr, u: &Udp, packet: &[u8]) {
        if !u.surplus.is_empty() {
            self.stats.udp_surplus += 1;
        }
        if let Some(port) = self.udp.get_mut(&u.dst_port) {
            // Charge for bookkeeping too, or empty datagrams would be free.
            let cost = u.payload.len() + 64;
            if port.bytes + cost > self.cfg.udp_buffer {
                self.stats.over_limit += 1;
                return;
            }
            port.bytes += cost;
            port.queue.push_back((SocketAddrV4::new(src, u.src_port), u.payload.to_vec()));
            return;
        }
        self.stats.no_listener += 1;
        if !self.cfg.stealth && self.replies.len() < MAX_REPLIES && self.limiter.allow(now, &mut self.prf) {
            // Port unreachable, quoting the header and first 8 bytes (RFC 792).
            let header = usize::from(packet.first().copied().unwrap_or(0) & 0x0f) * 4;
            let quoted = packet.get(..packet.len().min(header + 8)).unwrap_or(&[]);
            let mut p = Vec::new();
            Icmp::build_with_ttl(self.cfg.addr, src, self.cfg.ttl, 3, 3, [0; 4], quoted, &mut p);
            self.replies.push_back(p);
        }
    }

    fn receive_icmp(&mut self, now: Instant, src: Ipv4Addr, icmp: &Icmp) {
        match icmp {
            Icmp::EchoRequest { rest, payload } => {
                let fits = IPV4_HEADER + 8 + payload.len() <= usize::from(self.cfg.mtu);
                if self.cfg.answer_ping
                    && fits
                    && self.replies.len() < MAX_REPLIES
                    && self.limiter.allow(now, &mut self.prf)
                {
                    let mut p = Vec::new();
                    Icmp::build_with_ttl(self.cfg.addr, src, self.cfg.ttl, 0, 0, *rest, payload, &mut p);
                    self.replies.push_back(p);
                }
            }
            Icmp::Unreachable { code, next_mtu, original } => {
                let Ok(q) = Quoted::parse(original) else { return };
                if q.proto != PROTO_TCP || q.src != self.cfg.addr {
                    return;
                }
                let tuple = (q.src_port, SocketAddrV4::new(q.dst, q.dst_port));
                let Some(&id) = self.by_tuple.get(&tuple) else { return };
                let Some(c) = self.conns.get_mut(&id) else { return };
                self.dirty.insert(id);
                self.events.insert(id);
                if *code == 4 {
                    c.tcb.on_path_mtu(q.seq, *next_mtu);
                } else {
                    c.tcb.on_unreachable(q.seq);
                }
            }
            Icmp::Deprecated { .. } => {
                self.stats.icmp_deprecated += 1;
            }
            Icmp::EchoReply { .. } | Icmp::TimeExceeded { .. } | Icmp::Other { .. } => {}
        }
    }

    // ---- output ----

    /// Run timers and hand every packet that's ready to `send`. Call after
    /// `receive`, after any socket call, and when [`Stack::poll_at`] falls due.
    pub fn poll(&mut self, now: Instant, mut send: impl FnMut(&[u8])) {
        while let Some(p) = self.replies.pop_front() {
            self.stats.sent += 1;
            send(&p);
        }
        // A packet arriving exactly on a timeout may have already advanced
        // the ACK. Always check the current TCB before firing a queued timer.
        while let Some(&(at, id)) = self.deadlines.first() {
            if at > now {
                break;
            }
            self.deadlines.pop_first();
            self.dirty.insert(id);
        }
        while let Some(id) = self.dirty.pop_first() {
            let Some(c) = self.conns.get_mut(&id) else { continue };
            let was_dead = c.tcb.is_dead();
            c.tcb.on_timers(now);
            while c.tcb.next_packet(now, &mut self.scratch) {
                self.stats.sent += 1;
                send(&self.scratch);
            }
            if c.tcb.is_dead() && (c.tcb.released || c.unaccepted) {
                self.remove(id);
                continue;
            }
            // A timeout reset becomes terminal only after next_packet emits it.
            if !was_dead && c.tcb.is_dead() {
                self.events.insert(id);
            }
            let next = c.tcb.next_deadline();
            if next != c.scheduled || next.is_some_and(|t| t <= now) {
                if let Some(old) = c.scheduled {
                    self.deadlines.remove(&(old, id));
                }
                if let Some(at) = next {
                    self.deadlines.insert((at, id));
                }
                c.scheduled = next;
            }
        }
    }

    /// When poll next needs calling if nothing else happens.
    pub fn poll_at(&self) -> Option<Instant> {
        if self.dirty.is_empty() {
            return self.deadlines.first().map(|&(at, _)| at);
        }
        // Preserve queries made between receive/socket operations and poll.
        self.conns.values().filter_map(|c| c.tcb.next_deadline()).min()
    }

    /// Whether any TCP event hints remain queued.
    pub fn has_tcp_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Drain coalesced hints after inbound TCP/ICMP or a timer failure.
    /// Accept new sockets first, then service each hinted socket until it
    /// would block. Locally queued application work is the caller's concern.
    pub fn tcp_next_event(&mut self) -> Option<ConnId> {
        self.events.pop_first()
    }

    // ---- connection table ----

    fn params(&self, now: Instant, (port, remote): Tuple) -> TcpParams {
        // RFC 9293 section 3.4.1 (obsoleting RFC 6528): a keyed hash F(localip,
        // localport, remoteip, remoteport, secretkey) plus a 4 us clock.
        // 13-byte input keeps this domain-separated from the 8-byte counter stream.
        let mut input = [1u8; 13];
        let bytes = self
            .cfg
            .addr
            .octets()
            .into_iter()
            .chain(port.to_be_bytes())
            .chain(remote.ip().octets())
            .chain(remote.port().to_be_bytes());
        for (d, s) in input.iter_mut().zip(bytes) {
            *d = s;
        }
        TcpParams {
            local: SocketAddrV4::new(self.cfg.addr, port),
            remote,
            iss: Seq((self.prf.hash(&input) as u32).wrapping_add((now.0 / 4) as u32)),
            mtu: self.cfg.mtu,
            ttl: self.cfg.ttl,
            send_buffer: self.cfg.send_buffer,
            recv_buffer: self.cfg.recv_buffer,
            time_wait: self.cfg.time_wait,
            challenge_ack_limit: self.cfg.challenge_ack_limit,
        }
    }

    fn insert(&mut self, tuple: Tuple, tcb: Tcb, unaccepted: bool) -> ConnId {
        self.next_id += 1;
        let id = ConnId(self.next_id);
        self.dirty.insert(id);
        self.conns.insert(id, Conn { tcb, unaccepted, scheduled: None });
        self.by_tuple.insert(tuple, id);
        id
    }

    fn remove(&mut self, id: ConnId) {
        let Some(c) = self.conns.remove(&id) else { return };
        self.dirty.remove(&id);
        self.events.remove(&id);
        if let Some(at) = c.scheduled {
            self.deadlines.remove(&(at, id));
        }
        self.stats.retransmits += c.tcb.retransmits;
        let tuple = (c.tcb.local.port(), c.tcb.remote);
        if self.by_tuple.get(&tuple) == Some(&id) {
            self.by_tuple.remove(&tuple);
        }
        self.half_open.remove(&id);
        if c.unaccepted {
            if let Some(q) = self.listeners.get_mut(&tuple.0) {
                q.retain(|x| *x != id);
            }
        }
    }

    /// Make space for a connection, sacrificing the cheapest to lose first.
    fn make_room(&mut self, inbound: bool) -> bool {
        if inbound && self.half_open.len() >= self.cfg.max_half_open {
            if let Some(id) = self.half_open.first().copied() {
                self.remove(id);
            }
        }
        if self.conns.len() < self.cfg.max_connections {
            return true;
        }
        let finished = self.conns.iter().find(|(_, c)| c.tcb.released && c.tcb.state == State::TimeWait);
        match finished.map(|(id, _)| *id).or_else(|| self.half_open.first().copied()) {
            Some(id) => {
                self.remove(id);
                true
            }
            None => false,
        }
    }

    // ---- TCP API ----

    /// Accept connections on `port`. Returns false if already listening.
    pub fn tcp_listen(&mut self, port: u16) -> bool {
        if port == 0 || self.listeners.contains_key(&port) {
            return false;
        }
        self.listeners.insert(port, VecDeque::new());
        true
    }

    pub fn tcp_accept(&mut self, port: u16) -> Option<(ConnId, SocketAddrV4)> {
        let id = self.listeners.get_mut(&port)?.pop_front()?;
        let c = self.conns.get_mut(&id)?;
        c.unaccepted = false;
        self.events.insert(id);
        self.stats.accepted += 1;
        Some((id, c.tcb.remote))
    }

    /// Start connecting using an RFC 6056 randomized ephemeral local port.
    /// Watch [`Stack::tcp_state`] to see it complete.
    pub fn tcp_connect(&mut self, now: Instant, remote: SocketAddrV4) -> Result<ConnId, TcpError> {
        if remote.port() == 0 {
            return Err(TcpError::NoResources);
        }
        if !self.make_room(false) {
            return Err(TcpError::NoResources);
        }
        let range = u64::from(u16::MAX - EPHEMERAL_FIRST) + 1;
        let start = self.prf.next() % range;
        let port = (0..range)
            .map(|i| EPHEMERAL_FIRST + ((start + i) % range) as u16)
            .find(|p| !self.by_tuple.contains_key(&(*p, remote)) && !self.listeners.contains_key(p))
            .ok_or(TcpError::NoResources)?;
        let tcb = Tcb::connect(self.params(now, (port, remote)));
        Ok(self.insert((port, remote), tcb, false))
    }

    /// Start connecting from a caller-chosen local port (for example, to test or
    /// initiate simultaneous open on a known 4-tuple).
    pub fn tcp_connect_from(
        &mut self,
        now: Instant,
        local_port: u16,
        remote: SocketAddrV4,
    ) -> Result<ConnId, TcpError> {
        if local_port == 0
            || remote.port() == 0
            || self.by_tuple.contains_key(&(local_port, remote))
            || self.listeners.contains_key(&local_port)
        {
            return Err(TcpError::NoResources);
        }
        if !self.make_room(false) {
            return Err(TcpError::NoResources);
        }
        let tcb = Tcb::connect(self.params(now, (local_port, remote)));
        Ok(self.insert((local_port, remote), tcb, false))
    }

    fn tcb(&mut self, id: ConnId) -> Result<&mut Tcb, TcpError> {
        match self.conns.get_mut(&id) {
            Some(c) if !c.tcb.released => {
                self.dirty.insert(id);
                Ok(&mut c.tcb)
            }
            _ => Err(TcpError::NotFound),
        }
    }
    /// Queue data; returns how much was taken.
    pub fn tcp_send(&mut self, id: ConnId, data: &[u8]) -> Result<usize, TcpError> {
        self.tcb(id)?.send(data)
    }
    /// Read data. `Ok(0)` means the peer has finished sending.
    pub fn tcp_recv(&mut self, id: ConnId, out: &mut [u8]) -> Result<usize, TcpError> {
        self.tcb(id)?.recv(out)
    }
    /// Finish sending but keep receiving.
    pub fn tcp_shutdown(&mut self, id: ConnId) -> Result<(), TcpError> {
        self.tcb(id)?.shutdown();
        Ok(())
    }
    /// Give the connection back. Queued data is still delivered.
    pub fn tcp_close(&mut self, now: Instant, id: ConnId) {
        if let Ok(t) = self.tcb(id) {
            t.release(now);
        }
    }
    /// Drop the connection immediately with a RST.
    pub fn tcp_abort(&mut self, id: ConnId) {
        if let Ok(t) = self.tcb(id) {
            t.abort();
            t.released = true;
        }
    }
    pub fn tcp_state(&self, id: ConnId) -> Option<State> {
        self.conns.get(&id).map(|c| c.tcb.state)
    }
    pub fn tcp_error(&self, id: ConnId) -> Option<TcpError> {
        self.conns.get(&id).and_then(|c| c.tcb.error)
    }
    pub fn tcp_can_recv(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| c.tcb.can_recv())
    }
    pub fn tcp_can_send(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| c.tcb.can_send())
    }
    /// Bytes queued that the peer hasn't acknowledged yet.
    pub fn tcp_pending(&self, id: ConnId) -> usize {
        self.conns.get(&id).map_or(0, |c| c.tcb.unsent_or_unacked())
    }

    // ---- UDP API ----

    pub fn udp_bind(&mut self, port: u16) -> Result<(), UdpError> {
        if port == 0 || self.udp.contains_key(&port) {
            return Err(UdpError::InUse);
        }
        self.udp.insert(port, UdpPort { queue: VecDeque::new(), bytes: 0 });
        Ok(())
    }
    pub fn udp_recv(&mut self, port: u16) -> Result<(SocketAddrV4, Vec<u8>), UdpError> {
        let p = self.udp.get_mut(&port).ok_or(UdpError::NotBound)?;
        let (from, data) = p.queue.pop_front().ok_or(UdpError::WouldBlock)?;
        p.bytes -= data.len() + 64;
        Ok((from, data))
    }
    pub fn udp_send(&mut self, port: u16, to: SocketAddrV4, data: &[u8]) -> Result<(), UdpError> {
        if !self.udp.contains_key(&port) {
            return Err(UdpError::NotBound);
        }
        if to.port() == 0 {
            return Err(UdpError::BadPort);
        }
        if IPV4_HEADER + UDP_HEADER + data.len() > usize::from(self.cfg.mtu) {
            return Err(UdpError::TooLarge);
        }
        if self.replies.len() >= MAX_REPLIES {
            return Err(UdpError::WouldBlock);
        }
        let mut p = Vec::new();
        Udp { src_port: port, dst_port: to.port(), payload: data, surplus: &[] }.build_with_ttl(
            self.cfg.addr,
            *to.ip(),
            self.cfg.ttl,
            &mut p,
        );
        self.replies.push_back(p);
        Ok(())
    }
}
