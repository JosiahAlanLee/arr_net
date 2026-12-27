//! Bounded stateful filter for the two-link lab. Call after ingress address
//! and routing checks. Each boot gets a fresh policy and empty flow table.
mod nat;
use crate::wire::{Icmp, Ipv4, Tcp, Udp, ACK, FIN, PROTO_ICMP, PROTO_TCP, PROTO_UDP, RST, SYN};
use crate::Seq;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use nat::Bindings;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    A,
    B,
}

#[derive(Clone, Copy, Debug)]
struct Rule {
    allow: bool,
    side: Side,
    proto: u8,
    port: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    proto: u8,
    a: (Ipv4Addr, u16),
    b: (Ipv4Addr, u16),
}

#[derive(Clone, Copy, Debug)]
enum State {
    Syn(Seq),
    SynAck(Seq, Seq),
    Live { client: Stream, server: Stream },
    Datagram,
    Echo,
}

#[derive(Clone, Copy, Debug)]
struct Stream {
    next: Seq,
    fin: Option<Seq>,
    acked: bool,
}

impl Stream {
    fn new(next: Seq) -> Self {
        Self { next, fin: None, acked: false }
    }
}

impl State {
    fn live(self) -> bool {
        matches!(self, Self::Live { .. })
    }
    fn lifetime(self) -> u64 {
        match self {
            Self::Syn(_) | Self::SynAck(..) => 30000,
            Self::Echo => 5000,
            Self::Datagram => 30000,
            Self::Live { client, server } if client.fin.is_some() || server.fin.is_some() => 30000,
            Self::Live { .. } => 300000,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    key: Key,
    initiator: Side,
    state: State,
    until: u64,
    public: u16,
}

#[derive(Default, Debug)]
pub struct Stats {
    pub established: usize,
    pub peak: usize,
    pub closed: usize,
    pub expired: usize,
    pub full: usize,
    pub denied: usize,
    pub invalid: usize,
    pub replies: usize,
    pub translated: usize,
    pub restored: usize,
    pub unmatched: usize,
}

pub struct Firewall {
    rules: Vec<Rule>,
    nat: Option<Bindings>,
    // Sorted, preallocated storage avoids leaking heap on the EFI bump allocator.
    entries: Vec<Entry>,
    limit: usize,
    sweep: u64,
    stats: Stats,
}

#[derive(Clone, Copy)]
enum Segment<'a> {
    Tcp(Tcp<'a>),
    Udp,
    Echo(bool),
}

fn decode<'a>(ip: &Ipv4<'a>) -> Option<(u16, u16, Segment<'a>)> {
    match ip.proto {
        PROTO_TCP => {
            let t = Tcp::parse(ip.src, ip.dst, ip.payload).ok()?;
            Some((t.src_port, t.dst_port, Segment::Tcp(t)))
        }
        PROTO_UDP => {
            let d = Udp::parse(ip.src, ip.dst, ip.payload).ok()?;
            if d.src_port == 0 {
                return None;
            }
            Some((d.src_port, d.dst_port, Segment::Udp))
        }
        PROTO_ICMP => {
            let (rest, request) = match Icmp::parse(ip.payload).ok()? {
                Icmp::EchoRequest { rest, .. } => (rest, true),
                Icmp::EchoReply { rest, .. } => (rest, false),
                _ => return None,
            };
            let [a, b, c, d] = rest;
            let (id, seq) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
            Some(if request { (id, seq, Segment::Echo(true)) } else { (seq, id, Segment::Echo(false)) })
        }
        _ => None,
    }
}

enum Change {
    Keep(State),
    Close,
    Reject,
}
fn transition(state: State, reply: bool, seg: Segment<'_>) -> Change {
    use Change::*;
    let Segment::Tcp(t) = seg else {
        return match (state, seg, reply) {
            (State::Datagram, Segment::Udp, _) => Keep(state),
            (State::Echo, Segment::Echo(true), false) => Keep(state),
            (State::Echo, Segment::Echo(false), true) => Close,
            _ => Reject,
        };
    };
    match state {
        State::Syn(c) | State::SynAck(c, _)
            if !reply && t.flags == SYN && t.payload.is_empty() && t.seq.add(1) == c =>
        {
            Keep(state)
        }
        State::Syn(c) | State::SynAck(c, _) if reply && t.ack == c && t.flags == (ACK | RST) => Close,
        State::Syn(c) if reply && t.flags == (SYN | ACK) && t.ack == c && t.payload.is_empty() => {
            Keep(State::SynAck(c, t.seq.add(1)))
        }
        State::SynAck(c, s)
            if reply && t.flags == (SYN | ACK) && t.ack == c && t.seq.add(1) == s && t.payload.is_empty() =>
        {
            Keep(state)
        }
        State::SynAck(c, s) if !reply && t.seq == c && t.ack == s && t.has(ACK) && !t.has(SYN | FIN | RST) => {
            Keep(State::Live { client: Stream::new(c.add(t.seq_len())), server: Stream::new(s) })
        }
        State::Live { mut client, mut server } => {
            let (tx, rx) = if reply { (&mut server, &mut client) } else { (&mut client, &mut server) };
            if t.has(SYN) {
                return Reject;
            }
            if t.has(RST) {
                return if !t.has(FIN) && t.seq == tx.next && (!t.has(ACK) || t.ack == rx.next) {
                    Close
                } else {
                    Reject
                };
            }
            // A tracking window, not TCP reassembly. Permit retransmits and
            // bounded reordering without accepting ACKs for unseen bytes.
            let near = |a: Seq, b: Seq| (a.0.wrapping_sub(b.0) as i32).unsigned_abs() <= 1 << 20;
            if !t.has(ACK) || !near(t.seq, tx.next) || !near(t.ack, rx.next) || t.ack.gt(rx.next) {
                return Reject;
            }
            let end = t.seq.add(t.seq_len());
            if tx.fin.is_some_and(|f| end.gt(f)) {
                return Reject;
            }
            if t.has(FIN) {
                if end.lt(tx.next) || tx.fin.is_some_and(|f| f != end) {
                    return Reject;
                }
                tx.fin = Some(end);
            }
            if t.seq_len() > 0 {
                tx.next = tx.next.max(end);
            }
            if rx.fin == Some(t.ack) {
                rx.acked = true;
            }
            if tx.acked && rx.acked {
                Close
            } else {
                Keep(State::Live { client, server })
            }
        }
        _ => Reject,
    }
}

impl Firewall {
    /// First match on new flows. No match denies. Errors return the 1-based
    /// line number, or zero for an invalid size.
    pub fn parse(text: &str, limit: usize) -> Result<Self, usize> {
        if text.len() > 4096 || !(1..=16384).contains(&limit) {
            return Err(0);
        }
        let mut nat = None;
        let mut rules = Vec::with_capacity(64);
        for (idx, line) in text.lines().enumerate() {
            let n = idx + 1;
            let mut words = line.split_once('#').map_or(line, |p| p.0).split_ascii_whitespace();
            let Some(action) = words.next() else { continue };
            if action == "masquerade" {
                if nat.is_some() || words.next() != Some("A") || words.next().is_some() {
                    return Err(n);
                }
                nat = Some(Bindings::new(limit));
                continue;
            }
            let allow = match action {
                "allow" => true,
                "deny" => false,
                _ => return Err(n),
            };
            let side = match words.next() {
                Some("A") => Side::A,
                Some("B") => Side::B,
                _ => return Err(n),
            };
            let proto = match words.next() {
                Some("tcp") => PROTO_TCP,
                Some("udp") => PROTO_UDP,
                Some("echo") => PROTO_ICMP,
                _ => return Err(n),
            };
            let port = match words.next() {
                Some("*") => None,
                Some(s) if proto != PROTO_ICMP && s.bytes().all(|b| b.is_ascii_digit()) => {
                    Some(s.parse::<u16>().ok().filter(|p| *p != 0).ok_or(n)?)
                }
                _ => return Err(n),
            };
            if words.next().is_some() || rules.len() >= 64 {
                return Err(n);
            }
            rules.push(Rule { allow, side, proto, port });
        }
        Ok(Self { rules, nat, entries: Vec::with_capacity(limit), limit, sweep: 0, stats: Stats::default() })
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    pub fn rules(&self) -> usize {
        self.rules.len()
    }
    pub fn tracked(&self) -> usize {
        self.entries.len()
    }
    pub fn expire(&mut self, now: u64) {
        if now < self.sweep {
            return;
        }
        self.sweep = now.saturating_add(1000);
        self.entries.retain(|e| {
            if e.until > now {
                return true;
            }
            if let Some(nat) = &mut self.nat {
                nat.release(e.public);
            }
            self.stats.expired += 1;
            self.stats.established -= usize::from(e.state.live());
            false
        });
    }

    /// Pass the original datagram and monotonic milliseconds. An expiring
    /// datagram can be authorized for a TTL error but never updates state.
    pub fn permits(&mut self, side: Side, packet: &[u8], now: u64) -> bool {
        // NAT requires both gateway addresses and packet rewriting via route().
        self.nat.is_none() && self.check(side, packet, now, &mut 0)
    }

    fn check(&mut self, side: Side, packet: &[u8], now: u64, public: &mut u16) -> bool {
        self.expire(now);
        let Some((ip, (src, dst, seg))) = Ipv4::parse(packet)
            .ok()
            .filter(|ip| !ip.is_fragment && ip.options.is_empty())
            .and_then(|ip| decode(&ip).map(|d| (ip, d)))
        else {
            self.stats.invalid += 1;
            return false;
        };
        let from = (ip.src, src);
        let to = (ip.dst, dst);
        let (a, b) = if side == Side::A { (from, to) } else { (to, from) };
        let key = Key { proto: ip.proto, a, b };
        let index = match self.entries.binary_search_by_key(&key, |e| e.key) {
            Ok(i) => {
                let Some(e) = self.entries.get_mut(i) else { return false };
                if now < e.until {
                    *public = e.public;
                    let reply = e.initiator != side;
                    let change = transition(e.state, reply, seg);
                    if matches!(change, Change::Reject) {
                        self.stats.invalid += 1;
                        return false;
                    }
                    if ip.ttl <= 1 {
                        return true;
                    }
                    if reply {
                        self.stats.replies += 1;
                    }
                    match change {
                        Change::Keep(next) => {
                            if !e.state.live() && next.live() {
                                self.stats.established += 1;
                                self.stats.peak = self.stats.peak.max(self.stats.established);
                            }
                            e.state = next;
                            e.until = now.saturating_add(next.lifetime());
                        }
                        Change::Close => {
                            if e.state.live() {
                                self.stats.established -= 1;
                                self.stats.closed += 1;
                            }
                            if let Some(nat) = &mut self.nat {
                                nat.release(e.public);
                            }
                            self.entries.remove(i);
                        }
                        Change::Reject => return false,
                    }
                    return true;
                }
                if let Some(nat) = &mut self.nat {
                    nat.release(e.public);
                }
                self.stats.expired += 1;
                self.stats.established -= usize::from(e.state.live());
                self.entries.remove(i);
                i
            }
            Err(i) => i,
        };
        if self.nat.is_some() && side == Side::B {
            self.stats.unmatched += 1;
            return false;
        }
        let state = match seg {
            Segment::Tcp(t) if t.flags == SYN && t.payload.is_empty() => State::Syn(t.seq.add(1)),
            Segment::Udp => State::Datagram,
            Segment::Echo(true) => State::Echo,
            _ => {
                self.stats.invalid += 1;
                return false;
            }
        };
        if !self
            .rules
            .iter()
            .find(|r| r.side == side && r.proto == key.proto && r.port.is_none_or(|p| p == dst))
            .is_some_and(|r| r.allow)
        {
            self.stats.denied += 1;
            return false;
        }
        if ip.ttl <= 1 {
            return true;
        }
        if self.entries.len() >= self.limit {
            self.stats.full += 1;
            return false;
        }
        if let Some(nat) = &mut self.nat {
            let Some(port) = nat.reserve(key) else {
                self.stats.full += 1;
                return false;
            };
            *public = port;
        }
        self.entries.insert(
            index,
            Entry { key, public: *public, initiator: side, state, until: now.saturating_add(state.lifetime()) },
        );
        true
    }
}
