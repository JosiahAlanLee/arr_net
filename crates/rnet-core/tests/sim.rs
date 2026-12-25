//! Two stacks joined by a simulated link that loses, repeats, reorders and
//! damages packets. Time is simulated, so hours of retries run in moments and
//! every failure can be replayed from its seed.

use rnet_core::wire::{Ipv4, Tcp, ACK, FIN, RST, SYN};
use rnet_core::{Config, ConnId, Instant, Seq, Stack, State, TcpError};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

#[derive(Clone, Copy, Default)]
struct Link {
    loss: u64,
    dup: u64,
    corrupt: u64,
    jitter_us: u64,
}

struct Net {
    s: [Stack; 2],
    now: u64,
    wire: BTreeMap<(u64, u64), (usize, Vec<u8>)>,
    n: u64,
    rng: Rng,
    link: Link,
    delay: u64,
    log: Vec<(usize, u8, usize)>,
}

fn small(addr: Ipv4Addr) -> Config {
    Config { time_wait: 1_000_000, ..Config::new(addr) }
}

impl Net {
    fn new(seed: u64, link: Link) -> Self {
        Net::with(seed, link, small(A), small(B))
    }
    fn with(seed: u64, link: Link, a: Config, b: Config) -> Self {
        let key = |k: u64| (u128::from(seed) << 64 | u128::from(k)).to_le_bytes();
        Net {
            s: [Stack::new(a, key(1)), Stack::new(b, key(2))],
            now: 1_000_000,
            wire: BTreeMap::new(),
            n: 0,
            rng: Rng(seed),
            link,
            delay: 5_000,
            log: vec![],
        }
    }
    fn t(&self) -> Instant {
        Instant::from_micros(self.now)
    }
    fn flush(&mut self) {
        for side in 0..2 {
            let mut out = vec![];
            self.s[side].poll(Instant(self.now), |p| out.push(p.to_vec()));
            for mut p in out {
                let ip = Ipv4::parse(&p).expect("we only build valid packets");
                if let Ok(t) = Tcp::parse(ip.src, ip.dst, ip.payload) {
                    if std::env::var("TRACE").is_ok() {
                        eprintln!(
                            "{:>10} {side} seq={} ack={} f={:02x} w={} len={}",
                            self.now,
                            t.seq.0,
                            t.ack.0,
                            t.flags,
                            t.window,
                            t.payload.len()
                        );
                    }
                    self.log.push((side, t.flags, t.payload.len()));
                }
                if self.rng.chance(self.link.loss) {
                    continue;
                }
                let copies = 1 + u64::from(self.rng.chance(self.link.dup));
                if self.rng.chance(self.link.corrupt) {
                    let i = self.rng.below(p.len() as u64) as usize;
                    p[i] ^= 1 << self.rng.below(8);
                }
                for _ in 0..copies {
                    self.n += 1;
                    let at = self.now + self.delay + self.rng.below(self.link.jitter_us + 1);
                    self.wire.insert((at, self.n), (1 - side, p.clone()));
                }
            }
        }
    }
    /// Advance to the next event. False when nothing is ever going to happen.
    fn step(&mut self) -> bool {
        self.flush();
        let timers = self.s.iter().filter_map(|s| s.poll_at()).min().map(|t| t.0);
        let arrival = self.wire.keys().next().map(|k| k.0);
        let Some(next) = [timers, arrival].into_iter().flatten().min() else { return false };
        self.now = self.now.max(next);
        while let Some(e) = self.wire.first_entry() {
            if e.key().0 > self.now {
                break;
            }
            let (to, p) = e.remove();
            self.s[to].receive(Instant(self.now), &p);
        }
        self.flush();
        true
    }
    fn run_until(&mut self, what: &str, mut done: impl FnMut(&mut Net) -> bool) {
        // The application may still be working through buffered data while the
        // network is quiet, but not for this long.
        let mut idle = 0;
        for _ in 0..2_000_000 {
            if done(self) {
                return;
            }
            idle = if self.step() { 0 } else { idle + 1 };
            assert!(idle < 1000, "stalled waiting for: {what}");
        }
        panic!("never happened: {what}");
    }
    fn pair(&mut self) -> (ConnId, ConnId) {
        self.s[1].tcp_listen(80);
        // On a bad enough link a handshake can use up its retries, so try again.
        for _ in 0..20 {
            let t = self.t();
            let c = self.s[0].tcp_connect(t, SocketAddrV4::new(B, 80)).unwrap();
            let (mut got, mut idle) = (None, 0);
            while self.s[0].tcp_error(c).is_none() && idle < 2 {
                idle = if self.step() { 0 } else { idle + 1 };
                got = got.or(self.s[1].tcp_accept(80));
                if let (Some((d, _)), Some(State::Established)) = (got, self.s[0].tcp_state(c)) {
                    return (c, d);
                }
            }
            self.s[0].tcp_abort(c);
            if let Some((d, _)) = got {
                self.s[1].tcp_abort(d);
            }
        }
        panic!("no handshake succeeded");
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed);
    (0..len).map(|_| r.next() as u8).collect()
}

/// Exchange `up` and `down` simultaneously over an already-connected `(c, d)` pair.
fn transfer_and_close(n: &mut Net, c: ConnId, d: ConnId, up: &[u8], down: &[u8]) {
    let ids = [c, d];
    let data = [up, down];
    let mut sent = [0usize; 2];
    let mut shut = [false; 2];
    let mut got = [vec![], vec![]];
    let mut eof = [false; 2];
    n.run_until("transfer", |n| {
        for i in 0..2 {
            if !shut[i] {
                match n.s[i].tcp_send(ids[i], &data[i][sent[i]..]) {
                    Ok(k) => sent[i] += k,
                    Err(TcpError::WouldBlock) => {}
                    Err(e) => panic!("send: {e:?}"),
                }
                if sent[i] == data[i].len() {
                    n.s[i].tcp_shutdown(ids[i]).unwrap();
                    shut[i] = true;
                }
            }
            let mut buf = [0u8; 3000];
            let cap = 1 + n.rng.below(3000) as usize;
            match n.s[i].tcp_recv(ids[i], &mut buf[..cap]) {
                Ok(0) => eof[i] = true,
                Ok(k) => got[i].extend_from_slice(&buf[..k]),
                Err(TcpError::WouldBlock) => {}
                Err(e) => panic!("recv: {e:?}"),
            }
        }
        eof == [true; 2]
    });
    assert!(got[1] == up, "upstream data damaged");
    assert!(got[0] == down, "downstream data damaged");
    let t = n.t();
    n.s[0].tcp_close(t, c);
    n.s[1].tcp_close(t, d);
    n.run_until("cleanup", |n| n.s[0].connections() + n.s[1].connections() == 0);
}

/// Send `up` and `down` at the same time, close both ends, and check every byte.
fn exchange(n: &mut Net, up: &[u8], down: &[u8]) {
    let (c, d) = n.pair();
    transfer_and_close(n, c, d, up, down);
}

#[test]
fn clean_link() {
    let mut n = Net::new(1, Link::default());
    exchange(&mut n, &pattern(1_000_000, 1), &pattern(300_000, 2));
    assert_eq!(n.s[0].stats().retransmits + n.s[1].stats().retransmits, 0, "no loss, so nothing to resend");
}

#[test]
fn hostile_links() {
    for seed in 0..150 {
        let mut r = Rng(seed ^ 0xabcdef);
        let link = Link { loss: r.below(20), dup: r.below(10), corrupt: r.below(8), jitter_us: r.below(20_000) };
        let mut n = Net::new(seed, link);
        let (a, b) = (r.below(150_000) as usize, r.below(150_000) as usize);
        exchange(&mut n, &pattern(a, seed), &pattern(b, !seed));
    }
}

#[test]
fn sequence_numbers_wrap() {
    // Start times that put the clock-driven ISN all over the space.
    for i in 0..40u64 {
        let mut n = Net::new(i, Link { loss: 3, ..Link::default() });
        n.now += i * 400_000_000_000 / 9;
        exchange(&mut n, &pattern(400_000, i), &[]);
    }
}

#[test]
fn slow_reader_closes_window_then_recovers() {
    for loss in [0, 10] {
        let mut n = Net::new(77 + loss, Link { loss, ..Link::default() });
        let (c, d) = n.pair();
        let data = pattern(600_000, 5);
        let mut sent = 0;
        let until = n.now + 120_000_000; // two minutes without reading a byte
        n.run_until("stall", |n| {
            sent += n.s[0].tcp_send(c, &data[sent..]).unwrap_or(0);
            n.now >= until
        });
        assert!(sent > 200_000, "both buffers should be full");
        assert_eq!(n.s[0].tcp_state(c), Some(State::Established), "zero window must not kill it");
        let mut got = vec![];
        n.run_until("drain", |n| {
            if let Ok(k) = n.s[0].tcp_send(c, &data[sent..]) {
                sent += k;
            }
            let mut buf = [0; 700];
            if let Ok(k) = n.s[1].tcp_recv(d, &mut buf) {
                got.extend_from_slice(&buf[..k]);
            }
            got.len() == data.len()
        });
        assert!(got == data);
    }
}

#[test]
fn dead_peer_times_out() {
    let mut n = Net::new(3, Link::default());
    let (c, _) = n.pair();
    n.link.loss = 100;
    n.s[0].tcp_send(c, b"anyone there?").unwrap();
    n.run_until("timeout", |n| n.s[0].tcp_error(c).is_some());
    assert_eq!(n.s[0].tcp_error(c), Some(TcpError::TimedOut));
}

#[test]
fn closed_port_refuses_and_stealth_does_not() {
    let mut n = Net::new(4, Link::default());
    let t = n.t();
    let c = n.s[0].tcp_connect(t, SocketAddrV4::new(B, 81)).unwrap();
    n.run_until("refusal", |n| n.s[0].tcp_error(c).is_some());
    assert_eq!(n.s[0].tcp_error(c), Some(TcpError::Refused));

    let mut n = Net::with(4, Link::default(), small(A), Config { stealth: true, ..small(B) });
    let t = n.t();
    let c = n.s[0].tcp_connect(t, SocketAddrV4::new(B, 81)).unwrap();
    n.run_until("timeout", |n| n.s[0].tcp_error(c).is_some());
    assert_eq!(n.s[0].tcp_error(c), Some(TcpError::TimedOut));
    assert!(n.log.iter().all(|(side, ..)| *side == 0), "stealth host said something");
}

#[test]
fn simultaneous_open() {
    // Hand-driven simultaneous open + bare ACK completion.
    let mut a = Stack::new(small(A), [9; 16]);
    let c = a.tcp_connect(Instant(0), SocketAddrV4::new(B, 5000)).unwrap();
    let port = {
        let p = sent(&mut a, 0);
        seg(&p[0]).0
    };
    a.receive(Instant(10), &craft(5000, port, 100, 0, SYN, b""));
    let p = sent(&mut a, 10);
    let (_, _, seq, ack, flags) = seg(&p[0]);
    assert_eq!((ack, flags), (Seq(101), SYN | ACK));
    a.receive(Instant(20), &craft(5000, port, 101, seq.0.wrapping_add(1), ACK, b""));
    assert_eq!(a.tcp_state(c), Some(State::Established));

    // Full two-stack RFC 9293 Figure 8 simultaneous open (SYN <-> SYN, SYN+ACK <-> SYN+ACK)
    // across both clean and lossy links, followed by bidirectional data transfer.
    for (seed, loss) in [(42, 0), (43, 10)] {
        let jitter_us = if loss == 0 { 0 } else { 2_000 };
        let mut n = Net::new(seed, Link { loss, dup: if loss == 0 { 0 } else { 5 }, corrupt: 0, jitter_us });
        let t = n.t();
        let ca = n.s[0].tcp_connect_from(t, 5000, SocketAddrV4::new(B, 5000)).unwrap();
        let cb = n.s[1].tcp_connect_from(t, 5000, SocketAddrV4::new(A, 5000)).unwrap();
        n.run_until("two-stack simultaneous open", |n| {
            n.s[0].tcp_state(ca) == Some(State::Established) && n.s[1].tcp_state(cb) == Some(State::Established)
        });
        if loss == 0 {
            // On a clean 5 ms link, SYN (0->5 ms) + SYN+ACK (5->10 ms) finishes in 1 RTT (10 ms).
            assert_eq!(n.now, 1_010_000, "RFC 9293 Figure 8 simultaneous open should complete in 1 RTT");
        }
        transfer_and_close(&mut n, ca, cb, &pattern(64_000, seed), &pattern(64_000, !seed));
    }
}

// ---- hand-made segments from B to A ----

fn craft(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    Tcp {
        src_port: sport,
        dst_port: dport,
        seq: Seq(seq),
        ack: Seq(ack),
        flags,
        window: 8000,
        options: Default::default(),
        payload,
    }
    .build(B, A, &[], &mut out);
    out
}
fn sent(s: &mut Stack, now: u64) -> Vec<Vec<u8>> {
    let mut v = vec![];
    s.poll(Instant(now), |p| v.push(p.to_vec()));
    v
}
fn seg(p: &[u8]) -> (u16, u16, Seq, Seq, u8) {
    let ip = Ipv4::parse(p).unwrap();
    let t = Tcp::parse(ip.src, ip.dst, ip.payload).unwrap();
    (t.src_port, t.dst_port, t.seq, t.ack, t.flags)
}
/// An established connection to a listener on A, with B played by hand.
/// B's next sequence number is 1001; returns A's next one.
fn established() -> (Stack, ConnId, u32) {
    let mut a = Stack::new(small(A), [5; 16]);
    a.tcp_listen(80);
    a.receive(Instant(0), &craft(4000, 80, 1000, 0, SYN, b""));
    let iss = seg(&sent(&mut a, 0)[0]).2 .0;
    a.receive(Instant(1), &craft(4000, 80, 1001, iss.wrapping_add(1), ACK, b""));
    let (id, _) = a.tcp_accept(80).unwrap();
    (a, id, iss.wrapping_add(1))
}

#[test]
fn blind_reset_and_syn_are_challenged() {
    let (mut a, id, nxt) = established();
    for (flags, seq) in [(RST, 1002), (RST, 1500), (SYN, 1001), (SYN, 1500), (SYN, 900_000)] {
        a.receive(Instant(10), &craft(4000, 80, seq, 0, flags, b""));
        assert_eq!(a.tcp_state(id), Some(State::Established));
        let p = sent(&mut a, 10);
        assert_eq!(p.len(), 1);
        assert_eq!(seg(&p[0]), (80, 4000, Seq(nxt), Seq(1001), ACK));
    }
    a.receive(Instant(10), &craft(4000, 80, 999_999, 0, RST, b""));
    assert!(sent(&mut a, 10).is_empty(), "RST outside the window gets no answer");
    a.receive(Instant(10), &craft(4000, 80, 1001, 0, RST, b""));
    assert_eq!(a.tcp_error(id), Some(TcpError::Reset));
}

#[test]
fn blind_data_injection_needs_a_plausible_ack() {
    let (mut a, id, nxt) = established();
    for bad in [nxt.wrapping_add(1), nxt.wrapping_add(1 << 30), nxt.wrapping_sub(1 << 30)] {
        a.receive(Instant(10), &craft(4000, 80, 1001, bad, ACK, b"evil"));
    }
    assert_eq!(a.tcp_recv(id, &mut [0; 9]), Err(TcpError::WouldBlock));
    a.receive(Instant(10), &craft(4000, 80, 1001, nxt, ACK, b"good"));
    assert_eq!(a.tcp_recv(id, &mut [0; 9]), Ok(4));
}

#[test]
fn challenge_acks_are_limited() {
    let (mut a, _, _) = established();
    let mut n = 0;
    for _ in 0..5000 {
        a.receive(Instant(10), &craft(4000, 80, 1500, 0, RST, b""));
        n += sent(&mut a, 10).len();
    }
    assert_eq!(n, 100);
}

#[test]
fn syn_flood_leaves_room_for_real_clients() {
    let mut a = Stack::new(small(A), [5; 16]);
    a.tcp_listen(80);
    for i in 0..20_000u32 {
        a.receive(Instant(u64::from(i)), &craft((i % 60_000) as u16 + 1, 80, i, 0, SYN, b""));
        sent(&mut a, u64::from(i));
        assert!(a.half_open() <= 256 && a.connections() <= 256);
    }
    a.receive(Instant(30_000), &craft(65_000, 80, 7, 0, SYN, b""));
    let iss = sent(&mut a, 30_000).iter().map(|p| seg(p)).find(|s| s.1 == 65_000).unwrap().2 .0;
    a.receive(Instant(30_001), &craft(65_000, 80, 8, iss.wrapping_add(1), ACK, b""));
    assert_eq!(a.tcp_accept(80).unwrap().1.port(), 65_000);
}

#[test]
fn closing_with_unread_data_resets() {
    let (mut a, id, nxt) = established();
    a.receive(Instant(10), &craft(4000, 80, 1001, nxt, ACK, b"unread"));
    a.tcp_close(Instant(10), id);
    assert!(sent(&mut a, 10).iter().any(|p| seg(p).4 & RST != 0));
    assert_eq!(a.connections(), 0);
}

#[test]
fn peer_that_never_finishes_cannot_hold_a_closed_connection() {
    let (mut a, id, nxt) = established();
    a.tcp_close(Instant(10), id);
    assert_eq!(seg(&sent(&mut a, 10)[0]).4 & FIN, FIN);
    a.receive(Instant(20), &craft(4000, 80, 1001, nxt.wrapping_add(1), ACK, b""));
    assert_eq!(a.tcp_state(id), Some(State::FinWait2));
    sent(&mut a, 70_000_000);
    assert_eq!(a.connections(), 0);
}

/// Random and mutated packets, thrown at a stack with live connections. Any
/// panic, overflow or unbounded growth fails the test.
#[test]
fn fuzz() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(400_000);
    let seed: u64 = std::env::var("FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut r = Rng(seed);
    let cfg = Config { max_connections: 40, max_half_open: 10, udp_buffer: 9000, ..small(A) };
    let mut a = Stack::new(cfg, [1; 16]);
    a.tcp_listen(80);
    a.udp_bind(53).unwrap();
    let mut live: Vec<ConnId> = vec![];
    // What A last said to each peer port, so guesses can be close to right.
    let mut last: BTreeMap<(u16, u16), (u32, u32)> = BTreeMap::new();
    let (mut now, mut established) = (0u64, 0u64);
    for _ in 0..rounds {
        now += r.below(3000) * if r.chance(1) { 10_000 } else { 1 };
        let mut p = match r.below(12) {
            0 => (0..r.below(80)).map(|_| r.next() as u8).collect(),
            1 => {
                let mut o = vec![];
                rnet_core::wire::Udp {
                    src_port: 1,
                    dst_port: if r.chance(50) { 53 } else { 54 },
                    payload: &vec![0; r.below(900) as usize],
                    surplus: &[],
                }
                .build(B, A, &mut o);
                if r.chance(25) {
                    o.extend_from_slice(&[1, 1, 0, 0]);
                    let len = (o.len() as u16).to_be_bytes();
                    o[2] = len[0];
                    o[3] = len[1];
                    o[10] = 0;
                    o[11] = 0;
                    let ck = rnet_core::wire::checksum(&o[..20]).to_be_bytes();
                    o[10] = ck[0];
                    o[11] = ck[1];
                }
                o
            }
            2 => {
                // ICMP errors quoting something that looks like ours.
                let mut quoted = vec![];
                let (k, v) = last
                    .iter()
                    .nth(r.below(last.len().max(1) as u64) as usize)
                    .map(|(k, v)| (*k, *v))
                    .unwrap_or_default();
                Tcp {
                    src_port: k.0.max(1),
                    dst_port: k.1.max(1),
                    seq: Seq(v.0.wrapping_sub(r.below(3) as u32)),
                    ack: Seq(0),
                    flags: ACK,
                    window: 0,
                    options: Default::default(),
                    payload: &[],
                }
                .build(A, B, &[], &mut quoted);
                let mut o = vec![];
                let mtu = (r.next() as u16).to_be_bytes();
                let kind = match r.below(6) {
                    0 => 8,
                    1 => 4,  // deprecated Source Quench
                    2 => 13, // deprecated Timestamp
                    _ => 3,
                };
                rnet_core::wire::Icmp::build(B, A, kind, r.below(6) as u8, [0, 0, mtu[0], mtu[1]], &quoted, &mut o);
                o
            }
            _ => {
                let sport = 1 + r.below(60) as u16;
                let known: Vec<_> = last.iter().filter(|(k, _)| k.1 == sport).map(|(k, v)| (*k, *v)).collect();
                let ((dport, _), (snd, rcv)) = if known.is_empty() {
                    ((80, 0), (0, r.next() as u32))
                } else {
                    known[r.below(known.len() as u64) as usize]
                };
                let wobble = |r: &mut Rng| match r.below(8) {
                    0 => r.next() as u32,
                    1 => (r.below(70_000) as u32).wrapping_neg(),
                    2 => r.below(200_000) as u32,
                    3 => 1,
                    _ => 0,
                };
                let flags = match r.below(12) {
                    0 | 1 => SYN,
                    2 => RST | ACK,
                    3 => FIN | ACK,
                    4 => r.next() as u8,
                    _ => ACK,
                };
                let len = if r.chance(50) { r.below(1400) as usize } else { 0 };
                let (seq, ack) = (rcv.wrapping_add(wobble(&mut r)), snd.wrapping_add(wobble(&mut r)));
                let mut o = vec![];
                Tcp {
                    src_port: sport,
                    dst_port: dport.max(1),
                    seq: Seq(seq),
                    ack: Seq(ack),
                    flags,
                    window: if r.chance(20) { r.below(3) as u16 } else { r.next() as u16 },
                    options: rnet_core::wire::TcpOptions {
                        mss: r.chance(50).then(|| r.next() as u16),
                        window_scale: r.chance(50).then(|| r.next() as u8),
                        ..Default::default()
                    },
                    payload: &vec![7; len],
                }
                .build(B, A, &[], &mut o);
                o
            }
        };
        if r.chance(3) && !p.is_empty() {
            let i = r.below(p.len() as u64) as usize;
            p[i] = r.next() as u8;
        }
        if r.chance(2) {
            p.truncate(r.below(p.len() as u64 + 1) as usize);
        }
        a.receive(Instant(now), &p);

        while let Some((id, _)) = a.tcp_accept(80) {
            established += 1;
            live.push(id);
        }
        if r.chance(2) {
            if let Ok(id) = a.tcp_connect(Instant(now), SocketAddrV4::new(B, 1 + r.below(60) as u16)) {
                live.push(id);
            }
        }
        if !live.is_empty() {
            let i = r.below(live.len() as u64) as usize;
            let id = live[i];
            match r.below(40) {
                0 => drop(a.tcp_shutdown(id)),
                1 | 2 => {
                    a.tcp_close(Instant(now), id);
                    live.swap_remove(i);
                }
                3 => {
                    a.tcp_abort(id);
                    live.swap_remove(i);
                }
                4..=20 => drop(a.tcp_recv(id, &mut vec![0; r.below(5000) as usize])),
                21..=30 => drop(a.tcp_send(id, &vec![1; r.below(20_000) as usize])),
                _ => {}
            }
        }
        if r.chance(5) {
            while a.udp_recv(53).is_ok() {}
        }
        let mut burst = 0;
        a.poll(Instant(now), |p| {
            burst += 1;
            let ip = Ipv4::parse(p).expect("built a bad packet");
            assert!(p.len() <= 1500);
            if ip.proto == 6 {
                let t = Tcp::parse(ip.src, ip.dst, ip.payload).expect("built a bad segment");
                last.insert((t.src_port, t.dst_port), (t.seq.0.wrapping_add(t.seq_len()), t.ack.0));
            }
        });
        assert!(burst < 6000, "sent {burst} packets for one input");
        assert!(a.connections() <= 40 && a.half_open() <= 10);
        if last.len() > 200 {
            last.clear();
        }
        // Work must never be overdue straight after a poll, or the caller would spin.
        if let Some(t) = a.poll_at() {
            assert!(t.0 > now, "timer in the past after poll");
        }
    }
    assert!(established > rounds / 2000, "fuzzer isn't reaching established connections: {established}");
}

#[test]
fn sparse_poll_coalesces_events_and_forgets_cancelled_deadlines() {
    let mut n = Net::new(412, Link::default());
    let (c, d) = n.pair();
    assert_eq!(n.s[1].tcp_next_event(), Some(d));
    assert!(!n.s[1].has_tcp_events());
    n.s[0].tcp_send(c, &[1; 8000]).unwrap();
    n.flush();
    assert!(n.s[0].poll_at().is_some());
    assert!(n.step());
    assert_eq!(n.s[1].tcp_next_event(), Some(d));
    assert_eq!(n.s[1].tcp_next_event(), None);
    n.s[0].tcp_abort(c);
    n.flush();
    assert_eq!(n.s[0].poll_at(), None);
    assert!(!n.s[0].has_tcp_events());
}

#[test]
fn silent_peer_timeout_wakes_service_after_reset_is_sent() {
    let mut n = Net::new(901, Link::default());
    let (_, d) = n.pair();
    n.s[1].tcp_next_event();
    n.s[1].tcp_send(d, b"test").unwrap();
    let s = &mut n.s[1];
    s.poll(Instant(n.now), |_| {});
    for _ in 0..64 {
        let Some(at) = s.poll_at() else { break };
        s.poll(at, |_| {});
    }
    assert_eq!(s.tcp_error(d), Some(TcpError::TimedOut));
    assert_eq!(s.tcp_next_event(), Some(d));
    assert_eq!(s.poll_at(), None);
}
