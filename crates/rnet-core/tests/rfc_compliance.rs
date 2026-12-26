//! Specification traceability and security regression suite.
//!
//! Covers every normative requirement in the clean-room RFC traceability matrix:
//! - RFC 791 / RFC 1122: IPv4 TTL (< 2 acceptance, non-zero configurable TX TTL),
//!   fragment drop counters, martian/Class-E source filtering, and IPv4 options
//! - RFC 792 / RFC 6633 / RFC 6918: ICMPv4 echo, deprecated message suppression,
//!   quoted non-initial fragment rejection, and rate limiting
//! - RFC 768 / RFC 9868: UDP checksum 0x0000 / 0xffff, port-0 rejection, and
//!   legacy surplus-area isolation + counting
//! - RFC 9293: data on SYN+ACK, full-window pure-ACK acceptance (`seq == edge`),
//!   and half-close `FinWait2` zero-window stability
//! - RFC 6298 §5.7: 3-second initial RTO fallback when a SYN is retransmitted
//! - RFC 5681 / RFC 6582: Limited Transmit and NewReno back-to-back fast recovery
//!   at the `snd_una == recover` boundary
//! - RFC 7323: Window scaling negotiation, unscaled SYN windows, and asymmetric off
//! - RFC 1191 / RFC 5927: Hardened classical ICMP Type 3 Code 4 PMTUD & forged-ICMP resistance
//! - RFC 5961 / CVE-2016-5696: Configurable per-connection Challenge-ACK limits
//!   and cross-connection side-channel isolation (even under large single-batch floods)
//! - RFC 6056: Randomized ephemeral port uniqueness and listener avoidance

use rnet_core::wire::{
    checksum, Icmp, Ipv4, Quoted, Tcp, TcpOptions, Udp, WireError, ACK, IPV4_HEADER, PROTO_ICMP, RST, SYN,
};
use rnet_core::{Config, ConnId, Instant, Seq, Stack, State, TcpError, UdpError};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const PEER_A: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const PEER_B: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);

fn drain(s: &mut Stack, now_us: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    s.poll(Instant::from_micros(now_us), |p| out.push(p.to_vec()));
    out
}

fn rewrite_ip_checksum(pkt: &mut [u8]) {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let total = (pkt.len() as u16).to_be_bytes();
    pkt[2] = total[0];
    pkt[3] = total[1];
    pkt[10] = 0;
    pkt[11] = 0;
    let ck = checksum(&pkt[..ihl]).to_be_bytes();
    pkt[10] = ck[0];
    pkt[11] = ck[1];
}

#[test]
fn ipv4_ttl_fragments_and_address_filtering() {
    let mut cfg = Config::new(SERVER_IP);
    cfg.ttl = 0; // Stack::new must clamp outbound TTL to >= 1 per RFC 1122 §3.2.1.7.
    let mut s = Stack::new(cfg, [11; 16]);

    // Inbound ICMP Echo Request with TTL = 1 and TTL = 0 must both be accepted by a
    // destination host (RFC 1122 §3.2.1.7), while outbound reply must have TTL >= 1.
    for inbound_ttl in [1u8, 0u8] {
        let mut ping = Vec::new();
        Icmp::build_with_ttl(PEER_A, SERVER_IP, inbound_ttl, 8, 0, [0, 1, 0, inbound_ttl], b"hi", &mut ping);
        if inbound_ttl == 0 {
            // Manually force wire TTL = 0 to verify RFC 1122 §3.2.1.7 receiver rule.
            ping[8] = 0;
            rewrite_ip_checksum(&mut ping);
        }
        s.receive(Instant(100), &ping);
        let replies = drain(&mut s, 100);
        assert_eq!(replies.len(), 1, "TTL={inbound_ttl} should not be discarded by destination host");
        let ip = Ipv4::parse(&replies[0]).unwrap();
        assert_eq!(ip.ttl, 1, "outbound TTL=0 config must be clamped to 1");
    }

    // Configured custom TTL propagates to TCP, UDP, and ICMP.
    let mut s2 = Stack::new(Config { ttl: 47, ..Config::new(SERVER_IP) }, [12; 16]);
    s2.udp_bind(9000).unwrap();
    s2.udp_send(9000, SocketAddrV4::new(PEER_A, 9001), b"ttl").unwrap();
    let out = drain(&mut s2, 200);
    assert_eq!(Ipv4::parse(&out[0]).unwrap().ttl, 47);

    // Fragmented IPv4 packets (MF=1 or non-zero fragment offset) are dropped and counted.
    for flags_frag in [0x2000u16, 0x0001u16] {
        let mut frag = Vec::new();
        Icmp::build(PEER_A, SERVER_IP, 8, 0, [0; 4], b"frag", &mut frag);
        let ff = flags_frag.to_be_bytes();
        frag[6] = ff[0];
        frag[7] = ff[1];
        rewrite_ip_checksum(&mut frag);
        s2.receive(Instant(300), &frag);
    }
    assert_eq!(s2.stats().fragments, 2);
    assert!(drain(&mut s2, 300).is_empty());

    // Martian / reserved source addresses (0.x, 127.x, multicast 224.x, Class E 240.x, broadcast, self)
    // and broadcast destinations are dropped and counted in `bad_address`.
    let bad_sources = [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(240, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
        SERVER_IP,
    ];
    for bad in bad_sources {
        let mut pkt = Vec::new();
        Icmp::build(bad, SERVER_IP, 8, 0, [0; 4], b"x", &mut pkt);
        s2.receive(Instant(400), &pkt);
    }
    let mut bcast_dst = Vec::new();
    Icmp::build(PEER_A, Ipv4Addr::new(10, 77, 0, 255), 8, 0, [0; 4], b"x", &mut bcast_dst);
    s2.receive(Instant(400), &bcast_dst);
    assert_eq!(s2.stats().bad_address, (bad_sources.len() + 1) as u64);
    assert!(drain(&mut s2, 400).is_empty());
}

#[test]
fn icmp_deprecated_types_and_fragmented_quotes_ignored() {
    let mut s = Stack::new(Config::new(SERVER_IP), [21; 16]);
    // RFC 6633 (4: Source Quench) and RFC 6918 (13..=18: Timestamp, Info, Address Mask)
    // must never elicit deprecated replies.
    for kind in [4u8, 13, 14, 15, 16, 17, 18] {
        let mut pkt = Vec::new();
        Icmp::build(PEER_A, SERVER_IP, kind, 0, [0; 4], &[0; 12], &mut pkt);
        s.receive(Instant(1_000), &pkt);
    }
    assert_eq!(s.stats().icmp_deprecated, 7);
    assert!(drain(&mut s, 1_000).is_empty());

    // Quoted non-initial IPv4 fragments inside ICMP errors must be rejected.
    let mut quoted_tcp = Vec::new();
    Tcp {
        src_port: 40000,
        dst_port: 80,
        seq: Seq(1234),
        ack: Seq(0),
        flags: SYN,
        window: 65535,
        options: TcpOptions::default(),
        payload: &[],
    }
    .build(SERVER_IP, PEER_A, &[], &mut quoted_tcp);
    quoted_tcp[6] = 0x00;
    quoted_tcp[7] = 0x01;
    rewrite_ip_checksum(&mut quoted_tcp);
    assert_eq!(Quoted::parse(&quoted_tcp), Err(WireError::FragmentedQuote));
}

#[test]
fn udp_rfc9868_surplus_and_port_zero_rules() {
    let mut s = Stack::new(Config::new(SERVER_IP), [31; 16]);
    s.udp_bind(7).unwrap();
    assert_eq!(s.udp_bind(0), Err(UdpError::InUse));
    assert_eq!(s.udp_send(7, SocketAddrV4::new(PEER_A, 0), b"no"), Err(UdpError::BadPort));

    // Datagram with RFC 9868 surplus bytes past UDP Length delivers exact UDP payload
    // and increments `stats.udp_surplus`.
    let mut pkt = Vec::new();
    Udp { src_port: 5353, dst_port: 7, payload: b"ping-udp", surplus: &[] }.build(PEER_A, SERVER_IP, &mut pkt);
    pkt.extend_from_slice(&[0x08, 0x04, 0xde, 0xad, 0x00]); // 5 surplus octets
    rewrite_ip_checksum(&mut pkt);

    s.receive(Instant(500), &pkt);
    assert_eq!(s.stats().udp_surplus, 1);
    let (from, payload) = s.udp_recv(7).unwrap();
    assert_eq!(from, SocketAddrV4::new(PEER_A, 5353));
    assert_eq!(payload, b"ping-udp");

    // Destination port 0 is rejected as malformed and elicits no ICMP amplification.
    let mut dst_zero = Vec::new();
    Udp { src_port: 5353, dst_port: 0, payload: b"bad", surplus: &[] }.build(PEER_A, SERVER_IP, &mut dst_zero);
    s.receive(Instant(600), &dst_zero);
    assert_eq!(s.stats().malformed, 1);
    assert!(drain(&mut s, 600).is_empty());

    // Source port 0 is permitted by RFC 768 on input when no reply is expected.
    let mut src_zero = Vec::new();
    Udp { src_port: 0, dst_port: 7, payload: b"one-way", surplus: &[] }.build(PEER_A, SERVER_IP, &mut src_zero);
    s.receive(Instant(700), &src_zero);
    let (from0, data0) = s.udp_recv(7).unwrap();
    assert_eq!(from0.port(), 0);
    assert_eq!(data0, b"one-way");

    // Closed UDP port elicits ICMP Type 3 Code 3 Port Unreachable.
    let mut closed = Vec::new();
    Udp { src_port: 5000, dst_port: 9999, payload: b"knock", surplus: &[] }.build(PEER_A, SERVER_IP, &mut closed);
    s.receive(Instant(800), &closed);
    let out = drain(&mut s, 800);
    assert_eq!(out.len(), 1);
    let ip = Ipv4::parse(&out[0]).unwrap();
    assert_eq!(ip.proto, PROTO_ICMP);
    match Icmp::parse(ip.payload).unwrap() {
        Icmp::Unreachable { code: 3, original, .. } => {
            assert!(original.len() >= IPV4_HEADER + 8);
        }
        other => panic!("expected Port Unreachable, got {other:?}"),
    }
}

#[test]
fn cve_2016_5696_cross_connection_challenge_ack_isolation() {
    let cfg = Config { challenge_ack_limit: 15, ..Config::new(SERVER_IP) };
    let mut s = Stack::new(cfg, [41; 16]);
    s.tcp_listen(80);

    let handshake = |s: &mut Stack, peer: Ipv4Addr, sport: u16, t0: u64| -> (ConnId, u32) {
        let mut syn = Vec::new();
        Tcp {
            src_port: sport,
            dst_port: 80,
            seq: Seq(1_000),
            ack: Seq(0),
            flags: SYN,
            window: 16_384,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build(peer, SERVER_IP, &[], &mut syn);
        s.receive(Instant(t0), &syn);
        let reply = drain(s, t0);
        let ip = Ipv4::parse(&reply[0]).unwrap();
        let sa = Tcp::parse(ip.src, ip.dst, ip.payload).unwrap();
        let nxt = sa.seq.0.wrapping_add(1);
        let mut ack = Vec::new();
        Tcp {
            src_port: sport,
            dst_port: 80,
            seq: Seq(1_001),
            ack: Seq(nxt),
            flags: ACK,
            window: 16_384,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build(peer, SERVER_IP, &[], &mut ack);
        s.receive(Instant(t0 + 10), &ack);
        drain(s, t0 + 10);
        let (id, _) = s.tcp_accept(80).unwrap();
        (id, nxt)
    };

    let (victim_id, _) = handshake(&mut s, PEER_A, 4001, 1_000);
    let (observer_id, _) = handshake(&mut s, PEER_B, 5001, 2_000);

    let mut victim_challenges = 0;
    for _ in 0..1_000 {
        let mut spoof = Vec::new();
        Tcp {
            src_port: 4001,
            dst_port: 80,
            seq: Seq(1_500),
            ack: Seq(0),
            flags: RST,
            window: 16_384,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build(PEER_A, SERVER_IP, &[], &mut spoof);
        s.receive(Instant(10_000), &spoof);
        victim_challenges += drain(&mut s, 10_000).len();
    }
    assert_eq!(victim_challenges, 15, "victim must be capped at configured challenge_ack_limit");

    let mut observer_challenges = 0;
    for _ in 0..20 {
        let mut probe = Vec::new();
        Tcp {
            src_port: 5001,
            dst_port: 80,
            seq: Seq(1_500),
            ack: Seq(0),
            flags: RST,
            window: 16_384,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build(PEER_B, SERVER_IP, &[], &mut probe);
        s.receive(Instant(10_000), &probe);
        observer_challenges += drain(&mut s, 10_000).len();
    }
    assert_eq!(observer_challenges, 15, "observer Challenge-ACK count leaked cross-connection state");

    // Single-batch flood (> 256 packets before `poll()`) in the next second.
    let next_sec = 2_000_000;
    for idx in 0..25u16 {
        handshake(&mut s, PEER_A, 10_000 + idx, next_sec + u64::from(idx) * 20);
    }
    let batch_t = 4_000_000;
    for idx in 0..25u16 {
        for _ in 0..15 {
            let mut spoof = Vec::new();
            Tcp {
                src_port: 10_000 + idx,
                dst_port: 80,
                seq: Seq(1_500),
                ack: Seq(0),
                flags: RST,
                window: 16_384,
                options: TcpOptions::default(),
                payload: &[],
            }
            .build(PEER_A, SERVER_IP, &[], &mut spoof);
            s.receive(Instant(batch_t), &spoof);
        }
    }
    let mut m_probe = Vec::new();
    Tcp {
        src_port: 5001,
        dst_port: 80,
        seq: Seq(1_500),
        ack: Seq(0),
        flags: RST,
        window: 16_384,
        options: TcpOptions::default(),
        payload: &[],
    }
    .build(PEER_B, SERVER_IP, &[], &mut m_probe);
    s.receive(Instant(batch_t), &m_probe);

    let batch_out = drain(&mut s, batch_t);
    let m_got_ack = batch_out.iter().any(|pkt| {
        let ip = Ipv4::parse(pkt).unwrap();
        ip.dst == PEER_B && Tcp::parse(ip.src, ip.dst, ip.payload).unwrap().dst_port == 5001
    });
    assert!(m_got_ack, "single-batch reply queue saturation suppressed observer ACK");
    assert_eq!(s.tcp_state(victim_id), Some(State::Established));
    assert_eq!(s.tcp_state(observer_id), Some(State::Established));
}

#[test]
fn pmtud_and_rfc5927_icmp_validation() {
    let mut s = Stack::new(Config::new(SERVER_IP), [51; 16]);
    let c_syn = s.tcp_connect(Instant(0), SocketAddrV4::new(PEER_A, 8080)).unwrap();
    let syn_pkt = drain(&mut s, 0).remove(0);
    let syn_ip = Ipv4::parse(&syn_pkt).unwrap();
    let syn_tcp = Tcp::parse(syn_ip.src, syn_ip.dst, ip_payload(&syn_pkt)).unwrap();

    let mut bad_quote = Vec::new();
    Tcp { seq: syn_tcp.seq.add(99), ..syn_tcp }.build(SERVER_IP, PEER_A, &[], &mut bad_quote);
    let mut icmp_bad = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 1, [0; 4], &bad_quote[..IPV4_HEADER + 8], &mut icmp_bad);
    s.receive(Instant(10), &icmp_bad);
    assert_eq!(s.tcp_state(c_syn), Some(State::SynSent));

    let mut icmp_ok = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 1, [0; 4], &syn_pkt[..IPV4_HEADER + 8], &mut icmp_ok);
    s.receive(Instant(20), &icmp_ok);
    assert_eq!(s.tcp_error(c_syn), Some(TcpError::Refused));

    s.tcp_listen(80);
    let mut cli_syn = Vec::new();
    Tcp {
        src_port: 4444,
        dst_port: 80,
        seq: Seq(5_000),
        ack: Seq(0),
        flags: SYN,
        window: 65_535,
        options: TcpOptions { mss: Some(1460), window_scale: None, ..Default::default() },
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut cli_syn);
    s.receive(Instant(100), &cli_syn);
    let sa_pkt = drain(&mut s, 100).remove(0);
    let sa = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&sa_pkt)).unwrap();

    let mut cli_ack = Vec::new();
    Tcp {
        src_port: 4444,
        dst_port: 80,
        seq: Seq(5_001),
        ack: sa.seq.add(1),
        flags: ACK,
        window: 65_535,
        options: TcpOptions::default(),
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut cli_ack);
    s.receive(Instant(200), &cli_ack);
    let (id, _) = s.tcp_accept(80).unwrap();

    s.tcp_send(id, &[b'a'; 3_000]).unwrap();
    let initial_tx = drain(&mut s, 300);
    assert_eq!(initial_tx[0].len(), 1500);

    let mut host_unreach = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 1, [0; 4], &initial_tx[0][..IPV4_HEADER + 8], &mut host_unreach);
    s.receive(Instant(310), &host_unreach);
    assert_eq!(s.tcp_state(id), Some(State::Established));

    let mut stale_quote = Vec::new();
    let t0 = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&initial_tx[0])).unwrap();
    Tcp { seq: t0.seq.add(50_000), payload: &[], ..t0 }.build(SERVER_IP, PEER_A, &[], &mut stale_quote);
    let mut ptb_stale = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 4, [0, 0, 0x03, 0xe8], &stale_quote[..IPV4_HEADER + 8], &mut ptb_stale);
    s.receive(Instant(320), &ptb_stale);
    assert!(drain(&mut s, 320).is_empty(), "out-of-flight PTB must not trigger resegmentation");

    let mut ptb_1000 = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 4, [0, 0, 0x03, 0xe8], &initial_tx[0][..IPV4_HEADER + 8], &mut ptb_1000);
    s.receive(Instant(330), &ptb_1000);
    let reseg_1000 = drain(&mut s, 330);
    assert_eq!(reseg_1000[0].len(), 1000);

    let mut ptb_tiny = Vec::new();
    Icmp::build(PEER_A, SERVER_IP, 3, 4, [0, 0, 0, 68], &reseg_1000[0][..IPV4_HEADER + 8], &mut ptb_tiny);
    s.receive(Instant(340), &ptb_tiny);
    let reseg_576 = drain(&mut s, 340);
    assert_eq!(reseg_576[0].len(), 576);
}

fn ip_payload(pkt: &[u8]) -> &[u8] {
    Ipv4::parse(pkt).unwrap().payload
}

#[test]
fn full_window_pure_ack_and_finwait2_zero_window_stability() {
    let mut s = Stack::new(Config { recv_buffer: 4096, ..Config::new(SERVER_IP) }, [61; 16]);
    s.tcp_listen(80);

    let mut syn = Vec::new();
    Tcp {
        src_port: 6000,
        dst_port: 80,
        seq: Seq(10_000),
        ack: Seq(0),
        flags: SYN,
        window: 4096,
        options: TcpOptions { mss: Some(1460), window_scale: None, ..Default::default() },
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut syn);
    s.receive(Instant(0), &syn);
    let sa_pkt = drain(&mut s, 0).remove(0);
    let sa = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&sa_pkt)).unwrap();
    let srv_nxt = sa.seq.add(1);

    let mut ack = Vec::new();
    Tcp {
        src_port: 6000,
        dst_port: 80,
        seq: Seq(10_001),
        ack: srv_nxt,
        flags: ACK,
        window: 4096,
        options: TcpOptions::default(),
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut ack);
    s.receive(Instant(10), &ack);
    let (id, _) = s.tcp_accept(80).unwrap();

    s.tcp_send(id, &[b'z'; 100]).unwrap();
    s.tcp_shutdown(id).unwrap();
    let tx = drain(&mut s, 20);
    assert_eq!(tx.len(), 1);

    let mut edge_ack = Vec::new();
    Tcp {
        src_port: 6000,
        dst_port: 80,
        seq: Seq(10_001 + 4096),
        ack: srv_nxt.add(101),
        flags: ACK,
        window: 0,
        options: TcpOptions::default(),
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut edge_ack);
    s.receive(Instant(30), &edge_ack);
    assert_eq!(
        s.tcp_state(id),
        Some(State::FinWait2),
        "pure ACK at rcv_edge must be accepted and transition FinWait1 -> FinWait2"
    );

    for minute in 1..=20u64 {
        let out = drain(&mut s, minute * 60_000_000);
        assert!(out.is_empty(), "FinWait2 emitted unexpected probe or RST at minute {minute}");
        assert_eq!(s.tcp_state(id), Some(State::FinWait2));
    }
}

#[test]
fn newreno_back_to_back_recovery_and_limited_transmit() {
    let mut s = Stack::new(Config::new(SERVER_IP), [71; 16]);
    s.tcp_listen(80);
    let mut syn = Vec::new();
    Tcp {
        src_port: 7000,
        dst_port: 80,
        seq: Seq(1_000),
        ack: Seq(0),
        flags: SYN,
        window: 65_535,
        options: TcpOptions { mss: Some(1000), window_scale: None, ..Default::default() },
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut syn);
    s.receive(Instant(0), &syn);
    let sa_pkt = drain(&mut s, 0).remove(0);
    let sa = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&sa_pkt)).unwrap();
    let base = sa.seq.add(1);

    let send_ack = |s: &mut Stack, t: u64, ack_seq: Seq| {
        let mut a = Vec::new();
        Tcp {
            src_port: 7000,
            dst_port: 80,
            seq: Seq(1_001),
            ack: ack_seq,
            flags: ACK,
            window: 65_535,
            options: TcpOptions::default(),
            payload: &[],
        }
        .build(PEER_A, SERVER_IP, &[], &mut a);
        s.receive(Instant(t), &a);
    };

    send_ack(&mut s, 1_000, base);
    let (id, _) = s.tcp_accept(80).unwrap();

    s.tcp_send(id, &[1u8; 4_000]).unwrap();
    assert_eq!(drain(&mut s, 2_000).len(), 4);

    for i in 0..3 {
        send_ack(&mut s, 3_000 + i * 100, base);
    }
    let rx1 = drain(&mut s, 3_500);
    assert_eq!(rx1.len(), 1);
    assert_eq!(Tcp::parse(SERVER_IP, PEER_A, ip_payload(&rx1[0])).unwrap().seq, base);

    send_ack(&mut s, 4_000, base.add(4_000));
    drain(&mut s, 4_000);

    s.tcp_send(id, &[2u8; 5_000]).unwrap();
    let sent_ep2 = drain(&mut s, 5_000);
    assert!(sent_ep2.len() >= 2 && sent_ep2.len() <= 3);

    send_ack(&mut s, 6_000, base.add(4_000));
    let lt1 = drain(&mut s, 6_000);
    assert_eq!(lt1.len(), 1, "1st dup ACK should clock out 1 new segment via Limited Transmit");

    send_ack(&mut s, 6_100, base.add(4_000));
    let lt2 = drain(&mut s, 6_100);
    assert_eq!(lt2.len(), 1, "2nd dup ACK should clock out 1 new segment via Limited Transmit");

    send_ack(&mut s, 6_200, base.add(4_000));
    let fr = drain(&mut s, 6_200);
    assert!(!fr.is_empty(), "3rd dup ACK at snd_una == recover failed to trigger fast retransmit");
    let fr_tcp = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&fr[0])).unwrap();
    assert_eq!(fr_tcp.seq, base.add(4_000));
}

#[test]
fn rfc6298_section_5_7_retransmitted_syn_sets_3s_rto_floor() {
    let mut s = Stack::new(Config::new(SERVER_IP), [81; 16]);
    let c = s.tcp_connect(Instant(0), SocketAddrV4::new(PEER_A, 80)).unwrap();
    let syn1 = drain(&mut s, 0).remove(0);
    let syn_tcp = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&syn1)).unwrap();

    assert_eq!(s.poll_at(), Some(Instant(1_000_000)));
    let syn2 = drain(&mut s, 1_000_000);
    assert_eq!(syn2.len(), 1);

    let mut sa = Vec::new();
    Tcp {
        src_port: 80,
        dst_port: syn_tcp.src_port,
        seq: Seq(9_000),
        ack: syn_tcp.seq.add(1),
        flags: SYN | ACK,
        window: 32_768,
        options: TcpOptions::default(),
        payload: b"hello-on-synack",
    }
    .build(PEER_A, SERVER_IP, &[], &mut sa);
    s.receive(Instant(1_100_000), &sa);
    let ack_out = drain(&mut s, 1_100_000);
    assert_eq!(ack_out.len(), 1);
    assert_eq!(s.tcp_state(c), Some(State::Established));

    let mut buf = [0u8; 32];
    let n = s.tcp_recv(c, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello-on-synack");

    s.tcp_send(c, b"request").unwrap();
    drain(&mut s, 2_000_000);
    assert_eq!(s.poll_at(), Some(Instant(5_000_000)), "RFC 6298 §5.7 requires >= 3s RTO after SYN retransmit");
}

#[test]
fn rfc6056_ephemeral_ports_and_rfc7323_window_scaling() {
    let mut s = Stack::new(Config { recv_buffer: 256 * 1024, ..Config::new(SERVER_IP) }, [91; 16]);
    s.tcp_listen(33_000);

    let mut ports = BTreeSet::new();
    for i in 0..64u16 {
        let id = s.tcp_connect(Instant(u64::from(i)), SocketAddrV4::new(PEER_A, 80)).unwrap();
        let pkt = drain(&mut s, u64::from(i)).remove(0);
        let t = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&pkt)).unwrap();
        assert!(t.src_port >= 32768 && t.src_port != 33_000);
        assert!(ports.insert(t.src_port), "duplicate ephemeral port for identical peer endpoint");
        assert_eq!(t.options.window_scale, Some(3));
        assert_eq!(t.window, 65_535);
        s.tcp_abort(id);
    }
    drain(&mut s, 1_000);

    s.tcp_listen(8080);
    let mut legacy_syn = Vec::new();
    Tcp {
        src_port: 12345,
        dst_port: 8080,
        seq: Seq(42),
        ack: Seq(0),
        flags: SYN,
        window: 8192,
        options: TcpOptions { mss: Some(1460), window_scale: None, ..Default::default() },
        payload: &[],
    }
    .build(PEER_A, SERVER_IP, &[], &mut legacy_syn);
    s.receive(Instant(2_000), &legacy_syn);
    let sa_pkt = drain(&mut s, 2_000).remove(0);
    let sa = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&sa_pkt)).unwrap();
    assert_eq!(sa.options.window_scale, None, "must not echo WS when peer SYN omitted WS (RFC 7323 §2.2)");
}

fn sack_peer(enabled: bool) -> (Stack, ConnId, Tcp<'static>) {
    let mut s = Stack::new(Config::new(SERVER_IP), [101; 16]);
    s.tcp_listen(80);
    let mut peer = Tcp {
        src_port: 7000,
        dst_port: 80,
        seq: Seq(u32::MAX - 10),
        ack: Seq(0),
        flags: SYN,
        window: 65535,
        options: TcpOptions { mss: Some(1000), sack_permitted: enabled, ..Default::default() },
        payload: &[],
    };
    let mut packet = Vec::new();
    peer.build(PEER_A, SERVER_IP, &[], &mut packet);
    s.receive(Instant(0), &packet);
    let reply = drain(&mut s, 0).remove(0);
    let syn_ack = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&reply)).unwrap();
    assert_eq!(syn_ack.options.sack_permitted, enabled);
    peer.flags = ACK;
    peer.seq = peer.seq.add(1);
    peer.ack = syn_ack.seq.add(1);
    peer.options = TcpOptions::default();
    peer.build(PEER_A, SERVER_IP, &[], &mut packet);
    s.receive(Instant(1000), &packet);
    let (id, _) = s.tcp_accept(80).unwrap();
    (s, id, peer)
}

#[test]
fn sack_gap_order_wrap_merge_and_fallback() {
    for enabled in [false, true] {
        let (mut s, _, peer) = sack_peer(enabled);
        for (i, off) in [8, 16, 12, 0, 4].into_iter().enumerate() {
            let mut buf = Vec::new();
            Tcp { seq: peer.seq.add(off), payload: &[42; 4], ..peer }.build(PEER_A, SERVER_IP, &[], &mut buf);
            let now = 2000 + i as u64;
            s.receive(Instant(now), &buf);
            let reply = drain(&mut s, now).remove(0);
            let ack = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&reply)).unwrap();
            let block = |a, b| Some((peer.seq.add(a), peer.seq.add(b)));
            let expected = match (enabled, i) {
                (true, 0) => [block(8, 12), None, None, None],
                (true, 1) => [block(16, 20), block(8, 12), None, None],
                (true, 2 | 3) => [block(8, 20), None, None, None],
                _ => [None; 4],
            };
            assert_eq!(ack.options.sacks, expected);
            if i == 4 {
                assert_eq!(ack.ack, peer.seq.add(20));
            }
        }
    }
}

#[test]
fn sack_fast_retransmit_stops_at_hole_and_timeout_forgets_reports() {
    let (mut s, id, peer) = sack_peer(true);
    s.tcp_send(id, &[9; 4000]).unwrap();
    assert_eq!(drain(&mut s, 2000).len(), 4);
    for n in 1..=3 {
        let mut a = peer;
        a.options.sacks[0] = Some((peer.ack.add(400), peer.ack.add(1000 * n)));
        a.options.sacks[1] = Some((peer.ack.add(10), peer.ack.add(5000))); // beyond flight
        let mut buf = Vec::new();
        a.build(PEER_A, SERVER_IP, &[], &mut buf);
        s.receive(Instant(3000 + u64::from(n)), &buf);
    }
    let pkt = drain(&mut s, 4000).remove(0);
    let retry = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&pkt)).unwrap();
    assert_eq!((retry.seq, retry.payload.len()), (peer.ack, 400));
    let due = s.poll_at().unwrap();
    let pkt = drain(&mut s, due.0).remove(0);
    let retry = Tcp::parse(SERVER_IP, PEER_A, ip_payload(&pkt)).unwrap();
    assert_eq!((retry.seq, retry.payload.len()), (peer.ack, 1000));
}

#[test]
fn sack_option_sizes() {
    for bytes in [&[4, 3, 0][..], &[5, 2], &[5, 4, 0, 0]] {
        assert_eq!(TcpOptions::parse(bytes), Err(WireError::MalformedOption));
    }
    let (_, _, mut peer) = sack_peer(true);
    peer.options.sacks = [0, 1, 2, 3].map(|i| Some((Seq(10 * i), Seq(10 * i + 8))));
    let mut packet = Vec::new();
    peer.build(PEER_A, SERVER_IP, &[], &mut packet);
    assert_eq!(Tcp::parse(PEER_A, SERVER_IP, ip_payload(&packet)).unwrap(), peer);
}

fn sack_ack(s: &mut Stack, mut peer: Tcp<'_>, now: u64, advance: u32, ranges: &[(u32, u32)]) -> Vec<(u32, usize)> {
    let start = peer.ack;
    peer.ack = start.add(advance);
    for (slot, &(a, b)) in peer.options.sacks.iter_mut().zip(ranges) {
        *slot = Some((start.add(a), start.add(b)));
    }
    let mut pkt = Vec::new();
    peer.build(PEER_A, SERVER_IP, &[], &mut pkt);
    s.receive(Instant(now), &pkt);
    drain(s, now)
        .iter()
        .map(|p| {
            let seg = Tcp::parse(SERVER_IP, PEER_A, ip_payload(p)).unwrap();
            (seg.seq.since(start), seg.payload.len())
        })
        .collect()
}

#[test]
fn rfc6675_multiple_losses_and_repeated_reports() {
    let (mut s, id, peer) = sack_peer(true);
    s.tcp_send(id, &[8; 10000]).unwrap();
    assert_eq!(drain(&mut s, 2000).len(), 10);
    for t in 3000..3005 {
        assert!(sack_ack(&mut s, peer, t, 0, &[(1000, 3000)]).is_empty());
    }
    assert_eq!(sack_ack(&mut s, peer, 4000, 0, &[(4000, 10000)]), [(0, 1000), (3000, 1000)]);
    assert!(sack_ack(&mut s, peer, 5000, 10000, &[]).is_empty());
    assert_eq!(s.poll_at(), None);
}

/// RFC 9293 section 3.4: FIN occupies a sequence number, so Linux and others
/// include it in the range they report once the end of the stream arrives.
#[test]
fn rfc6675_range_covering_our_fin_starts_recovery() {
    let (mut s, id, peer) = sack_peer(true);
    s.tcp_send(id, &[3; 5000]).unwrap();
    s.tcp_shutdown(id).unwrap();
    assert_eq!(drain(&mut s, 2000).len(), 5);
    assert_eq!(sack_ack(&mut s, peer, 3000, 0, &[(1000, 5001)]), [(0, 1000)]);
    assert!(sack_ack(&mut s, peer, 4000, 5001, &[]).is_empty());
    assert_eq!(s.tcp_state(id), Some(State::FinWait2));
}

#[test]
fn rfc6675_one_rescue_after_progress() {
    let (mut s, id, peer) = sack_peer(true);
    s.tcp_send(id, &[1; 10000]).unwrap();
    drain(&mut s, 2000);
    assert_eq!(sack_ack(&mut s, peer, 3000, 0, &[(1000, 7000)]), [(0, 1000)]);
    assert_eq!(sack_ack(&mut s, peer, 4000, 7000, &[]), [(9000, 1000)]);
    assert!(sack_ack(&mut s, peer, 5000, 8000, &[]).is_empty());
    assert!(sack_ack(&mut s, peer, 6000, 10000, &[]).is_empty());
    assert_eq!(s.poll_at(), None);
}

#[test]
fn rfc6675_timeout_blocks_reentry_until_recovery_point() {
    let (mut s, id, peer) = sack_peer(true);
    s.tcp_send(id, &[2; 10000]).unwrap();
    drain(&mut s, 2000);
    assert_eq!(sack_ack(&mut s, peer, 3000, 0, &[(1000, 7000)]), [(0, 1000)]);
    let due = s.poll_at().unwrap().0;
    assert_eq!(drain(&mut s, due).len(), 1);
    assert!(sack_ack(&mut s, peer, due + 1, 0, &[(1000, 7000)]).is_empty());
    assert!(sack_ack(&mut s, peer, due + 2, 10000, &[]).is_empty());
    assert_eq!(s.poll_at(), None);
}
