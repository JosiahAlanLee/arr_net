use rnet_core::firewall::{
    Firewall,
    Side::{A, B},
};
use rnet_core::forward::Action::{Drop, Forward, TimeExceeded};
use rnet_core::wire::{Icmp, Ipv4, Tcp, Udp, ACK, RST, SYN};
use rnet_core::Seq;
use std::net::Ipv4Addr;

const PUBLIC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const LINKS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 1), PUBLIC];
const X: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 17);
const Y: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 18);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 23);

fn router(n: usize) -> Firewall {
    Firewall::parse("masquerade A\nallow A tcp 8080\nallow A udp 9000\nallow A echo *\nallow B udp *", n).unwrap()
}

fn udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    Udp { src_port, dst_port, payload: b"round", surplus: &[] }.build(src, dst, &mut packet);
    packet
}

fn udp_endpoints(bytes: &[u8]) -> (Ipv4Addr, u16, Ipv4Addr, u16) {
    let ip = Ipv4::parse(bytes).unwrap();
    let u = Udp::parse(ip.src, ip.dst, ip.payload).unwrap();
    assert_eq!(u.payload, b"round");
    (ip.src, u.src_port, ip.dst, u.dst_port)
}

#[test]
fn directive_is_explicit_and_requires_translation_path() {
    for s in ["masquerade", "masquerade B", "masquerade A B", "masquerade A\nmasquerade A"] {
        assert!(Firewall::parse(s, 1).is_err());
    }
    assert!(!Firewall::parse("allow A udp *", 1).unwrap().masquerading());
    let mut f = router(1);
    assert!(!f.permits(A, &udp(X, SERVER, 42000, 9000), 0));
    assert_eq!(f.tracked(), 0);
}

#[test]
fn same_inside_ports_survive_demultiplexing_and_expire_independently() {
    let mut f = router(2);
    let mut out = Vec::new();
    let mut mappings = vec![];
    for src in [X, Y] {
        let pkt = udp(src, SERVER, 42000, 9000);
        assert_eq!(f.route(A, LINKS, &pkt, 0, &mut out), Forward);
        let (addr, port, dest, svc) = udp_endpoints(&out);
        assert_eq!((addr, dest, svc), (PUBLIC, SERVER, 9000));
        assert!(port >= 49152);
        mappings.push(port);
    }
    assert_ne!(mappings[0], mappings[1]);
    assert_eq!(f.route(A, LINKS, &udp(X, SERVER, 42001, 9000), 1, &mut out), Drop);
    assert_eq!(f.stats().full, 1);
    for (n, src) in [X, Y].into_iter().enumerate() {
        let reply = udp(SERVER, PUBLIC, 9000, mappings[n]);
        assert_eq!(f.route(B, LINKS, &reply, 10 + 100 * n as u64, &mut out), Forward);
        assert_eq!(udp_endpoints(&out), (SERVER, 9000, src, 42000));
    }
    assert_eq!(f.route(B, LINKS, &udp(SERVER, PUBLIC, 9000, mappings[0]), 30010, &mut out), Drop);
    assert_eq!(f.tracked(), 1);
    assert_eq!(f.route(A, LINKS, &udp(X, SERVER, 42001, 9000), 30011, &mut out), Forward);
    assert_eq!(udp_endpoints(&out).1, mappings[0]);
    f.expire(70000);
    assert_eq!(f.tracked(), 0);
    for src in [X, Y] {
        assert_eq!(f.route(A, LINKS, &udp(src, SERVER, 42001, 9000), 70001, &mut out), Forward);
    }
}

#[test]
fn replies_must_match_external_endpoint_and_checksum() {
    let mut f = router(1);
    let mut out = Vec::new();
    let mut pkt = udp(X, SERVER, 1234, 9000);
    pkt[26..28].fill(0);
    assert_eq!(f.route(A, LINKS, &pkt, 0, &mut out), Forward);
    assert_eq!(&out[26..28], &[0, 0]);
    let port = udp_endpoints(&out).1;
    let valid = udp(SERVER, PUBLIC, 9000, port);
    let mut corrupt = valid.clone();
    corrupt[28] ^= 1;
    for bad in [
        udp(SERVER, X, 9000, 1234),
        udp(SERVER, PUBLIC, 9001, port),
        udp(Ipv4Addr::new(198, 51, 100, 24), PUBLIC, 9000, port),
        corrupt,
    ] {
        assert_eq!(f.route(B, LINKS, &bad, 1, &mut out), Drop);
        assert!(out.is_empty());
    }
    for len in 0..valid.len() {
        assert_eq!(f.route(B, LINKS, &valid[..len], 2, &mut out), Drop);
    }
    assert_eq!(f.route(B, LINKS, &valid, 3, &mut out), Forward);
    assert_eq!(udp_endpoints(&out), (SERVER, 9000, X, 1234));
}

#[test]
fn echo_quote_uses_public_id_and_reply_consumes_slot() {
    let mut f = router(1);
    let (mut out, mut packet) = (Vec::new(), Vec::new());
    Icmp::build(X, SERVER, 8, 0, [0, 7, 0, 1], b"q", &mut packet);
    assert_eq!(f.route(A, LINKS, &packet, 0, &mut out), Forward);
    let id = [out[24], out[25], 0, 1];
    Icmp::build_with_ttl(SERVER, PUBLIC, 1, 0, 0, id, b"q", &mut packet);
    assert_eq!(f.route(B, LINKS, &packet, 1, &mut out), TimeExceeded);
    assert_eq!(&out[28..], &packet[..28]);
    Icmp::build(SERVER, PUBLIC, 0, 0, id, b"q", &mut packet);
    assert_eq!(f.route(B, LINKS, &packet, 2, &mut out), Forward);
    assert_eq!(&out[24..28], &[0, 7, 0, 1]);
    assert_eq!(f.route(B, LINKS, &packet, 3, &mut out), Drop);
    assert_eq!(f.tracked(), 0);
}

#[test]
fn tcp_reset_releases_the_binding() {
    let mut f = router(1);
    let (mut out, mut pkt) = (Vec::new(), Vec::new());
    let mut tcp = Tcp {
        src_port: 1234,
        dst_port: 8080,
        seq: Seq(5),
        ack: Seq(0),
        flags: SYN,
        window: 8192,
        options: Default::default(),
        payload: &[],
    };
    tcp.build(X, SERVER, &[], &mut pkt);
    assert_eq!(f.route(A, LINKS, &pkt, 0, &mut out), Forward);
    let port = Tcp::parse(PUBLIC, SERVER, &out[20..]).unwrap().src_port;
    tcp.src_port = 8080;
    tcp.dst_port = port;
    tcp.flags = ACK | RST;
    tcp.ack = Seq(6);
    tcp.build(SERVER, PUBLIC, &[], &mut pkt);
    assert_eq!(f.route(B, LINKS, &pkt, 1, &mut out), Forward);
    assert_eq!(Tcp::parse(SERVER, X, &out[20..]).unwrap().dst_port, 1234);
    assert_eq!(f.route(B, LINKS, &pkt, 2, &mut out), Drop);
    assert_eq!(f.route(A, LINKS, &udp(Y, SERVER, 42000, 9000), 3, &mut out), Forward);
}
