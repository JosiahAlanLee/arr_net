use rnet_core::firewall::{
    Firewall,
    Side::{self, A, B},
};
use rnet_core::wire::{Icmp, Tcp, Udp, ACK, FIN, RST, SYN};
use rnet_core::Seq;
use std::net::Ipv4Addr;

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 17);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 23);

fn tcp(side: Side, flags: u8, seq: u32, ack: u32) -> Vec<u8> {
    let (src, dst, src_port, dst_port) =
        if side == A { (CLIENT, SERVER, 42000, 8080) } else { (SERVER, CLIENT, 8080, 42000) };
    let mut bytes = Vec::new();
    Tcp {
        src_port,
        dst_port,
        seq: Seq(seq),
        ack: Seq(ack),
        flags,
        window: 8192,
        options: Default::default(),
        payload: &[],
    }
    .build(src, dst, &[], &mut bytes);
    bytes
}
fn udp(side: Side, port: u16) -> Vec<u8> {
    let (src, dst, src_port, dst_port) =
        if side == A { (CLIENT, SERVER, 42000, port) } else { (SERVER, CLIENT, port, 42000) };
    let mut bytes = Vec::new();
    Udp { src_port, dst_port, payload: b"test", surplus: &[] }.build(src, dst, &mut bytes);
    bytes
}

#[test]
fn policy_is_ordered_bounded_and_defaults_to_deny() {
    for bad in [
        "allow B tcp 0",
        "allow B udp 65536",
        "allow B echo 42",
        "allow X tcp *",
        "deny A tcp",
        "maybe A tcp *",
        "allow A tcp 25 extra",
    ] {
        assert_eq!(Firewall::parse(&format!("# first line\n{bad}"), 4).err(), Some(2));
    }
    assert!(Firewall::parse(&"allow A tcp *\n".repeat(65), 1).is_err());
    assert!(Firewall::parse(&" ".repeat(4097), 1).is_err());
    let mut f = Firewall::parse("deny A udp 99\r\nallow A udp * # except 99", 4).unwrap();
    assert!(!f.permits(A, &udp(A, 99), 0));
    assert!(!f.permits(B, &udp(B, 100), 0));
    assert!(f.permits(A, &udp(A, 100), 1));
    assert!(f.permits(B, &udp(B, 100), 1));
    assert!(!f.permits(B, &udp(B, 101), 1));
    assert!(!f.permits(A, &tcp(A, SYN, 1, 0), 1));
}

#[test]
fn capacity_never_evicts_live_flow_and_expiry_releases_slot() {
    let mut f = Firewall::parse("allow A udp *", 1).unwrap();
    assert!(f.permits(A, &udp(A, 1), 0));
    assert!(!f.permits(A, &udp(A, 2), 1));
    assert_eq!(f.stats().full, 1);
    assert!(f.permits(B, &udp(B, 1), 20));
    assert!(!f.permits(B, &udp(B, 1), 30020));
    assert_eq!(f.stats().expired, 1);
    assert!(f.permits(A, &udp(A, 2), 30021));
    assert_eq!(f.tracked(), 1);
}

#[test]
fn echo_requires_exact_request_and_expires_without_refresh_on_ttl_error() {
    let mut f = Firewall::parse("allow A echo *", 4).unwrap();
    let echo = |kind, seq, ttl| {
        let mut p = Vec::new();
        let (src, dst) = if kind == 8 { (CLIENT, SERVER) } else { (SERVER, CLIENT) };
        Icmp::build_with_ttl(src, dst, ttl, kind, 0, [0, 7, 0, seq], b"q", &mut p);
        p
    };
    assert!(f.permits(A, &echo(8, 4, 1), 0));
    assert!(!f.permits(B, &echo(0, 4, 64), 1));
    assert!(f.permits(A, &echo(8, 4, 64), 2));
    assert!(!f.permits(B, &echo(0, 3, 64), 3));
    assert!(f.permits(B, &echo(0, 4, 64), 4));
    assert!(!f.permits(B, &echo(0, 4, 64), 5));
    assert!(f.permits(A, &echo(8, 4, 64), 6));
    assert!(f.permits(A, &echo(8, 4, 1), 4000));
    assert!(!f.permits(B, &echo(0, 4, 64), 5006));
}

#[test]
fn valid_handshake_retransmissions_sequence_wrap_and_reset() {
    let mut f = Firewall::parse("allow A tcp 8080", 4).unwrap();
    let syn = tcp(A, SYN, u32::MAX, 0);
    let reply = tcp(B, SYN | ACK, 400, 0);
    let ack = tcp(A, ACK, 0, 401);
    assert!(!f.permits(B, &reply, 0));
    assert!(f.permits(A, &syn, 1));
    assert!(!f.permits(B, &tcp(B, SYN | ACK, 400, 1), 2));
    assert!(!f.permits(A, &ack, 3));
    assert!(f.permits(B, &reply, 4));
    assert!(f.permits(A, &syn, 5));
    assert!(f.permits(B, &reply, 6));
    assert_eq!(f.stats().established, 0);
    assert!(f.permits(A, &ack, 7));
    assert_eq!(f.stats().established, 1);
    assert!(!f.permits(B, &tcp(B, RST, 410, 0), 8));
    assert!(!f.permits(B, &tcp(B, ACK, 401, 1), 8));
    assert!(f.permits(B, &tcp(B, RST, 401, 0), 9));
    assert_eq!(f.stats().closed, 1);
    assert_eq!(f.tracked(), 0);
    assert!(!f.permits(A, &ack, 10));
}

#[test]
fn invalid_packets_do_not_open_or_extend_state() {
    let mut f = Firewall::parse("allow A tcp 8080", 4).unwrap();
    let mut syn = tcp(A, SYN, 22, 0);
    for n in 0..syn.len() {
        assert!(!f.permits(A, &syn[..n], 0));
    }
    syn[24] ^= 1;
    assert!(!f.permits(A, &syn, 1));
    assert_eq!(f.tracked(), 0);
    assert!(f.permits(A, &tcp(A, SYN, 22, 0), 2));
    assert!(!f.permits(B, &tcp(B, ACK, 300, 23), 29990));
    assert!(!f.permits(B, &tcp(B, SYN | ACK, 300, 23), 30002));
    assert_eq!(f.tracked(), 0);
}

#[test]
fn established_idle_timeout_renews_on_valid_replies_and_releases_capacity() {
    let mut f = Firewall::parse("allow A tcp 8080\nallow A udp 9000", 1).unwrap();
    assert!(f.permits(A, &tcp(A, SYN, 11, 0), 0));
    assert!(f.permits(B, &tcp(B, SYN | ACK, 20, 12), 1));
    assert!(f.permits(A, &tcp(A, ACK, 12, 21), 2));
    let reply = tcp(B, ACK, 21, 12);
    assert!(f.permits(B, &reply, 300_001));
    assert!(!f.permits(A, &udp(A, 9000), 600_000));
    assert_eq!(f.stats().established, 1);
    assert!(!f.permits(B, &reply, 600_001));
    assert_eq!(f.stats().established, 0);
    assert_eq!(f.stats().expired, 1);
    assert!(f.permits(A, &udp(A, 9000), 600_002));
}

#[test]
fn both_fins_must_be_acknowledged() {
    let mut f = Firewall::parse("allow A tcp 8080", 4).unwrap();
    for (side, flags, seq, ack) in
        [(A, SYN, 11, 0), (B, SYN | ACK, 20, 12), (A, ACK, 12, 21), (A, FIN | ACK, 12, 21), (B, FIN | ACK, 21, 13)]
    {
        assert!(f.permits(side, &tcp(side, flags, seq, ack), 1));
    }
    assert_eq!(f.tracked(), 1);
    assert!(f.permits(A, &tcp(A, ACK, 13, 22), 2));
    assert_eq!(f.stats().peak, 1);
    assert_eq!(f.stats().established, 0);
    assert_eq!(f.tracked(), 0);
}
