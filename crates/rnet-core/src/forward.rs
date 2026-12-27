//! Explicit two-link IPv4 forwarding for directly attached /24s.
//! The endpoint Stack never enters this path implicitly.
use crate::wire::{checksum, Icmp, Ipv4, IPV4_HEADER, PROTO_ICMP, PROTO_UDP};
use alloc::vec::Vec;
use core::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Forward,
    TimeExceeded,
    Drop,
}

fn peer(ip: Ipv4Addr, gateway: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    let [x, y, z, _] = gateway.octets();
    (a, b, c) == (x, y, z) && (1..224).contains(&a) && a != 127 && d != 0 && d != 255 && ip != gateway
}

/// Build one egress packet, or an ICMP reply on the ingress link.
/// Call only for Ethernet unicast to this router. Supply a reusable MTU-sized Vec.
/// This small lab profile does not handle IP options, fragmentation, or NAT.
pub fn route24(ingress: Ipv4Addr, egress: Ipv4Addr, packet: &[u8], deny_udp: Option<u16>, out: &mut Vec<u8>) -> Action {
    out.clear();
    let Ok(ip) = Ipv4::parse(packet) else { return Action::Drop };
    if !peer(ip.src, ingress)
        || !peer(ip.dst, egress)
        || (u32::from(ingress) >> 8) == (u32::from(egress) >> 8)
        || ip.is_fragment
        || !ip.options.is_empty()
        || ip.payload.len() > 1500 - IPV4_HEADER
        || packet.get(6).is_some_and(|f| f & 0x80 != 0)
    {
        return Action::Drop;
    }
    if ip.proto == PROTO_UDP {
        let [_, _, hi, lo, ..] = ip.payload else { return Action::Drop };
        if deny_udp == Some(u16::from_be_bytes([*hi, *lo])) {
            return Action::Drop;
        }
    }
    if ip.ttl <= 1 {
        // Never answer an ICMP error with an ICMP error.
        if ip.proto == PROTO_ICMP
            && !matches!(Icmp::parse(ip.payload), Ok(Icmp::EchoRequest { .. } | Icmp::EchoReply { .. }))
        {
            return Action::Drop;
        }
        let Some(quote) = packet.get(..IPV4_HEADER + ip.payload.len().min(8)) else { return Action::Drop };
        Icmp::build(ingress, ip.src, 11, 0, [0; 4], quote, out);
        return Action::TimeExceeded;
    }
    // Preserve ID, flags, DSCP/ECN and transport bytes without re-encoding them.
    let Some(header) = packet.get(..IPV4_HEADER) else { return Action::Drop };
    out.extend_from_slice(header);
    if let [_, _, _, _, _, _, _, _, ttl, _, hi, lo, ..] = out.as_mut_slice() {
        *ttl -= 1;
        *hi = 0;
        *lo = 0;
    }
    let sum = checksum(out).to_be_bytes();
    if let Some(field) = out.get_mut(10..12) {
        field.copy_from_slice(&sum);
    }
    out.extend_from_slice(ip.payload);
    Action::Forward
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 17);
    const DST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 23);
    #[test]
    fn forwarding_preserves_transport_and_ignores_padding() {
        let (mut pkt, mut out) = (Vec::new(), Vec::new());
        Icmp::build(SRC, DST, 8, 0, [0; 4], b"hello", &mut pkt);
        let orig = Ipv4::parse(&pkt).unwrap();
        let ttl = orig.ttl;
        let len = pkt.len();
        pkt.extend_from_slice(&[9; 8]);
        assert_eq!(route24(A, B, &pkt, None, &mut out), Action::Forward);
        assert_eq!(out.len(), len);
        let ip = Ipv4::parse(&out).unwrap();
        assert_eq!((ip.ttl, ip.src, ip.dst), (ttl - 1, SRC, DST));
        assert_eq!(ip.payload, &pkt[20..len]);
        for end in 0..len {
            assert_eq!(route24(A, B, &pkt[..end], None, &mut out), Action::Drop);
            assert!(out.is_empty());
        }
    }
    #[test]
    fn expires_without_error_loops() {
        let (mut pkt, mut out) = (Vec::new(), Vec::new());
        for kind in [3, 8, 11] {
            Icmp::build_with_ttl(SRC, DST, 1, kind, 0, [0; 4], b"12345678", &mut pkt);
            let action = route24(A, B, &pkt, None, &mut out);
            if kind == 8 {
                assert_eq!(action, Action::TimeExceeded);
                let ip = Ipv4::parse(&out).unwrap();
                assert_eq!((ip.src, ip.dst), (A, SRC));
                assert_eq!(Icmp::parse(ip.payload).unwrap(), Icmp::TimeExceeded { code: 0, original: &pkt[..28] });
            } else {
                assert_eq!(action, Action::Drop);
                assert!(out.is_empty());
            }
        }
    }
    #[test]
    fn only_directly_attached_unicast_peers() {
        let (mut pkt, mut out) = (Vec::new(), Vec::new());
        for (src, dst) in [
            (A, DST),
            (SRC, B),
            (SRC, SRC),
            (DST, SRC),
            (SRC, Ipv4Addr::new(198, 51, 100, 255)),
            (SRC, Ipv4Addr::new(198, 51, 100, 0)),
        ] {
            Icmp::build(src, dst, 8, 0, [0; 4], b"12345678", &mut pkt);
            assert_eq!(route24(A, B, &pkt, None, &mut out), Action::Drop);
        }
    }
}
