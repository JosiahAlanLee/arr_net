//! Port translation tied to the lifetime of each firewall entry.
use super::{decode, Firewall, Key, Segment, Side};
use crate::forward::{route24, Action};
use crate::wire::{checksum, Checksum, Icmp, Ipv4, IPV4_HEADER, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use alloc::{vec, vec::Vec};
use core::net::Ipv4Addr;

const FIRST: u16 = 49152;
pub(super) struct Bindings {
    slots: Vec<Option<Key>>,
    cursor: usize,
}

impl Bindings {
    pub(super) fn new(limit: usize) -> Self {
        Self { slots: vec![None; limit], cursor: 0 }
    }

    pub(super) fn reserve(&mut self, key: Key) -> Option<u16> {
        for _ in 0..self.slots.len() {
            let index = self.cursor;
            self.cursor = (index + 1) % self.slots.len();
            let slot = self.slots.get_mut(index)?;
            if slot.is_none() {
                let port = FIRST.checked_add(u16::try_from(index).ok()?)?;
                *slot = Some(key);
                return Some(port);
            }
        }
        None
    }

    pub(super) fn release(&mut self, port: u16) {
        if let Some(slot) = port.checked_sub(FIRST).and_then(|i| self.slots.get_mut(usize::from(i))) {
            *slot = None;
        }
    }

    fn restore(&self, outside: Ipv4Addr, wire: &[u8], scratch: &mut [u8]) -> Option<usize> {
        let ip = Ipv4::parse(wire).ok()?;
        if ip.dst != outside || ip.is_fragment || !ip.options.is_empty() {
            return None;
        }
        let len = IPV4_HEADER + ip.payload.len();
        let packet = scratch.get_mut(..len)?;
        // Validate transport checksum before replacing any bytes.
        let (remote, port, segment) = decode(&ip)?;
        let key = self.slots.get(usize::from(port.checked_sub(FIRST)?))?.as_ref()?;
        if key.proto != ip.proto || key.b != (ip.src, remote) || matches!(segment, Segment::Echo(true)) {
            return None;
        }
        packet.copy_from_slice(wire.get(..len)?);
        rewrite(packet, Side::B, key.a.0, key.a.1)?;
        Some(len)
    }
}

// Preserve omitted UDP checksums. Cover only the declared UDP length.
fn rewrite(packet: &mut [u8], side: Side, ip: Ipv4Addr, port: u16) -> Option<()> {
    let (head, body) = packet.split_at_mut_checked(IPV4_HEADER)?;
    let (address, endpoint) = if side == Side::A { (12, 0) } else { (16, 2) };
    head.get_mut(address..address + 4)?.copy_from_slice(&ip.octets());
    head.get_mut(10..12)?.fill(0);
    let sum = checksum(head);
    head.get_mut(10..12)?.copy_from_slice(&sum.to_be_bytes());
    let proto = *head.get(9)?;
    let field = if proto == PROTO_ICMP { 4 } else { endpoint };
    body.get_mut(field..field + 2)?.copy_from_slice(&port.to_be_bytes());
    let (pos, len) = match proto {
        PROTO_TCP => (16, body.len()),
        PROTO_UDP => {
            if body.get(6..8)? == [0, 0] {
                return Some(());
            }
            (6, usize::from(u16::from_be_bytes(body.get(4..6)?.try_into().ok()?)))
        }
        PROTO_ICMP => (2, body.len()),
        _ => return None,
    };
    body.get_mut(pos..pos + 2)?.fill(0);
    let mut c = Checksum::new();
    if proto != PROTO_ICMP {
        c.update(head.get(12..20)?);
        c.update(&[0, proto]);
        c.update(&u16::try_from(len).ok()?.to_be_bytes());
    }
    c.update(body.get(..len)?);
    let sum = match c.finish() {
        0 if proto == PROTO_UDP => u16::MAX,
        n => n,
    };
    body.get_mut(pos..pos + 2)?.copy_from_slice(&sum.to_be_bytes());
    Some(())
}

impl Firewall {
    pub fn masquerading(&self) -> bool {
        self.nat.is_some()
    }

    /// Supply gateways in [A, B] order. In masquerade mode, B accepts
    /// mapped replies only. Policy and TCP validation use the inside tuple.
    pub fn route(&mut self, side: Side, gateways: [Ipv4Addr; 2], wire: &[u8], now: u64, out: &mut Vec<u8>) -> Action {
        out.clear();
        let [a, b] = gateways;
        let (ingress, egress) = if side == Side::A { (a, b) } else { (b, a) };
        let mut scratch = [0u8; 1500];
        let packet = match (&self.nat, side) {
            (Some(nat), Side::B) => {
                let Some(p) = nat.restore(b, wire, &mut scratch).and_then(|n| scratch.get(..n)) else {
                    self.stats.unmatched += 1;
                    return Action::Drop;
                };
                p
            }
            _ => wire,
        };
        let action = route24(ingress, egress, packet, None, out);
        let mut public = 0;
        if action == Action::Drop || !self.check(side, packet, now, &mut public) {
            out.clear();
            return Action::Drop;
        }
        if self.nat.is_some() {
            match (side, action) {
                (Side::A, Action::Forward) => {
                    if rewrite(out, side, b, public).is_none() {
                        out.clear();
                        return Action::Drop;
                    }
                    self.stats.translated += 1;
                }
                (Side::B, Action::Forward) => self.stats.restored += 1,
                (Side::B, Action::TimeExceeded) => {
                    // Quote the external peer's original wire bytes.
                    let Some(quote) = wire.get(..28) else {
                        out.clear();
                        return Action::Drop;
                    };
                    let Ok(original) = Ipv4::parse(wire) else {
                        out.clear();
                        return Action::Drop;
                    };
                    Icmp::build(b, original.src, 11, 0, [0; 4], quote, out);
                }
                _ => {}
            }
        }
        action
    }
}
