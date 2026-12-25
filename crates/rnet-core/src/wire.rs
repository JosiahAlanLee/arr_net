//! Checked packet parsing and building.
//!
//! Parsers use [`Reader`] and checked slice operations, returning explicit
//! [`WireError`] diagnostics for malformed inputs; nothing here trusts a wire
//! length or pointer field it hasn't verified against the real buffer.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::seq::Seq;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const IPV4_HEADER: usize = 20;
pub const TCP_HEADER: usize = 20;
pub const UDP_HEADER: usize = 8;
pub const ICMP_HEADER: usize = 8;
pub const DEFAULT_TTL: u8 = 64;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// Explicit wire-format validation error returned by header parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Buffer ended before a header, option, or declared payload completed.
    Truncated,
    /// IP version nibble is not IPv4 (`4`).
    BadVersion,
    /// Header length is smaller than the protocol minimum.
    BadHeaderLen,
    /// Total length is smaller than the header or exceeds IPv4 bounds.
    BadTotalLen,
    /// Internet checksum failed verification.
    BadChecksum,
    /// IPv4 or TCP option TLV framing or length/pointer invariant failed.
    MalformedOption,
    /// Transport port `0` appeared where disallowed.
    BadPort,
    /// Contradictory TCP control flags (such as `SYN|FIN` or `SYN|RST`).
    BadFlags,
    /// Quoted packet inside an ICMP error is a non-initial IPv4 fragment.
    FragmentedQuote,
}

/// Bounds-checked sequential cursor over a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub const fn position(&self) -> usize {
        self.pos
    }

    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn peek_u8(&self) -> Result<u8, WireError> {
        self.buf.get(self.pos).copied().ok_or(WireError::Truncated)
    }

    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        let v = self.peek_u8()?;
        self.pos = self.pos.saturating_add(1);
        Ok(v)
    }

    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.read_slice(N)?.try_into().map_err(|_| WireError::Truncated)
    }

    pub fn read_be16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub fn read_be32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }
}

fn be16(b: &[u8], at: usize) -> Result<u16, WireError> {
    let end = at.checked_add(2).ok_or(WireError::Truncated)?;
    let s: [u8; 2] = b.get(at..end).ok_or(WireError::Truncated)?.try_into().map_err(|_| WireError::Truncated)?;
    Ok(u16::from_be_bytes(s))
}

fn be32(b: &[u8], at: usize) -> Result<u32, WireError> {
    let end = at.checked_add(4).ok_or(WireError::Truncated)?;
    let s: [u8; 4] = b.get(at..end).ok_or(WireError::Truncated)?.try_into().map_err(|_| WireError::Truncated)?;
    Ok(u32::from_be_bytes(s))
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    if let Some(d) = b.get_mut(at..at.saturating_add(2)) {
        d.copy_from_slice(&v.to_be_bytes());
    }
}

/// Streaming RFC 1071 ones'-complement checksum accumulator.
///
/// Tracks byte parity across `update` calls so even and odd slices can be
/// fed in any sequence without corrupting 16-bit lane alignment.
#[derive(Clone, Copy, Debug, Default)]
pub struct Checksum {
    acc: u64,
    odd: Option<u8>,
}

impl Checksum {
    pub const fn new() -> Self {
        Checksum { acc: 0, odd: None }
    }

    /// Seed the accumulator with an IPv4 transport pseudo-header (RFC 768 / RFC 9293).
    pub fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> Self {
        let mut c = Checksum::new();
        c.update(&src.octets());
        c.update(&dst.octets());
        c.acc += u64::from(proto) + u64::from(len);
        c
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if let Some(prev) = self.odd {
            let Some((&first, rest)) = data.split_first() else {
                return;
            };
            self.acc += u64::from(u16::from_be_bytes([prev, first]));
            self.odd = None;
            data = rest;
        }
        let (words, mut rest) = data.as_chunks::<4>();
        // Sum in native order so the hot loop can vectorize. End-around
        // carry commutes with swapping the two bytes of each 16-bit word.
        // Bound each subtotal even for a caller feeding more than one IP packet.
        for part in words.chunks(65536) {
            let sum = part.iter().fold(0u64, |a, w| a.wrapping_add(u64::from(u32::from_ne_bytes(*w))));
            let folded = (sum & 0xffff_ffff) + (sum >> 32);
            let half = (folded & 0xffff) + (folded >> 16);
            self.acc += u64::from(u16::from_be(half as u16)) + u64::from(u16::from_be((half >> 16) as u16));
        }
        if let Some((pair, tail)) = rest.split_first_chunk::<2>() {
            self.acc += u64::from(u16::from_be_bytes(*pair));
            rest = tail;
        }
        if let Some(&last) = rest.first() {
            self.odd = Some(last);
        }
    }

    pub fn finish(mut self) -> u16 {
        if let Some(last) = self.odd {
            self.acc += u64::from(u16::from_be_bytes([last, 0]));
        }
        while self.acc >> 16 != 0 {
            self.acc = (self.acc & 0xffff) + (self.acc >> 16);
        }
        !(self.acc as u16)
    }
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut c = Checksum::new();
    c.update(data);
    c.finish()
}

fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16, seg: &[u8]) -> u16 {
    let mut c = Checksum::pseudo(src, dst, proto, len);
    c.update(seg);
    c.finish()
}

/// Validate IPv4 header options TLV structure and standard RFC 791 / RFC 2113 invariants.
pub fn validate_ipv4_options(options: &[u8]) -> Result<(), WireError> {
    let mut r = Reader::new(options);
    while !r.is_empty() {
        let kind = r.read_u8()?;
        match kind {
            0 => return Ok(()), // End of Option List
            1 => continue,      // No Operation
            _ => {
                let len = usize::from(r.read_u8().map_err(|_| WireError::MalformedOption)?);
                if len < 2 {
                    return Err(WireError::MalformedOption);
                }
                let body = r.read_slice(len - 2).map_err(|_| WireError::MalformedOption)?;
                match kind {
                    // Record Route (7), Loose Source Route (131), Strict Source Route (137):
                    // [type, len >= 3, pointer >= 4, route data...]
                    7 | 131 | 137 => {
                        let ptr = *body.first().ok_or(WireError::MalformedOption)?;
                        if ptr < 4 {
                            return Err(WireError::MalformedOption);
                        }
                    }
                    // Internet Timestamp (68): [type, len >= 4, pointer >= 5, oflw/flg, ...]
                    68 => {
                        if body.len() < 2 || *body.first().unwrap_or(&0) < 5 {
                            return Err(WireError::MalformedOption);
                        }
                    }
                    // Basic Security (130, RFC 791 / RFC 1108): at least 3 bytes total
                    130 if len < 3 => return Err(WireError::MalformedOption),
                    // Stream ID (136) and Router Alert (148, RFC 2113): fixed 4-byte options
                    136 | 148 if len != 4 => return Err(WireError::MalformedOption),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub ttl: u8,
    pub dont_fragment: bool,
    pub is_fragment: bool,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> Ipv4<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let first = *b.first().ok_or(WireError::Truncated)?;
        if first >> 4 != 4 {
            return Err(WireError::BadVersion);
        }
        let header_len = usize::from(first & 0x0f) * 4;
        if header_len < IPV4_HEADER {
            return Err(WireError::BadHeaderLen);
        }
        let hdr = b.get(..header_len).ok_or(WireError::Truncated)?;
        let total = usize::from(be16(hdr, 2)?);
        if total < header_len {
            return Err(WireError::BadTotalLen);
        }
        let payload = b.get(header_len..total).ok_or(WireError::Truncated)?;
        if checksum(hdr) != 0 {
            return Err(WireError::BadChecksum);
        }
        let options = hdr.get(IPV4_HEADER..header_len).ok_or(WireError::Truncated)?;
        validate_ipv4_options(options)?;
        let flags_frag = be16(hdr, 6)?;
        // Per RFC 1122 section 3.2.1.7, a destination host must not discard a
        // datagram merely because it arrived with TTL < 2.
        Ok(Ipv4 {
            src: Ipv4Addr::from(be32(hdr, 12)?),
            dst: Ipv4Addr::from(be32(hdr, 16)?),
            proto: *hdr.get(9).ok_or(WireError::Truncated)?,
            ttl: *hdr.get(8).ok_or(WireError::Truncated)?,
            dont_fragment: flags_frag & 0x4000 != 0,
            // More-fragments bit (0x2000) or non-zero fragment offset (0x1fff).
            is_fragment: flags_frag & 0x3fff != 0,
            options,
            payload,
        })
    }
}

/// Start an IPv4 packet with DF set (RFC 6864 atomic datagram ID = 0) and non-zero TTL (RFC 1122 §3.2.1.7).
fn begin_ipv4(out: &mut Vec<u8>, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8) {
    out.clear();
    let ttl = ttl.max(1);
    out.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, ttl, proto, 0, 0]);
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
}

fn finish_ipv4(out: &mut [u8]) {
    let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
    put16(out, 2, len);
    let c = checksum(out.get(..IPV4_HEADER).unwrap_or(&[]));
    put16(out, 10, c);
}

/// The TCP options this stack understands. Unknown well-formed options are skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    /// RFC 2018 half-open ranges, most recent first.
    pub sacks: [Option<(Seq, Seq)>; 4],
}

impl TcpOptions {
    pub fn parse(b: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(b);
        let mut o = TcpOptions::default();
        while !r.is_empty() {
            match r.read_u8()? {
                0 => return Ok(o),
                1 => continue,
                kind => {
                    let len = usize::from(r.read_u8().map_err(|_| WireError::MalformedOption)?);
                    if len < 2 {
                        return Err(WireError::MalformedOption);
                    }
                    let body = r.read_slice(len - 2).map_err(|_| WireError::MalformedOption)?;
                    match kind {
                        2 => {
                            let [a, c]: [u8; 2] = body.try_into().map_err(|_| WireError::MalformedOption)?;
                            o.mss = Some(u16::from_be_bytes([a, c]));
                        }
                        3 => {
                            let [s]: [u8; 1] = body.try_into().map_err(|_| WireError::MalformedOption)?;
                            // RFC 7323 section 2.3 caps shift.cnt at 14.
                            o.window_scale = Some(s.min(14));
                        }
                        4 if body.is_empty() => o.sack_permitted = true,
                        5 if (10..=34).contains(&len) && body.len() % 8 == 0 => {
                            let mut blocks = Reader::new(body);
                            for slot in &mut o.sacks {
                                if blocks.is_empty() {
                                    break;
                                }
                                *slot = Some((Seq(blocks.read_be32()?), Seq(blocks.read_be32()?)));
                            }
                        }
                        4 | 5 => return Err(WireError::MalformedOption),
                        _ => {}
                    }
                }
            }
        }
        Ok(o)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: Seq,
    pub ack: Seq,
    pub flags: u8,
    pub window: u16,
    pub options: TcpOptions,
    pub payload: &'a [u8],
}

impl<'a> Tcp<'a> {
    pub fn parse(src: Ipv4Addr, dst: Ipv4Addr, b: &'a [u8]) -> Result<Self, WireError> {
        let seg_len = u16::try_from(b.len()).map_err(|_| WireError::BadTotalLen)?;
        let data_off = *b.get(12).ok_or(WireError::Truncated)? >> 4;
        let header_len = usize::from(data_off) * 4;
        if header_len < TCP_HEADER {
            return Err(WireError::BadHeaderLen);
        }
        if b.len() < header_len {
            return Err(WireError::Truncated);
        }
        if transport_checksum(src, dst, PROTO_TCP, seg_len, b) != 0 {
            return Err(WireError::BadChecksum);
        }
        let t = Tcp {
            src_port: be16(b, 0)?,
            dst_port: be16(b, 2)?,
            seq: Seq(be32(b, 4)?),
            ack: Seq(be32(b, 8)?),
            flags: *b.get(13).ok_or(WireError::Truncated)? & 0x3f,
            window: be16(b, 14)?,
            options: if header_len == TCP_HEADER {
                TcpOptions::default()
            } else {
                TcpOptions::parse(b.get(TCP_HEADER..header_len).ok_or(WireError::Truncated)?)?
            },
            payload: b.get(header_len..).ok_or(WireError::Truncated)?,
        };
        if t.src_port == 0 || t.dst_port == 0 {
            return Err(WireError::BadPort);
        }
        if t.has(SYN) && (t.has(FIN) || t.has(RST)) {
            return Err(WireError::BadFlags);
        }
        Ok(t)
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// Length in sequence space: SYN and FIN each count as one.
    pub fn seq_len(&self) -> u32 {
        self.payload.len() as u32 + u32::from(self.has(SYN)) + u32::from(self.has(FIN))
    }

    /// Build a full IPv4 packet using [`DEFAULT_TTL`].
    pub fn build(&self, src: Ipv4Addr, dst: Ipv4Addr, extra: &[u8], out: &mut Vec<u8>) {
        self.build_with_ttl(src, dst, DEFAULT_TTL, extra, out);
    }

    /// Build a full IPv4 packet with an explicit TTL. `extra` is appended to
    /// `payload`, allowing a ring buffer to supply its two halves directly.
    pub fn build_with_ttl(&self, src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, extra: &[u8], out: &mut Vec<u8>) {
        begin_ipv4(out, src, dst, PROTO_TCP, ttl);
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&self.seq.0.to_be_bytes());
        out.extend_from_slice(&self.ack.0.to_be_bytes());
        let permit = self.has(SYN) && self.options.sack_permitted;
        let base =
            5 + u8::from(self.options.mss.is_some()) + u8::from(self.options.window_scale.is_some()) + u8::from(permit);
        let count = if self.has(ACK) && !self.has(SYN | RST) {
            (self.options.sacks.iter().flatten().count() as u8).min((14 - base) / 2)
        } else {
            0
        };
        let words = base + if count > 0 { 1 + 2 * count } else { 0 };
        out.extend_from_slice(&[words << 4, self.flags]);
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        if let Some(mss) = self.options.mss {
            let [a, b] = mss.to_be_bytes();
            out.extend_from_slice(&[2, 4, a, b]);
        }
        if let Some(s) = self.options.window_scale {
            out.extend_from_slice(&[1, 3, 3, s]);
        }
        if permit {
            out.extend_from_slice(&[1, 1, 4, 2]);
        }
        if count > 0 {
            out.extend_from_slice(&[1, 1, 5, 2 + 8 * count]);
            for (left, right) in self.options.sacks.iter().flatten().take(usize::from(count)) {
                out.extend_from_slice(&left.0.to_be_bytes());
                out.extend_from_slice(&right.0.to_be_bytes());
            }
        }
        out.extend_from_slice(self.payload);
        out.extend_from_slice(extra);
        finish_ipv4(out);
        let seg = out.get(IPV4_HEADER..).unwrap_or(&[]);
        let seg_len = u16::try_from(seg.len()).unwrap_or(u16::MAX);
        let c = transport_checksum(src, dst, PROTO_TCP, seg_len, seg);
        put16(out, IPV4_HEADER + 16, c);
    }
}

/// Parsed UDP datagram.
///
/// UDP Options (RFC 9868) are excluded from the initial capability profile:
/// any trailing IPv4 payload octets beyond the UDP header's `Length` field are
/// isolated in [`Udp::surplus`] and ignored by legacy payload delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
    pub surplus: &'a [u8],
}

impl<'a> Udp<'a> {
    pub fn parse(src: Ipv4Addr, dst: Ipv4Addr, b: &'a [u8]) -> Result<Self, WireError> {
        if b.len() < UDP_HEADER {
            return Err(WireError::Truncated);
        }
        let len_u16 = be16(b, 4)?;
        let len = usize::from(len_u16);
        if len < UDP_HEADER {
            return Err(WireError::BadHeaderLen);
        }
        let udp_bytes = b.get(..len).ok_or(WireError::Truncated)?;
        let surplus = b.get(len..).unwrap_or(&[]);
        let payload = udp_bytes.get(UDP_HEADER..).ok_or(WireError::Truncated)?;
        // Checksum 0 means the sender didn't compute one, which IPv4 allows (RFC 768).
        // Per RFC 768 and RFC 9868, the UDP checksum covers `len` octets, not `surplus`.
        if be16(udp_bytes, 6)? != 0 && transport_checksum(src, dst, PROTO_UDP, len_u16, udp_bytes) != 0 {
            return Err(WireError::BadChecksum);
        }
        let dst_port = be16(udp_bytes, 2)?;
        if dst_port == 0 {
            return Err(WireError::BadPort);
        }
        Ok(Udp { src_port: be16(udp_bytes, 0)?, dst_port, payload, surplus })
    }

    pub fn build(&self, src: Ipv4Addr, dst: Ipv4Addr, out: &mut Vec<u8>) {
        self.build_with_ttl(src, dst, DEFAULT_TTL, out);
    }

    pub fn build_with_ttl(&self, src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, out: &mut Vec<u8>) {
        begin_ipv4(out, src, dst, PROTO_UDP, ttl);
        let len = u16::try_from(UDP_HEADER.saturating_add(self.payload.len())).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(self.payload);
        finish_ipv4(out);
        let seg = out.get(IPV4_HEADER..).unwrap_or(&[]);
        let c = transport_checksum(src, dst, PROTO_UDP, len, seg);
        put16(out, IPV4_HEADER + 6, if c == 0 { 0xffff } else { c });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icmp<'a> {
    EchoReply {
        rest: [u8; 4],
        payload: &'a [u8],
    },
    EchoRequest {
        rest: [u8; 4],
        payload: &'a [u8],
    },
    Unreachable {
        code: u8,
        next_mtu: u16,
        original: &'a [u8],
    },
    TimeExceeded {
        code: u8,
        original: &'a [u8],
    },
    /// Formally deprecated ICMPv4 message types (RFC 6633 Source Quench, RFC 6918
    /// Timestamp / Information / Address Mask). Parsed so they can be counted and
    /// explicitly ignored without generating deprecated replies.
    Deprecated {
        kind: u8,
    },
    Other {
        kind: u8,
        code: u8,
    },
}

impl<'a> Icmp<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        if b.len() < ICMP_HEADER {
            return Err(WireError::Truncated);
        }
        if checksum(b) != 0 {
            return Err(WireError::BadChecksum);
        }
        let mut r = Reader::new(b);
        let kind = r.read_u8()?;
        let code = r.read_u8()?;
        let _cksum = r.read_be16()?;
        let rest = r.read_array::<4>()?;
        let [_, _, m0, m1] = rest;
        let body = r.rest();
        Ok(match (kind, code) {
            (0, 0) => Icmp::EchoReply { rest, payload: body },
            (8, 0) => Icmp::EchoRequest { rest, payload: body },
            (3, code) => Icmp::Unreachable { code, next_mtu: u16::from_be_bytes([m0, m1]), original: body },
            (11, code) => Icmp::TimeExceeded { code, original: body },
            (4 | 13..=18, _) => Icmp::Deprecated { kind },
            (kind, code) => Icmp::Other { kind, code },
        })
    }

    pub fn build(src: Ipv4Addr, dst: Ipv4Addr, kind: u8, code: u8, rest: [u8; 4], body: &[u8], out: &mut Vec<u8>) {
        Self::build_with_ttl(src, dst, DEFAULT_TTL, kind, code, rest, body, out);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_with_ttl(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ttl: u8,
        kind: u8,
        code: u8,
        rest: [u8; 4],
        body: &[u8],
        out: &mut Vec<u8>,
    ) {
        begin_ipv4(out, src, dst, PROTO_ICMP, ttl);
        out.extend_from_slice(&[kind, code, 0, 0]);
        out.extend_from_slice(&rest);
        out.extend_from_slice(body);
        finish_ipv4(out);
        let c = checksum(out.get(IPV4_HEADER..).unwrap_or(&[]));
        put16(out, IPV4_HEADER + 2, c);
    }
}

/// The part of our own packet quoted back inside an ICMP error: addresses,
/// ports and the TCP sequence number. Quoted packets are truncated to at least
/// the IPv4 header plus 8 transport octets (RFC 792 / RFC 1122 §3.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quoted {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: Seq,
}

impl Quoted {
    pub fn parse(b: &[u8]) -> Result<Self, WireError> {
        let first = *b.first().ok_or(WireError::Truncated)?;
        if first >> 4 != 4 {
            return Err(WireError::BadVersion);
        }
        let h = usize::from(first & 0x0f) * 4;
        if h < IPV4_HEADER {
            return Err(WireError::BadHeaderLen);
        }
        let total = usize::from(be16(b, 2)?);
        if total < h + 8 {
            return Err(WireError::BadTotalLen);
        }
        // Non-initial fragments do not start with a transport header (RFC 792).
        if be16(b, 6)? & 0x1fff != 0 {
            return Err(WireError::FragmentedQuote);
        }
        let options = b.get(IPV4_HEADER..h).ok_or(WireError::Truncated)?;
        validate_ipv4_options(options)?;
        Ok(Quoted {
            src: Ipv4Addr::from(be32(b, 12)?),
            dst: Ipv4Addr::from(be32(b, 16)?),
            proto: *b.get(9).ok_or(WireError::Truncated)?,
            src_port: be16(b, h)?,
            dst_port: be16(b, h + 2)?,
            seq: Seq(be32(b, h + 4)?),
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn native_sum_matches_network_order_reference() {
        let data: Vec<_> = (0..300_001u32).map(|n| n.wrapping_mul(2654435761).to_be_bytes()[0]).collect();
        for len in [1, 3, 4, 20, 1460, 1500, 65535, 262144, 300001] {
            let mut sum = 0u64;
            for pair in data[..len].chunks(2) {
                sum += u64::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
            }
            while sum > 65535 {
                sum = (sum & 65535) + (sum >> 16);
            }
            assert_eq!(checksum(&data[..len]), !(sum as u16));
        }
    }

    #[test]
    fn rfc1071_and_odd_chunk_invariance() {
        let vec = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&vec), !0xddf2);

        // Odd lengths and arbitrary streaming chunk splits must match one-shot checksum.
        let sample = b"Clean-room RFC 1071 odd-length checksum verification vector!";
        for len in 0..=sample.len() {
            let slice = &sample[..len];
            let whole = checksum(slice);
            for split_a in 0..=len {
                for split_b in split_a..=len {
                    let mut c = Checksum::new();
                    c.update(&slice[..split_a]);
                    c.update(&slice[split_a..split_b]);
                    c.update(&slice[split_b..]);
                    assert_eq!(c.finish(), whole, "len={len} splits=({split_a},{split_b})");
                }
            }
        }
    }

    #[test]
    fn reader_bounds_checks() {
        let mut r = Reader::new(&[0x12, 0x34, 0x56]);
        assert_eq!(r.peek_u8(), Ok(0x12));
        assert_eq!(r.read_be16(), Ok(0x1234));
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.read_be16(), Err(WireError::Truncated));
        assert_eq!(r.read_u8(), Ok(0x56));
        assert!(r.is_empty());
        assert_eq!(r.read_u8(), Err(WireError::Truncated));
    }

    #[test]
    fn tcp_round_trip_and_every_bit_flip_rejected() {
        let mut out = Vec::new();
        Tcp {
            src_port: 1,
            dst_port: 2,
            seq: Seq(3),
            ack: Seq(4),
            flags: SYN | ACK,
            window: 5,
            options: TcpOptions { mss: Some(1460), window_scale: Some(7), ..Default::default() },
            payload: b"he",
        }
        .build(A, B, b"llo", &mut out);
        let ok = |p: &[u8]| -> Result<(Seq, Seq, TcpOptions, Vec<u8>), WireError> {
            let ip = Ipv4::parse(p)?;
            let t = Tcp::parse(ip.src, ip.dst, ip.payload)?;
            Ok((t.seq, t.ack, t.options, t.payload.to_vec()))
        };
        let (s, a, o, p) = ok(&out).unwrap();
        assert_eq!((s, a, p.as_slice()), (Seq(3), Seq(4), &b"hello"[..]));
        assert_eq!(o, TcpOptions { mss: Some(1460), window_scale: Some(7), ..Default::default() });
        for bit in 0..out.len() * 8 {
            let mut bad = out.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(ok(&bad).is_err(), "bit {bit} went unnoticed");
        }
        for n in 0..out.len() {
            assert!(ok(&out[..n]).is_err());
        }
    }

    #[test]
    fn hostile_tcp_and_ipv4_options() {
        assert_eq!(TcpOptions::parse(&[2, 0]), Err(WireError::MalformedOption));
        assert_eq!(TcpOptions::parse(&[2, 1]), Err(WireError::MalformedOption));
        assert_eq!(TcpOptions::parse(&[2, 3, 0]), Err(WireError::MalformedOption)); // MSS len != 4
        assert_eq!(TcpOptions::parse(&[3, 2]), Err(WireError::MalformedOption)); // WS len != 3
        assert_eq!(TcpOptions::parse(&[2, 40, 1, 1]), Err(WireError::MalformedOption));
        assert_eq!(TcpOptions::parse(&[8]), Err(WireError::MalformedOption));
        assert_eq!(TcpOptions::parse(&[3, 3, 255]).unwrap().window_scale, Some(14));

        // IPv4 options: valid Router Alert + NOP/EOOL vs malformed lengths and pointers.
        assert_eq!(validate_ipv4_options(&[148, 4, 0, 0]), Ok(()));
        assert_eq!(validate_ipv4_options(&[1, 1, 0, 0xff]), Ok(()));
        assert_eq!(validate_ipv4_options(&[7, 7, 4, 0, 0, 0, 0]), Ok(()));
        assert_eq!(validate_ipv4_options(&[7, 7, 3, 0, 0, 0, 0]), Err(WireError::MalformedOption));
        assert_eq!(validate_ipv4_options(&[68, 8, 4, 0, 0, 0, 0, 0]), Err(WireError::MalformedOption));
        assert_eq!(validate_ipv4_options(&[148, 3, 0]), Err(WireError::MalformedOption));
        assert_eq!(validate_ipv4_options(&[99, 1]), Err(WireError::MalformedOption));
    }

    #[test]
    fn udp_round_trip_and_rfc9868_surplus() {
        let mut out = Vec::new();
        Udp { src_port: 9, dst_port: 10, payload: b"abc", surplus: &[] }.build(A, B, &mut out);
        let ip = Ipv4::parse(&out).unwrap();
        let parsed = Udp::parse(A, B, ip.payload).unwrap();
        assert_eq!(parsed.payload, b"abc");
        assert!(parsed.surplus.is_empty());
        assert_eq!(Udp::parse(B, B, ip.payload), Err(WireError::BadChecksum));

        // Append simulated RFC 9868 UDP Options surplus area into the IPv4 payload.
        let mut with_surplus = out.clone();
        with_surplus.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
        let new_total = with_surplus.len() as u16;
        put16(&mut with_surplus, 2, new_total);
        put16(&mut with_surplus, 10, 0);
        let ip_ck = checksum(&with_surplus[..IPV4_HEADER]);
        put16(&mut with_surplus, 10, ip_ck);

        let ip2 = Ipv4::parse(&with_surplus).unwrap();
        let u2 = Udp::parse(A, B, ip2.payload).unwrap();
        assert_eq!(u2.payload, b"abc");
        assert_eq!(u2.surplus, &[0x01, 0x01, 0x00, 0x00]);
    }
}
