//! Ethernet II framing (RFC 894 / IEEE 802.3) and bidirectional L2 padding sanitization.

use crate::wire::{EtherType, Ipv4Addr, MacAddr, Reader, WireError, Writer};

/// Ethernet II header length in bytes (`6` dst + `6` src + `2` EtherType).
pub const ETH_HEADER_LEN: usize = 14;

/// Minimum Ethernet frame size in bytes excluding the 4-byte NIC FCS (`64 - 4 = 60`).
pub const ETH_MIN_FRAME_LEN: usize = 60;

/// Minimum Ethernet II payload length before zero-padding is required (`60 - 14 = 46`).
pub const ETH_MIN_PAYLOAD_LEN: usize = ETH_MIN_FRAME_LEN - ETH_HEADER_LEN;

/// Standard Ethernet II L3 MTU in bytes (RFC 894).
pub const ETH_STANDARD_MTU: usize = 1500;

/// Maximum untagged Ethernet II frame length in bytes excluding FCS (`14 + 1500 = 1514`).
pub const ETH_MAX_FRAME_LEN: usize = ETH_HEADER_LEN + ETH_STANDARD_MTU;

/// Minimum fixed IPv4 header size in bytes (RFC 791).
const IPV4_MIN_HEADER_LEN: usize = 20;

/// Receive validation policy for Ethernet II frames arriving from a DMA bounce ring or TAP device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxPolicy {
    /// Reject frames shorter than [`ETH_MIN_FRAME_LEN`] (`60` bytes).
    /// Set `true` for physical NIC DMA rings (where `< 60` bytes is an IEEE 802.3 runt frame),
    /// or `false` for software TAP bridges that omit L2 padding before virtual handoff.
    pub reject_runt_frames: bool,
    /// Accept unicast frames addressed to foreign MACs.
    pub promiscuous: bool,
    /// Accept IPv4 multicast frames (`01:00:5e:00:00:00/25`).
    pub accept_ipv4_multicast: bool,
}

impl Default for RxPolicy {
    #[inline]
    fn default() -> Self {
        Self { reject_runt_frames: true, promiscuous: false, accept_ipv4_multicast: false }
    }
}

/// Decoded 14-byte Ethernet II header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: EtherType,
}

/// Borrowed Ethernet II frame split into its validated header and raw L2 payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthFrame<'a> {
    pub header: EthHeader,
    pub payload: &'a [u8],
}

/// Sanitized IPv4 payload extracted from an Ethernet II frame with L2 trailing padding removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SanitizedIpv4<'a> {
    /// Exact IPv4 packet slice of length `total_len` (`20..=payload.len()`), ready for `rnet-core`.
    pub packet: &'a [u8],
    /// Destination IPv4 address read from header bytes `16..20`.
    pub dst_ip: Ipv4Addr,
    /// Number of trailing L2 bytes stripped after `total_len`.
    pub stripped_bytes: usize,
    /// True if `stripped_bytes > 0` and the frame was exactly [`ETH_MIN_FRAME_LEN`] (`60` bytes).
    pub was_min_frame_pad: bool,
    /// True if any stripped L2 padding byte was non-zero (peer Etherleak / dirty pad diagnostic).
    pub had_nonzero_pad: bool,
}

/// Parses and validates an Ethernet II frame against `local_mac` and `policy`.
///
/// Enforces:
/// - Runt check (`frame.len() >= 60` when `policy.reject_runt_frames` is enabled, always `>= 14`).
/// - IEEE 802.3 §3.2.6 type/length disambiguation (`<= 1500` length vs. `1501..=1535` invalid vs. `>= 1536` Ethernet II).
/// - Explicit VLAN tag rejection (`0x8100` / `0x88A8`) so tagged traffic never silently misparses.
/// - Strict source MAC sanity (`src.is_unicast()` — rejects all-zero, multicast, and broadcast sender MACs).
/// - Destination MAC filtering (`dst == local_mac`, `BROADCAST`, IPv4 multicast if enabled, or `promiscuous`).
pub fn parse_ethernet_ii<'a>(frame: &'a [u8], local_mac: MacAddr, policy: RxPolicy) -> Result<EthFrame<'a>, WireError> {
    if frame.len() < ETH_HEADER_LEN {
        return Err(WireError::Truncated);
    }
    if policy.reject_runt_frames && frame.len() < ETH_MIN_FRAME_LEN {
        return Err(WireError::RuntFrame { len: frame.len() });
    }

    let mut r = Reader::new(frame);
    let dst = r.read_mac()?;
    let src = r.read_mac()?;
    let raw_type = r.read_u16_be()?;
    let payload = r.read_remaining()?;

    if !src.is_unicast() {
        return Err(WireError::InvalidSourceMac(src));
    }

    let dest_ok = policy.promiscuous
        || dst == local_mac
        || dst.is_broadcast()
        || (policy.accept_ipv4_multicast && dst.is_ipv4_multicast());
    if !dest_ok {
        return Err(WireError::DestinationMismatch(dst));
    }

    if raw_type <= EtherType::MAX_IEEE8023_LEN {
        return Err(WireError::NonEthernet2Length(raw_type));
    }
    if raw_type < EtherType::MIN_ETHERNET_II {
        return Err(WireError::InvalidEtherType(raw_type));
    }

    let ethertype = EtherType(raw_type);
    if ethertype == EtherType::VLAN_8021Q || ethertype == EtherType::VLAN_8021AD {
        return Err(WireError::VlanTaggedUnsupported(raw_type));
    }

    Ok(EthFrame { header: EthHeader { dst, src, ethertype }, payload })
}

/// Validates the outer IPv4 header length fields inside an Ethernet II payload and strips
/// any IEEE 802.3 minimum-frame padding or unexpected L2 trailer bytes before L3 handoff.
pub fn sanitize_ipv4_payload(l2_payload: &[u8], total_frame_len: usize) -> Result<SanitizedIpv4<'_>, WireError> {
    if l2_payload.len() < IPV4_MIN_HEADER_LEN {
        return Err(WireError::Ipv4TruncatedHeader);
    }

    let mut r = Reader::new(l2_payload);
    let ver_ihl = r.read_u8()?;
    let _tos = r.read_u8()?;
    let total_len = r.read_u16_be()?;
    let _skip_mid = r.read_slice(12)?;
    let dst_ip = r.read_ipv4()?;

    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(WireError::Ipv4VersionMismatch(version));
    }

    let ihl_words = ver_ihl & 0x0f;
    if ihl_words < 5 {
        return Err(WireError::Ipv4InvalidIhl(ihl_words));
    }
    let header_bytes = usize::from(ihl_words) * 4;
    let declared_len = usize::from(total_len);

    if declared_len < header_bytes || declared_len > l2_payload.len() {
        return Err(WireError::Ipv4TotalLengthInvalid { total_len, available: l2_payload.len() });
    }

    let packet = l2_payload.get(..declared_len).ok_or(WireError::Truncated)?;
    let trailer = l2_payload.get(declared_len..).ok_or(WireError::Truncated)?;

    let stripped_bytes = trailer.len();
    let was_min_frame_pad = stripped_bytes > 0 && total_frame_len == ETH_MIN_FRAME_LEN;
    let had_nonzero_pad = trailer.iter().any(|&b| b != 0);

    Ok(SanitizedIpv4 { packet, dst_ip, stripped_bytes, was_min_frame_pad, had_nonzero_pad })
}

/// Validates minimal outbound IPv4 header integrity and extracts its destination IPv4 address.
pub fn inspect_outbound_ipv4_dst(ipv4_pkt: &[u8], mtu: usize) -> Result<Ipv4Addr, WireError> {
    if ipv4_pkt.len() > mtu {
        return Err(WireError::PayloadExceedsMtu { len: ipv4_pkt.len(), mtu });
    }
    if ipv4_pkt.len() < IPV4_MIN_HEADER_LEN {
        return Err(WireError::Ipv4TruncatedHeader);
    }

    let mut r = Reader::new(ipv4_pkt);
    let ver_ihl = r.read_u8()?;
    let _tos = r.read_u8()?;
    let total_len = r.read_u16_be()?;
    let _skip_mid = r.read_slice(12)?;
    let dst_ip = r.read_ipv4()?;

    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(WireError::Ipv4VersionMismatch(version));
    }
    let ihl_words = ver_ihl & 0x0f;
    if ihl_words < 5 {
        return Err(WireError::Ipv4InvalidIhl(ihl_words));
    }
    let header_bytes = usize::from(ihl_words) * 4;
    let declared_len = usize::from(total_len);
    if declared_len < header_bytes || declared_len != ipv4_pkt.len() {
        return Err(WireError::Ipv4TotalLengthInvalid { total_len, available: ipv4_pkt.len() });
    }

    Ok(dst_ip)
}

/// Encodes an Ethernet II header and `payload` into `out`, explicitly zero-padding frames
/// shorter than [`ETH_MIN_FRAME_LEN`] (`60` bytes) to prevent CVE-2003-0001 (Etherleak)
/// when `out` aliases a reused bare-metal NIC TX DMA bounce slot.
///
/// Returns `(bytes_written, was_zero_padded)`.
pub fn encode_ethernet_ii(
    header: EthHeader,
    payload: &[u8],
    mtu: usize,
    out: &mut [u8],
) -> Result<(usize, bool), WireError> {
    if !header.src.is_unicast() {
        return Err(WireError::InvalidSourceMac(header.src));
    }
    if header.ethertype.0 < EtherType::MIN_ETHERNET_II {
        return Err(WireError::InvalidEtherType(header.ethertype.0));
    }
    if payload.len() > mtu {
        return Err(WireError::PayloadExceedsMtu { len: payload.len(), mtu });
    }

    let mut w = Writer::new(out);
    w.write_mac(header.dst)?;
    w.write_mac(header.src)?;
    w.write_u16_be(header.ethertype.0)?;
    w.write_slice(payload)?;

    let pad_needed = ETH_MIN_FRAME_LEN.saturating_sub(w.written());
    if pad_needed > 0 {
        w.write_zeros(pad_needed)?;
        Ok((w.written(), true))
    } else {
        Ok((w.written(), false))
    }
}
