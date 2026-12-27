//! Bounded, zero-allocation RFC 826 / RFC 1122 / RFC 5227 ARP codec and cache state machine.

use crate::eth::ETH_STANDARD_MTU;
use crate::stats::EthStats;
use crate::wire::{Ipv4Addr, MacAddr, Reader, WireError, Writer};

/// Exact wire size in bytes of an Ethernet-over-IPv4 ARP payload (RFC 826).
pub const ARP_IPV4_PACKET_LEN: usize = 28;

const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_HLEN_ETHERNET: u8 = 6;
const ARP_PLEN_IPV4: u8 = 4;

/// RFC 826 ARP operation code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpOperation {
    /// `OPER = 1`: ARP Request.
    Request = 1,
    /// `OPER = 2`: ARP Reply.
    Reply = 2,
}

impl ArpOperation {
    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Request),
            2 => Some(Self::Reply),
            _ => None,
        }
    }
}

/// Validated 28-byte Ethernet/IPv4 ARP packet (RFC 826).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub oper: ArpOperation,
    /// Sender hardware address (`sha`) — guaranteed unicast on decoded/constructed packets.
    pub sha: MacAddr,
    /// Sender protocol address (`spa`) — unicast host IP, or `0.0.0.0` solely on RFC 5227 ACD Request probes.
    pub spa: Ipv4Addr,
    /// Target hardware address (`tha`).
    pub tha: MacAddr,
    /// Target protocol address (`tpa`) — guaranteed unicast host IP.
    pub tpa: Ipv4Addr,
}

impl ArpPacket {
    /// Parses a 28-byte ARP payload (ignoring any trailing L2 minimum-frame padding beyond byte 28)
    /// and validates address invariants against cache-poisoning and broadcast-amplification inputs.
    pub fn parse(l2_payload: &[u8]) -> Result<Self, WireError> {
        if l2_payload.len() < ARP_IPV4_PACKET_LEN {
            return Err(WireError::Truncated);
        }
        let mut r = Reader::new(l2_payload);
        let htype = r.read_u16_be()?;
        if htype != ARP_HTYPE_ETHERNET {
            return Err(WireError::ArpInvalidHardwareType(htype));
        }

        let ptype = r.read_u16_be()?;
        if ptype != ARP_PTYPE_IPV4 {
            return Err(WireError::ArpInvalidProtocolType(ptype));
        }

        let hlen = r.read_u8()?;
        let plen = r.read_u8()?;
        if hlen != ARP_HLEN_ETHERNET || plen != ARP_PLEN_IPV4 {
            return Err(WireError::ArpInvalidAddrLengths { hlen, plen });
        }

        let raw_oper = r.read_u16_be()?;
        let oper = ArpOperation::from_u16(raw_oper).ok_or(WireError::ArpInvalidOperation(raw_oper))?;

        let sha = r.read_mac()?;
        let spa = r.read_ipv4()?;
        let tha = r.read_mac()?;
        let tpa = r.read_ipv4()?;

        if !sha.is_unicast() {
            return Err(WireError::ArpInvalidSenderMac(sha));
        }

        // RFC 5227 §2.1.1 permits spa == 0.0.0.0 ONLY on ARP Request probes, never on Replies,
        // and never any other 0.x.x.x, 127/8, 224/4, or 255.255.255.255 address.
        let spa_valid = if spa.is_unspecified() { oper == ArpOperation::Request } else { spa.is_unicast_host() };
        if !spa_valid {
            return Err(WireError::ArpInvalidSenderIp(spa));
        }

        if !tpa.is_unicast_host() {
            return Err(WireError::ArpInvalidTargetIp(tpa));
        }

        Ok(Self { oper, sha, spa, tha, tpa })
    }

    /// Encodes the 28-byte ARP payload into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if !self.sha.is_unicast() {
            return Err(WireError::ArpInvalidSenderMac(self.sha));
        }
        let mut w = Writer::new(out);
        w.write_u16_be(ARP_HTYPE_ETHERNET)?;
        w.write_u16_be(ARP_PTYPE_IPV4)?;
        w.write_u8(ARP_HLEN_ETHERNET)?;
        w.write_u8(ARP_PLEN_IPV4)?;
        w.write_u16_be(self.oper as u16)?;
        w.write_mac(self.sha)?;
        w.write_ipv4(self.spa)?;
        w.write_mac(self.tha)?;
        w.write_ipv4(self.tpa)?;
        Ok(w.written())
    }

    /// Constructs a standard unicast-resolving ARP Request (`tha = 00:00:00:00:00:00`).
    #[inline]
    pub const fn new_request(local_mac: MacAddr, local_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Self {
        Self { oper: ArpOperation::Request, sha: local_mac, spa: local_ip, tha: MacAddr::ZERO, tpa: target_ip }
    }

    /// Constructs a unicast ARP Reply (`tha = peer_mac, tpa = peer_ip`).
    #[inline]
    pub const fn new_reply(local_mac: MacAddr, local_ip: Ipv4Addr, peer_mac: MacAddr, peer_ip: Ipv4Addr) -> Self {
        Self { oper: ArpOperation::Reply, sha: local_mac, spa: local_ip, tha: peer_mac, tpa: peer_ip }
    }

    /// Constructs an RFC 5227 §3 Gratuitous ARP Announcement (`spa == tpa == local_ip`, `tha == ZERO`).
    #[inline]
    pub const fn new_announcement(local_mac: MacAddr, local_ip: Ipv4Addr) -> Self {
        Self { oper: ArpOperation::Request, sha: local_mac, spa: local_ip, tha: MacAddr::ZERO, tpa: local_ip }
    }
}

/// Timing and retry bounds for [`ArpCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpConfig {
    /// Lifetime in milliseconds of a confirmed `Reachable` ARP entry (default: `300_000` ms = 5 min).
    pub reachable_ttl_ms: u64,
    /// Minimum interval in milliseconds between ARP Request transmissions for the same target IP
    /// (default: `1_000` ms, enforcing RFC 1122 §2.3.2.1 1-Hz rate limit).
    pub retransmit_interval_ms: u64,
    /// Maximum number of retransmission attempts after the initial ARP Request before timing out
    /// (default: `3`, for 4 total requests over 4 seconds).
    pub max_retries: u8,
}

impl Default for ArpConfig {
    #[inline]
    fn default() -> Self {
        Self { reachable_ttl_ms: 300_000, retransmit_interval_ms: 1_000, max_retries: 3 }
    }
}

/// Inspection snapshot of a single ARP table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpEntryState {
    Incomplete { ip: Ipv4Addr, last_sent_ms: u64, retries_sent: u8, has_pending_packet: bool },
    Reachable { ip: Ipv4Addr, mac: MacAddr, confirmed_at_ms: u64, expires_at_ms: u64 },
}

#[derive(Clone, Debug)]
struct PendingPacket<const MTU: usize> {
    buf: [u8; MTU],
    len: usize,
}

#[derive(Clone, Debug)]
enum Slot<const MTU: usize> {
    Empty,
    Incomplete {
        ip: Ipv4Addr,
        last_sent_ms: u64,
        retries_sent: u8,
        pending: Option<PendingPacket<MTU>>,
    },
    Reachable {
        ip: Ipv4Addr,
        mac: MacAddr,
        confirmed_at_ms: u64,
        expires_at_ms: u64,
        ready_flush: Option<PendingPacket<MTU>>,
    },
}

/// Outcome of querying [`ArpCache::lookup_or_enqueue`] for a next-hop IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupAction {
    /// Target MAC is `Reachable`; caller can transmit the IPv4 frame immediately.
    Hit(MacAddr),
    /// Target was unknown; packet queued and caller should transmit an initial ARP Request now.
    EmitRequest(Ipv4Addr),
    /// Target is already `Incomplete` and within the 1-Hz retransmit window; packet updated in queue.
    QueuedSilent,
    /// All `CAP` slots are occupied by active `Incomplete` resolutions; packet dropped to prevent DoS thrashing.
    TableFull,
}

/// Result of feeding a decoded [`ArpPacket`] into [`ArpCache::handle_incoming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncomingArpEffect {
    /// Optional ARP Reply that should be transmitted back to `(dst_mac, packet)`.
    pub reply: Option<(MacAddr, ArpPacket)>,
    /// True if an `Incomplete` entry transitioned to `Reachable` with a queued IPv4 packet ready to flush.
    pub unlocked_pending: bool,
}

/// Fixed-capacity, zero-heap-allocation ARP cache and pending-packet queue.
#[derive(Debug)]
pub struct ArpCache<const CAP: usize = 16, const MTU: usize = ETH_STANDARD_MTU> {
    config: ArpConfig,
    slots: [Slot<MTU>; CAP],
}

impl<const CAP: usize, const MTU: usize> ArpCache<CAP, MTU> {
    /// Creates an empty `ArpCache` with the supplied [`ArpConfig`].
    pub fn new(config: ArpConfig) -> Self {
        Self { config, slots: core::array::from_fn(|_| Slot::Empty) }
    }

    /// Returns the compile-time slot capacity `CAP`.
    #[inline]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Returns the number of currently occupied (`Reachable` or `Incomplete`) entries.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| !matches!(s, Slot::Empty)).count()
    }

    /// Returns `true` if no entries are currently occupied.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up a confirmed, non-expired `Reachable` MAC address for `ip` at `now_ms`.
    pub fn lookup_reachable(&self, ip: Ipv4Addr, now_ms: u64) -> Option<MacAddr> {
        for slot in &self.slots {
            if let Slot::Reachable { ip: entry_ip, mac, expires_at_ms, .. } = slot {
                if *entry_ip == ip && now_ms < *expires_at_ms {
                    return Some(*mac);
                }
            }
        }
        None
    }

    /// Returns an iterator over non-empty slot states for diagnostics and testing.
    pub fn entries(&self) -> impl Iterator<Item = ArpEntryState> + '_ {
        self.slots.iter().filter_map(|slot| match slot {
            Slot::Empty => None,
            Slot::Incomplete { ip, last_sent_ms, retries_sent, pending } => Some(ArpEntryState::Incomplete {
                ip: *ip,
                last_sent_ms: *last_sent_ms,
                retries_sent: *retries_sent,
                has_pending_packet: pending.is_some(),
            }),
            Slot::Reachable { ip, mac, confirmed_at_ms, expires_at_ms, .. } => Some(ArpEntryState::Reachable {
                ip: *ip,
                mac: *mac,
                confirmed_at_ms: *confirmed_at_ms,
                expires_at_ms: *expires_at_ms,
            }),
        })
    }

    /// Inserts or updates a static/confirmed `Reachable` mapping, flushing any pending packet on that IP.
    pub fn insert_reachable(&mut self, ip: Ipv4Addr, mac: MacAddr, now_ms: u64) -> Result<bool, WireError> {
        if !mac.is_unicast() {
            return Err(WireError::ArpInvalidSenderMac(mac));
        }
        if !ip.is_unicast_host() {
            return Err(WireError::ArpInvalidSenderIp(ip));
        }
        self.reap_expired(now_ms, None);
        let expires_at_ms = now_ms.saturating_add(self.config.reachable_ttl_ms);

        if let Some(idx) = self.find_index(ip) {
            if let Some(slot) = self.slots.get_mut(idx) {
                let carry_pkt = match core::mem::replace(slot, Slot::Empty) {
                    Slot::Incomplete { pending, .. } => pending,
                    Slot::Reachable { ready_flush, .. } => ready_flush,
                    Slot::Empty => None,
                };
                let unlocked = carry_pkt.is_some();
                *slot = Slot::Reachable { ip, mac, confirmed_at_ms: now_ms, expires_at_ms, ready_flush: carry_pkt };
                return Ok(unlocked);
            }
        }

        if let Some(idx) = self.allocate_slot_index(true) {
            if let Some(slot) = self.slots.get_mut(idx) {
                *slot = Slot::Reachable { ip, mac, confirmed_at_ms: now_ms, expires_at_ms, ready_flush: None };
                return Ok(false);
            }
        }

        Ok(false)
    }

    /// Processes a validated incoming [`ArpPacket`] strictly following RFC 826 `Merge_flag` discipline
    /// and RFC 5227 Address Conflict Detection rules.
    pub fn handle_incoming(
        &mut self,
        pkt: ArpPacket,
        local_mac: MacAddr,
        local_ip: Ipv4Addr,
        now_ms: u64,
        stats: &mut EthStats,
    ) -> IncomingArpEffect {
        match pkt.oper {
            ArpOperation::Request => {
                stats.arp_rx_requests = stats.arp_rx_requests.saturating_add(1);
            }
            ArpOperation::Reply => {
                stats.arp_rx_replies = stats.arp_rx_replies.saturating_add(1);
            }
        }

        self.reap_expired(now_ms, Some(stats));

        // RFC 5227 §2.1 / §2.4: Detect another hardware address claiming our own IPv4 address.
        if pkt.spa == local_ip {
            if pkt.sha != local_mac {
                stats.arp_ip_conflicts = stats.arp_ip_conflicts.saturating_add(1);
                let reply = if pkt.oper == ArpOperation::Request && pkt.tpa == local_ip {
                    Some((MacAddr::BROADCAST, ArpPacket::new_announcement(local_mac, local_ip)))
                } else {
                    None
                };
                return IncomingArpEffect { reply, unlocked_pending: false };
            }
            return IncomingArpEffect { reply: None, unlocked_pending: false };
        }

        // RFC 5227 ACD Probe: spa == 0.0.0.0 (only valid on Request).
        // Never cache 0.0.0.0 -> sha! If tpa == local_ip, reply via broadcast to defend local_ip.
        if pkt.spa.is_unspecified() {
            stats.arp_acd_probes_seen = stats.arp_acd_probes_seen.saturating_add(1);
            let reply = if pkt.tpa == local_ip {
                Some((MacAddr::BROADCAST, ArpPacket::new_reply(local_mac, local_ip, pkt.sha, Ipv4Addr::BROADCAST)))
            } else {
                None
            };
            return IncomingArpEffect { reply, unlocked_pending: false };
        }

        // Standard RFC 826 Merge_flag algorithm:
        let mut merge_flag = false;
        let mut unlocked_pending = false;
        let expires_at_ms = now_ms.saturating_add(self.config.reachable_ttl_ms);

        if let Some(idx) = self.find_index(pkt.spa) {
            merge_flag = true;
            if let Some(slot) = self.slots.get_mut(idx) {
                let carry_pkt = match core::mem::replace(slot, Slot::Empty) {
                    Slot::Incomplete { pending, .. } => pending,
                    Slot::Reachable { ready_flush, .. } => ready_flush,
                    Slot::Empty => None,
                };
                unlocked_pending = carry_pkt.is_some();
                *slot = Slot::Reachable {
                    ip: pkt.spa,
                    mac: pkt.sha,
                    confirmed_at_ms: now_ms,
                    expires_at_ms,
                    ready_flush: carry_pkt,
                };
            }
        }

        if pkt.tpa == local_ip {
            if !merge_flag {
                if let Some(idx) = self.allocate_slot_index(false) {
                    if let Some(slot) = self.slots.get_mut(idx) {
                        *slot = Slot::Reachable {
                            ip: pkt.spa,
                            mac: pkt.sha,
                            confirmed_at_ms: now_ms,
                            expires_at_ms,
                            ready_flush: None,
                        };
                    }
                }
            }

            if pkt.oper == ArpOperation::Request {
                return IncomingArpEffect {
                    reply: Some((pkt.sha, ArpPacket::new_reply(local_mac, local_ip, pkt.sha, pkt.spa))),
                    unlocked_pending,
                };
            }
        }

        IncomingArpEffect { reply: None, unlocked_pending }
    }

    /// Resolves `next_hop_ip` or enqueues `ipv4_pkt` (keeping the latest packet per RFC 1122 §2.3.2.1).
    pub fn lookup_or_enqueue(
        &mut self,
        next_hop_ip: Ipv4Addr,
        ipv4_pkt: &[u8],
        now_ms: u64,
        stats: &mut EthStats,
    ) -> Result<LookupAction, WireError> {
        if ipv4_pkt.len() > MTU {
            return Err(WireError::PayloadExceedsMtu { len: ipv4_pkt.len(), mtu: MTU });
        }
        if !next_hop_ip.is_unicast_host() {
            return Err(WireError::ArpInvalidTargetIp(next_hop_ip));
        }

        self.reap_expired(now_ms, Some(stats));

        if let Some(idx) = self.find_index(next_hop_ip) {
            if let Some(slot) = self.slots.get_mut(idx) {
                match slot {
                    Slot::Reachable { mac, .. } => {
                        stats.arp_cache_hits = stats.arp_cache_hits.saturating_add(1);
                        return Ok(LookupAction::Hit(*mac));
                    }
                    Slot::Incomplete { last_sent_ms, retries_sent, pending, .. } => {
                        stats.arp_cache_misses = stats.arp_cache_misses.saturating_add(1);
                        if pending.is_some() {
                            stats.arp_pending_overwrites = stats.arp_pending_overwrites.saturating_add(1);
                        }
                        *pending = Some(Self::make_pending(ipv4_pkt)?);

                        if now_ms.saturating_sub(*last_sent_ms) >= self.config.retransmit_interval_ms
                            && *retries_sent < self.config.max_retries
                        {
                            *last_sent_ms = now_ms;
                            *retries_sent = retries_sent.saturating_add(1);
                            return Ok(LookupAction::EmitRequest(next_hop_ip));
                        }
                        return Ok(LookupAction::QueuedSilent);
                    }
                    Slot::Empty => {}
                }
            }
        }

        stats.arp_cache_misses = stats.arp_cache_misses.saturating_add(1);
        let idx = match self.allocate_slot_index(false) {
            Some(i) => i,
            None => {
                stats.arp_table_full_drops = stats.arp_table_full_drops.saturating_add(1);
                return Ok(LookupAction::TableFull);
            }
        };

        let pending_pkt = Self::make_pending(ipv4_pkt)?;
        if let Some(slot) = self.slots.get_mut(idx) {
            *slot =
                Slot::Incomplete { ip: next_hop_ip, last_sent_ms: now_ms, retries_sent: 0, pending: Some(pending_pkt) };
        }
        Ok(LookupAction::EmitRequest(next_hop_ip))
    }

    /// Pops one newly-resolved pending IPv4 packet `(dst_mac, packet_len)` into `out_ipv4` if available.
    pub fn pop_ready_flush(&mut self, out_ipv4: &mut [u8]) -> Result<Option<(MacAddr, usize)>, WireError> {
        for slot in &mut self.slots {
            if let Slot::Reachable { mac, ready_flush, .. } = slot {
                if let Some(pkt) = ready_flush.take() {
                    let dst = out_ipv4.get_mut(..pkt.len).ok_or(WireError::BufferTooSmall)?;
                    let src = pkt.buf.get(..pkt.len).ok_or(WireError::Truncated)?;
                    dst.copy_from_slice(src);
                    return Ok(Some((*mac, pkt.len)));
                }
            }
        }
        Ok(None)
    }

    /// Advances ARP timers at `now_ms`: expires stale `Reachable` and exhausted `Incomplete` entries,
    /// and returns up to one target IPv4 address needing a 1-Hz ARP Request retransmission.
    pub fn poll_retransmit(&mut self, now_ms: u64, stats: &mut EthStats) -> Option<Ipv4Addr> {
        self.reap_expired(now_ms, Some(stats));

        for slot in &mut self.slots {
            if let Slot::Incomplete { ip, last_sent_ms, retries_sent, .. } = slot {
                if now_ms.saturating_sub(*last_sent_ms) >= self.config.retransmit_interval_ms
                    && *retries_sent < self.config.max_retries
                {
                    *last_sent_ms = now_ms;
                    *retries_sent = retries_sent.saturating_add(1);
                    return Some(*ip);
                }
            }
        }
        None
    }

    fn make_pending(ipv4_pkt: &[u8]) -> Result<PendingPacket<MTU>, WireError> {
        let mut buf = [0u8; MTU];
        let dst =
            buf.get_mut(..ipv4_pkt.len()).ok_or(WireError::PayloadExceedsMtu { len: ipv4_pkt.len(), mtu: MTU })?;
        dst.copy_from_slice(ipv4_pkt);
        Ok(PendingPacket { buf, len: ipv4_pkt.len() })
    }

    fn find_index(&self, ip: Ipv4Addr) -> Option<usize> {
        self.slots.iter().position(|slot| match slot {
            Slot::Empty => false,
            Slot::Incomplete { ip: slot_ip, .. } | Slot::Reachable { ip: slot_ip, .. } => *slot_ip == ip,
        })
    }

    fn reap_expired(&mut self, now_ms: u64, mut stats: Option<&mut EthStats>) {
        let timeout_window = self.config.retransmit_interval_ms;
        let max_retries = self.config.max_retries;

        for slot in &mut self.slots {
            let expired = match slot {
                Slot::Empty => false,
                Slot::Reachable { expires_at_ms, ready_flush, .. } => ready_flush.is_none() && now_ms >= *expires_at_ms,
                Slot::Incomplete { last_sent_ms, retries_sent, .. } => {
                    *retries_sent >= max_retries && now_ms.saturating_sub(*last_sent_ms) >= timeout_window
                }
            };

            if expired {
                if matches!(slot, Slot::Incomplete { .. }) {
                    if let Some(ref mut st) = stats {
                        st.arp_resolution_timeouts = st.arp_resolution_timeouts.saturating_add(1);
                    }
                }
                *slot = Slot::Empty;
            }
        }
    }

    fn allocate_slot_index(&self, allow_evict_incomplete: bool) -> Option<usize> {
        if let Some(empty_idx) = self.slots.iter().position(|s| matches!(s, Slot::Empty)) {
            return Some(empty_idx);
        }

        let mut oldest_reachable: Option<(usize, u64)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Slot::Reachable { confirmed_at_ms, ready_flush: None, .. } = slot {
                match oldest_reachable {
                    None => oldest_reachable = Some((idx, *confirmed_at_ms)),
                    Some((_, best_ts)) if *confirmed_at_ms < best_ts => {
                        oldest_reachable = Some((idx, *confirmed_at_ms));
                    }
                    _ => {}
                }
            }
        }
        if let Some((idx, _)) = oldest_reachable {
            return Some(idx);
        }

        if allow_evict_incomplete {
            let mut oldest_incomplete: Option<(usize, u64)> = None;
            for (idx, slot) in self.slots.iter().enumerate() {
                if let Slot::Incomplete { last_sent_ms, .. } = slot {
                    match oldest_incomplete {
                        None => oldest_incomplete = Some((idx, *last_sent_ms)),
                        Some((_, best_ts)) if *last_sent_ms < best_ts => {
                            oldest_incomplete = Some((idx, *last_sent_ms));
                        }
                        _ => {}
                    }
                }
            }
            if let Some((idx, _)) = oldest_incomplete {
                return Some(idx);
            }
        }

        None
    }
}
