//! Unified Layer-2 Ethernet II + ARP interface adapter connecting a NIC DMA ring to `rnet-core`.

use crate::arp::{ArpCache, ArpConfig, ArpPacket, LookupAction, ARP_IPV4_PACKET_LEN};
use crate::eth::{
    encode_ethernet_ii, inspect_outbound_ipv4_dst, parse_ethernet_ii, sanitize_ipv4_payload, EthHeader, RxPolicy,
    ETH_STANDARD_MTU,
};
use crate::stats::EthStats;
use crate::wire::{EtherType, Ipv4Addr, MacAddr, WireError};

/// Static IPv4 + L2 interface parameters for [`EthInterface`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// Local unicast Ethernet MAC address (read from NIC NVM/EEPROM at boot).
    pub local_mac: MacAddr,
    /// Assigned local unicast IPv4 address.
    pub local_ip: Ipv4Addr,
    /// Contiguous IPv4 subnet mask (e.g., `255.255.255.0`).
    pub netmask: Ipv4Addr,
    /// Optional default gateway on the same local subnet.
    pub gateway: Option<Ipv4Addr>,
    /// Receive frame validation policy.
    pub rx_policy: RxPolicy,
    /// ARP cache TTL and retransmission limits.
    pub arp: ArpConfig,
}

impl InterfaceConfig {
    /// Validates that `local_mac` is unicast, `local_ip` is a valid host address, and any
    /// configured `gateway` is a distinct unicast host on the same subnet.
    pub fn validate(&self) -> Result<(), SendError> {
        if !self.local_mac.is_unicast() {
            return Err(SendError::Wire(WireError::InvalidSourceMac(self.local_mac)));
        }
        if !self.local_ip.is_unicast_host() {
            return Err(SendError::InvalidLocalConfig);
        }
        let mask = self.netmask.to_u32_be();
        // Contiguous netmask check: (!mask) & ((!mask).wrapping_add(1)) == 0, and mask != 0.
        let inv = !mask;
        if mask == 0 || (inv & inv.wrapping_add(1)) != 0 {
            return Err(SendError::InvalidLocalConfig);
        }
        if let Some(gw) = self.gateway {
            if !gw.is_unicast_host() || gw == self.local_ip {
                return Err(SendError::InvalidLocalConfig);
            }
            if (gw.to_u32_be() & mask) != (self.local_ip.to_u32_be() & mask) {
                return Err(SendError::InvalidLocalConfig);
            }
        }
        Ok(())
    }
}

/// Action returned after feeding one received Ethernet frame into [`EthInterface::rx_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome<'a> {
    /// Clean, pad-stripped L3 IPv4 packet ready to pass directly into `rnet-core`.
    Ipv4Packet { src_mac: MacAddr, dst_mac: MacAddr, payload: &'a [u8] },
    /// ARP frame handled internally.
    /// - If `tx_reply_len > 0`, `tx_reply_buf[..tx_reply_len]` holds an immediate 60-byte ARP Reply to transmit.
    /// - If `flushed_ipv4_ready` is `true`, call [`EthInterface::poll_tx`] to drain the unlocked IPv4 frame.
    ArpHandled { tx_reply_len: usize, flushed_ipv4_ready: bool },
    /// Frame was addressed to another MAC on the segment and safely ignored.
    Ignored,
}

/// Outcome of submitting an outbound L3 IPv4 packet via [`EthInterface::tx_ipv4`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxOutcome {
    /// Complete Ethernet II frame (`60..=1514` bytes, zero-padded if `< 60`) written to `out_frame[..len]`.
    FrameReady(usize),
    /// Destination MAC was not cached; IPv4 packet was queued and a 60-byte ARP Request was written to `out_frame[..len]`.
    ArpRequestSent(usize),
    /// Destination MAC is already `Incomplete` within its 1-Hz retransmit window; latest IPv4 packet queued silently.
    QueuedAwaitingArp,
}

/// Outbound routing and encoding errors returned by [`EthInterface::tx_ipv4`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// Interface MAC, IP, netmask, or gateway configuration was invalid.
    InvalidLocalConfig,
    /// Off-subnet destination requested when no default `gateway` is configured.
    NoRouteToHost(Ipv4Addr),
    /// Destination IPv4 address cannot be sent on an Ethernet link (unspecified `0.0.0.0/8` or loopback `127.0.0.0/8`).
    UnroutableDestination(Ipv4Addr),
    /// All ARP cache slots are currently busy with active `Incomplete` resolutions.
    ArpTableFull,
    /// Underlying wire or MTU error.
    Wire(WireError),
}

impl From<WireError> for SendError {
    #[inline]
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

/// Deterministic, zero-allocation Layer-2 Ethernet II + ARP state machine.
#[derive(Debug)]
pub struct EthInterface<const ARP_CAP: usize = 16, const MTU: usize = ETH_STANDARD_MTU> {
    cfg: InterfaceConfig,
    arp: ArpCache<ARP_CAP, MTU>,
    stats: EthStats,
}

impl<const ARP_CAP: usize, const MTU: usize> EthInterface<ARP_CAP, MTU> {
    /// Creates and validates a new [`EthInterface`].
    pub fn new(cfg: InterfaceConfig) -> Result<Self, SendError> {
        cfg.validate()?;
        Ok(Self { cfg, arp: ArpCache::new(cfg.arp), stats: EthStats::default() })
    }

    /// Borrows the interface configuration.
    #[inline]
    pub const fn config(&self) -> &InterfaceConfig {
        &self.cfg
    }

    /// Borrows cumulative L2 and ARP telemetry counters.
    #[inline]
    pub const fn stats(&self) -> &EthStats {
        &self.stats
    }

    /// Borrows the underlying [`ArpCache`].
    #[inline]
    pub const fn arp_cache(&self) -> &ArpCache<ARP_CAP, MTU> {
        &self.arp
    }

    /// Mutably borrows the underlying [`ArpCache`] (for static neighbor pinning).
    #[inline]
    pub fn arp_cache_mut(&mut self) -> &mut ArpCache<ARP_CAP, MTU> {
        &mut self.arp
    }

    /// Processes a raw frame copied out of a NIC RX DMA bounce slot.
    ///
    /// If the frame is an ARP Request targeting `local_ip`, encodes the 60-byte zero-padded
    /// ARP Reply straight into `tx_reply_buf`.
    pub fn rx_frame<'a>(
        &mut self,
        frame: &'a [u8],
        now_ms: u64,
        tx_reply_buf: &mut [u8],
    ) -> Result<RxOutcome<'a>, WireError> {
        let parsed = match parse_ethernet_ii(frame, self.cfg.local_mac, self.cfg.rx_policy) {
            Ok(f) => f,
            Err(WireError::DestinationMismatch(_)) => {
                self.stats.rx_dest_filtered = self.stats.rx_dest_filtered.saturating_add(1);
                return Ok(RxOutcome::Ignored);
            }
            Err(err) => {
                self.record_rx_error(err);
                return Err(err);
            }
        };

        match parsed.header.ethertype {
            EtherType::IPV4 => {
                let sanitized = match sanitize_ipv4_payload(parsed.payload, frame.len()) {
                    Ok(s) => s,
                    Err(err) => {
                        self.stats.rx_truncated_drops = self.stats.rx_truncated_drops.saturating_add(1);
                        return Err(err);
                    }
                };

                self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
                if sanitized.stripped_bytes > 0 {
                    if sanitized.was_min_frame_pad {
                        self.stats.rx_l2_pad_stripped = self.stats.rx_l2_pad_stripped.saturating_add(1);
                        if sanitized.had_nonzero_pad {
                            self.stats.rx_nonzero_l2_pad = self.stats.rx_nonzero_l2_pad.saturating_add(1);
                        }
                    } else {
                        self.stats.rx_l2_surplus_stripped = self.stats.rx_l2_surplus_stripped.saturating_add(1);
                    }
                }

                Ok(RxOutcome::Ipv4Packet {
                    src_mac: parsed.header.src,
                    dst_mac: parsed.header.dst,
                    payload: sanitized.packet,
                })
            }
            EtherType::ARP => {
                let arp_pkt = match ArpPacket::parse(parsed.payload) {
                    Ok(p) => p,
                    Err(err) => {
                        self.stats.arp_rx_invalid_drops = self.stats.arp_rx_invalid_drops.saturating_add(1);
                        return Err(err);
                    }
                };

                self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
                let stripped = parsed.payload.len().saturating_sub(ARP_IPV4_PACKET_LEN);
                if stripped > 0 && frame.len() == crate::eth::ETH_MIN_FRAME_LEN {
                    self.stats.rx_l2_pad_stripped = self.stats.rx_l2_pad_stripped.saturating_add(1);
                    if let Some(pad) = parsed.payload.get(ARP_IPV4_PACKET_LEN..) {
                        if pad.iter().any(|&b| b != 0) {
                            self.stats.rx_nonzero_l2_pad = self.stats.rx_nonzero_l2_pad.saturating_add(1);
                        }
                    }
                }

                let effect =
                    self.arp.handle_incoming(arp_pkt, self.cfg.local_mac, self.cfg.local_ip, now_ms, &mut self.stats);

                let tx_reply_len = if let Some((dst_mac, reply_pkt)) = effect.reply {
                    let len = self.encode_arp_frame(dst_mac, reply_pkt, tx_reply_buf)?;
                    self.stats.arp_tx_replies = self.stats.arp_tx_replies.saturating_add(1);
                    len
                } else {
                    0
                };

                Ok(RxOutcome::ArpHandled { tx_reply_len, flushed_ipv4_ready: effect.unlocked_pending })
            }
            other => {
                self.stats.rx_unsupported_ethertype = self.stats.rx_unsupported_ethertype.saturating_add(1);
                Err(WireError::UnsupportedEtherType(other.0))
            }
        }
    }

    /// Encodes an outbound L3 IPv4 packet from `rnet-core` into an Ethernet II frame in `out_frame`,
    /// or enqueues it behind an RFC 826 ARP Request if the next-hop MAC is not yet cached.
    pub fn tx_ipv4(&mut self, ipv4_pkt: &[u8], now_ms: u64, out_frame: &mut [u8]) -> Result<TxOutcome, SendError> {
        let dst_ip = inspect_outbound_ipv4_dst(ipv4_pkt, MTU)?;

        if dst_ip.is_this_network() || dst_ip.is_loopback() {
            return Err(SendError::UnroutableDestination(dst_ip));
        }

        // Limited broadcast, directed subnet broadcast, and RFC 1112 IPv4 multicast map without ARP.
        if dst_ip.is_limited_broadcast() || dst_ip.is_directed_broadcast(self.cfg.local_ip, self.cfg.netmask) {
            let len = self.encode_ipv4_frame(MacAddr::BROADCAST, ipv4_pkt, out_frame)?;
            return Ok(TxOutcome::FrameReady(len));
        }

        if dst_ip.is_multicast() {
            let [_, b, c, d] = dst_ip.octets();
            let mcast_mac = MacAddr::new(0x01, 0x00, 0x5e, b & 0x7f, c, d);
            let len = self.encode_ipv4_frame(mcast_mac, ipv4_pkt, out_frame)?;
            return Ok(TxOutcome::FrameReady(len));
        }

        let mask = self.cfg.netmask.to_u32_be();
        let same_subnet = (dst_ip.to_u32_be() & mask) == (self.cfg.local_ip.to_u32_be() & mask);
        let next_hop = if same_subnet { dst_ip } else { self.cfg.gateway.ok_or(SendError::NoRouteToHost(dst_ip))? };

        match self.arp.lookup_or_enqueue(next_hop, ipv4_pkt, now_ms, &mut self.stats)? {
            LookupAction::Hit(dst_mac) => {
                let len = self.encode_ipv4_frame(dst_mac, ipv4_pkt, out_frame)?;
                Ok(TxOutcome::FrameReady(len))
            }
            LookupAction::EmitRequest(target_ip) => {
                let req = ArpPacket::new_request(self.cfg.local_mac, self.cfg.local_ip, target_ip);
                let len = self.encode_arp_frame(MacAddr::BROADCAST, req, out_frame)?;
                self.stats.arp_tx_requests = self.stats.arp_tx_requests.saturating_add(1);
                Ok(TxOutcome::ArpRequestSent(len))
            }
            LookupAction::QueuedSilent => Ok(TxOutcome::QueuedAwaitingArp),
            LookupAction::TableFull => Err(SendError::ArpTableFull),
        }
    }

    /// Drains one pending outbound frame ready for transmission—either an IPv4 packet newly unlocked
    /// by an ARP Reply, or a 1-Hz ARP Request retransmission.
    pub fn poll_tx(&mut self, now_ms: u64, out_frame: &mut [u8]) -> Result<Option<usize>, WireError> {
        let mut scratch = [0u8; MTU];
        if let Some((dst_mac, pkt_len)) = self.arp.pop_ready_flush(&mut scratch)? {
            let pkt = scratch.get(..pkt_len).ok_or(WireError::Truncated)?;
            let len = self.encode_ipv4_frame(dst_mac, pkt, out_frame)?;
            self.stats.arp_pending_flushed = self.stats.arp_pending_flushed.saturating_add(1);
            return Ok(Some(len));
        }

        if let Some(target_ip) = self.arp.poll_retransmit(now_ms, &mut self.stats) {
            let req = ArpPacket::new_request(self.cfg.local_mac, self.cfg.local_ip, target_ip);
            let len = self.encode_arp_frame(MacAddr::BROADCAST, req, out_frame)?;
            self.stats.arp_tx_requests = self.stats.arp_tx_requests.saturating_add(1);
            return Ok(Some(len));
        }

        Ok(None)
    }

    /// Writes a 60-byte zero-padded RFC 5227 §3 Gratuitous ARP Announcement into `out_frame`
    /// to warm physical switch CAM tables and peer ARP caches on link-up.
    pub fn encode_gratuitous_arp(&mut self, out_frame: &mut [u8]) -> Result<usize, WireError> {
        let pkt = ArpPacket::new_announcement(self.cfg.local_mac, self.cfg.local_ip);
        let len = self.encode_arp_frame(MacAddr::BROADCAST, pkt, out_frame)?;
        self.stats.arp_tx_requests = self.stats.arp_tx_requests.saturating_add(1);
        Ok(len)
    }

    fn encode_ipv4_frame(
        &mut self,
        dst_mac: MacAddr,
        ipv4_pkt: &[u8],
        out_frame: &mut [u8],
    ) -> Result<usize, WireError> {
        let hdr = EthHeader { dst: dst_mac, src: self.cfg.local_mac, ethertype: EtherType::IPV4 };
        let (len, padded) = encode_ethernet_ii(hdr, ipv4_pkt, MTU, out_frame)?;
        self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
        if padded {
            self.stats.tx_zero_padded_frames = self.stats.tx_zero_padded_frames.saturating_add(1);
        }
        Ok(len)
    }

    fn encode_arp_frame(
        &mut self,
        dst_mac: MacAddr,
        arp_pkt: ArpPacket,
        out_frame: &mut [u8],
    ) -> Result<usize, WireError> {
        let mut payload = [0u8; ARP_IPV4_PACKET_LEN];
        let _ = arp_pkt.encode(&mut payload)?;
        let hdr = EthHeader { dst: dst_mac, src: self.cfg.local_mac, ethertype: EtherType::ARP };
        let (len, padded) = encode_ethernet_ii(hdr, &payload, MTU, out_frame)?;
        self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
        if padded {
            self.stats.tx_zero_padded_frames = self.stats.tx_zero_padded_frames.saturating_add(1);
        }
        Ok(len)
    }

    fn record_rx_error(&mut self, err: WireError) {
        match err {
            WireError::Truncated => {
                self.stats.rx_truncated_drops = self.stats.rx_truncated_drops.saturating_add(1);
            }
            WireError::RuntFrame { .. } => {
                self.stats.rx_runt_drops = self.stats.rx_runt_drops.saturating_add(1);
            }
            WireError::InvalidSourceMac(_) => {
                self.stats.rx_invalid_src_mac = self.stats.rx_invalid_src_mac.saturating_add(1);
            }
            WireError::NonEthernet2Length(_) => {
                self.stats.rx_non_ethernet2_drops = self.stats.rx_non_ethernet2_drops.saturating_add(1);
            }
            WireError::InvalidEtherType(_) => {
                self.stats.rx_invalid_ethertype_drops = self.stats.rx_invalid_ethertype_drops.saturating_add(1);
            }
            WireError::VlanTaggedUnsupported(_) => {
                self.stats.rx_vlan_drops = self.stats.rx_vlan_drops.saturating_add(1);
            }
            _ => {}
        }
    }
}
