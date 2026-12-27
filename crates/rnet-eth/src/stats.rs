//! Telemetry and security counters for Layer-2 Ethernet II and ARP processing.

/// Cumulative diagnostic and security counters for an [`crate::EthInterface`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthStats {
    /// Total valid Ethernet II frames accepted at L2.
    pub rx_frames: u64,
    /// Total Ethernet II frames transmitted at L2.
    pub tx_frames: u64,
    /// Frames rejected because total length was below the 60-byte minimum wire size (excluding FCS).
    pub rx_runt_drops: u64,
    /// Frames rejected due to truncated headers or payloads shorter than declared L3 length.
    pub rx_truncated_drops: u64,
    /// Frames rejected because source MAC was zero, multicast, or broadcast (IEEE 802.3 / RFC 1812).
    pub rx_invalid_src_mac: u64,
    /// Unicast/multicast frames ignored because destination MAC did not match our interface.
    pub rx_dest_filtered: u64,
    /// Frames rejected because the 16-bit type/length field was `<= 1500` (IEEE 802.3 LLC length).
    pub rx_non_ethernet2_drops: u64,
    /// Frames rejected because the 16-bit type/length field lay in the undefined `1501..=1535` gap.
    pub rx_invalid_ethertype_drops: u64,
    /// Frames dropped because an unconfigured 802.1Q / 802.1ad VLAN tag was present.
    pub rx_vlan_drops: u64,
    /// Frames dropped due to an unsupported EtherType (e.g., IPv6 when running IPv4-only).
    pub rx_unsupported_ethertype: u64,
    /// Inbound IPv4 frames from which normal IEEE 802.3 minimum-frame L2 padding (`<= 60` bytes) was stripped.
    pub rx_l2_pad_stripped: u64,
    /// Inbound frames whose stripped L2 minimum-frame padding contained non-zero bytes (peer Etherleak indicator).
    pub rx_nonzero_l2_pad: u64,
    /// Inbound IPv4 frames (`> 60` bytes) with surplus L2 trailing bytes beyond IPv4 `Total Length`.
    pub rx_l2_surplus_stripped: u64,
    /// Outbound frames shorter than 60 bytes that were explicitly zero-padded to prevent CVE-2003-0001 (Etherleak).
    pub tx_zero_padded_frames: u64,
    /// Valid ARP Requests processed.
    pub arp_rx_requests: u64,
    /// Valid ARP Replies processed.
    pub arp_rx_replies: u64,
    /// Malformed or policy-violating ARP packets dropped (bad lengths, multicast `sha`, invalid `spa`/`tpa`).
    pub arp_rx_invalid_drops: u64,
    /// ARP packets detected claiming our own `local_ip` from a foreign `sha` (RFC 5227 conflict).
    pub arp_ip_conflicts: u64,
    /// RFC 5227 Address Conflict Detection probes (`spa == 0.0.0.0`) observed.
    pub arp_acd_probes_seen: u64,
    /// Outbound ARP Requests transmitted (initial + retries + gratuitous announcements).
    pub arp_tx_requests: u64,
    /// Outbound ARP Replies transmitted.
    pub arp_tx_replies: u64,
    /// Outbound IPv4 packets resolved immediately from a `Reachable` ARP cache hit.
    pub arp_cache_hits: u64,
    /// Outbound IPv4 packets that missed the cache and were queued awaiting ARP resolution.
    pub arp_cache_misses: u64,
    /// Older pending IPv4 packets replaced by a newer packet on an `Incomplete` entry (RFC 1122 §2.3.2.1).
    pub arp_pending_overwrites: u64,
    /// Queued IPv4 packets flushed to the wire after receiving an ARP Reply.
    pub arp_pending_flushed: u64,
    /// `Incomplete` ARP resolutions that timed out after exhausting `max_retries`.
    pub arp_resolution_timeouts: u64,
    /// New ARP resolution requests refused because all table slots were occupied by active `Incomplete` entries.
    pub arp_table_full_drops: u64,
}
