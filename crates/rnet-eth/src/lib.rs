#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]

//! Clean-room `#![no_std]`, zero-allocation, `#![forbid(unsafe_code)]` Layer-2
//! Ethernet II framing, padding sanitizer, and bounded RFC 826 / RFC 1122 / RFC 5227
//! ARP state machine designed to sit between a bare-metal NIC DMA bounce ring and `rnet-core`.

pub mod arp;
pub mod eth;
pub mod iface;
pub mod stats;
pub mod wire;

pub use arp::{ArpCache, ArpConfig, ArpEntryState, ArpOperation, ArpPacket};
pub use eth::{
    encode_ethernet_ii, parse_ethernet_ii, sanitize_ipv4_payload, EthFrame, EthHeader, RxPolicy, SanitizedIpv4,
    ETH_HEADER_LEN, ETH_MAX_FRAME_LEN, ETH_MIN_FRAME_LEN, ETH_MIN_PAYLOAD_LEN, ETH_STANDARD_MTU,
};
pub use iface::{EthInterface, InterfaceConfig, RxOutcome, SendError, TxOutcome};
pub use stats::EthStats;
pub use wire::{EtherType, Ipv4Addr, MacAddr, Reader, WireError, Writer};
