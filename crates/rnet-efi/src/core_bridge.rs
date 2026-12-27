#![forbid(unsafe_code)]
//! Zero-`unsafe` bare-metal seed generator ([`BareMetalRng`]) and closure-based [`L3Ipv4Engine`]
//! adapter ([`FnL3Bridge`]) for wiring `crates/rnet-core` into [`crate::pmd::PmdRunner`] without
//! coupling `rnet-efi` to internal `rnet-core` struct layouts or OS syscalls (`getrandom`).
//!
//! ### Wiring `rnet-core` in `crates/rnet-efi/src/main.rs`
//! ```ignore
//! let mut rng = BareMetalRng::from_boot_entropy(
//!     [
//!         sample_hw_entropy_u64().0,
//!         sample_hw_entropy_u64().0,
//!         sample_hw_entropy_u64().0,
//!         sample_hw_entropy_u64().0,
//!     ],
//!     nic.mac_addr(),
//!     clock.cycles_per_ms(),
//! );
//! let mut seed32 = [0u8; 32];
//! rng.fill_bytes(&mut seed32);
//!
//! let core_stack = rnet_core::Stack::new(/* config + seed32 */);
//! let bridge = FnL3Bridge::new(
//!     core_stack,
//!     |stack, ipv4_pkt, now_ms| {
//!         // Feed inbound pad-stripped IPv4 packet + poll application sockets
//!         stack.on_ipv4_rx(ipv4_pkt, now_ms);
//!     },
//!     |stack, now_ms, out_ipv4| {
//!         // Advance TCP/ARP timers and copy next outbound IPv4 packet into `out_ipv4`
//!         stack.poll_timers(now_ms);
//!         let pkt = stack.pop_tx()?;
//!         copy_tx_packet_checked(&pkt, out_ipv4)
//!     },
//! );
//! let mut runner = PmdRunner::new(nic, eth, bridge);
//! ```

use core::fmt;

use rnet_eth::MacAddr;

use crate::pmd::L3Ipv4Engine;

/// `#![forbid(unsafe_code)]` 256-bit `Xoshiro256**` PRNG initialized via `SplitMix64` over
/// hardware `RDRAND`/`RDTSC` boot samples, NIC factory MAC, and TSC calibration jitter.
/// Replaces Linux `getrandom(2)` on freestanding UEFI hardware for RFC 6528 TCP ISNs,
/// RFC 6056 ephemeral ports, and RFC 5961 challenge-ACK jitter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BareMetalRng {
    s: [u64; 4],
}

impl BareMetalRng {
    /// Seeds a non-zero 256-bit generator state from four 64-bit hardware entropy samples,
    /// the discovered NIC's 48-bit factory `MacAddr`, and the calibrated `cycles_per_ms`.
    pub fn from_boot_entropy(hw_samples: [u64; 4], mac: MacAddr, cycles_per_ms: u64) -> Self {
        let mac_b = mac.octets();
        let mac_u64 = (u64::from(mac_b[0]) << 40)
            | (u64::from(mac_b[1]) << 32)
            | (u64::from(mac_b[2]) << 24)
            | (u64::from(mac_b[3]) << 16)
            | (u64::from(mac_b[4]) << 8)
            | u64::from(mac_b[5]);

        let mut sm = mac_u64.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(cycles_per_ms.rotate_left(29))
            ^ 0xd1b5_4a32_d192_ed03;

        let mut s = [0u64; 4];
        for (slot, &sample) in s.iter_mut().zip(hw_samples.iter()) {
            sm = sm.wrapping_add(sample ^ 0x9e37_79b9_7f4a_7c15);
            *slot = splitmix64_mix(sm);
        }
        if s == [0, 0, 0, 0] {
            s[0] = 0x6a09_e667_f3bc_c908;
            s[1] = 0xbb67_ae85_84ca_a73b;
            s[2] = 0x3c6e_f372_fe94_f82b;
            s[3] = 0xa54f_f53a_5f1d_36f1;
        }
        let mut rng = Self { s };
        // Warm up 8 rounds to diffuse across all 4 state lanes.
        for _ in 0..8 {
            let _ = rng.next_u64();
        }
        rng
    }

    /// Generates the next 64-bit random word (`Xoshiro256**`).
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Fills an arbitrary byte slice (such as a 16-byte or 32-byte `rnet-core` secret seed).
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (chunks, rem) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes);
        }
        if !rem.is_empty() {
            let bytes = self.next_u64().to_le_bytes();
            if let Some(src) = bytes.get(..rem.len()) {
                rem.copy_from_slice(src);
            }
        }
    }
}

#[inline]
const fn splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Bounds-checked helper for copying an `rnet-core` outbound IPv4 packet (`&[u8]` or `Vec<u8>`)
/// into `PmdRunner`'s stack-allocated MTU buffer without indexing or panicking.
#[inline]
pub fn copy_tx_packet_checked(pkt: &[u8], out_ipv4: &mut [u8]) -> Option<usize> {
    if pkt.len() < 20 || pkt.len() > out_ipv4.len() {
        return None;
    }
    let dst = out_ipv4.get_mut(..pkt.len())?;
    dst.copy_from_slice(pkt);
    Some(pkt.len())
}

/// Zero-allocation [`L3Ipv4Engine`] adapter bridging any `rnet-core` stack type `S` into [`crate::pmd::PmdRunner`].
pub struct FnL3Bridge<S, RxFn, TxFn> {
    stack: S,
    on_rx: RxFn,
    on_poll_tx: TxFn,
    rx_packets: u64,
    tx_packets: u64,
}

impl<S: fmt::Debug, RxFn, TxFn> fmt::Debug for FnL3Bridge<S, RxFn, TxFn> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FnL3Bridge")
            .field("stack", &self.stack)
            .field("rx_packets", &self.rx_packets)
            .field("tx_packets", &self.tx_packets)
            .finish()
    }
}

impl<S, RxFn, TxFn> FnL3Bridge<S, RxFn, TxFn>
where
    RxFn: FnMut(&mut S, &[u8], u64),
    TxFn: FnMut(&mut S, u64, &mut [u8]) -> Option<usize>,
{
    pub const fn new(stack: S, on_rx: RxFn, on_poll_tx: TxFn) -> Self {
        Self { stack, on_rx, on_poll_tx, rx_packets: 0, tx_packets: 0 }
    }

    #[inline]
    pub const fn stack(&self) -> &S {
        &self.stack
    }

    #[inline]
    pub fn stack_mut(&mut self) -> &mut S {
        &mut self.stack
    }

    #[inline]
    pub const fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    #[inline]
    pub const fn tx_packets(&self) -> u64 {
        self.tx_packets
    }
}

impl<S, RxFn, TxFn> L3Ipv4Engine for FnL3Bridge<S, RxFn, TxFn>
where
    RxFn: FnMut(&mut S, &[u8], u64),
    TxFn: FnMut(&mut S, u64, &mut [u8]) -> Option<usize>,
{
    fn on_ipv4_rx(&mut self, ipv4_packet: &[u8], now_ms: u64) {
        self.rx_packets = self.rx_packets.saturating_add(1);
        (self.on_rx)(&mut self.stack, ipv4_packet, now_ms);
    }

    fn poll_ipv4_tx(&mut self, now_ms: u64, out_ipv4: &mut [u8]) -> Option<usize> {
        let len = (self.on_poll_tx)(&mut self.stack, now_ms, out_ipv4)?;
        if len >= 20 && len <= out_ipv4.len() {
            self.tx_packets = self.tx_packets.saturating_add(1);
            Some(len)
        } else {
            None
        }
    }
}
