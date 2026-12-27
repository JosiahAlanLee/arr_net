#![forbid(unsafe_code)]
//! Generic [`NicDriver`] + [`L3Ipv4Engine`] PMD loop wiring [`crate::i225::I225Pmd`],
//! [`crate::rtl8125::Rtl8125Pmd`], or [`crate::nic::ActiveNicPmd`] + `rnet-eth` to `rnet-core`
//! (via [`crate::core_bridge::FnL3Bridge`]) or the standalone [`BringupNetEngine`].

use core::fmt::Write as FmtWrite;

use rnet_eth::{
    EthInterface, Ipv4Addr, MacAddr, Reader, RxOutcome, TxOutcome, Writer, ETH_MAX_FRAME_LEN, ETH_STANDARD_MTU,
};

use crate::i225::I225Pmd;

/// Safe polymorphic ring-driver contract implemented by [`I225Pmd`], [`crate::rtl8125::Rtl8125Pmd`],
/// and [`crate::nic::ActiveNicPmd`].
pub trait NicDriver {
    type Error: core::fmt::Debug;

    /// Human-readable ASIC family name (e.g. `"Intel-I225/I226"` or `"Realtek-RTL8125"`).
    fn driver_name(&self) -> &'static str;

    /// Unicast factory MAC address read from the controller registers.
    fn mac_addr(&self) -> MacAddr;

    /// Current copper PHY link status.
    fn is_link_up(&self) -> bool;

    /// Polls Queue 0 for the next completed inbound Ethernet II frame (FCS already stripped).
    fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize>;

    /// Submits a sanitized Ethernet II frame (`60..=1514` bytes) to Queue 0.
    fn submit_tx(&mut self, frame: &[u8]) -> Result<(), Self::Error>;
}

/// Minimal Layer-3 engine contract so `rnet-core` (via [`crate::core_bridge::FnL3Bridge`]),
/// [`BringupNetEngine`], or [`IcmpEchoBringupEngine`] plugs directly into [`PmdRunner::step_once`].
pub trait L3Ipv4Engine {
    /// Feeds a sanitized, pad-stripped L3 IPv4 packet (`20..=1500` bytes) into the L3/L4 stack.
    fn on_ipv4_rx(&mut self, ipv4_packet: &[u8], now_ms: u64);

    /// Pulls the next outbound L3 IPv4 packet (`20..=1500` bytes) ready for transmission.
    fn poll_ipv4_tx(&mut self, now_ms: u64, out_ipv4: &mut [u8]) -> Option<usize>;
}

/// Polled bare-metal runner coupling any [`NicDriver`], [`EthInterface`], and [`L3Ipv4Engine`].
#[derive(Debug)]
pub struct PmdRunner<E, N = I225Pmd, const ARP_CAP: usize = 16> {
    pub nic: N,
    pub eth: EthInterface<ARP_CAP, ETH_STANDARD_MTU>,
    pub l3: E,
}

impl<E: L3Ipv4Engine, N: NicDriver, const ARP_CAP: usize> PmdRunner<E, N, ARP_CAP> {
    pub const fn new(nic: N, eth: EthInterface<ARP_CAP, ETH_STANDARD_MTU>, l3: E) -> Self {
        Self { nic, eth, l3 }
    }

    /// Executes one deterministic non-blocking poll iteration across RX, pending ARP queues, and L3 TX.
    pub fn step_once(&mut self, now_ms: u64, budget: usize) {
        let mut rx_scratch = [0u8; 2048];
        let mut tx_frame = [0u8; ETH_MAX_FRAME_LEN];
        let mut l3_pkt = [0u8; ETH_STANDARD_MTU];

        for _ in 0..budget {
            let frame_len = match self.nic.poll_rx(&mut rx_scratch) {
                Some(n) => n,
                None => break,
            };
            let raw_frame = match rx_scratch.get(..frame_len) {
                Some(s) => s,
                None => break,
            };
            if let Ok(outcome) = self.eth.rx_frame(raw_frame, now_ms, &mut tx_frame) {
                match outcome {
                    RxOutcome::Ipv4Packet { payload, .. } => {
                        self.l3.on_ipv4_rx(payload, now_ms);
                    }
                    RxOutcome::ArpHandled { tx_reply_len, .. } => {
                        if tx_reply_len > 0 {
                            if let Some(reply_slice) = tx_frame.get(..tx_reply_len) {
                                let _ = self.nic.submit_tx(reply_slice);
                            }
                        }
                    }
                    RxOutcome::Ignored => {}
                }
            }
        }

        for _ in 0..budget {
            match self.eth.poll_tx(now_ms, &mut tx_frame) {
                Ok(Some(len)) => {
                    if let Some(slice) = tx_frame.get(..len) {
                        if self.nic.submit_tx(slice).is_err() {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }

        for _ in 0..budget {
            let pkt_len = match self.l3.poll_ipv4_tx(now_ms, &mut l3_pkt) {
                Some(n) => n,
                None => break,
            };
            let pkt_slice = match l3_pkt.get(..pkt_len) {
                Some(s) => s,
                None => break,
            };
            if let Ok(TxOutcome::FrameReady(n) | TxOutcome::ArpRequestSent(n)) =
                self.eth.tx_ipv4(pkt_slice, now_ms, &mut tx_frame)
            {
                if let Some(frame_slice) = tx_frame.get(..n) {
                    if self.nic.submit_tx(frame_slice).is_err() {
                        break;
                    }
                }
            }
        }
    }
}

/// Hardware/link snapshot surfaced over the wire on UDP port `9100` (`echo STATUS | nc -u -w1 192.168.77.2 9100`)
/// so a completely headless, monitor-less, serial-less test box can report its IOMMU & NIC state over Ethernet.
#[derive(Clone, Copy, Debug)]
pub struct WireDiagSnapshot {
    pub iommu_name: &'static str,
    pub neg_ctrl_passed: bool,
    pub nic_label: &'static str,
    pub nic_vendor: u16,
    pub nic_device: u16,
    pub nic_bus: u8,
    pub nic_dev: u8,
    pub nic_func: u8,
    pub mac: MacAddr,
    pub link_up: bool,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub runtime_iommu_faults: u64,
}

impl WireDiagSnapshot {
    pub const fn placeholder() -> Self {
        Self {
            iommu_name: "UNSET",
            neg_ctrl_passed: false,
            nic_label: "UNSET",
            nic_vendor: 0,
            nic_device: 0,
            nic_bus: 0,
            nic_dev: 0,
            nic_func: 0,
            mac: MacAddr::ZERO,
            link_up: false,
            rx_frames: 0,
            tx_frames: 0,
            runtime_iommu_faults: 0,
        }
    }
}

const TX_QUEUE_SLOTS: usize = 4;
const UDP_PORT_ECHO: u16 = 7;
/// Headless bare-metal telemetry UDP port (`echo STATUS | nc -u -w1 192.168.77.2 9100`).
pub const UDP_PORT_WIRE_DIAG: u16 = 9100;
const ICMP_ERR_MIN_INTERVAL_MS: u64 = 100;

/// Self-contained `#![forbid(unsafe_code)]` bare-metal bring-up network responder providing:
/// - **RFC 792 ICMPv4 Echo** (`ping 192.168.77.2`),
/// - **RFC 862 / RFC 768 / RFC 9868 UDP Echo on port `7`** (`nc -u 192.168.77.2 7`) with surplus-byte isolation,
/// - **Headless Wire Telemetry on UDP port `9100`** (`echo STATUS | nc -u -w1 192.168.77.2 9100`),
/// - **Rate-limited RFC 792 / RFC 1122 ICMPv4 Port Unreachable** (`Type 3 Code 3`) on closed UDP ports.
#[derive(Debug)]
pub struct BringupNetEngine {
    local_ip: Ipv4Addr,
    tx_ring: [[u8; ETH_STANDARD_MTU]; TX_QUEUE_SLOTS],
    tx_lens: [usize; TX_QUEUE_SLOTS],
    tx_head: usize,
    tx_count: usize,
    next_ip_id: u16,
    last_icmp_err_ms: Option<u64>,
    diag: WireDiagSnapshot,
    pub echo_replies_built: u64,
    pub udp_echo_replies: u64,
    pub udp_diag_replies: u64,
    pub udp_surplus_packets: u64,
    pub icmp_port_unreach_built: u64,
}

/// Backwards-compatible alias for [`BringupNetEngine`].
pub type IcmpEchoBringupEngine = BringupNetEngine;

impl BringupNetEngine {
    pub const fn new(local_ip: Ipv4Addr) -> Self {
        Self {
            local_ip,
            tx_ring: [[0u8; ETH_STANDARD_MTU]; TX_QUEUE_SLOTS],
            tx_lens: [0; TX_QUEUE_SLOTS],
            tx_head: 0,
            tx_count: 0,
            next_ip_id: 1,
            last_icmp_err_ms: None,
            diag: WireDiagSnapshot::placeholder(),
            echo_replies_built: 0,
            udp_echo_replies: 0,
            udp_diag_replies: 0,
            udp_surplus_packets: 0,
            icmp_port_unreach_built: 0,
        }
    }

    #[inline]
    pub fn update_diag_snapshot(&mut self, snap: WireDiagSnapshot) {
        self.diag = snap;
    }

    #[inline]
    pub const fn total_udp_replies(&self) -> u64 {
        self.udp_echo_replies.saturating_add(self.udp_diag_replies)
    }

    fn alloc_tx_slot(&mut self) -> Option<usize> {
        if self.tx_count >= TX_QUEUE_SLOTS {
            return None;
        }
        let slot = (self.tx_head + self.tx_count) % TX_QUEUE_SLOTS;
        Some(slot)
    }

    fn commit_tx_slot(&mut self, slot: usize, len: usize) {
        if let Some(slot_len) = self.tx_lens.get_mut(slot) {
            *slot_len = len;
            self.tx_count += 1;
        }
    }

    fn next_id(&mut self) -> u16 {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        id
    }

    fn handle_ipv4(&mut self, pkt: &[u8], now_ms: u64) -> Option<()> {
        if pkt.len() < 20 || pkt.len() > ETH_STANDARD_MTU {
            return None;
        }
        let mut r = Reader::new(pkt);
        let ver_ihl = r.read_u8().ok()?;
        if (ver_ihl >> 4) != 4 {
            return None;
        }
        let ihl_bytes = usize::from(ver_ihl & 0x0f) * 4;
        if ihl_bytes < 20 || ihl_bytes > pkt.len() {
            return None;
        }
        let _tos = r.read_u8().ok()?;
        let total_len = usize::from(r.read_u16_be().ok()?);
        if total_len < ihl_bytes || total_len > pkt.len() {
            return None;
        }
        let ip_pkt = pkt.get(..total_len)?;
        let ip_hdr = ip_pkt.get(..ihl_bytes)?;
        if rfc1071_checksum(ip_hdr) != 0 {
            return None;
        }

        let _ip_id = r.read_u16_be().ok()?;
        let flags_frag = r.read_u16_be().ok()?;
        if (flags_frag & 0x3fff) != 0 {
            return None;
        }
        let _ttl = r.read_u8().ok()?;
        let proto = r.read_u8().ok()?;
        let _hdr_csum = r.read_u16_be().ok()?;
        let src_ip = r.read_ipv4().ok()?;
        let dst_ip = r.read_ipv4().ok()?;
        if dst_ip != self.local_ip || !src_ip.is_unicast_host() {
            return None;
        }

        let l4 = ip_pkt.get(ihl_bytes..)?;
        match proto {
            1 => self.handle_icmp_echo(src_ip, l4),
            17 => self.handle_udp(ip_pkt, ihl_bytes, src_ip, dst_ip, l4, now_ms),
            _ => None,
        }
    }

    fn handle_icmp_echo(&mut self, src_ip: Ipv4Addr, icmp_in: &[u8]) -> Option<()> {
        if icmp_in.len() < 8 || rfc1071_checksum(icmp_in) != 0 {
            return None;
        }
        if icmp_in.first().copied() != Some(8) || icmp_in.get(1).copied() != Some(0) {
            return None;
        }
        let echo_rest = icmp_in.get(4..)?;
        let total_reply_len = 20usize.saturating_add(icmp_in.len());
        if total_reply_len > ETH_STANDARD_MTU {
            return None;
        }

        let slot = self.alloc_tx_slot()?;
        let id = self.next_id();
        let local_ip = self.local_ip;
        let out_buf = self.tx_ring.get_mut(slot)?;

        write_ipv4_header(out_buf, total_reply_len as u16, id, 1, local_ip, src_ip)?;
        {
            let icmp_out = out_buf.get_mut(20..total_reply_len)?;
            let mut w = Writer::new(icmp_out);
            w.write_u8(0).ok()?;
            w.write_u8(0).ok()?;
            w.write_u16_be(0).ok()?;
            w.write_slice(echo_rest).ok()?;
            let ic_csum = rfc1071_checksum(icmp_out).to_be_bytes();
            icmp_out.get_mut(2..4)?.copy_from_slice(&ic_csum);
        }

        self.commit_tx_slot(slot, total_reply_len);
        self.echo_replies_built = self.echo_replies_built.saturating_add(1);
        Some(())
    }

    fn handle_udp(
        &mut self,
        ip_pkt: &[u8],
        ihl_bytes: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        l4: &[u8],
        now_ms: u64,
    ) -> Option<()> {
        if l4.len() < 8 {
            return None;
        }
        let mut r = Reader::new(l4);
        let src_port = r.read_u16_be().ok()?;
        let dst_port = r.read_u16_be().ok()?;
        let udp_len = usize::from(r.read_u16_be().ok()?);
        let udp_csum = r.read_u16_be().ok()?;

        if udp_len < 8 || udp_len > l4.len() {
            return None;
        }
        // RFC 9868 legacy surplus isolation: slice strictly to `udp.length` before checksum & payload dispatch.
        if udp_len < l4.len() {
            self.udp_surplus_packets = self.udp_surplus_packets.saturating_add(1);
        }
        let udp_seg = l4.get(..udp_len)?;
        if udp_csum != 0 && !verify_udp_checksum(src_ip, dst_ip, udp_seg) {
            return None;
        }

        let payload = udp_seg.get(8..)?;
        match dst_port {
            UDP_PORT_ECHO => {
                if src_port == 0 {
                    return None;
                }
                self.enqueue_udp_datagram(src_ip, UDP_PORT_ECHO, src_port, payload)?;
                self.udp_echo_replies = self.udp_echo_replies.saturating_add(1);
                Some(())
            }
            UDP_PORT_WIRE_DIAG => {
                if src_port == 0 {
                    return None;
                }
                let mut report = DiagBuf::<512>::new();
                let next_diag_count = self.udp_diag_replies.saturating_add(1);
                let _ = writeln!(report, "rnet-efi=0.2.0");
                let _ = writeln!(report, "iommu={}", self.diag.iommu_name);
                let _ = writeln!(
                    report,
                    "neg_ctrl={}",
                    if self.diag.neg_ctrl_passed { "PASS(0xDEAD0000)" } else { "PENDING" }
                );
                let _ = writeln!(
                    report,
                    "nic={}({:04x}:{:04x}@{:02x}:{:02x}.{})",
                    self.diag.nic_label,
                    self.diag.nic_vendor,
                    self.diag.nic_device,
                    self.diag.nic_bus,
                    self.diag.nic_dev,
                    self.diag.nic_func
                );
                let _ = writeln!(report, "mac={}", self.diag.mac);
                let _ = writeln!(report, "ip={}", self.local_ip);
                let _ = writeln!(report, "link={}", self.diag.link_up);
                let _ = writeln!(report, "uptime_ms={}", now_ms);
                let _ = writeln!(report, "rx_frames={}", self.diag.rx_frames);
                let _ = writeln!(report, "tx_frames={}", self.diag.tx_frames);
                let _ = writeln!(report, "icmp_echo={}", self.echo_replies_built);
                let _ = writeln!(report, "udp_echo={}", self.udp_echo_replies);
                let _ = writeln!(report, "udp_diag={}", next_diag_count);
                let _ = writeln!(report, "udp_surplus={}", self.udp_surplus_packets);
                let _ = writeln!(report, "iommu_faults={}", self.diag.runtime_iommu_faults);

                self.enqueue_udp_datagram(src_ip, UDP_PORT_WIRE_DIAG, src_port, report.as_bytes())?;
                self.udp_diag_replies = next_diag_count;
                Some(())
            }
            _ => self.try_send_icmp_port_unreachable(ip_pkt, ihl_bytes, src_ip, now_ms),
        }
    }

    fn enqueue_udp_datagram(&mut self, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Option<()> {
        let udp_len = 8usize.saturating_add(payload.len());
        let total_len = 20usize.saturating_add(udp_len);
        if total_len > ETH_STANDARD_MTU {
            return None;
        }
        let slot = self.alloc_tx_slot()?;
        let id = self.next_id();
        let local_ip = self.local_ip;
        let out_buf = self.tx_ring.get_mut(slot)?;

        write_ipv4_header(out_buf, total_len as u16, id, 17, local_ip, dst_ip)?;
        {
            let udp_out = out_buf.get_mut(20..total_len)?;
            let mut w = Writer::new(udp_out);
            w.write_u16_be(src_port).ok()?;
            w.write_u16_be(dst_port).ok()?;
            w.write_u16_be(udp_len as u16).ok()?;
            w.write_u16_be(0).ok()?;
            w.write_slice(payload).ok()?;
            let csum = rfc768_udp_checksum(local_ip, dst_ip, udp_out).to_be_bytes();
            udp_out.get_mut(6..8)?.copy_from_slice(&csum);
        }
        self.commit_tx_slot(slot, total_len);
        Some(())
    }

    fn try_send_icmp_port_unreachable(
        &mut self,
        orig_ip_pkt: &[u8],
        ihl_bytes: usize,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> Option<()> {
        if let Some(prev) = self.last_icmp_err_ms {
            if now_ms.saturating_sub(prev) < ICMP_ERR_MIN_INTERVAL_MS {
                return None;
            }
        }
        let quote_len = ihl_bytes.saturating_add(8).min(orig_ip_pkt.len());
        let quote = orig_ip_pkt.get(..quote_len)?;
        let icmp_len = 8usize.saturating_add(quote_len);
        let total_len = 20usize.saturating_add(icmp_len);
        if total_len > ETH_STANDARD_MTU {
            return None;
        }

        let slot = self.alloc_tx_slot()?;
        let id = self.next_id();
        let local_ip = self.local_ip;
        let out_buf = self.tx_ring.get_mut(slot)?;

        write_ipv4_header(out_buf, total_len as u16, id, 1, local_ip, src_ip)?;
        {
            let icmp_out = out_buf.get_mut(20..total_len)?;
            let mut w = Writer::new(icmp_out);
            w.write_u8(3).ok()?; // Destination Unreachable
            w.write_u8(3).ok()?; // Port Unreachable
            w.write_u16_be(0).ok()?;
            w.write_slice(&[0, 0, 0, 0]).ok()?;
            w.write_slice(quote).ok()?;
            let ic_csum = rfc1071_checksum(icmp_out).to_be_bytes();
            icmp_out.get_mut(2..4)?.copy_from_slice(&ic_csum);
        }
        self.last_icmp_err_ms = Some(now_ms);
        self.commit_tx_slot(slot, total_len);
        self.icmp_port_unreach_built = self.icmp_port_unreach_built.saturating_add(1);
        Some(())
    }
}

impl L3Ipv4Engine for BringupNetEngine {
    fn on_ipv4_rx(&mut self, pkt: &[u8], now_ms: u64) {
        let _ = self.handle_ipv4(pkt, now_ms);
    }

    fn poll_ipv4_tx(&mut self, _now_ms: u64, out_ipv4: &mut [u8]) -> Option<usize> {
        if self.tx_count == 0 {
            return None;
        }
        let slot = self.tx_head;
        let n = *self.tx_lens.get(slot)?;
        let src = self.tx_ring.get(slot)?.get(..n)?;
        let dst = out_ipv4.get_mut(..n)?;
        dst.copy_from_slice(src);
        self.tx_head = (self.tx_head + 1) % TX_QUEUE_SLOTS;
        self.tx_count -= 1;
        Some(n)
    }
}

fn write_ipv4_header(
    out_buf: &mut [u8],
    total_len: u16,
    id: u16,
    proto: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) -> Option<()> {
    let hdr = out_buf.get_mut(..20)?;
    {
        let mut w = Writer::new(hdr);
        w.write_u8(0x45).ok()?;
        w.write_u8(0x00).ok()?;
        w.write_u16_be(total_len).ok()?;
        w.write_u16_be(id).ok()?;
        w.write_u16_be(0x4000).ok()?; // DF
        w.write_u8(64).ok()?; // TTL
        w.write_u8(proto).ok()?;
        w.write_u16_be(0).ok()?;
        w.write_ipv4(src_ip).ok()?;
        w.write_ipv4(dst_ip).ok()?;
    }
    let ip_csum = rfc1071_checksum(hdr).to_be_bytes();
    hdr.get_mut(10..12)?.copy_from_slice(&ip_csum);
    Some(())
}

/// Parity-safe RFC 1071 Internet Checksum over a byte slice.
pub fn rfc1071_checksum(bytes: &[u8]) -> u16 {
    fold_ones_complement(acc_slice(0, bytes))
}

/// Computes the non-zero RFC 768 UDP checksum over the IPv4 pseudo-header and `udp_segment`
/// (ignoring whatever bytes currently occupy `udp_segment[6..8]` and mapping `0x0000 -> 0xFFFF`).
pub fn rfc768_udp_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut acc = pseudo_header_acc(src_ip, dst_ip, 17, udp_segment.len() as u16);
    if let Some(head) = udp_segment.get(..6) {
        acc = acc_slice(acc, head);
    }
    if let Some(tail) = udp_segment.get(8..) {
        acc = acc_slice(acc, tail);
    }
    let csum = fold_ones_complement(acc);
    if csum == 0 {
        0xffff
    } else {
        csum
    }
}

/// Verifies an inbound non-zero UDP checksum over the IPv4 pseudo-header and `udp_segment`.
pub fn verify_udp_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> bool {
    let acc = acc_slice(pseudo_header_acc(src_ip, dst_ip, 17, udp_segment.len() as u16), udp_segment);
    fold_ones_complement(acc) == 0
}

fn pseudo_header_acc(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, proto: u8, l4_len: u16) -> u32 {
    let s = src_ip.octets();
    let d = dst_ip.octets();
    u32::from(u16::from_be_bytes([s[0], s[1]]))
        .wrapping_add(u32::from(u16::from_be_bytes([s[2], s[3]])))
        .wrapping_add(u32::from(u16::from_be_bytes([d[0], d[1]])))
        .wrapping_add(u32::from(u16::from_be_bytes([d[2], d[3]])))
        .wrapping_add(u32::from(proto))
        .wrapping_add(u32::from(l4_len))
}

fn acc_slice(mut acc: u32, bytes: &[u8]) -> u32 {
    // Preserve end-around carry even for buffers larger than a single packet.
    fn add(sum: u32, word: [u8; 2]) -> u32 {
        let (low, carry) = sum.overflowing_add(u32::from(u16::from_be_bytes(word)));
        low + u32::from(carry)
    }
    let (words, tail) = bytes.as_chunks::<2>();
    for &word in words {
        acc = add(acc, word);
    }
    if let [odd] = tail {
        acc = add(acc, [*odd, 0]);
    }
    acc
}

#[inline]
fn fold_ones_complement(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

struct DiagBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> DiagBuf<N> {
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl<const N: usize> FmtWrite for DiagBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = b;
                self.len += 1;
            } else {
                break;
            }
        }
        Ok(())
    }
}
