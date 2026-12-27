//! Clean-room polled Queue-0 driver for Realtek RTL8125 / RTL8126 / RTL8127 (`r8169` family) 2.5G/5G/10GbE controllers.
//!
//! Hardware invariants handled explicitly:
//! - Expects the primary 64-bit Memory BAR (`BAR2` on PCIe Realtek NICs, resolved by [`crate::pci::scan_ecam_for_nic`]).
//! - Uses RTL8125-specific 32-bit `IntrMask_8125` (`0x38`), `IntrStatus_8125` (`0x3C`), single-queue RSS lockdown
//!   (`RSS_CTRL_8125 = 0x4500`, `Q_NUM_CTRL_8125 = 0x4800`), and 16-bit `TxPoll_8125` (`0x90`, `BIT(0)`) doorbell.
//! - Clears `MISC.RXDV_GATED_EN` (`0xF0`, bit 19) on queue startup so post-reset hardware RX gating does not drop frames.
//! - Preserves `RING_END` (`EOR = 1 << 30`) on descriptor `255` across every RX re-arm and TX submission, and writes
//!   `opts1` (`DESC_OWN = 1 << 31`) strictly last after a memory fence.
//! - Strips the trailing 4-byte Ethernet FCS (`ETH_FCS_LEN = 4`) included by Realtek DMA in `(opts1 & 0x3fff)`.

use core::ptr::{copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use rnet_eth::{MacAddr, ETH_MAX_FRAME_LEN, ETH_MIN_FRAME_LEN};

use crate::dma::{BounceArenaLayout, BOUNCE_SLOT_SIZE, FAULT_PROBE_IOVA, RING_DESC_COUNT};
use crate::iommu::ActiveIommu;

pub const RTL_MAC0: usize = 0x0000;
pub const RTL_MAC4: usize = 0x0004;
pub const RTL_MAR0: usize = 0x0008;
pub const RTL_MAR4: usize = 0x000c;
pub const RTL_TNPDS_LO: usize = 0x0020;
pub const RTL_TNPDS_HI: usize = 0x0024;
pub const RTL_INT_CFG0_8125: usize = 0x0034;
pub const RTL_CHIP_CMD: usize = 0x0037;
pub const RTL_INTR_MASK_8125: usize = 0x0038;
pub const RTL_INTR_STATUS_8125: usize = 0x003c;
pub const RTL_TX_CONFIG: usize = 0x0040;
pub const RTL_RX_CONFIG: usize = 0x0044;
pub const RTL_CFG_9346: usize = 0x0050;
pub const RTL_PHY_STATUS: usize = 0x006c;
pub const RTL_TX_POLL_8125: usize = 0x0090;
pub const RTL_RX_MAX_SIZE: usize = 0x00da;
pub const RTL_CPLUS_CMD: usize = 0x00e0;
pub const RTL_RDSAR_LO: usize = 0x00e4;
pub const RTL_RDSAR_HI: usize = 0x00e8;
pub const RTL_MTPS: usize = 0x00ec;
pub const RTL_MISC: usize = 0x00f0;
pub const RTL_RSS_CTRL_8125: usize = 0x4500;
pub const RTL_Q_NUM_CTRL_8125: usize = 0x4800;

pub const CHIP_CMD_RESET: u8 = 0x10;
pub const CHIP_CMD_RX_ENB: u8 = 0x08;
pub const CHIP_CMD_TX_ENB: u8 = 0x04;

pub const CFG_9346_LOCK: u8 = 0x00;
pub const CFG_9346_UNLOCK: u8 = 0xc0;

pub const PHY_LINK_STATUS: u8 = 0x02;
pub const TX_POLL_8125_Q0: u16 = 0x0001;
pub const MISC_RXDV_GATED_EN: u32 = 1 << 19;

const TX_IFG_DEFAULT: u32 = 0x3 << 24;
const TX_DMA_BURST_UNLIMITED: u32 = 0x7 << 8;

const RX_FETCH_DFLT_8125: u32 = 8 << 27;
const RX_FIFO_NONE: u32 = 0x7 << 13;
const RX_DMA_BURST_UNLIMITED: u32 = 0x7 << 8;
const RX_ACCEPT_BROADCAST: u32 = 0x08;
const RX_ACCEPT_MY_PHYS: u32 = 0x02;

const CPLUS_RX_CHKSUM: u16 = 1 << 5;
const CPLUS_RX_VLAN: u16 = 1 << 6;

pub const RTL_DESC_OWN: u32 = 1 << 31;
pub const RTL_DESC_EOR: u32 = 1 << 30;
pub const RTL_DESC_FS: u32 = 1 << 29;
pub const RTL_DESC_LS: u32 = 1 << 28;

const RTL_RX_ERR_MASK: u32 = (1 << 22) | (1 << 21) | (1 << 20) | (1 << 19); // RWT | RES | RUNT | CRC
const RTL_RX_LEN_MASK: u32 = 0x3fff;
const ETH_FCS_LEN: usize = 4;

/// Initialization, negative-control, and ring errors for [`Rtl8125Pmd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rtl8125Error {
    ResetTimeout,
    InvalidFactoryMac(MacAddr),
    NegativeControlFailedNoIommuFault,
    NegativeControlMismatch { got_bdf: u16, got_iova: u64 },
    TxRingFull,
    FrameSizeOutOfBounds(usize),
}

/// Polled Queue-0 driver for a Realtek RTL8125 / RTL8126 / RTL8127 NIC bound to a [`BounceArenaLayout`].
#[derive(Debug)]
pub struct Rtl8125Pmd {
    mmio_base: usize,
    arena: BounceArenaLayout,
    mac: MacAddr,
    rx_next: usize,
    tx_next: usize,
    tx_clean: usize,
}

impl Rtl8125Pmd {
    /// Resets the Realtek MAC, reads its factory MAC from `MAC0`/`MAC4`, programs the 256-entry RX/TX
    /// descriptor rings (with `EOR` on descriptor `255`), and un-gates `MISC.RXDV_GATED_EN`.
    ///
    /// # Safety
    /// `mmio_base` must point to the identity-mapped 64-bit MMIO BAR (`BAR2`, `>= 0x5000` bytes) of an
    /// RTL8125/8126/8127 controller, and `arena` must point to exclusively-owned physical pages.
    pub unsafe fn init(mmio_base: usize, arena: BounceArenaLayout, max_spins: u32) -> Result<Self, Rtl8125Error> {
        let mut drv = Self { mmio_base, arena, mac: MacAddr::ZERO, rx_next: 0, tx_next: 0, tx_clean: 0 };

        drv.quiesce_and_reset(max_spins)?;

        let mac_lo = drv.read32(RTL_MAC0);
        let mac_hi = drv.read16(RTL_MAC4);
        let mac = MacAddr::new(
            (mac_lo & 0xff) as u8,
            ((mac_lo >> 8) & 0xff) as u8,
            ((mac_lo >> 16) & 0xff) as u8,
            ((mac_lo >> 24) & 0xff) as u8,
            (mac_hi & 0xff) as u8,
            ((mac_hi >> 8) & 0xff) as u8,
        );
        if !mac.is_unicast() {
            return Err(Rtl8125Error::InvalidFactoryMac(mac));
        }
        drv.mac = mac;

        drv.setup_queues();
        Ok(drv)
    }

    #[inline]
    pub const fn mac_addr(&self) -> MacAddr {
        self.mac
    }

    #[inline]
    pub fn is_link_up(&self) -> bool {
        (self.read8(RTL_PHY_STATUS) & PHY_LINK_STATUS) != 0
    }

    /// Unified boot-time IOMMU negative control across Intel VT-d (`DMAR`) and AMD-Vi (`IVRS`):
    /// programs TX descriptor `0` with unmapped `FAULT_PROBE_IOVA` (`0xDEAD_0000`), rings `TxPoll_8125`,
    /// verifies the IOMMU traps `(expected_source_id, 0xDEAD_0000)`, and resets the MAC + rings cleanly.
    pub fn verify_iommu_negative_control(
        &mut self,
        iommu: &ActiveIommu,
        expected_source_id: u16,
        fault_poll_spins: u32,
        mut step_hw_hook: impl FnMut(),
    ) -> Result<(), Rtl8125Error> {
        let _ = iommu.poll_and_clear_fault();

        let desc0_base = self.arena.tx_ring_phys();
        let opts1 = RTL_DESC_OWN | RTL_DESC_FS | RTL_DESC_LS | (ETH_MIN_FRAME_LEN as u32);

        // SAFETY: Exclusively-owned TX descriptor 0; `opts2` and `addr` written before `opts1` (`OWN`).
        unsafe {
            write_volatile((desc0_base + 4) as *mut u32, 0u32);
            write_volatile((desc0_base + 8) as *mut u64, FAULT_PROBE_IOVA);
            fence(Ordering::SeqCst);
            write_volatile(desc0_base as *mut u32, opts1);
        }
        fence(Ordering::SeqCst);
        self.write16(RTL_TX_POLL_8125, TX_POLL_8125_Q0);

        step_hw_hook();

        let mut observed = None;
        for _ in 0..fault_poll_spins {
            if let Some(rec) = iommu.poll_and_clear_fault() {
                observed = Some(rec);
                break;
            }
            core::hint::spin_loop();
        }

        let reset_spins = fault_poll_spins.max(2_000_000);
        self.quiesce_and_reset(reset_spins)?;
        self.setup_queues();

        match observed {
            None => Err(Rtl8125Error::NegativeControlFailedNoIommuFault),
            Some(rec) if rec.source_id != expected_source_id || rec.fault_page_iova != (FAULT_PROBE_IOVA & !0xfff) => {
                Err(Rtl8125Error::NegativeControlMismatch { got_bdf: rec.source_id, got_iova: rec.fault_page_iova })
            }
            Some(_) => Ok(()),
        }
    }

    pub fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize> {
        let idx = self.rx_next;
        let desc_base = self.arena.rx_ring_phys() + (idx as u64) * 16;

        // SAFETY: Volatile 32-bit `opts1` read from exclusively-owned RX ring page.
        let opts1 = unsafe { read_volatile(desc_base as *const u32) };
        if (opts1 & RTL_DESC_OWN) != 0 {
            return None;
        }
        fence(Ordering::Acquire);

        let raw_len = (opts1 & RTL_RX_LEN_MASK) as usize;
        let single_frag = (opts1 & (RTL_DESC_FS | RTL_DESC_LS)) == (RTL_DESC_FS | RTL_DESC_LS);
        let no_err = (opts1 & RTL_RX_ERR_MASK) == 0;
        let valid_len = (ETH_MIN_FRAME_LEN + ETH_FCS_LEN..=BOUNCE_SLOT_SIZE).contains(&raw_len);

        let copied = if single_frag && no_err && valid_len {
            let pkt_len = raw_len - ETH_FCS_LEN;
            if pkt_len <= out_frame.len() {
                if let Some(slot_phys) = self.arena.rx_slot_phys(idx) {
                    // SAFETY: `slot_phys` is owned by CPU while `OWN == 0`, and `pkt_len <= out_frame.len()`.
                    unsafe {
                        copy_nonoverlapping(slot_phys as *const u8, out_frame.as_mut_ptr(), pkt_len);
                    }
                    Some(pkt_len)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let eor = if idx + 1 == RING_DESC_COUNT { RTL_DESC_EOR } else { 0 };
        if let Some(slot_iova) = self.arena.rx_slot_iova(idx) {
            // SAFETY: Write `opts2` and `addr` first, fence, then hand ownership (`OWN | eor`) back to NIC.
            unsafe {
                write_volatile((desc_base + 4) as *mut u32, 0u32);
                write_volatile((desc_base + 8) as *mut u64, slot_iova);
                fence(Ordering::SeqCst);
                write_volatile(desc_base as *mut u32, RTL_DESC_OWN | eor | (BOUNCE_SLOT_SIZE as u32));
            }
        }
        fence(Ordering::SeqCst);
        self.rx_next = (idx + 1) % RING_DESC_COUNT;

        copied
    }

    pub fn submit_tx(&mut self, frame: &[u8]) -> Result<(), Rtl8125Error> {
        if frame.len() < ETH_MIN_FRAME_LEN || frame.len() > ETH_MAX_FRAME_LEN {
            return Err(Rtl8125Error::FrameSizeOutOfBounds(frame.len()));
        }
        self.reclaim_completed_tx();

        let next_tail = (self.tx_next + 1) % RING_DESC_COUNT;
        if next_tail == self.tx_clean {
            return Err(Rtl8125Error::TxRingFull);
        }

        let idx = self.tx_next;
        let slot_phys = self.arena.tx_slot_phys(idx).ok_or(Rtl8125Error::TxRingFull)?;
        let slot_iova = self.arena.tx_slot_iova(idx).ok_or(Rtl8125Error::TxRingFull)?;

        // SAFETY: `idx` has `OWN == 0` (CPU-owned), and `frame.len() <= 1514 <= 2048`.
        unsafe {
            copy_nonoverlapping(frame.as_ptr(), slot_phys as *mut u8, frame.len());
        }

        let desc_base = self.arena.tx_ring_phys() + (idx as u64) * 16;
        let eor = if idx + 1 == RING_DESC_COUNT { RTL_DESC_EOR } else { 0 };
        let opts1 = RTL_DESC_OWN | eor | RTL_DESC_FS | RTL_DESC_LS | (frame.len() as u32);

        // SAFETY: Write `opts2` and `addr` BEFORE `opts1` (`OWN`), serialized by fences before `TxPoll_8125`.
        unsafe {
            write_volatile((desc_base + 4) as *mut u32, 0u32);
            write_volatile((desc_base + 8) as *mut u64, slot_iova);
            fence(Ordering::SeqCst);
            write_volatile(desc_base as *mut u32, opts1);
        }
        fence(Ordering::SeqCst);

        self.tx_next = next_tail;
        self.write16(RTL_TX_POLL_8125, TX_POLL_8125_Q0);
        Ok(())
    }

    fn reclaim_completed_tx(&mut self) {
        while self.tx_clean != self.tx_next {
            let desc_base = self.arena.tx_ring_phys() + (self.tx_clean as u64) * 16;
            // SAFETY: Volatile 32-bit `opts1` load from TX descriptor ring page.
            let opts1 = unsafe { read_volatile(desc_base as *const u32) };
            if (opts1 & RTL_DESC_OWN) != 0 {
                break;
            }
            self.tx_clean = (self.tx_clean + 1) % RING_DESC_COUNT;
        }
    }

    fn quiesce_and_reset(&mut self, max_spins: u32) -> Result<(), Rtl8125Error> {
        self.write32(RTL_INTR_MASK_8125, 0);
        // Gate inbound RXDV before stopping DMA and pulsing soft reset (`r8169` reset sequence).
        let misc = self.read32(RTL_MISC);
        self.write32(RTL_MISC, misc | MISC_RXDV_GATED_EN);
        self.write8(RTL_CHIP_CMD, 0);

        self.write8(RTL_CHIP_CMD, CHIP_CMD_RESET);
        let mut reset_cleared = false;
        for _ in 0..max_spins {
            if (self.read8(RTL_CHIP_CMD) & CHIP_CMD_RESET) == 0 {
                reset_cleared = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_cleared {
            return Err(Rtl8125Error::ResetTimeout);
        }

        self.write32(RTL_INTR_MASK_8125, 0);
        self.write32(RTL_INTR_STATUS_8125, 0xffff_ffff);
        Ok(())
    }

    fn setup_queues(&mut self) {
        self.rx_next = 0;
        self.tx_next = 0;
        self.tx_clean = 0;

        let rx_ring_base = self.arena.rx_ring_phys();
        let tx_ring_base = self.arena.tx_ring_phys();
        for i in 0..RING_DESC_COUNT {
            let rx_iova = self.arena.rx_slot_iova(i).unwrap_or(0);
            let eor = if i + 1 == RING_DESC_COUNT { RTL_DESC_EOR } else { 0 };
            let rx_desc = rx_ring_base + (i as u64) * 16;
            let tx_desc = tx_ring_base + (i as u64) * 16;
            // SAFETY: Volatile initialization of exclusively-owned 4 KiB RX/TX ring pages while MAC is stopped.
            unsafe {
                write_volatile((rx_desc + 4) as *mut u32, 0u32);
                write_volatile((rx_desc + 8) as *mut u64, rx_iova);
                write_volatile(rx_desc as *mut u32, RTL_DESC_OWN | eor | (BOUNCE_SLOT_SIZE as u32));

                write_volatile((tx_desc + 4) as *mut u32, 0u32);
                write_volatile((tx_desc + 8) as *mut u64, 0u64);
                write_volatile(tx_desc as *mut u32, eor);
            }
        }
        fence(Ordering::SeqCst);

        // Unlock configuration registers (`9346CR = 0xC0`).
        self.write8(RTL_CFG_9346, CFG_9346_UNLOCK);

        // Disable multi-queue RSS and interrupt coalescing so all frames arrive in Queue 0.
        self.write8(RTL_INT_CFG0_8125, 0x00);
        self.write32(RTL_RSS_CTRL_8125, 0);
        self.write16(RTL_Q_NUM_CTRL_8125, 0);

        // Strip hardware VLAN/checksum mutation in `CPlusCmd` so `rnet-eth` and `rnet-core` inspect exact wire bytes.
        let cplus = self.read16(RTL_CPLUS_CMD) & !(CPLUS_RX_CHKSUM | CPLUS_RX_VLAN);
        self.write16(RTL_CPLUS_CMD, cplus);

        self.write16(RTL_RX_MAX_SIZE, BOUNCE_SLOT_SIZE as u16);
        self.write8(RTL_MTPS, 0x3f);

        let tx_ring_iova = self.arena.tx_ring_iova();
        let rx_ring_iova = self.arena.rx_ring_iova();
        self.write32(RTL_TNPDS_LO, (tx_ring_iova & 0xffff_ffff) as u32);
        self.write32(RTL_TNPDS_HI, (tx_ring_iova >> 32) as u32);
        self.write32(RTL_RDSAR_LO, (rx_ring_iova & 0xffff_ffff) as u32);
        self.write32(RTL_RDSAR_HI, (rx_ring_iova >> 32) as u32);

        self.write32(RTL_MAR0, 0);
        self.write32(RTL_MAR4, 0);

        // Enable TX and RX engines BEFORE writing TxConfig/RxConfig (`r8169` ordering requirement),
        // then clear `MISC.RXDV_GATED_EN` so incoming packets flow into Queue 0.
        self.write8(RTL_CHIP_CMD, CHIP_CMD_TX_ENB | CHIP_CMD_RX_ENB);

        let txcfg_prev = self.read32(RTL_TX_CONFIG) & !((0x3 << 24) | (0x7 << 8));
        self.write32(RTL_TX_CONFIG, txcfg_prev | TX_IFG_DEFAULT | TX_DMA_BURST_UNLIMITED);
        self.write32(
            RTL_RX_CONFIG,
            RX_FETCH_DFLT_8125 | RX_FIFO_NONE | RX_DMA_BURST_UNLIMITED | RX_ACCEPT_BROADCAST | RX_ACCEPT_MY_PHYS,
        );

        let misc = self.read32(RTL_MISC) & !MISC_RXDV_GATED_EN;
        self.write32(RTL_MISC, misc);

        // Re-lock configuration registers (`9346CR = 0x00`) and clear any latched interrupt status.
        self.write8(RTL_CFG_9346, CFG_9346_LOCK);
        self.write32(RTL_INTR_MASK_8125, 0);
        self.write32(RTL_INTR_STATUS_8125, 0xffff_ffff);
    }

    #[inline]
    fn read8(&self, offset: usize) -> u8 {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u8) }
    }

    #[inline]
    fn write8(&self, offset: usize, val: u8) {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u8, val) }
    }

    #[inline]
    fn read16(&self, offset: usize) -> u16 {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u16) }
    }

    #[inline]
    fn write16(&self, offset: usize, val: u16) {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u16, val) }
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u32) }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        // SAFETY: `self.mmio_base` was validated by caller of `Rtl8125Pmd::init`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u32, val) }
    }
}
