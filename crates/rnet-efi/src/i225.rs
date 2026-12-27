//! Clean-room polled Queue-0 driver for Intel I225 / I226 (`igc`) 2.5GbE controllers.

use core::ptr::{copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use rnet_eth::{MacAddr, ETH_MAX_FRAME_LEN, ETH_MIN_FRAME_LEN};

use crate::dma::{BounceArenaLayout, BOUNCE_SLOT_SIZE, FAULT_PROBE_IOVA, RING_DESC_COUNT};
use crate::iommu::{ActiveIommu, VtDController};

pub const IGC_CTRL: usize = 0x00000;
pub const IGC_STATUS: usize = 0x00008;
pub const IGC_RCTL: usize = 0x00100;
pub const IGC_TCTL: usize = 0x00400;
pub const IGC_ICR: usize = 0x01500;
pub const IGC_IMC: usize = 0x01508;
pub const IGC_EIMC: usize = 0x01528;
pub const IGC_RAL0: usize = 0x05400;
pub const IGC_RAH0: usize = 0x05404;

pub const IGC_RDBAL0: usize = 0x0c000;
pub const IGC_RDBAH0: usize = 0x0c004;
pub const IGC_RDLEN0: usize = 0x0c008;
pub const IGC_SRRCTL0: usize = 0x0c00c;
pub const IGC_RDH0: usize = 0x0c010;
pub const IGC_RDT0: usize = 0x0c018;
pub const IGC_RXDCTL0: usize = 0x0c028;

pub const IGC_TDBAL0: usize = 0x0e000;
pub const IGC_TDBAH0: usize = 0x0e004;
pub const IGC_TDLEN0: usize = 0x0e008;
pub const IGC_TDH0: usize = 0x0e010;
pub const IGC_TDT0: usize = 0x0e018;
pub const IGC_TXDCTL0: usize = 0x0e028;

const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const STATUS_LU: u32 = 1 << 1;
const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;

const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;

const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;

const QUEUE_ENABLE: u32 = 1 << 25;
const SRRCTL_2K_ADV_ONEBUF: u32 = 2 | (1 << 25);

const TX_DTYP_ADV_DATA: u64 = 0b0011 << 20;
const TX_DCMD_EOP: u64 = 1 << 24;
const TX_DCMD_IFCS: u64 = 1 << 25;
const TX_DCMD_RS: u64 = 1 << 27;
const TX_DCMD_DEXT: u64 = 1 << 29;

const DESC_STAT_DD: u64 = 1 << 0;
const RX_STAT_EOP: u64 = 1 << 1;
const RX_ERR_MASK: u64 = 0xfff0_0000_0000_0000;

/// Initialization and negative-control errors for [`I225Pmd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I225Error {
    ResetTimeout,
    InvalidFactoryMac(MacAddr),
    RxQueueEnableTimeout,
    TxQueueEnableTimeout,
    NegativeControlFailedNoIommuFault,
    NegativeControlMismatch { got_bdf: u16, got_iova: u64 },
    TxRingFull,
    FrameSizeOutOfBounds(usize),
}

/// Polled Queue-0 driver for an Intel I225 / I226 NIC bound to a [`BounceArenaLayout`].
#[derive(Debug)]
pub struct I225Pmd {
    bar0: usize,
    arena: BounceArenaLayout,
    mac: MacAddr,
    rx_next: usize,
    tx_next: usize,
    tx_clean: usize,
}

impl I225Pmd {
    /// # Safety
    /// `bar0` must point to the identity-mapped `BAR0` MMIO region of an Intel I225/I226, and
    /// `arena` must point to exclusively-owned physical pages of at least `ARENA_MAPPED_PAGES * 4096` bytes.
    pub unsafe fn init(bar0: usize, arena: BounceArenaLayout, max_spins: u32) -> Result<Self, I225Error> {
        let mut drv = Self { bar0, arena, mac: MacAddr::ZERO, rx_next: 0, tx_next: 0, tx_clean: 0 };

        drv.quiesce_and_reset(max_spins)?;

        let ral = drv.read32(IGC_RAL0);
        let rah = drv.read32(IGC_RAH0);
        let mac = MacAddr::new(
            (ral & 0xff) as u8,
            ((ral >> 8) & 0xff) as u8,
            ((ral >> 16) & 0xff) as u8,
            ((ral >> 24) & 0xff) as u8,
            (rah & 0xff) as u8,
            ((rah >> 8) & 0xff) as u8,
        );
        if !mac.is_unicast() {
            return Err(I225Error::InvalidFactoryMac(mac));
        }
        drv.mac = mac;

        let ctrl = drv.read32(IGC_CTRL);
        drv.write32(IGC_CTRL, ctrl | CTRL_SLU);

        drv.setup_queues(max_spins)?;
        Ok(drv)
    }

    #[inline]
    pub const fn mac_addr(&self) -> MacAddr {
        self.mac
    }

    #[inline]
    pub fn is_link_up(&self) -> bool {
        (self.read32(IGC_STATUS) & STATUS_LU) != 0
    }

    /// Unified boot-time IOMMU negative control working across both Intel VT-d (`DMAR`) and AMD-Vi (`IVRS`).
    pub fn verify_iommu_negative_control(
        &mut self,
        iommu: &ActiveIommu,
        expected_source_id: u16,
        fault_poll_spins: u32,
        mut step_hw_hook: impl FnMut(),
    ) -> Result<(), I225Error> {
        let _ = iommu.poll_and_clear_fault();

        let desc0_ptr = self.arena.tx_ring_phys() as *mut u64;
        let cmd =
            (ETH_MIN_FRAME_LEN as u64) | TX_DTYP_ADV_DATA | TX_DCMD_DEXT | TX_DCMD_EOP | TX_DCMD_IFCS | TX_DCMD_RS;

        // SAFETY: `tx_ring_phys()` points to the dedicated 4 KiB TX descriptor ring page; no `&` reference exists.
        unsafe {
            write_volatile(desc0_ptr, FAULT_PROBE_IOVA);
            write_volatile(desc0_ptr.add(1), cmd);
        }
        fence(Ordering::SeqCst);
        self.write32(IGC_TDT0, 1);

        step_hw_hook();

        let mut observed = None;
        for _ in 0..fault_poll_spins {
            if let Some(rec) = iommu.poll_and_clear_fault() {
                observed = Some(rec);
                break;
            }
            core::hint::spin_loop();
        }

        // Always allow a full MAC reset budget so post-probe cleanup completes cleanly.
        let reset_spins = fault_poll_spins.max(2_000_000);
        self.quiesce_and_reset(reset_spins)?;
        let ctrl = self.read32(IGC_CTRL);
        self.write32(IGC_CTRL, ctrl | CTRL_SLU);
        self.setup_queues(reset_spins)?;

        match observed {
            None => Err(I225Error::NegativeControlFailedNoIommuFault),
            Some(rec) if rec.source_id != expected_source_id || rec.fault_page_iova != (FAULT_PROBE_IOVA & !0xfff) => {
                Err(I225Error::NegativeControlMismatch { got_bdf: rec.source_id, got_iova: rec.fault_page_iova })
            }
            Some(_) => Ok(()),
        }
    }

    pub fn verify_vtd_negative_control(
        &mut self,
        vtd: &VtDController,
        expected_source_id: u16,
        fault_poll_spins: u32,
        step_hw_hook: impl FnMut(),
    ) -> Result<(), I225Error> {
        self.verify_iommu_negative_control(&ActiveIommu::VtD(*vtd), expected_source_id, fault_poll_spins, step_hw_hook)
    }

    pub fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize> {
        let idx = self.rx_next;
        let desc_ptr = (self.arena.rx_ring_phys() as *mut u64).wrapping_add(idx * 2);

        // SAFETY: Volatile 64-bit load from exclusively-owned RX ring page.
        let wb_upper = unsafe { read_volatile(desc_ptr.add(1)) };
        if (wb_upper & DESC_STAT_DD) == 0 {
            return None;
        }
        fence(Ordering::Acquire);

        let pkt_len = ((wb_upper >> 32) & 0xffff) as usize;
        let valid = (wb_upper & RX_STAT_EOP) != 0
            && (wb_upper & RX_ERR_MASK) == 0
            && pkt_len <= BOUNCE_SLOT_SIZE
            && pkt_len <= out_frame.len();

        let copied = if valid {
            if let Some(slot_phys) = self.arena.rx_slot_phys(idx) {
                // SAFETY: `slot_phys` is owned by CPU while `DD == 1`, and `pkt_len` is bounds-checked.
                unsafe {
                    copy_nonoverlapping(slot_phys as *const u8, out_frame.as_mut_ptr(), pkt_len);
                }
                Some(pkt_len)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(slot_iova) = self.arena.rx_slot_iova(idx) {
            // SAFETY: Volatile writes to descriptor `idx` before advancing `RDT0`.
            unsafe {
                write_volatile(desc_ptr, slot_iova);
                write_volatile(desc_ptr.add(1), 0u64);
            }
        }
        fence(Ordering::SeqCst);
        self.write32(IGC_RDT0, idx as u32);
        self.rx_next = (idx + 1) % RING_DESC_COUNT;

        copied
    }

    pub fn submit_tx(&mut self, frame: &[u8]) -> Result<(), I225Error> {
        if frame.len() < ETH_MIN_FRAME_LEN || frame.len() > ETH_MAX_FRAME_LEN {
            return Err(I225Error::FrameSizeOutOfBounds(frame.len()));
        }
        self.reclaim_completed_tx();

        let next_tail = (self.tx_next + 1) % RING_DESC_COUNT;
        if next_tail == self.tx_clean {
            return Err(I225Error::TxRingFull);
        }

        let idx = self.tx_next;
        let slot_phys = self.arena.tx_slot_phys(idx).ok_or(I225Error::TxRingFull)?;
        let slot_iova = self.arena.tx_slot_iova(idx).ok_or(I225Error::TxRingFull)?;

        // SAFETY: `idx` is unowned by NIC, and `frame.len() <= 1514 <= 2048`.
        unsafe {
            copy_nonoverlapping(frame.as_ptr(), slot_phys as *mut u8, frame.len());
        }

        let desc_ptr = (self.arena.tx_ring_phys() as *mut u64).wrapping_add(idx * 2);
        let len_u64 = frame.len() as u64;
        let cmd_type_len =
            len_u64 | TX_DTYP_ADV_DATA | TX_DCMD_DEXT | TX_DCMD_EOP | TX_DCMD_IFCS | TX_DCMD_RS | (len_u64 << 46);

        // SAFETY: Volatile 64-bit descriptor writes serialized before `TDT0` doorbell.
        unsafe {
            write_volatile(desc_ptr, slot_iova);
            write_volatile(desc_ptr.add(1), cmd_type_len);
        }
        fence(Ordering::SeqCst);

        self.tx_next = next_tail;
        self.write32(IGC_TDT0, next_tail as u32);
        Ok(())
    }

    fn reclaim_completed_tx(&mut self) {
        while self.tx_clean != self.tx_next {
            let desc_ptr = (self.arena.tx_ring_phys() as *mut u64).wrapping_add(self.tx_clean * 2);
            // SAFETY: Volatile 64-bit load from TX descriptor ring page.
            let wb = unsafe { read_volatile(desc_ptr.add(1)) };
            if (wb & (DESC_STAT_DD << 32)) == 0 {
                break;
            }
            self.tx_clean = (self.tx_clean + 1) % RING_DESC_COUNT;
        }
    }

    fn quiesce_and_reset(&mut self, max_spins: u32) -> Result<(), I225Error> {
        self.write32(IGC_IMC, 0xffff_ffff);
        self.write32(IGC_EIMC, 0xffff_ffff);
        self.write32(IGC_RCTL, 0);
        self.write32(IGC_TCTL, 0);

        let ctrl = self.read32(IGC_CTRL);
        self.write32(IGC_CTRL, ctrl | CTRL_GIO_MASTER_DISABLE);
        for _ in 0..max_spins {
            if (self.read32(IGC_STATUS) & STATUS_GIO_MASTER_ENABLE) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        self.write32(IGC_CTRL, self.read32(IGC_CTRL) | CTRL_RST);
        let mut reset_cleared = false;
        for _ in 0..max_spins {
            if (self.read32(IGC_CTRL) & CTRL_RST) == 0 {
                reset_cleared = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_cleared {
            return Err(I225Error::ResetTimeout);
        }

        self.write32(IGC_IMC, 0xffff_ffff);
        self.write32(IGC_EIMC, 0xffff_ffff);
        let _ = self.read32(IGC_ICR);
        Ok(())
    }

    fn setup_queues(&mut self, max_spins: u32) -> Result<(), I225Error> {
        self.rx_next = 0;
        self.tx_next = 0;
        self.tx_clean = 0;

        let rx_ring_ptr = self.arena.rx_ring_phys() as *mut u64;
        let tx_ring_ptr = self.arena.tx_ring_phys() as *mut u64;
        for i in 0..RING_DESC_COUNT {
            let slot_iova = self.arena.rx_slot_iova(i).unwrap_or(0);
            // SAFETY: Volatile initialization of exclusively-owned RX/TX ring pages while queues are disabled.
            unsafe {
                write_volatile(rx_ring_ptr.add(i * 2), slot_iova);
                write_volatile(rx_ring_ptr.add(i * 2 + 1), 0u64);
                write_volatile(tx_ring_ptr.add(i * 2), 0u64);
                write_volatile(tx_ring_ptr.add(i * 2 + 1), 0u64);
            }
        }
        fence(Ordering::SeqCst);

        let ring_bytes = (RING_DESC_COUNT * 16) as u32;

        let rx_iova = self.arena.rx_ring_iova();
        self.write32(IGC_RDBAL0, (rx_iova & 0xffff_ffff) as u32);
        self.write32(IGC_RDBAH0, (rx_iova >> 32) as u32);
        self.write32(IGC_RDLEN0, ring_bytes);
        self.write32(IGC_SRRCTL0, SRRCTL_2K_ADV_ONEBUF);
        self.write32(IGC_RDH0, 0);
        self.write32(IGC_RDT0, 0);
        self.write32(IGC_RXDCTL0, self.read32(IGC_RXDCTL0) | QUEUE_ENABLE);
        if !self.wait_reg_bit(IGC_RXDCTL0, QUEUE_ENABLE, max_spins) {
            return Err(I225Error::RxQueueEnableTimeout);
        }
        self.write32(IGC_RDT0, (RING_DESC_COUNT - 1) as u32);
        self.write32(IGC_RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);

        let tx_iova = self.arena.tx_ring_iova();
        self.write32(IGC_TDBAL0, (tx_iova & 0xffff_ffff) as u32);
        self.write32(IGC_TDBAH0, (tx_iova >> 32) as u32);
        self.write32(IGC_TDLEN0, ring_bytes);
        self.write32(IGC_TDH0, 0);
        self.write32(IGC_TDT0, 0);
        self.write32(IGC_TXDCTL0, self.read32(IGC_TXDCTL0) | QUEUE_ENABLE);
        if !self.wait_reg_bit(IGC_TXDCTL0, QUEUE_ENABLE, max_spins) {
            return Err(I225Error::TxQueueEnableTimeout);
        }
        self.write32(IGC_TCTL, TCTL_EN | TCTL_PSP);
        Ok(())
    }

    fn wait_reg_bit(&self, offset: usize, mask: u32, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            if (self.read32(offset) & mask) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: `self.bar0` was validated by caller of `I225Pmd::init`.
        unsafe { read_volatile((self.bar0 + offset) as *const u32) }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        // SAFETY: `self.bar0` was validated by caller of `I225Pmd::init`.
        unsafe { write_volatile((self.bar0 + offset) as *mut u32, val) }
    }
}
