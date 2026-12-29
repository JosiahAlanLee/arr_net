//! Intel VT-d (`DMAR`) and AMD-Vi (`IVRS`) page-table builders, cache-coherency flushers,
//! volatile MMIO register & command/event ring controllers, and unified [`ActiveIommu`] fault polling.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use crate::acpi::PciBdf;

mod multi;
pub use multi::{
    ActiveDomains, AuxIommuDevice, DeviceLease, MultiPortAmdViTableStorage, MultiPortVtDTableStorage, NicIommuPort,
    PreparedDomains, StopOutcome,
};
use crate::dma::{BounceArenaLayout, DmaPerm, ARENA_MAPPED_PAGES};

/// 4 KiB-aligned page containing 512 64-bit hardware table entries.
#[repr(C, align(4096))]
#[derive(Clone, Debug)]
pub struct PageTablePage {
    pub entries: [u64; 512],
}

impl PageTablePage {
    pub const fn zeroed() -> Self {
        Self { entries: [0u64; 512] }
    }

    #[inline]
    pub fn clear_in_place(&mut self) {
        self.entries.fill(0);
    }
}

/// Pre-allocated set of pages sufficient to isolate one PCIe endpoint inside a 4-level
/// Intel VT-d Second-Stage (`SLPT`) domain for [`ARENA_MAPPED_PAGES`] (`0x1000_0000 .. 0x1010_2000`).
#[repr(C, align(4096))]
#[derive(Debug)]
pub struct VtDTableStorage {
    pub root_table: PageTablePage,
    pub context_table: PageTablePage,
    pub slpt_l4: PageTablePage,
    pub slpt_l3: PageTablePage,
    pub slpt_l2: PageTablePage,
    pub slpt_l1: [PageTablePage; 2],
}

impl VtDTableStorage {
    pub const fn zeroed() -> Self {
        Self {
            root_table: PageTablePage::zeroed(),
            context_table: PageTablePage::zeroed(),
            slpt_l4: PageTablePage::zeroed(),
            slpt_l3: PageTablePage::zeroed(),
            slpt_l2: PageTablePage::zeroed(),
            slpt_l1: [PageTablePage::zeroed(), PageTablePage::zeroed()],
        }
    }

    pub fn clear_in_place(&mut self) {
        self.root_table.clear_in_place();
        self.context_table.clear_in_place();
        self.slpt_l4.clear_in_place();
        self.slpt_l3.clear_in_place();
        self.slpt_l2.clear_in_place();
        for tbl in &mut self.slpt_l1 {
            tbl.clear_in_place();
        }
    }

    pub fn populate(&mut self, storage_phys: u64, nic_bdf: PciBdf, arena: BounceArenaLayout, use_3_level_agaw: bool) {
        self.clear_in_place();

        let ctx_phys = storage_phys + 4096;
        let l4_phys = storage_phys + 4096 * 2;
        let l3_phys = storage_phys + 4096 * 3;
        let l2_phys = storage_phys + 4096 * 4;
        let l1_0_phys = storage_phys + 4096 * 5;
        let l1_1_phys = storage_phys + 4096 * 6;

        let root_lo_idx = usize::from(nic_bdf.bus) * 2;
        if let Some(entry_lo) = self.root_table.entries.get_mut(root_lo_idx) {
            *entry_lo = (ctx_phys & !0xfff) | 0x1;
        }

        let ctx_lo_idx = usize::from(nic_bdf.devfn()) * 2;
        let (slpt_root_phys, aw_bits) = if use_3_level_agaw { (l3_phys, 0b001u64) } else { (l4_phys, 0b010u64) };
        if let Some(ctx_lo) = self.context_table.entries.get_mut(ctx_lo_idx) {
            *ctx_lo = (slpt_root_phys & !0xfff) | 0x1;
        }
        if let Some(ctx_hi) = self.context_table.entries.get_mut(ctx_lo_idx + 1) {
            *ctx_hi = (1u64 << 8) | aw_bits;
        }

        let iova_base = arena.iova_base;
        let l4_idx = ((iova_base >> 39) & 0x1ff) as usize;
        let l3_idx = ((iova_base >> 30) & 0x1ff) as usize;
        let l2_idx0 = ((iova_base >> 21) & 0x1ff) as usize;

        if let Some(e) = self.slpt_l4.entries.get_mut(l4_idx) {
            *e = (l3_phys & !0xfff) | 0b11;
        }
        if let Some(e) = self.slpt_l3.entries.get_mut(l3_idx) {
            *e = (l2_phys & !0xfff) | 0b11;
        }
        if let Some(e) = self.slpt_l2.entries.get_mut(l2_idx0) {
            *e = (l1_0_phys & !0xfff) | 0b11;
        }
        if let Some(e) = self.slpt_l2.entries.get_mut(l2_idx0 + 1) {
            *e = (l1_1_phys & !0xfff) | 0b11;
        }

        for page_idx in 0..ARENA_MAPPED_PAGES {
            let (phys, iova, perm) = arena.page_mapping(page_idx);
            let perm_bits = match perm {
                DmaPerm::None => 0u64,
                DmaPerm::ReadOnly => 0b01u64,
                DmaPerm::ReadWrite => 0b11u64,
            };
            if perm_bits != 0 {
                let l2_slot = (((iova >> 21) & 0x1ff) as usize).saturating_sub(l2_idx0);
                let l1_idx = ((iova >> 12) & 0x1ff) as usize;
                if let Some(l1_tbl) = self.slpt_l1.get_mut(l2_slot) {
                    if let Some(pte) = l1_tbl.entries.get_mut(l1_idx) {
                        *pte = (phys & !0xfff) | perm_bits;
                    }
                }
            }
        }
    }

    pub fn simulate_walk(&self, storage_phys: u64, bdf: PciBdf, iova: u64, is_write: bool) -> Option<u64> {
        let root_lo = *self.root_table.entries.get(usize::from(bdf.bus) * 2)?;
        if (root_lo & 1) == 0 || (root_lo & !0xfff) != storage_phys + 4096 {
            return None;
        }
        let ctx_lo = *self.context_table.entries.get(usize::from(bdf.devfn()) * 2)?;
        let ctx_hi = *self.context_table.entries.get(usize::from(bdf.devfn()) * 2 + 1)?;
        if (ctx_lo & 1) == 0 {
            return None;
        }
        let aw = ctx_hi & 0x7;
        if aw == 0b010 {
            let l4e = *self.slpt_l4.entries.get(((iova >> 39) & 0x1ff) as usize)?;
            if (l4e & 1) == 0 || (is_write && (l4e & 2) == 0) {
                return None;
            }
        }
        let l3e = *self.slpt_l3.entries.get(((iova >> 30) & 0x1ff) as usize)?;
        if (l3e & 1) == 0 || (is_write && (l3e & 2) == 0) {
            return None;
        }
        let l2_idx = ((iova >> 21) & 0x1ff) as usize;
        let l2e = *self.slpt_l2.entries.get(l2_idx)?;
        if (l2e & 1) == 0 || (is_write && (l2e & 2) == 0) {
            return None;
        }
        let l1_which = if (l2e & !0xfff) == storage_phys + 4096 * 5 {
            0
        } else if (l2e & !0xfff) == storage_phys + 4096 * 6 {
            1
        } else {
            return None;
        };
        let pte = *self.slpt_l1.get(l1_which)?.entries.get(((iova >> 12) & 0x1ff) as usize)?;
        if (pte & 1) == 0 || (is_write && (pte & 2) == 0) {
            return None;
        }
        Some((pte & !0xfff) | (iova & 0xfff))
    }
}

/// AMD-Vi Device Table (`DEV_PAGES` × 4 KiB; default `512` pages = `2 MiB`, covering all 65,536 BDFs
/// across PCI buses `0x00..=0xFF`, including high-bus Ryzen chipset PCIe slots like `03:00.0` or `08:00.0`)
/// plus 4-level I/O page tables, 4 KiB Command Buffer (`256` commands), and 4 KiB Event Log (`256` events).
#[repr(C, align(4096))]
#[derive(Debug)]
pub struct AmdViTableStorage<const DEV_PAGES: usize = 512> {
    pub dev_table: [PageTablePage; DEV_PAGES],
    /// All-zero blocking root assigned to all non-NIC BDFs (`V=1, TV=1, Mode=4` -> blocks stray DMA;
    /// note `Mode=0` in AMD-Vi is pass-through!).
    pub blocked_root: PageTablePage,
    pub io_l4: PageTablePage,
    pub io_l3: PageTablePage,
    pub io_l2: PageTablePage,
    pub io_l1: [PageTablePage; 2],
    pub cmd_buf: PageTablePage,
    pub evt_buf: PageTablePage,
}

impl<const DEV_PAGES: usize> AmdViTableStorage<DEV_PAGES> {
    /// Physical byte offset of `cmd_buf` relative to `storage_phys`.
    #[inline]
    pub const fn cmd_buf_phys(storage_phys: u64) -> u64 {
        storage_phys + ((DEV_PAGES + 6) as u64) * 4096
    }

    /// Physical byte offset of `evt_buf` relative to `storage_phys`.
    #[inline]
    pub const fn evt_buf_phys(storage_phys: u64) -> u64 {
        storage_phys + ((DEV_PAGES + 7) as u64) * 4096
    }

    /// Zeroes all pages in-place without materializing multi-kilobyte temporaries on the UEFI stack.
    pub fn clear_in_place(&mut self) {
        for tbl in &mut self.dev_table {
            tbl.clear_in_place();
        }
        self.blocked_root.clear_in_place();
        self.io_l4.clear_in_place();
        self.io_l3.clear_in_place();
        self.io_l2.clear_in_place();
        for tbl in &mut self.io_l1 {
            tbl.clear_in_place();
        }
        self.cmd_buf.clear_in_place();
        self.evt_buf.clear_in_place();
    }

    /// Populates AMD-Vi Device Table Entries across `0 .. DEV_PAGES * 128` BDFs and maps `arena`
    /// into `nic_bdf`'s 4-level I/O page table (DomainID `1`, TX payload pages Read-Only).
    pub fn populate(&mut self, storage_phys: u64, nic_bdf: PciBdf, arena: BounceArenaLayout) -> bool {
        if DEV_PAGES == 0 || DEV_PAGES > 512 {
            return false;
        }
        let max_bdfs = DEV_PAGES * 128;
        let bdf_id = usize::from(nic_bdf.source_id());
        if bdf_id >= max_bdfs {
            return false;
        }
        self.clear_in_place();

        let p = DEV_PAGES as u64;
        let blocked_phys = storage_phys + 4096 * p;
        let l4_phys = storage_phys + 4096 * (p + 1);
        let l3_phys = storage_phys + 4096 * (p + 2);
        let l2_phys = storage_phys + 4096 * (p + 3);
        let l1_0_phys = storage_phys + 4096 * (p + 4);
        let l1_1_phys = storage_phys + 4096 * (p + 5);

        const DTE_V_TV_MODE4: u64 = 0b11 | (0b100 << 9);
        const PTE_PR: u64 = 1;
        const PTE_IR: u64 = 1u64 << 61;
        const PTE_IW: u64 = 1u64 << 62;

        for dev_id in 0..max_bdfs {
            let page = dev_id / 128;
            let base_u64 = (dev_id % 128) * 4;
            if let Some(tbl) = self.dev_table.get_mut(page) {
                if let Some(w0) = tbl.entries.get_mut(base_u64) {
                    *w0 = DTE_V_TV_MODE4 | (blocked_phys & 0x000f_ffff_ffff_f000);
                }
                if let Some(w1) = tbl.entries.get_mut(base_u64 + 1) {
                    *w1 = 2;
                }
            }
        }

        let nic_page = bdf_id / 128;
        let nic_off = (bdf_id % 128) * 4;
        if let Some(tbl) = self.dev_table.get_mut(nic_page) {
            if let Some(w0) = tbl.entries.get_mut(nic_off) {
                *w0 = DTE_V_TV_MODE4 | PTE_IR | PTE_IW | (l4_phys & 0x000f_ffff_ffff_f000);
            }
            if let Some(w1) = tbl.entries.get_mut(nic_off + 1) {
                *w1 = 1; // DomainID 1
            }
        }

        let iova_base = arena.iova_base;
        let l4_idx = ((iova_base >> 39) & 0x1ff) as usize;
        let l3_idx = ((iova_base >> 30) & 0x1ff) as usize;
        let l2_idx0 = ((iova_base >> 21) & 0x1ff) as usize;

        if let Some(e) = self.io_l4.entries.get_mut(l4_idx) {
            *e = (l3_phys & !0xfff) | (3 << 9) | PTE_IR | PTE_IW | PTE_PR;
        }
        if let Some(e) = self.io_l3.entries.get_mut(l3_idx) {
            *e = (l2_phys & !0xfff) | (2 << 9) | PTE_IR | PTE_IW | PTE_PR;
        }
        if let Some(e) = self.io_l2.entries.get_mut(l2_idx0) {
            *e = (l1_0_phys & !0xfff) | (1 << 9) | PTE_IR | PTE_IW | PTE_PR;
        }
        if let Some(e) = self.io_l2.entries.get_mut(l2_idx0 + 1) {
            *e = (l1_1_phys & !0xfff) | (1 << 9) | PTE_IR | PTE_IW | PTE_PR;
        }

        for page_idx in 0..ARENA_MAPPED_PAGES {
            let (phys, iova, perm) = arena.page_mapping(page_idx);
            let flags = match perm {
                DmaPerm::None => 0,
                DmaPerm::ReadOnly => PTE_PR | PTE_IR,
                DmaPerm::ReadWrite => PTE_PR | PTE_IR | PTE_IW,
            };
            if flags != 0 {
                let l2_slot = (((iova >> 21) & 0x1ff) as usize).saturating_sub(l2_idx0);
                let l1_idx = ((iova >> 12) & 0x1ff) as usize;
                if let Some(l1_tbl) = self.io_l1.get_mut(l2_slot) {
                    if let Some(pte) = l1_tbl.entries.get_mut(l1_idx) {
                        *pte = (phys & !0xfff) | flags;
                    }
                }
            }
        }
        true
    }

    pub fn simulate_walk(&self, storage_phys: u64, bdf: PciBdf, iova: u64, is_write: bool) -> Option<u64> {
        const PTE_IR: u64 = 1u64 << 61;
        const PTE_IW: u64 = 1u64 << 62;
        let p = DEV_PAGES as u64;
        let bdf_id = usize::from(bdf.source_id());
        let dte0 = *self.dev_table.get(bdf_id / 128)?.entries.get((bdf_id % 128) * 4)?;
        if (dte0 & 0b11) != 0b11 || ((dte0 >> 9) & 0x7) != 4 {
            return None;
        }
        if (dte0 & 0x000f_ffff_ffff_f000) != storage_phys + 4096 * (p + 1) {
            return None;
        }
        let need_perm = if is_write { PTE_IW } else { PTE_IR };
        if (dte0 & need_perm) == 0 {
            return None;
        }
        let l4e = *self.io_l4.entries.get(((iova >> 39) & 0x1ff) as usize)?;
        if (l4e & 1) == 0 || (l4e & need_perm) == 0 {
            return None;
        }
        let l3e = *self.io_l3.entries.get(((iova >> 30) & 0x1ff) as usize)?;
        if (l3e & 1) == 0 || (l3e & need_perm) == 0 {
            return None;
        }
        let l2e = *self.io_l2.entries.get(((iova >> 21) & 0x1ff) as usize)?;
        if (l2e & 1) == 0 || (l2e & need_perm) == 0 {
            return None;
        }
        let l1_which = if (l2e & !0xfff & 0x000f_ffff_ffff_f000) == storage_phys + 4096 * (p + 4) {
            0
        } else if (l2e & !0xfff & 0x000f_ffff_ffff_f000) == storage_phys + 4096 * (p + 5) {
            1
        } else {
            return None;
        };
        let pte = *self.io_l1.get(l1_which)?.entries.get(((iova >> 12) & 0x1ff) as usize)?;
        if (pte & 1) == 0 || (pte & need_perm) == 0 {
            return None;
        }
        Some((pte & 0x000f_ffff_ffff_f000) | (iova & 0xfff))
    }
}

/// Recorded IOMMU DMA fault details observed during the boot-time negative control or runtime polling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaFaultRecord {
    pub source_id: u16,
    pub fault_page_iova: u64,
}

/// Unified runtime handle abstracting Intel VT-d and AMD-Vi fault inspection and metadata.
#[derive(Clone, Copy, Debug)]
pub enum ActiveIommu {
    VtD(VtDController),
    AmdVi(AmdViController),
}

impl ActiveIommu {
    #[inline]
    pub const fn backend_name(&self) -> &'static str {
        match self {
            Self::VtD(_) => "Intel VT-d",
            Self::AmdVi(_) => "AMD-Vi",
        }
    }

    #[inline]
    pub const fn mmio_base_phys(&self) -> u64 {
        match self {
            Self::VtD(v) => v.mmio_base as u64,
            Self::AmdVi(a) => a.mmio_base as u64,
        }
    }

    #[inline]
    pub fn poll_and_clear_fault(&self) -> Option<DmaFaultRecord> {
        match self {
            Self::VtD(v) => v.poll_and_clear_fault(),
            Self::AmdVi(a) => a.poll_and_clear_fault(),
        }
    }
}

/// Intel VT-d MMIO controller wrapper using strictly volatile 32/64-bit register accesses.
#[derive(Clone, Copy, Debug)]
pub struct VtDController {
    mmio_base: usize,
}

impl VtDController {
    const CAP_REG: usize = 0x0008;
    const ECAP_REG: usize = 0x0010;
    const GCMD_REG: usize = 0x0018;
    const GSTS_REG: usize = 0x001c;
    const RTADDR_REG: usize = 0x0020;
    const CCMD_REG: usize = 0x0028;
    const FSTS_REG: usize = 0x0034;
    const PMEN_REG: usize = 0x0064;

    const GCMD_TE: u32 = 1 << 31;
    const GCMD_SRTP: u32 = 1 << 30;
    const CCMD_ICC: u64 = 1u64 << 63;
    const CCMD_CIRG_GLOBAL: u64 = 1u64 << 61;
    const IOTLB_IVT: u64 = 1u64 << 63;
    const IOTLB_IIRG_GLOBAL: u64 = 1u64 << 60;

    /// # Safety
    /// `mmio_base` must point to a valid, identity-mapped Intel VT-d `DRHD` register block.
    pub const unsafe fn new(mmio_base: usize) -> Self {
        Self { mmio_base }
    }

    pub fn prefers_3_level_agaw(&self) -> bool {
        let cap = self.read64(Self::CAP_REG);
        let sagaw = (cap >> 8) & 0x1f;
        (sagaw & (1 << 2)) == 0 && (sagaw & (1 << 1)) != 0
    }

    pub fn enable_translation(&self, root_table_phys: u64, storage_bytes: &[u8], max_spins: u32) -> bool {
        let ecap = self.read64(Self::ECAP_REG);
        if (ecap & 1) == 0 {
            flush_cachelines(storage_bytes);
        }
        fence(Ordering::SeqCst);

        let active_gsts = self.read32(Self::GSTS_REG) & 0x96ff_ffff;
        self.write64(Self::RTADDR_REG, root_table_phys & !0xfff);
        self.write32(Self::GCMD_REG, active_gsts | Self::GCMD_SRTP);
        if !self.wait_gsts_bit(Self::GCMD_SRTP, true, max_spins) {
            return false;
        }

        self.write64(Self::CCMD_REG, Self::CCMD_ICC | Self::CCMD_CIRG_GLOBAL);
        if !self.wait_clear64(Self::CCMD_REG, Self::CCMD_ICC, max_spins) {
            return false;
        }

        let iro = (((ecap >> 8) & 0x3ff) as usize) * 16;
        self.write64(iro + 0x08, Self::IOTLB_IVT | Self::IOTLB_IIRG_GLOBAL);
        if !self.wait_clear64(iro + 0x08, Self::IOTLB_IVT, max_spins) {
            return false;
        }

        let gsts_now = self.read32(Self::GSTS_REG) & 0x96ff_ffff;
        self.write32(Self::GCMD_REG, gsts_now | Self::GCMD_TE);
        if !self.wait_gsts_bit(Self::GCMD_TE, true, max_spins) {
            return false;
        }
        if (self.read32(Self::PMEN_REG) & (1 << 31)) != 0 {
            self.write32(Self::PMEN_REG, 0);
        }
        true
    }

    pub fn poll_and_clear_fault(&self) -> Option<DmaFaultRecord> {
        let fsts = self.read32(Self::FSTS_REG);
        if (fsts & 0x02) == 0 {
            return None;
        }
        let fri = ((fsts >> 8) & 0xff) as usize;
        let cap = self.read64(Self::CAP_REG);
        let fro = (((cap >> 24) & 0x3ff) as usize) * 16;
        let rec_off = fro + fri * 16;

        let lo = self.read64(rec_off);
        let hi = self.read64(rec_off + 8);
        if (hi & (1u64 << 63)) == 0 {
            return None;
        }
        let source_id = (hi & 0xffff) as u16;
        let fault_page_iova = lo & !0xfff;

        self.write64(rec_off + 8, 1u64 << 63);
        self.write32(Self::FSTS_REG, 0x7d);
        Some(DmaFaultRecord { source_id, fault_page_iova })
    }

    #[inline]
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: `self.mmio_base` was validated by caller of `VtDController::new`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u32) }
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) {
        // SAFETY: `self.mmio_base` was validated by caller of `VtDController::new`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u32, val) }
    }

    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        // SAFETY: `self.mmio_base` was validated by caller of `VtDController::new`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u64) }
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        // SAFETY: `self.mmio_base` was validated by caller of `VtDController::new`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u64, val) }
    }

    fn wait_gsts_bit(&self, mask: u32, want_set: bool, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            let set = (self.read32(Self::GSTS_REG) & mask) != 0;
            if set == want_set {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn wait_clear64(&self, offset: usize, mask: u64, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            if (self.read64(offset) & mask) == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

/// AMD-Vi MMIO, Command Buffer (`INVALIDATE_DEVTAB_ENTRY` / `INVALIDATE_IOMMU_PAGES` / `COMPLETION_WAIT`),
/// and Event Log (`IO_PAGE_FAULT`) controller using strictly volatile accesses.
#[derive(Clone, Copy, Debug)]
pub struct AmdViController {
    mmio_base: usize,
    devtab_phys: u64,
    devtab_pages: usize,
    cmd_buf_phys: u64,
    evt_buf_phys: u64,
}

impl AmdViController {
    pub const DEVTAB_BASE_REG: usize = 0x0000;
    pub const CMDBUF_BASE_REG: usize = 0x0008;
    pub const EVTBUF_BASE_REG: usize = 0x0010;
    pub const CONTROL_REG: usize = 0x0018;
    pub const CMD_HEAD_REG: usize = 0x2000;
    pub const CMD_TAIL_REG: usize = 0x2008;
    pub const EVT_HEAD_REG: usize = 0x2010;
    pub const EVT_TAIL_REG: usize = 0x2018;

    const CTRL_IOMMU_EN: u64 = 1 << 0;
    const CTRL_EVT_LOG_EN: u64 = 1 << 2;
    const CTRL_COHERENT: u64 = 1 << 10;
    const CTRL_CMD_BUF_EN: u64 = 1 << 12;

    // 4 KiB ring = 2^8 (256) x 16-byte entries -> Len encoding `8` in bits 59:56 (AMD-Vi §3.3.2 / §3.3.3).
    const RING_LEN_256_ENTRIES: u64 = 8u64 << 56;
    const RING_OFFSET_MASK: u64 = 0x0ff0;

    // Command opcodes in bits 63:60 of command word 0 (AMD-Vi §2.4):
    const CMD_COMPLETION_WAIT: u64 = 0x1u64 << 60;
    const CMD_INVALIDATE_DEVTAB_ENTRY: u64 = 0x2u64 << 60;
    const CMD_INVALIDATE_IOMMU_PAGES: u64 = 0x3u64 << 60;

    // Event codes in bits 63:60 of event word 0 (AMD-Vi §2.5):
    const EVT_ILLEGAL_DEV_TABLE_ENTRY: u64 = 0x1;
    const EVT_IO_PAGE_FAULT: u64 = 0x2;

    /// # Safety
    /// `mmio_base` must point to a valid identity-mapped AMD-Vi `IVHD` MMIO block, and
    /// `devtab_phys`, `cmd_buf_phys`, and `evt_buf_phys` must point to 4 KiB-aligned pages inside `AmdViTableStorage`.
    pub const unsafe fn new(
        mmio_base: usize,
        devtab_phys: u64,
        devtab_pages: usize,
        cmd_buf_phys: u64,
        evt_buf_phys: u64,
    ) -> Self {
        Self { mmio_base, devtab_phys, devtab_pages, cmd_buf_phys, evt_buf_phys }
    }

    /// Programs `DEVTAB_BASE`, `CMDBUF_BASE`, and `EVTBUF_BASE`, enables `IommuEn | EvtLogEn | Coherent | CmdBufEn`,
    /// enqueues `INVALIDATE_DEVTAB_ENTRY` + `INVALIDATE_IOMMU_PAGES (PDE|S)` + `COMPLETION_WAIT (f=1)`,
    /// and waits for `CMD_HEAD` to catch up to `CMD_TAIL`.
    pub fn enable_translation(
        &self,
        nic_bdf: PciBdf,
        domain_id: u16,
        storage_bytes: &[u8],
        max_spins: u32,
        step_hw_hook: impl FnMut(),
    ) -> bool {
        self.enable_translation_multi(&[(nic_bdf, domain_id)], storage_bytes, max_spins, step_hw_hook)
    }

    /// Invalidate every active device and domain, then wait on one completion fence.
    pub fn enable_translation_multi(
        &self,
        domains: &[(PciBdf, u16)],
        storage_bytes: &[u8],
        max_spins: u32,
        mut step_hw_hook: impl FnMut(),
    ) -> bool {
        if domains.is_empty() || domains.len() > crate::dma::MAX_ISOLATED_NICS + 1
            || self.devtab_pages == 0 || self.devtab_pages > 512
            || domains.iter().any(|(bdf, id)| *id == 0 || usize::from(bdf.source_id()) >= self.devtab_pages * 128)
        {
            return false;
        }
        flush_cachelines(storage_bytes);
        fence(Ordering::SeqCst);

        // Quiesce rings and translation before reprogramming base pointers.
        let old_ctrl = self.read64(Self::CONTROL_REG);
        self.write64(
            Self::CONTROL_REG,
            old_ctrl & !(Self::CTRL_IOMMU_EN | Self::CTRL_CMD_BUF_EN | Self::CTRL_EVT_LOG_EN),
        );

        let size_bits = ((self.devtab_pages - 1) as u64) & 0x1ff;
        self.write64(Self::DEVTAB_BASE_REG, (self.devtab_phys & 0x000f_ffff_ffff_f000) | size_bits);
        self.write64(Self::CMD_HEAD_REG, 0);
        self.write64(Self::CMD_TAIL_REG, 0);
        self.write64(Self::EVT_HEAD_REG, 0);
        self.write64(Self::EVT_TAIL_REG, 0);
        self.write64(Self::CMDBUF_BASE_REG, (self.cmd_buf_phys & 0x000f_ffff_ffff_f000) | Self::RING_LEN_256_ENTRIES);
        self.write64(Self::EVTBUF_BASE_REG, (self.evt_buf_phys & 0x000f_ffff_ffff_f000) | Self::RING_LEN_256_ENTRIES);
        fence(Ordering::SeqCst);

        self.write64(
            Self::CONTROL_REG,
            Self::CTRL_IOMMU_EN | Self::CTRL_EVT_LOG_EN | Self::CTRL_COHERENT | Self::CTRL_CMD_BUF_EN,
        );

        let cmd_ptr = self.cmd_buf_phys as *mut u64;
        // SAFETY: At most five pairs and one completion (176 bytes) in
        // the 4096-byte command page. The tail is published last.
        unsafe {
            for (i, &(bdf, id)) in domains.iter().enumerate() {
                let ptr = cmd_ptr.add(i * 4);
                write_volatile(ptr, Self::CMD_INVALIDATE_DEVTAB_ENTRY | u64::from(bdf.source_id()));
                write_volatile(ptr.add(1), 0);
                write_volatile(ptr.add(2), Self::CMD_INVALIDATE_IOMMU_PAGES | (u64::from(id) << 32));
                write_volatile(ptr.add(3), 0x7fff_ffff_ffff_f003);
            }
            let last = cmd_ptr.add(domains.len() * 4);
            write_volatile(last, Self::CMD_COMPLETION_WAIT | (1 << 2));
            write_volatile(last.add(1), 0);
        }
        let tail = (domains.len() as u64 * 2 + 1) * 16;
        fence(Ordering::SeqCst);
        self.write64(Self::CMD_TAIL_REG, tail);

        step_hw_hook();

        for _ in 0..max_spins {
            if (self.read64(Self::CMD_HEAD_REG) & Self::RING_OFFSET_MASK) == tail {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Drains the AMD-Vi Event Log ring (`EVT_HEAD..EVT_TAIL`), returning the first `IO_PAGE_FAULT`
    /// (or `ILLEGAL_DEV_TABLE_ENTRY`) record observed and advancing `EVT_HEAD`.
    pub fn poll_and_clear_fault(&self) -> Option<DmaFaultRecord> {
        let mut head = self.read64(Self::EVT_HEAD_REG) & Self::RING_OFFSET_MASK;
        let tail = self.read64(Self::EVT_TAIL_REG) & Self::RING_OFFSET_MASK;
        if head == tail {
            return None;
        }

        let evt_base = self.evt_buf_phys as *mut u64;
        let mut found: Option<DmaFaultRecord> = None;

        while head != tail {
            let u64_idx = (head as usize) / 8;
            // SAFETY: `head` is masked to `0x0ff0` (`0..=4080`), strictly within the 4 KiB `evt_buf` page.
            let (w0, w1) = unsafe {
                let a = read_volatile(evt_base.add(u64_idx));
                let b = read_volatile(evt_base.add(u64_idx + 1));
                write_volatile(evt_base.add(u64_idx), 0);
                write_volatile(evt_base.add(u64_idx + 1), 0);
                (a, b)
            };
            head = (head + 16) & Self::RING_OFFSET_MASK;
            self.write64(Self::EVT_HEAD_REG, head);

            let code = (w0 >> 60) & 0xf;
            if found.is_none() && (code == Self::EVT_IO_PAGE_FAULT || code == Self::EVT_ILLEGAL_DEV_TABLE_ENTRY) {
                found = Some(DmaFaultRecord { source_id: (w0 & 0xffff) as u16, fault_page_iova: w1 & !0xfff });
            }
        }
        found
    }

    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        // SAFETY: `self.mmio_base` was validated by caller of `AmdViController::new`.
        unsafe { read_volatile((self.mmio_base + offset) as *const u64) }
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        // SAFETY: `self.mmio_base` was validated by caller of `AmdViController::new`.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u64, val) }
    }
}

#[inline]
fn flush_cachelines(bytes: &[u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        let start = bytes.as_ptr() as usize;
        let end = start.saturating_add(bytes.len());
        let mut addr = start & !63usize;
        while addr < end {
            // SAFETY: `clflush` evicts cachelines of readable table storage without SSE intrinsics.
            unsafe {
                core::arch::asm!(
                    "clflush [{p}]",
                    p = in(reg) addr,
                    options(nostack, preserves_flags),
                );
            }
            addr = addr.saturating_add(64);
        }
        // SAFETY: `sfence` serializes cacheline flushes before MMIO doorbell writes without SSE intrinsics.
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = bytes;
    }
}
