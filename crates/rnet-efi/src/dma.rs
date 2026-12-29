#![forbid(unsafe_code)]
//! Disjoint IOVA layout and page-permission map for the 2 MiB NIC DMA Bounce Arena.

/// 4 KiB hardware page size.
pub const PAGE_SIZE: usize = 4096;

/// Number of RX and TX descriptors in Queue 0 (`256 × 16 B = 4096 B` = 1 page per ring).
pub const RING_DESC_COUNT: usize = 256;

/// Fixed byte capacity of each RX and TX bounce slot (`2048 B`, 2 slots per 4 KiB page).
pub const BOUNCE_SLOT_SIZE: usize = 2048;

/// Non-identity base IOVA mapped for the NIC (`256 MiB`).
/// Using a non-identity base ensures any accidental raw-physical-pointer bug faults immediately.
pub const ARENA_IOVA_BASE: u64 = 0x1000_0000;

/// Deliberately unmapped canary IOVA used during the boot-time IOMMU fault negative control.
pub const FAULT_PROBE_IOVA: u64 = 0xDEAD_0000;

/// Page index `0`: RX Descriptor Ring (`4096 B`, IOMMU `Read | Write`).
pub const RX_RING_PAGE_OFFSET: usize = 0;
/// Page index `1`: TX Descriptor Ring (`4096 B`, IOMMU `Read | Write` for NIC `DD` status writeback).
pub const TX_RING_PAGE_OFFSET: usize = 1;
/// Pages `2..130` (`128` pages = `512 KiB`): `256` RX payload bounce slots (`Read | Write`).
pub const RX_SLOTS_START_PAGE: usize = 2;
pub const RX_SLOTS_PAGE_COUNT: usize = (RING_DESC_COUNT * BOUNCE_SLOT_SIZE) / PAGE_SIZE;
/// Pages `130..258` (`128` pages = `512 KiB`): `256` TX payload bounce slots (`Read`-ONLY!).
pub const TX_SLOTS_START_PAGE: usize = RX_SLOTS_START_PAGE + RX_SLOTS_PAGE_COUNT;
pub const TX_SLOTS_PAGE_COUNT: usize = (RING_DESC_COUNT * BOUNCE_SLOT_SIZE) / PAGE_SIZE;

/// Total 4 KiB pages mapped inside the NIC's IOMMU domain (`258` pages = `1,056,768` bytes).
pub const ARENA_MAPPED_PAGES: usize = TX_SLOTS_START_PAGE + TX_SLOTS_PAGE_COUNT;

/// Total physical bytes to allocate via UEFI `AllocatePages` for the bounce arena (`2 MiB`, leaving guard room).
pub const ARENA_ALLOC_PAGES: usize = 512;

/// Per-page DMA access permission programmed into VT-d SLPT and AMD-Vi I/O page tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaPerm {
    /// Unmapped guard page (`Present = 0`).
    None,
    /// NIC can read (TX payload slots), never write.
    ReadOnly,
    /// NIC can read and write (descriptor rings and RX payload slots).
    ReadWrite,
}

/// Computes the physical and IOVA coordinates for every ring and bounce slot from `arena_phys_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceArenaLayout {
    pub phys_base: u64,
    pub iova_base: u64,
}

impl BounceArenaLayout {
    /// Constructs a layout rooted at a 4 KiB-aligned `phys_base`.
    pub const fn new(phys_base: u64) -> Option<Self> {
        if phys_base == 0 || (phys_base & 0xfff) != 0 {
            return None;
        }
        Some(Self { phys_base, iova_base: ARENA_IOVA_BASE })
    }

    /// Returns `(phys_addr, iova_addr, DmaPerm)` for page `page_idx` (`0..ARENA_ALLOC_PAGES`).
    #[inline]
    pub const fn page_mapping(&self, page_idx: usize) -> (u64, u64, DmaPerm) {
        let byte_off = (page_idx as u64) * (PAGE_SIZE as u64);
        let phys = self.phys_base + byte_off;
        let iova = self.iova_base + byte_off;
        let perm = if page_idx < TX_SLOTS_START_PAGE {
            DmaPerm::ReadWrite
        } else if page_idx < ARENA_MAPPED_PAGES {
            DmaPerm::ReadOnly
        } else {
            DmaPerm::None
        };
        (phys, iova, perm)
    }

    #[inline]
    pub const fn rx_ring_phys(&self) -> u64 {
        self.phys_base + (RX_RING_PAGE_OFFSET as u64) * (PAGE_SIZE as u64)
    }

    #[inline]
    pub const fn rx_ring_iova(&self) -> u64 {
        self.iova_base + (RX_RING_PAGE_OFFSET as u64) * (PAGE_SIZE as u64)
    }

    #[inline]
    pub const fn tx_ring_phys(&self) -> u64 {
        self.phys_base + (TX_RING_PAGE_OFFSET as u64) * (PAGE_SIZE as u64)
    }

    #[inline]
    pub const fn tx_ring_iova(&self) -> u64 {
        self.iova_base + (TX_RING_PAGE_OFFSET as u64) * (PAGE_SIZE as u64)
    }

    #[inline]
    pub const fn rx_slot_phys(&self, slot: usize) -> Option<u64> {
        if slot >= RING_DESC_COUNT {
            return None;
        }
        Some(
            self.phys_base
                + (RX_SLOTS_START_PAGE as u64) * (PAGE_SIZE as u64)
                + (slot as u64) * (BOUNCE_SLOT_SIZE as u64),
        )
    }

    #[inline]
    pub const fn rx_slot_iova(&self, slot: usize) -> Option<u64> {
        if slot >= RING_DESC_COUNT {
            return None;
        }
        Some(
            self.iova_base
                + (RX_SLOTS_START_PAGE as u64) * (PAGE_SIZE as u64)
                + (slot as u64) * (BOUNCE_SLOT_SIZE as u64),
        )
    }

    #[inline]
    pub const fn tx_slot_phys(&self, slot: usize) -> Option<u64> {
        if slot >= RING_DESC_COUNT {
            return None;
        }
        Some(
            self.phys_base
                + (TX_SLOTS_START_PAGE as u64) * (PAGE_SIZE as u64)
                + (slot as u64) * (BOUNCE_SLOT_SIZE as u64),
        )
    }

    #[inline]
    pub const fn tx_slot_iova(&self, slot: usize) -> Option<u64> {
        if slot >= RING_DESC_COUNT {
            return None;
        }
        Some(
            self.iova_base
                + (TX_SLOTS_START_PAGE as u64) * (PAGE_SIZE as u64)
                + (slot as u64) * (BOUNCE_SLOT_SIZE as u64),
        )
    }
}

pub const MAX_ISOLATED_NICS: usize = 4;
pub const MAX_AUX_DEVICES: usize = 4;
pub const MAX_DMA_DEVICES: usize = MAX_ISOLATED_NICS + MAX_AUX_DEVICES;
pub const AUX_DMA_IOVA_BASE: u64 = 0x1100_0000;
impl BounceArenaLayout {
    pub const fn for_port(phys_base: u64, port: usize) -> Option<Self> {
        if port >= MAX_ISOLATED_NICS || phys_base == 0 || phys_base % 4096 != 0 || phys_base > (1u64 << 52) - 0x200000 {
            return None;
        }
        Some(Self { phys_base, iova_base: ARENA_IOVA_BASE + (port as u64) * 0x400000 })
    }
}
/// One auxiliary 2 MiB window. Only the leading control pages allow writes.
#[derive(Clone, Copy, Debug)]
pub struct AuxDmaRegion {
    pub(crate) iova: u64,
    pub(crate) phys: u64,
    pub(crate) pages: usize,
    pub(crate) writable: usize,
}
impl AuxDmaRegion {
    /// Slot zero preserves the existing HDA address. Each slot owns one leaf table.
    pub const fn for_slot(slot: usize, phys: u64, pages: usize, writable: usize) -> Option<Self> {
        if slot >= MAX_AUX_DEVICES {
            return None;
        }
        Self::new(phys, AUX_DMA_IOVA_BASE + slot as u64 * 0x20_0000, pages, writable)
    }
    pub const fn new(phys: u64, iova: u64, pages: usize, writable: usize) -> Option<Self> {
        if iova < AUX_DMA_IOVA_BASE
            || iova >= AUX_DMA_IOVA_BASE + MAX_AUX_DEVICES as u64 * 0x20_0000
            || iova % 0x20_0000 != 0
            || phys == 0
            || phys % 4096 != 0
            || pages == 0
            || pages > 512
            || writable > pages
            || phys > (1u64 << 52) - pages as u64 * 4096
        {
            return None;
        }
        Some(Self { phys, iova, pages, writable })
    }
    pub const fn page_mapping(&self, index: usize) -> Option<(u64, u64, DmaPerm)> {
        if index >= self.pages {
            return None;
        }
        let delta = index as u64 * 4096;
        Some((
            self.phys + delta,
            self.iova + delta,
            if index < self.writable { DmaPerm::ReadWrite } else { DmaPerm::ReadOnly },
        ))
    }
}
