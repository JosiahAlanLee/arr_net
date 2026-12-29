//! Per-requester translation tables for up to four NICs and four auxiliary
//! controllers. Physical and device addresses must be disjoint across windows.
use super::PageTablePage as Page;
use crate::acpi::PciBdf;
use crate::dma::{
    AuxDmaRegion, BounceArenaLayout, ARENA_ALLOC_PAGES, ARENA_MAPPED_PAGES, MAX_AUX_DEVICES, MAX_DMA_DEVICES,
    MAX_ISOLATED_NICS,
};

const DEVICES: usize = MAX_DMA_DEVICES;
const P: u64 = 4096;
const IR: u64 = 1 << 61;
const IW: u64 = 1 << 62;
const MODE4: u64 = 3 | (4 << 9);

#[derive(Clone, Copy, Debug)]
pub struct NicIommuPort {
    pub bdf: PciBdf,
    pub arena: BounceArenaLayout,
}
#[derive(Clone, Copy, Debug)]
pub struct AuxIommuDevice {
    pub bdf: PciBdf,
    pub region: AuxDmaRegion,
}

#[derive(Clone, Copy, Debug)]
struct Window {
    bdf: PciBdf,
    phys: u64,
    iova: u64,
    pages: usize,
    writable: usize,
    reserved: usize,
}
impl Window {
    fn end(self) -> u64 {
        self.phys + self.reserved as u64 * P
    }
}
fn windows<const N: usize, const A: usize>(
    storage: u64,
    size: usize,
    ports: &[NicIommuPort],
    aux: &[AuxIommuDevice],
) -> Option<[Option<Window>; DEVICES]> {
    if (ports.is_empty() && aux.is_empty())
        || aux.len() > A
        || A > MAX_AUX_DEVICES
        || ports.len() > N
        || N > MAX_ISOLATED_NICS
        || storage == 0
        || storage % P != 0
    {
        return None;
    }
    let stop = storage.checked_add(size as u64)?;
    if stop > 1 << 52 {
        return None;
    }
    let mut result = [None; DEVICES];
    for (i, port) in ports.iter().enumerate() {
        if BounceArenaLayout::for_port(port.arena.phys_base, i)? != port.arena {
            return None;
        }
        result[i] = Some(Window {
            bdf: port.bdf,
            phys: port.arena.phys_base,
            iova: port.arena.iova_base,
            pages: ARENA_MAPPED_PAGES,
            writable: crate::dma::TX_SLOTS_START_PAGE,
            reserved: ARENA_ALLOC_PAGES,
        });
    }
    for (i, a) in aux.iter().enumerate() {
        result[ports.len() + i] = Some(Window {
            bdf: a.bdf,
            phys: a.region.phys,
            iova: a.region.iova,
            pages: a.region.pages,
            writable: a.region.writable,
            reserved: a.region.pages,
        });
    }
    for (i, w) in result.iter().flatten().enumerate() {
        if w.bdf.segment != result[0]?.bdf.segment
            || w.bdf.device >= 32
            || w.bdf.function >= 8
            || (w.phys < stop && storage < w.end())
        {
            return None;
        }
        for prior in result[..i].iter().flatten() {
            if w.iova == prior.iova || w.bdf == prior.bdf || (w.phys < prior.end() && prior.phys < w.end()) {
                return None;
            }
        }
    }
    Some(result)
}

// Each window fits below 1 GiB and in a single aligned 2 MiB leaf table.
#[repr(C)]
#[derive(Debug)]
struct Tree([Page; 4]);
impl Tree {
    fn map(&mut self, base: u64, w: Window, amd: bool) {
        for (i, t) in self.0.iter_mut().enumerate().take(3) {
            let idx = if i == 2 { (w.iova >> 21) as usize } else { 0 };
            let flags = if amd { 1 | IR | IW | ((3 - i as u64) << 9) } else { 3 };
            t.entries[idx] = (base + (i + 1) as u64 * P) | flags;
        }
        for i in 0..w.pages {
            let writable = i < w.writable;
            let flags = if amd {
                1 | IR | if writable { IW } else { 0 }
            } else if writable {
                3
            } else {
                1
            };
            self.0[3].entries[i] = (w.phys + i as u64 * P) | flags;
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct MultiPortVtDTableStorage<const N: usize, const A: usize = 1> {
    root: Page,
    contexts: [Page; MAX_ISOLATED_NICS],
    extra: [Page; A],
    trees: [Tree; N],
    aux: [Tree; A],
}
impl<const N: usize, const A: usize> MultiPortVtDTableStorage<N, A> {
    pub fn populate(
        &mut self,
        base: u64,
        ports: &[NicIommuPort],
        aux: Option<AuxIommuDevice>,
        three_level: bool,
    ) -> bool {
        self.prepare(base, ports, aux.as_slice(), three_level).is_some()
    }
    pub fn prepare(
        &mut self,
        base: u64,
        ports: &[NicIommuPort],
        aux: &[AuxIommuDevice],
        three_level: bool,
    ) -> Option<PreparedDomains<'_>> {
        self.root.clear_in_place();
        let devices = windows::<N, A>(base, core::mem::size_of::<Self>(), ports, aux)?;
        for c in self.contexts.iter_mut().chain(self.extra.iter_mut()) {
            c.clear_in_place()
        }
        for t in self.trees.iter_mut().chain(self.aux.iter_mut()) {
            for page in &mut t.0 {
                page.clear_in_place()
            }
        }
        let trees = base + core::mem::offset_of!(Self, trees) as u64;
        for (i, w) in devices.iter().flatten().enumerate() {
            let bus = w.bdf.bus as usize;
            // Multiple functions on the same bus must share its context page.
            let ctx = devices[..i].iter().position(|d| d.is_some_and(|v| v.bdf.bus == w.bdf.bus)).unwrap_or(i);
            self.root.entries[bus * 2] = (base + (ctx + 1) as u64 * P) | 1;
            let tree = trees + i as u64 * 4 * P;
            let slot = usize::from(w.bdf.devfn()) * 2;
            let entry = &mut self.contexts.iter_mut().chain(self.extra.iter_mut()).nth(ctx)?.entries;
            entry[slot] = (tree + if three_level { P } else { 0 }) | 1;
            entry[slot + 1] = (((i + 1) as u64) << 8) | if three_level { 1 } else { 2 };
            self.trees.iter_mut().chain(self.aux.iter_mut()).nth(i)?.map(tree, *w, false);
        }
        Some(PreparedDomains::new(devices, self))
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct MultiPortAmdViTableStorage<const N: usize, const D: usize, const A: usize = 1> {
    devices: [Page; D],
    blocked: Page,
    trees: [Tree; N],
    aux: [Tree; A],
    cmd: Page,
    event: Page,
}
impl<const N: usize, const D: usize, const A: usize> MultiPortAmdViTableStorage<N, D, A> {
    pub const fn cmd_buf_phys(base: u64) -> u64 {
        base + core::mem::offset_of!(Self, cmd) as u64
    }
    pub const fn evt_buf_phys(base: u64) -> u64 {
        base + core::mem::offset_of!(Self, event) as u64
    }
    pub fn populate(
        &mut self,
        base: u64,
        ports: &[NicIommuPort],
        aux: Option<AuxIommuDevice>,
        active: &mut [(PciBdf, u16)],
    ) -> usize {
        let Some(plan) = self.prepare(base, ports, aux.as_slice()) else { return 0 };
        let count = plan.domains().len();
        if active.len() < count {
            // Rebuild the blocked table on output capacity failure.
            let _ = self.prepare(base, &[], &[]);
            return 0;
        }
        active[..count].copy_from_slice(plan.domains());
        count
    }
    pub fn prepare(
        &mut self,
        base: u64,
        ports: &[NicIommuPort],
        aux: &[AuxIommuDevice],
    ) -> Option<PreparedDomains<'_>> {
        if D == 0 || D > 512 {
            return None;
        }
        let blocked = base.wrapping_add(D as u64 * P);
        self.blocked.clear_in_place();
        self.cmd.clear_in_place();
        self.event.clear_in_place();
        for page in &mut self.devices {
            for entry in page.entries.chunks_exact_mut(4) {
                entry.copy_from_slice(&[blocked | MODE4, 0xffff, 0, 0]);
            }
        }
        for t in self.trees.iter_mut().chain(self.aux.iter_mut()) {
            for page in &mut t.0 {
                page.clear_in_place()
            }
        }
        let devices = windows::<N, A>(base, core::mem::size_of::<Self>(), ports, aux)?;
        if devices.iter().flatten().any(|w| usize::from(w.bdf.source_id()) >= D * 128) {
            return None;
        }
        for (i, w) in devices.iter().flatten().enumerate() {
            let tree = blocked + P + i as u64 * 4 * P;
            self.trees.iter_mut().chain(self.aux.iter_mut()).nth(i)?.map(tree, *w, true);
            let id = usize::from(w.bdf.source_id());
            let entry = &mut self.devices[id / 128].entries;
            let offset = (id % 128) * 4;
            entry[offset] = tree | MODE4 | IR | IW;
            entry[offset + 1] = (i + 1) as u64;
        }
        Some(PreparedDomains::new(devices, self))
    }
}

/// Exclusive borrow of offline tables. Keep backing allocations pinned until reset.
/// Preparation validates layout, not PCI topology or firmware handoff.
#[derive(Debug)]
pub struct PreparedDomains<'a> {
    windows: [Option<Window>; DEVICES],
    ids: [(PciBdf, u16); DEVICES],
    count: usize,
    tables: core::marker::PhantomData<&'a mut ()>,
}
impl<'a> PreparedDomains<'a> {
    fn new(windows: [Option<Window>; DEVICES], _tables: &'a mut impl Sized) -> Self {
        let mut ids = [(PciBdf::new(0, 0, 0, 0), 0); DEVICES];
        let mut count = 0;
        for w in windows.iter().flatten() {
            ids[count] = (w.bdf, count as u16 + 1);
            count += 1;
        }
        Self { windows, ids, count, tables: core::marker::PhantomData }
    }
    pub fn domains(&self) -> &[(PciBdf, u16)] {
        &self.ids[..self.count]
    }
    /// The trusted backend must confirm translation and invalidation completion.
    /// On failure leave all bus masters off and pin storage until reset.
    pub fn activate(self, enable: impl FnOnce(&[(PciBdf, u16)]) -> bool) -> Option<ActiveDomains<'a>> {
        if !enable(self.domains()) {
            return None;
        }
        Some(ActiveDomains(self))
    }
}

/// Each requester may be claimed once per activation. No live recycling.
#[derive(Debug)]
pub struct ActiveDomains<'a>(PreparedDomains<'a>);
impl<'a> ActiveDomains<'a> {
    pub fn claim(&mut self, bdf: PciBdf) -> Option<DeviceLease<'a>> {
        let slot = self.0.windows.iter_mut().find(|w| w.is_some_and(|v| v.bdf == bdf))?;
        Some(DeviceLease { window: slot.take()?, tables: core::marker::PhantomData })
    }
}

/// Non-copyable authority for one static window. Dropping never frees DMA memory.
#[must_use]
#[derive(Debug)]
pub struct DeviceLease<'a> {
    window: Window,
    tables: core::marker::PhantomData<&'a mut ()>,
}
impl DeviceLease<'_> {
    pub fn requester(&self) -> PciBdf {
        self.window.bdf
    }
    /// Check the complete descriptor span, including a possible permission boundary.
    pub fn checked_iova(&self, offset: usize, len: usize, device_writes: bool) -> Option<u64> {
        let pages = if device_writes { self.window.writable } else { self.window.pages };
        if len == 0 || offset.checked_add(len)? > pages * 4096 {
            return None;
        }
        self.window.iova.checked_add(offset as u64)
    }
    /// Consume authority on shutdown. Attempt master disable even if draining failed.
    /// Both outcomes retain mappings and memory until reset.
    pub fn stop(
        self,
        drain: impl FnOnce(PciBdf) -> bool,
        disable_and_verify: impl FnOnce(PciBdf) -> bool,
    ) -> StopOutcome {
        let idle = drain(self.requester());
        let disabled = disable_and_verify(self.requester());
        if idle && disabled {
            StopOutcome::StoppedPinned
        } else {
            StopOutcome::Quarantined
        }
    }
}
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum StopOutcome {
    StoppedPinned,
    Quarantined,
}
