//! Per-requester translation tables for up to four NICs and one auxiliary
//! controller. Physical and device addresses must be disjoint across windows.
use super::PageTablePage as Page;
use crate::acpi::PciBdf;
use crate::dma::{
    AuxDmaRegion, BounceArenaLayout, ARENA_ALLOC_PAGES, ARENA_MAPPED_PAGES, AUX_DMA_IOVA_BASE, MAX_ISOLATED_NICS,
};

const DEVICES: usize = MAX_ISOLATED_NICS + 1;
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

#[derive(Clone, Copy)]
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
fn windows<const N: usize>(
    storage: u64,
    size: usize,
    ports: &[NicIommuPort],
    aux: Option<AuxIommuDevice>,
) -> Option<[Option<Window>; DEVICES]> {
    if ports.is_empty() || ports.len() > N || N > MAX_ISOLATED_NICS || storage == 0 || storage % P != 0 {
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
    if let Some(a) = aux {
        result[ports.len()] = Some(Window {
            bdf: a.bdf,
            phys: a.region.phys,
            iova: AUX_DMA_IOVA_BASE,
            pages: a.region.pages,
            writable: a.region.writable,
            reserved: a.region.pages,
        });
    }
    for (i, w) in result.iter().flatten().enumerate() {
        if w.bdf.segment != ports[0].bdf.segment
            || w.bdf.device >= 32
            || w.bdf.function >= 8
            || (w.phys < stop && storage < w.end())
        {
            return None;
        }
        for prior in result[..i].iter().flatten() {
            if w.bdf == prior.bdf || (w.phys < prior.end() && prior.phys < w.end()) {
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
pub struct MultiPortVtDTableStorage<const N: usize> {
    root: Page,
    contexts: [Page; DEVICES],
    trees: [Tree; N],
    aux: Tree,
}
impl<const N: usize> MultiPortVtDTableStorage<N> {
    pub fn populate(
        &mut self,
        base: u64,
        ports: &[NicIommuPort],
        aux: Option<AuxIommuDevice>,
        three_level: bool,
    ) -> bool {
        self.root.clear_in_place();
        let Some(devices) = windows::<N>(base, core::mem::size_of::<Self>(), ports, aux) else { return false };
        for c in &mut self.contexts {
            c.clear_in_place()
        }
        for t in self.trees.iter_mut().chain(core::iter::once(&mut self.aux)) {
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
            let entry = &mut self.contexts[ctx].entries;
            entry[slot] = (tree + if three_level { P } else { 0 }) | 1;
            entry[slot + 1] = (((i + 1) as u64) << 8) | if three_level { 1 } else { 2 };
            self.trees.get_mut(i).unwrap_or(&mut self.aux).map(tree, *w, false);
        }
        true
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct MultiPortAmdViTableStorage<const N: usize, const D: usize> {
    devices: [Page; D],
    blocked: Page,
    trees: [Tree; N],
    aux: Tree,
    cmd: Page,
    event: Page,
}
impl<const N: usize, const D: usize> MultiPortAmdViTableStorage<N, D> {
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
        if D == 0 || D > 512 {
            return 0;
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
        for t in self.trees.iter_mut().chain(core::iter::once(&mut self.aux)) {
            for page in &mut t.0 {
                page.clear_in_place()
            }
        }
        let Some(devices) = windows::<N>(base, core::mem::size_of::<Self>(), ports, aux) else { return 0 };
        let count = ports.len() + usize::from(aux.is_some());
        if active.len() < count || devices.iter().flatten().any(|w| usize::from(w.bdf.source_id()) >= D * 128) {
            return 0;
        }
        for (i, w) in devices.iter().flatten().enumerate() {
            let tree = blocked + P + i as u64 * 4 * P;
            self.trees.get_mut(i).unwrap_or(&mut self.aux).map(tree, *w, true);
            let id = usize::from(w.bdf.source_id());
            let entry = &mut self.devices[id / 128].entries;
            let offset = (id % 128) * 4;
            entry[offset] = tree | MODE4 | IR | IW;
            entry[offset + 1] = (i + 1) as u64;
            active[i] = (w.bdf, (i + 1) as u16);
        }
        count
    }
}
