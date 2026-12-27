use rnet_efi::{
    acpi::{McfgRegion, PciBdf},
    alloc_arena::ReclaimingArenaAllocator,
    dma::*,
    iommu::*,
    pci::*,
};
use std::alloc::{GlobalAlloc, Layout};

#[test]
fn reclaim_mixed_aligned_blocks_and_recover_after_oom() {
    let mut backing = vec![0u8; 65536 + 32];
    let arena = ReclaimingArenaAllocator::uninitialized();
    let base = backing.as_mut_ptr() as usize + 1;
    // SAFETY: backing stays live and exclusive throughout this test.
    unsafe {
        arena.init(base, 65536);
    }
    let mut seed = 9u32;
    let mut slots: [Option<(*mut u8, Layout, u8)>; 64] = [None; 64];
    for step in 0..20000 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let slot = &mut slots[(seed >> 24) as usize % 64];
        if let Some((p, l, byte)) = slot.take() {
            // SAFETY: every slot corresponds to one outstanding allocation.
            unsafe {
                assert!(std::slice::from_raw_parts(p as *const u8, l.size()).iter().all(|v| *v == byte));
                arena.dealloc(p, l);
            }
        } else {
            let l = Layout::from_size_align(1 + seed as usize % 6051, 1 << ((seed >> 12) % 13)).unwrap();
            let p = unsafe { arena.alloc(l) };
            if !p.is_null() {
                assert_eq!(p as usize % l.align(), 0);
                assert!(p as usize >= base && p as usize + l.size() <= base + 65536);
                unsafe {
                    p.write_bytes(step as u8, l.size());
                }
                *slot = Some((p, l, step as u8));
            }
        }
        let s = arena.stats();
        assert_eq!(
            s.capacity_bytes,
            s.live_bytes + s.large_free_bytes + s.slab_cached_bytes + s.unallocated_tail_bytes
        );
    }
    for (p, l, _) in slots.into_iter().flatten() {
        unsafe { arena.dealloc(p, l) }
    }
    let s = arena.stats();
    assert_eq!(s.live_bytes, 0);
    assert_eq!(s.alloc_count, s.dealloc_count);
    assert!(s.oom_failures > 0);
    let l = Layout::from_size_align(s.capacity_bytes, 16).unwrap();
    unsafe {
        let whole = arena.alloc(l);
        assert!(!whole.is_null());
        arena.dealloc(whole, l);
    }
}

#[test]
fn scan_returns_devices_in_order_with_bounded_output() {
    let mut bus = vec![0u32; 1 << 18];
    for i in [1, 3, 5] {
        bus[i * 8192] = 0x125c8086;
        bus[i * 8192 + 4] = 0x2000_0000 + (i as u32) * 0x10000;
    }
    let m = McfgRegion { segment: 0, ecam_base_phys: bus.as_ptr() as u64, start_bus: 0, end_bus: 0 };
    // SAFETY: the entire bus window is backed by the vector.
    unsafe {
        let mut ports = [scan_ecam_for_nic(m).unwrap(); 2];
        assert_eq!(scan_ecam_for_nics(m, &mut []), 0);
        assert_eq!(scan_ecam_for_nics(m, &mut ports), 2);
        assert_eq!(ports.map(|n| n.bdf.device), [1, 3]);
    }
}

type Intel = MultiPortVtDTableStorage<4>;
type Amd = MultiPortAmdViTableStorage<4, 512>;
const TABLE: u64 = 0x4000_0000;
const MASK: u64 = 0x000f_ffff_ffff_f000;

fn read(words: &[u64], page: u64, slot: usize) -> u64 {
    let offset = ((page & MASK) - TABLE) / 8;
    words[offset as usize + slot]
}
fn check_tree(
    words: &[u64],
    mut root: u64,
    amd: bool,
    levels: usize,
    base: u64,
    phys: u64,
    first_ro: usize,
    count: usize,
) {
    for level in (1..levels).rev() {
        let index = (base >> (12 + level * 9)) as usize & 511;
        let other = if index == 128 { 136 } else { 128 };
        if level == 1 {
            assert_eq!(read(words, root, other), 0);
        }
        root = read(words, root, index);
        assert_ne!(root & 1, 0);
    }
    for i in 0..512 {
        let pte = read(words, root, i);
        if i >= count {
            assert_eq!(pte, 0);
            continue;
        }
        assert_eq!(pte & MASK, phys + 4096 * i as u64);
        assert_ne!(pte & 1, 0);
        assert_eq!(pte & (if amd { 1 << 62 } else { 2 }) != 0, i < first_ro);
    }
}

#[test]
fn independent_domains_for_two_functions_and_high_bus_audio() {
    let nics = [0, 1].map(|i| NicIommuPort {
        bdf: PciBdf::new(0, 3, 1, i),
        arena: BounceArenaLayout::for_port(0x2000000 + u64::from(i) * 0x200000, i as usize).unwrap(),
    });
    let audio = AuxIommuDevice {
        bdf: PciBdf::new(0, 255, 31, 7),
        region: AuxDmaRegion::new(0x3000000, AUX_DMA_IOVA_BASE, 3, 1).unwrap(),
    };
    // SAFETY: both repr(C) table sets consist solely of page-aligned arrays of u64.
    let mut intel = unsafe { Box::from_raw(std::alloc::alloc_zeroed(Layout::new::<Intel>()).cast::<Intel>()) };
    let mut amd = unsafe { Box::from_raw(std::alloc::alloc_zeroed(Layout::new::<Amd>()).cast::<Amd>()) };
    let mut domains = [(PciBdf::new(0, 0, 0, 0), 0); 5];
    assert_eq!(amd.populate(TABLE, &nics, Some(audio), &mut domains), 3);
    let aw = unsafe { std::slice::from_raw_parts((&*amd as *const Amd).cast::<u64>(), size_of::<Amd>() / 8) };
    for three in [true, false] {
        assert!(intel.populate(TABLE, &nics, Some(audio), three));
        let iw = unsafe { std::slice::from_raw_parts((&*intel as *const Intel).cast::<u64>(), size_of::<Intel>() / 8) };
        for (i, bdf) in [nics[0].bdf, nics[1].bdf, audio.bdf].into_iter().enumerate() {
            let ctx = iw[bdf.bus as usize * 2];
            let dev = bdf.devfn() as usize * 2;
            let dte = bdf.source_id() as usize * 4;
            assert_eq!(read(iw, ctx, dev + 1) >> 8, (i + 1) as u64);
            assert_eq!(aw[dte + 1], (i + 1) as u64);
            assert_eq!(domains[i], (bdf, (i + 1) as u16));
            let (io, pa, ro, len) = if i == 2 {
                (AUX_DMA_IOVA_BASE, 0x3000000, 1, 3)
            } else {
                (nics[i].arena.iova_base, nics[i].arena.phys_base, TX_SLOTS_START_PAGE, ARENA_MAPPED_PAGES)
            };
            check_tree(iw, read(iw, ctx, dev), false, if three { 3 } else { 4 }, io, pa, ro, len);
            check_tree(aw, aw[dte], true, 4, io, pa, ro, len);
        }
    }
    let mut bad = nics;
    bad[1].bdf = nics[0].bdf;
    assert!(!intel.populate(TABLE, &bad, Some(audio), false));
    bad = nics;
    bad[1].arena.phys_base = nics[0].arena.phys_base;
    assert_eq!(amd.populate(TABLE, &bad, Some(audio), &mut domains), 0);
    assert!(!intel.populate(nics[1].arena.phys_base, &nics, Some(audio), false));
    assert!(BounceArenaLayout::for_port(0x8000, 4).is_none());
}
