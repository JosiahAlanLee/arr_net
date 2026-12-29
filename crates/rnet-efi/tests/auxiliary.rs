use rnet_efi::{acpi::PciBdf, dma::*, iommu::*};
type Intel = MultiPortVtDTableStorage<2, 2>;
type Amd = MultiPortAmdViTableStorage<2, 512, 2>;
const TABLE: u64 = 0x4000_0000;
const MASK: u64 = 0x000f_ffff_ffff_f000;

fn fixture() -> ([NicIommuPort; 2], [AuxIommuDevice; 2]) {
    let nics = [0, 1].map(|i| NicIommuPort {
        bdf: PciBdf::new(0, 3, 1, i),
        arena: BounceArenaLayout::for_port(0x2000000 + u64::from(i) * 0x200000, i as usize).unwrap(),
    });
    let audio =
        AuxIommuDevice { bdf: PciBdf::new(0, 255, 31, 7), region: AuxDmaRegion::for_slot(0, 0x3000000, 3, 1).unwrap() };
    let usb =
        AuxIommuDevice { bdf: PciBdf::new(0, 0, 20, 0), region: AuxDmaRegion::for_slot(1, 0x3100000, 8, 5).unwrap() };
    (nics, [audio, usb])
}

// SAFETY: invoked only for repr(C) table types containing whole pages of u64.
macro_rules! tables {
    ($t:ty) => {{
        let mut b = Box::<$t>::new_uninit();
        unsafe {
            b.as_mut_ptr().write_bytes(0, 1);
            b.assume_init()
        }
    }};
}
macro_rules! words {
    ($b:ident) => {{
        unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&*$b).cast::<u64>(), size_of_val(&*$b) / 8) }
    }};
}
fn read(words: &[u64], root: u64, index: usize) -> u64 {
    words[(((root & MASK) - TABLE) / 8) as usize + index]
}
fn walk(words: &[u64], mut root: u64, levels: usize, amd: bool, io: u64, write: bool) -> Option<u64> {
    let rights = if amd {
        1 | (1 << 61) | if write { 1 << 62 } else { 0 }
    } else if write {
        3
    } else {
        1
    };
    for level in (0..levels).rev() {
        let entry = read(words, root, ((io >> (12 + 9 * level)) & 511) as usize);
        if entry & rights != rights {
            return None;
        }
        if amd {
            assert_eq!((entry >> 9) & 7, level as u64);
        }
        root = entry;
    }
    Some(root & MASK)
}
fn check(words: &[u64], amd: bool, levels: usize) {
    let (n, a) = fixture();
    let bdfs = [n[0].bdf, n[1].bdf, a[0].bdf, a[1].bdf];
    for (i, bdf) in bdfs.iter().enumerate() {
        let root = if amd {
            let idx = bdf.source_id() as usize * 4;
            assert_eq!(words[idx + 1], i as u64 + 1);
            assert_eq!(words[idx] & (3 | (7 << 9) | (3 << 61)), 3 | (4 << 9) | (3 << 61));
            words[idx]
        } else {
            let ctx = words[bdf.bus as usize * 2];
            assert_eq!(ctx & 1, 1);
            let slot = bdf.devfn() as usize * 2;
            assert_eq!(read(words, ctx, slot + 1), ((i as u64 + 1) << 8) | (levels as u64 - 2));
            assert_eq!(read(words, ctx, slot) & 1, 1);
            read(words, ctx, slot)
        };
        for (j, (io, pa, pages, rw)) in [
            (0x10000000u64, 0x2000000u64, 258, 130),
            (0x10400000, 0x2200000, 258, 130),
            (0x11000000, 0x3000000, 3, 1),
            (0x11200000, 0x3100000, 8, 5),
        ]
        .into_iter()
        .enumerate()
        {
            for p in 0..512 {
                for write in [false, true] {
                    let allowed = i == j && p < pages && (!write || p < rw);
                    assert_eq!(
                        walk(words, root, levels, amd, io + p * 4096, write),
                        allowed.then_some(pa + p * 4096),
                        "owner {i} target {j} page {p} write {write}"
                    );
                }
            }
        }
        assert_eq!(walk(words, root, levels, amd, FAULT_PROBE_IOVA, false), None);
    }
    let unknown = PciBdf::new(0, 3, 1, 2);
    if amd {
        assert_eq!(words[unknown.source_id() as usize * 4] & (3 << 61), 0)
    } else {
        assert_eq!(read(words, words[6], unknown.devfn() as usize * 2), 0)
    }
}
#[test]
fn four_requesters_all_pages_both_directions() {
    let (n, a) = fixture();
    let mut intel = tables!(Intel);
    for three in [true, false] {
        intel.prepare(TABLE, &n, &a, three).unwrap();
        check(words!(intel), false, if three { 3 } else { 4 });
    }
    let mut amd = tables!(Amd);
    let plan = amd.prepare(TABLE, &n, &a).unwrap();
    assert_eq!(plan.domains(), &[(n[0].bdf, 1), (n[1].bdf, 2), (a[0].bdf, 3), (a[1].bdf, 4)]);
    check(words!(amd), true, 4);
}
#[test]
fn reject_conflicts_in_both_backends() {
    let (n, a) = fixture();
    let mut intel = tables!(Intel);
    let mut amd = tables!(Amd);
    for bdf in [a[0].bdf, n[0].bdf, PciBdf::new(1, 1, 1, 1), PciBdf::new(0, 0, 32, 0), PciBdf::new(0, 0, 1, 8)] {
        let bad = [a[0], AuxIommuDevice { bdf, ..a[1] }];
        assert!(intel.prepare(TABLE, &n, &bad, false).is_none());
        assert!(amd.prepare(TABLE, &n, &bad).is_none());
    }
    for (slot, phys) in [(0, 0x3100000), (1, 0x3002000), (1, 0x21ff000), (1, TABLE)] {
        let bad = [a[0], AuxIommuDevice { region: AuxDmaRegion::for_slot(slot, phys, 8, 5).unwrap(), ..a[1] }];
        assert!(intel.prepare(TABLE, &n, &bad, false).is_none());
        assert!(amd.prepare(TABLE, &n, &bad).is_none());
    }
    assert!(intel.prepare(TABLE, &n, &[a[0], a[1], a[1]], false).is_none());
    assert!(amd.prepare(u64::MAX - 4095, &n, &a).is_none());
    assert!(AuxDmaRegion::for_slot(4, 4096, 1, 1).is_none());
    assert!(AuxDmaRegion::for_slot(1, (1 << 52) - 4096, 2, 1).is_none());
    assert!(AuxDmaRegion::new(4096, AUX_DMA_IOVA_BASE + 4096, 1, 1).is_none());
    assert!(AuxDmaRegion::for_slot(1, 4096, 513, 1).is_none());
    assert!(AuxDmaRegion::for_slot(1, 4096, 1, 2).is_none());
}
#[test]
fn offline_audio_and_usb_claim_once_and_pin_on_failure() {
    let (n, a) = fixture();
    let mut intel = tables!(MultiPortVtDTableStorage<0,2>);
    assert!(intel.prepare(TABLE, &[], &[], false).is_none());
    assert!(intel.prepare(TABLE, &[], &a, false).unwrap().activate(|_| false).is_none());
    let mut owners = intel.prepare(TABLE, &[], &a, false).unwrap().activate(|ids| ids.len() == 2).unwrap();
    assert!(owners.claim(n[0].bdf).is_none());
    let h = owners.claim(a[0].bdf).unwrap();
    assert!(owners.claim(a[0].bdf).is_none());
    assert_eq!(h.checked_iova(4095, 1, true), Some(AUX_DMA_IOVA_BASE + 4095));
    assert_eq!(h.checked_iova(4095, 2, true), None);
    assert_eq!(h.checked_iova(0, 12288, false), Some(AUX_DMA_IOVA_BASE));
    for (off, len) in [(0, 0), (0, 12289), (usize::MAX, 2)] {
        assert_eq!(h.checked_iova(off, len, false), None)
    }
    let mut disabled = false;
    assert_eq!(
        h.stop(
            |_| false,
            |_| {
                disabled = true;
                true
            }
        ),
        StopOutcome::Quarantined
    );
    assert!(disabled && owners.claim(a[0].bdf).is_none());
    let usb = owners.claim(a[1].bdf).unwrap();
    assert_eq!(usb.stop(|_| true, |_| true), StopOutcome::StoppedPinned);
    assert!(owners.claim(a[1].bdf).is_none());
}

#[test]
fn full_offline_capacity_and_legacy_offsets() {
    type LegacyVtd = MultiPortVtDTableStorage<4>;
    type LegacyAmd = MultiPortAmdViTableStorage<4, 512>;
    assert_eq!(size_of::<LegacyVtd>(), 26 * PAGE_SIZE);
    assert_eq!(LegacyAmd::cmd_buf_phys(TABLE), TABLE + 533 * 4096);
    assert_eq!(LegacyAmd::evt_buf_phys(TABLE), TABLE + 534 * 4096);
    let nics = [0, 1, 2, 3].map(|i| NicIommuPort {
        bdf: PciBdf::new(0, i, 0, 0),
        arena: BounceArenaLayout::for_port(0x2000000 + u64::from(i) * 0x200000, i as usize).unwrap(),
    });
    let aux = [0, 1, 2, 3].map(|i| AuxIommuDevice {
        bdf: PciBdf::new(0, i + 4, 0, 0),
        region: AuxDmaRegion::for_slot(i as usize, 0x3000000 + u64::from(i) * 0x200000, 512, 512).unwrap(),
    });
    let mut v = tables!(MultiPortVtDTableStorage<4,4>);
    let mut a = tables!(MultiPortAmdViTableStorage<4,16,4>);
    assert_eq!(v.prepare(TABLE, &nics, &aux, false).unwrap().domains().len(), 8);
    assert_eq!(a.prepare(TABLE, &nics, &aux).unwrap().domains().len(), 8);
    let iw = words!(v);
    let aw = words!(a);
    for (i, dev) in aux.iter().enumerate() {
        let io = 0x11000000 + i as u64 * 0x200000 + 511 * 4096;
        let expected = Some(0x3000000 + i as u64 * 0x200000 + 511 * 4096);
        let ctx = iw[dev.bdf.bus as usize * 2];
        assert_eq!(walk(iw, read(iw, ctx, 0), 4, false, io, true), expected);
        assert_eq!(walk(aw, aw[dev.bdf.source_id() as usize * 4], 4, true, io, true), expected);
    }
}
