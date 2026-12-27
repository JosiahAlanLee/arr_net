//! Hardware-simulation verification suite for `rnet-efi`:
//! - UEFI 2.10 `EFI_BOOT_SERVICES` C-ABI dispatch offset checks (`SetWatchdogTimer == 256`, `LocateProtocol == 320`).
//! - ACPI `RSDP`, `XSDT`, `MCFG`, Intel `DMAR`, and AMD `IVRS` parsing & bad-checksum rejection.
//! - PCIe ECAM scanner skipping Realtek's legacy `BAR0` I/O port BAR (`0xd001`) to resolve 64-bit `BAR2` MMIO.
//! - 4-level Intel VT-d (`SLPT`) and high-bus Ryzen (`03:00.0` / `04:00.0`) AMD-Vi (`DTE` + I/O PTE) hardware page walks.
//! - `AmdViController` + `I225Pmd` and `AmdViController` + `Rtl8125Pmd` (`ActiveNicPmd`) MMIO Command/Event-ring
//!   `0xDEAD_0000` DMA fault negative controls, `RING_END` (`EOR`) wrap invariants, `MISC.RXDV_GATED_EN` un-gating,
//!   and 4-byte Ethernet FCS stripping.
//! - Live wire round-trips for ARP, ICMPv4 Echo, UDP `:7` Echo (with RFC 9868 surplus isolation), UDP `:9100` headless
//!   wire telemetry, and rate-limited ICMPv4 `Type 3 Code 3` Port Unreachable.
//! - `BareMetalRng` (`RDRAND`+`RDTSC` -> `Xoshiro256**`) and `FnL3Bridge` driving a stateful `rnet-core`-style TCP responder.
//! - `GopStatusHud` volatile pixel rendering on a padded-stride (`1024x768`, `stride = 1088`) 32-bpp BGRX framebuffer.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn checksum_preserves_end_around_carry_and_odd_tail() {
    let mut bytes = vec![0xff; 2 * 65538];
    assert_eq!(rnet_efi::pmd::rfc1071_checksum(&bytes), 0);
    bytes.push(0x12);
    assert_eq!(rnet_efi::pmd::rfc1071_checksum(&bytes), 0xedff);
}
use std::thread;

use rnet_efi::acpi::{
    parse_dmar_for_bdf, parse_ivrs_for_bdf, parse_mcfg_for_segment, parse_rsdp_xsdt_addr, parse_xsdt_entries,
    AcpiError, McfgRegion, PciBdf,
};
use rnet_efi::clock::sample_hw_entropy_u64;
use rnet_efi::core_bridge::{copy_tx_packet_checked, BareMetalRng, FnL3Bridge};
use rnet_efi::dma::{
    BounceArenaLayout, ARENA_ALLOC_PAGES, ARENA_IOVA_BASE, FAULT_PROBE_IOVA, PAGE_SIZE, RING_DESC_COUNT,
    RX_SLOTS_START_PAGE, TX_SLOTS_START_PAGE,
};
use rnet_efi::gop_hud::{pack_rgb, DualConsole, GopStatusHud, HudHardwareIdentity, HudLiveTelemetry, NegCtrlState};
use rnet_efi::i225::{I225Error, I225Pmd, IGC_CTRL, IGC_RAH0, IGC_RAL0, IGC_RDT0, IGC_STATUS, IGC_TDT0};
use rnet_efi::iommu::{ActiveIommu, AmdViController, AmdViTableStorage, VtDController, VtDTableStorage};
use rnet_efi::nic::{ActiveNicError, ActiveNicPmd};
use rnet_efi::pci::{scan_ecam_for_nic, DiscoveredNic, NicKind};
use rnet_efi::pmd::{
    rfc1071_checksum, rfc768_udp_checksum, verify_udp_checksum, BringupNetEngine, IcmpEchoBringupEngine, NicDriver,
    PmdRunner, WireDiagSnapshot, UDP_PORT_WIRE_DIAG,
};
use rnet_efi::rtl8125::{
    Rtl8125Error, Rtl8125Pmd, CHIP_CMD_RESET, MISC_RXDV_GATED_EN, RTL_CHIP_CMD, RTL_DESC_EOR, RTL_DESC_FS, RTL_DESC_LS,
    RTL_DESC_OWN, RTL_MAC0, RTL_MAC4, RTL_MISC, RTL_PHY_STATUS, RTL_TX_POLL_8125,
};
use rnet_efi::uefi_ffi::{EfiBootServices, GopFbInfo, GopPixelFormat};
use rnet_eth::{
    encode_ethernet_ii, parse_ethernet_ii, ArpConfig, ArpOperation, ArpPacket, EthHeader, EthInterface, EthStats,
    EtherType, InterfaceConfig, Ipv4Addr, MacAddr, RxPolicy, ETH_STANDARD_MTU,
};

struct HeapAlignedRegion {
    ptr: *mut u8,
    layout: Layout,
}

impl HeapAlignedRegion {
    fn new_pages(pages: usize) -> Self {
        let layout = Layout::from_size_align(pages * PAGE_SIZE, PAGE_SIZE).unwrap();
        let ptr = unsafe { alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "alloc_zeroed failed");
        Self { ptr, layout }
    }

    fn base_addr(&self) -> usize {
        self.ptr as usize
    }
}

impl Drop for HeapAlignedRegion {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr, self.layout) };
    }
}

fn seal_acpi_checksum(tbl: &mut [u8], csum_idx: usize) {
    tbl[csum_idx] = 0;
    let len = tbl.len() as u32;
    if csum_idx == 9 && tbl.len() >= 36 {
        tbl[4..8].copy_from_slice(&len.to_le_bytes());
    }
    let sum = tbl.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    tbl[csum_idx] = 0u8.wrapping_sub(sum);
}

#[test]
fn uefi_boot_services_struct_field_offsets_match_uefi_2_10_x64_abi() {
    let dummy = HeapAlignedRegion::new_pages(1);
    let bs_ptr = dummy.ptr as *const EfiBootServices;
    let base = bs_ptr as usize;
    unsafe {
        assert_eq!((&(*bs_ptr).allocate_pages as *const _ as usize) - base, 40);
        assert_eq!((&(*bs_ptr).get_memory_map as *const _ as usize) - base, 56);
        assert_eq!((&(*bs_ptr).exit_boot_services as *const _ as usize) - base, 232);
        assert_eq!((&(*bs_ptr).stall as *const _ as usize) - base, 248);
        assert_eq!((&(*bs_ptr).set_watchdog_timer as *const _ as usize) - base, 256);
        assert_eq!((&(*bs_ptr).locate_protocol as *const _ as usize) - base, 320);
        assert_eq!(core::mem::size_of::<EfiBootServices>(), 376);
    }
}

#[test]
fn acpi_rsdp_xsdt_mcfg_dmar_and_ivrs_parsers_verify_checksums_and_scopes() {
    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&0x7ef0_1000u64.to_le_bytes());
    let sum20 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[8] = 0u8.wrapping_sub(sum20);
    let sum36 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[32] = 0u8.wrapping_sub(sum36);
    assert_eq!(parse_rsdp_xsdt_addr(&rsdp), Ok(0x7ef0_1000));

    let mut corrupt = rsdp;
    corrupt[35] ^= 1;
    assert_eq!(parse_rsdp_xsdt_addr(&corrupt), Err(AcpiError::BadChecksum));

    let mut xsdt = vec![0u8; 36 + 16];
    xsdt[0..4].copy_from_slice(b"XSDT");
    xsdt[8] = 1;
    xsdt[36..44].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
    xsdt[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
    seal_acpi_checksum(&mut xsdt, 9);
    let mut out = [0u64; 4];
    assert_eq!(parse_xsdt_entries(&xsdt, &mut out), Ok(2));
    assert_eq!(out[0], 0xfed9_0000);

    let mut mcfg = vec![0u8; 36 + 8 + 16];
    mcfg[0..4].copy_from_slice(b"MCFG");
    mcfg[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
    mcfg[52..54].copy_from_slice(&0u16.to_le_bytes());
    mcfg[54] = 0;
    mcfg[55] = 63;
    seal_acpi_checksum(&mut mcfg, 9);
    let region = parse_mcfg_for_segment(&mcfg, 0).unwrap();
    let nic_bdf = PciBdf::new(0, 3, 0, 0);
    assert_eq!(region.config_phys(nic_bdf), Some(0xe000_0000 + (3 << 20)));

    let mut dmar = vec![0u8; 36 + 12 + 24 + 16];
    dmar[0..4].copy_from_slice(b"DMAR");
    dmar[36] = 47;
    dmar[48..50].copy_from_slice(&0u16.to_le_bytes());
    dmar[50..52].copy_from_slice(&24u16.to_le_bytes());
    dmar[52] = 0;
    dmar[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
    dmar[64] = 0x01;
    dmar[65] = 8;
    dmar[69] = 3;
    dmar[70] = 0;
    dmar[71] = 0;
    dmar[72..74].copy_from_slice(&0u16.to_le_bytes());
    dmar[74..76].copy_from_slice(&16u16.to_le_bytes());
    dmar[76] = 0x01;
    dmar[80..88].copy_from_slice(&0xfed9_1000u64.to_le_bytes());
    seal_acpi_checksum(&mut dmar, 9);

    let drhd_match = parse_dmar_for_bdf(&dmar, nic_bdf).unwrap();
    assert_eq!(drhd_match.register_base_phys, 0xfed9_0000);
    assert_eq!(drhd_match.host_addr_width_bits, 48);

    let other_bdf = PciBdf::new(0, 4, 0, 0);
    let drhd_fallback = parse_dmar_for_bdf(&dmar, other_bdf).unwrap();
    assert_eq!(drhd_fallback.register_base_phys, 0xfed9_1000);

    let mut ivrs = vec![0u8; 36 + 12 + 24];
    ivrs[0..4].copy_from_slice(b"IVRS");
    ivrs[48] = 0x11;
    ivrs[50..52].copy_from_slice(&24u16.to_le_bytes());
    ivrs[52..54].copy_from_slice(&0x0002u16.to_le_bytes());
    ivrs[56..64].copy_from_slice(&0xfeb0_0000u64.to_le_bytes());
    seal_acpi_checksum(&mut ivrs, 9);
    let ivhd = parse_ivrs_for_bdf(&ivrs, nic_bdf).unwrap();
    assert_eq!(ivhd.register_base_phys, 0xfeb0_0000);
}

#[test]
fn pci_ecam_scanner_skips_realtek_io_bar0_and_selects_64bit_mmio_bar2() {
    // Allocate a 5-bus ECAM slice (`5 * 256` pages = 5 MiB) so bus 4 (`04:00.0`) is addressable.
    let ecam_mem = HeapAlignedRegion::new_pages(5 * 256);
    let mcfg = McfgRegion { ecam_base_phys: ecam_mem.base_addr() as u64, segment: 0, start_bus: 0, end_bus: 4 };

    // Populate empty `0xFFFF_FFFF` vendor IDs across probed functions.
    for bus in 0..=4u8 {
        for dev in 0..32u8 {
            let fn0 = mcfg.config_phys(PciBdf::new(0, bus, dev, 0)).unwrap() as *mut u32;
            unsafe { core::ptr::write_volatile(fn0, 0xffff_ffff) };
        }
    }

    // Place a PCIe Root Port bridge (`Header Type = 0x01`) at `00:01.0` and a Realtek RTL8125 (`10ec:8125`)
    // Type-0 endpoint at `04:00.0` with `BAR0 = 0x0000_d001` (I/O space) and `BAR2/3 = 0x0000_0001_fe70_0004` (64-bit MMIO).
    let bridge_fn = mcfg.config_phys(PciBdf::new(0, 0, 1, 0)).unwrap();
    let rtl_bdf = PciBdf::new(0, 4, 0, 0);
    let rtl_fn = mcfg.config_phys(rtl_bdf).unwrap();
    unsafe {
        core::ptr::write_volatile(bridge_fn as *mut u32, 0x1234_1022);
        core::ptr::write_volatile((bridge_fn + 0x0e) as *mut u8, 0x01);

        core::ptr::write_volatile(rtl_fn as *mut u32, (0x8125u32 << 16) | 0x10ec);
        core::ptr::write_volatile((rtl_fn + 0x04) as *mut u16, 0x0007); // I/O + Mem + BusMaster enabled by PXE
        core::ptr::write_volatile((rtl_fn + 0x0e) as *mut u8, 0x00);
        core::ptr::write_volatile((rtl_fn + 0x10) as *mut u32, 0x0000_d001); // BAR0 = I/O port!
        core::ptr::write_volatile((rtl_fn + 0x14) as *mut u32, 0x0000_0000); // BAR1 = unused
        core::ptr::write_volatile((rtl_fn + 0x18) as *mut u32, 0xfe70_0004); // BAR2 = 64-bit Memory BAR lo
        core::ptr::write_volatile((rtl_fn + 0x1c) as *mut u32, 0x0000_0001); // BAR3 = 64-bit Memory BAR hi
    }

    let found = unsafe { scan_ecam_for_nic(mcfg) }.expect("expected RTL8125 discovery");
    assert_eq!(found.kind, NicKind::RealtekRtl8125);
    assert_eq!(found.bdf, rtl_bdf);
    assert_eq!(found.mmio_bar_slot, 2);
    assert_eq!(found.mmio_bar_phys(), 0x0000_0001_fe70_0000);

    // Verify Bus Master lockdown clears Bit 2 (`Bus Master`) while keeping Bit 1 (`MMIO`) and setting Bit 10 (`INTx Disable`).
    unsafe { found.disable_bus_master_enable_mmio() };
    let cmd_locked = unsafe { core::ptr::read_volatile((rtl_fn + 0x04) as *const u16) };
    assert_eq!(cmd_locked & (1 << 2), 0);
    assert_ne!(cmd_locked & (1 << 1), 0);
    assert_ne!(cmd_locked & (1 << 10), 0);
}

#[test]
fn amdvi_controller_command_ring_activation_and_high_bus_event_log_negative_control() {
    let ryzen_nic_bdf = PciBdf::new(0, 3, 0, 0);
    let rogue_nvme_bdf = PciBdf::new(0, 1, 0, 0);

    let fake_amd_mmio = HeapAlignedRegion::new_pages(4);
    let fake_i225_bar0 = HeapAlignedRegion::new_pages(16);
    let real_arena_mem = HeapAlignedRegion::new_pages(ARENA_ALLOC_PAGES);
    let amd_tbl_mem = HeapAlignedRegion::new_pages(24);

    let mmio_base = fake_amd_mmio.base_addr();
    let bar0_base = fake_i225_bar0.base_addr();
    let arena_phys = real_arena_mem.base_addr() as u64;
    let arena = BounceArenaLayout::new(arena_phys).unwrap();
    let tbl_phys = amd_tbl_mem.base_addr() as u64;

    let amd_tables = unsafe { &mut *(amd_tbl_mem.ptr as *mut AmdViTableStorage<16>) };
    assert!(amd_tables.populate(tbl_phys, ryzen_nic_bdf, arena));

    let rx_slot0_iova = ARENA_IOVA_BASE + (RX_SLOTS_START_PAGE as u64) * 4096;
    let tx_slot0_iova = ARENA_IOVA_BASE + (TX_SLOTS_START_PAGE as u64) * 4096;
    assert!(amd_tables.simulate_walk(tbl_phys, ryzen_nic_bdf, rx_slot0_iova, true).is_some());
    assert!(amd_tables.simulate_walk(tbl_phys, ryzen_nic_bdf, tx_slot0_iova, false).is_some());
    assert_eq!(amd_tables.simulate_walk(tbl_phys, ryzen_nic_bdf, tx_slot0_iova, true), None);
    assert_eq!(amd_tables.simulate_walk(tbl_phys, rogue_nvme_bdf, rx_slot0_iova, false), None);

    let cmd_phys = AmdViTableStorage::<16>::cmd_buf_phys(tbl_phys);
    let evt_phys = AmdViTableStorage::<16>::evt_buf_phys(tbl_phys);
    let amd_ctrl = unsafe { AmdViController::new(mmio_base, tbl_phys, 16, cmd_phys, evt_phys) };
    let raw_slice =
        unsafe { core::slice::from_raw_parts(tbl_phys as *const u8, core::mem::size_of::<AmdViTableStorage<16>>()) };

    let enabled = amd_ctrl.enable_translation(ryzen_nic_bdf, 1, raw_slice, 64, || unsafe {
        let tail = core::ptr::read_volatile((mmio_base + AmdViController::CMD_TAIL_REG) as *const u64);
        assert_eq!(tail, 48);
        let cmd = cmd_phys as *const u64;
        assert_eq!(core::ptr::read_volatile(cmd.add(0)), (0x2u64 << 60) | 0x0300);
        assert_eq!(core::ptr::read_volatile(cmd.add(2)), (0x3u64 << 60) | (1u64 << 32));
        assert_eq!(core::ptr::read_volatile(cmd.add(3)), 0x7fff_ffff_ffff_f003);
        assert_eq!(core::ptr::read_volatile(cmd.add(4)), (0x1u64 << 60) | 0x4);
        core::ptr::write_volatile((mmio_base + AmdViController::CMD_HEAD_REG) as *mut u64, 48);
    });
    assert!(enabled);

    unsafe {
        core::ptr::write_volatile((bar0_base + IGC_RAL0) as *mut u32, 0x3322_1102);
        core::ptr::write_volatile((bar0_base + IGC_RAH0) as *mut u32, 0x8000_5544);
        core::ptr::write_volatile((bar0_base + IGC_STATUS) as *mut u32, 1 << 1);
    }
    let stop_asic = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_asic);
    let asic_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            unsafe {
                let ctrl_ptr = (bar0_base + IGC_CTRL) as *mut u32;
                let ctrl = core::ptr::read_volatile(ctrl_ptr);
                if (ctrl & (1 << 26)) != 0 {
                    core::ptr::write_volatile(ctrl_ptr, ctrl & !(1 << 26));
                }
            }
            thread::yield_now();
        }
    });

    let mut i225 = unsafe { I225Pmd::init(bar0_base, arena, 1_000_000) }.unwrap();
    let active = ActiveIommu::AmdVi(amd_ctrl);

    let neg_res = i225.verify_iommu_negative_control(&active, ryzen_nic_bdf.source_id(), 128, || unsafe {
        let probed_iova = core::ptr::read_volatile(arena.tx_ring_phys() as *const u64);
        assert_eq!(probed_iova, FAULT_PROBE_IOVA);
        if amd_tables.simulate_walk(tbl_phys, ryzen_nic_bdf, probed_iova, false).is_none() {
            let evt = evt_phys as *mut u64;
            let w0 = (0x2u64 << 60) | (1u64 << 32) | u64::from(ryzen_nic_bdf.source_id());
            core::ptr::write_volatile(evt.add(0), w0);
            core::ptr::write_volatile(evt.add(1), probed_iova);
            core::ptr::write_volatile((mmio_base + AmdViController::EVT_TAIL_REG) as *mut u64, 16);
        }
    });
    assert_eq!(neg_res, Ok(()));
    let evt_head = unsafe { core::ptr::read_volatile((mmio_base + AmdViController::EVT_HEAD_REG) as *const u64) };
    assert_eq!(evt_head, 16);
    assert_eq!(active.poll_and_clear_fault(), None);

    stop_asic.store(true, Ordering::Relaxed);
    asic_thread.join().unwrap();
}

#[test]
fn amdvi_rtl8125_pmd_eor_wrap_fcs_strip_negative_control_and_udp_wire_telemetry() {
    let rtl_bdf = PciBdf::new(0, 4, 0, 0);

    let fake_amd_mmio = HeapAlignedRegion::new_pages(4);
    // RTL8125 MMIO BAR2 spans up to 0x4800+ (`RSS_CTRL_8125 = 0x4500`, `Q_NUM_CTRL_8125 = 0x4800`), so allocate 8 pages (32 KiB).
    let fake_rtl_bar2 = HeapAlignedRegion::new_pages(8);
    let real_arena_mem = HeapAlignedRegion::new_pages(ARENA_ALLOC_PAGES);
    let amd_tbl_mem = HeapAlignedRegion::new_pages(24);

    let mmio_base = fake_amd_mmio.base_addr();
    let rtl_base = fake_rtl_bar2.base_addr();
    let arena = BounceArenaLayout::new(real_arena_mem.base_addr() as u64).unwrap();
    let tbl_phys = amd_tbl_mem.base_addr() as u64;

    let amd_tables = unsafe { &mut *(amd_tbl_mem.ptr as *mut AmdViTableStorage<16>) };
    assert!(amd_tables.populate(tbl_phys, rtl_bdf, arena));

    let cmd_phys = AmdViTableStorage::<16>::cmd_buf_phys(tbl_phys);
    let evt_phys = AmdViTableStorage::<16>::evt_buf_phys(tbl_phys);
    let amd_ctrl = unsafe { AmdViController::new(mmio_base, tbl_phys, 16, cmd_phys, evt_phys) };
    let active_iommu = ActiveIommu::AmdVi(amd_ctrl);

    // Seed Realtek factory MAC `02:4c:81:25:aa:bb`, link UP (`0x02`), and hardware-default `MISC.RXDV_GATED_EN` SET.
    unsafe {
        core::ptr::write_volatile((rtl_base + RTL_MAC0) as *mut u32, 0x2581_4c02);
        core::ptr::write_volatile((rtl_base + RTL_MAC4) as *mut u16, 0xbbaa);
        core::ptr::write_volatile((rtl_base + RTL_PHY_STATUS) as *mut u8, 0x02);
        core::ptr::write_volatile((rtl_base + RTL_MISC) as *mut u32, MISC_RXDV_GATED_EN);
    }

    // 1. Negative control: hung `ChipCmd::CmdReset` must fail deterministically with `ResetTimeout`.
    let hung_err = unsafe { Rtl8125Pmd::init(rtl_base, arena, 32) }.unwrap_err();
    assert_eq!(hung_err, Rtl8125Error::ResetTimeout);

    unsafe { core::ptr::write_volatile((rtl_base + RTL_CHIP_CMD) as *mut u8, 0) };
    let stop_asic = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_asic);
    let asic_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            unsafe {
                let cmd_ptr = (rtl_base + RTL_CHIP_CMD) as *mut u8;
                let cmd = core::ptr::read_volatile(cmd_ptr);
                if (cmd & CHIP_CMD_RESET) != 0 {
                    core::ptr::write_volatile(cmd_ptr, cmd & !CHIP_CMD_RESET);
                }
            }
            thread::yield_now();
        }
    });

    let disc = DiscoveredNic {
        kind: NicKind::RealtekRtl8125,
        bdf: rtl_bdf,
        vendor_id: 0x10ec,
        device_id: 0x8125,
        bar0_phys: rtl_base as u64,
        mmio_bar_slot: 2,
        ecam_fn_phys: 0,
    };
    let mut active_nic = unsafe { ActiveNicPmd::init_discovered(disc, arena, 1_000_000) }.unwrap();
    assert_eq!(active_nic.mac_addr(), MacAddr::new(0x02, 0x4c, 0x81, 0x25, 0xaa, 0xbb));
    assert!(active_nic.is_link_up());

    // 2. Verify `MISC.RXDV_GATED_EN` was cleared and `RING_END` (`EOR`) is set ONLY on descriptor 255.
    let misc_after = unsafe { core::ptr::read_volatile((rtl_base + RTL_MISC) as *const u32) };
    assert_eq!(misc_after & MISC_RXDV_GATED_EN, 0, "RTL8125 MISC.RXDV_GATED_EN must be cleared");
    for i in 0..RING_DESC_COUNT {
        let rx_opts1 = unsafe { core::ptr::read_volatile((arena.rx_ring_phys() + (i as u64) * 16) as *const u32) };
        let tx_opts1 = unsafe { core::ptr::read_volatile((arena.tx_ring_phys() + (i as u64) * 16) as *const u32) };
        if i + 1 == RING_DESC_COUNT {
            assert_ne!(rx_opts1 & RTL_DESC_EOR, 0, "RX desc 255 missing EOR");
            assert_ne!(tx_opts1 & RTL_DESC_EOR, 0, "TX desc 255 missing EOR");
        } else {
            assert_eq!(rx_opts1 & RTL_DESC_EOR, 0);
            assert_eq!(tx_opts1 & RTL_DESC_EOR, 0);
        }
    }

    // 3. Mandatory boot-time `0xDEAD_0000` DMA fault negative control via `ActiveNicPmd::Rtl8125`.
    let fail_nc = active_nic.verify_iommu_negative_control(&active_iommu, rtl_bdf.source_id(), 32, || {});
    assert_eq!(fail_nc, Err(ActiveNicError::Rtl8125(Rtl8125Error::NegativeControlFailedNoIommuFault)));

    let pass_nc = active_nic.verify_iommu_negative_control(&active_iommu, rtl_bdf.source_id(), 256, || unsafe {
        let poll_doorbell = core::ptr::read_volatile((rtl_base + RTL_TX_POLL_8125) as *const u16);
        assert_eq!(poll_doorbell, 0x0001, "RTL8125 TxPoll_8125 must ring BIT(0)");
        let tx0_opts1 = core::ptr::read_volatile(arena.tx_ring_phys() as *const u32);
        let probed_iova = core::ptr::read_volatile((arena.tx_ring_phys() + 8) as *const u64);
        assert_ne!(tx0_opts1 & RTL_DESC_OWN, 0);
        assert_eq!(probed_iova, FAULT_PROBE_IOVA);
        if amd_tables.simulate_walk(tbl_phys, rtl_bdf, probed_iova, false).is_none() {
            let evt = evt_phys as *mut u64;
            let w0 = (0x2u64 << 60) | (1u64 << 32) | u64::from(rtl_bdf.source_id());
            core::ptr::write_volatile(evt.add(0), w0);
            core::ptr::write_volatile(evt.add(1), probed_iova);
            core::ptr::write_volatile((mmio_base + AmdViController::EVT_TAIL_REG) as *mut u64, 16);
        }
    });
    assert_eq!(pass_nc, Ok(()));

    // 4. Wire round-trip over `PmdRunner<BringupNetEngine, ActiveNicPmd>`:
    //    - RX[0]: ARP Request
    //    - RX[1]: UDP `:7` Echo with 6 trailing RFC 9868 surplus bytes + 4-byte Realtek Ethernet FCS
    //    - RX[2]: UDP `:9100` `"STATUS"` telemetry query + 4-byte FCS
    //    - RX[3]: Unbound UDP `:33434` probe -> RFC 792 ICMPv4 Type 3 Code 3 Port Unreachable
    let local_ip = Ipv4Addr::new(192, 168, 77, 2);
    let peer_ip = Ipv4Addr::new(192, 168, 77, 1);
    let peer_mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);

    let eth = EthInterface::<16>::new(InterfaceConfig {
        local_mac: active_nic.mac_addr(),
        local_ip,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        gateway: Some(peer_ip),
        rx_policy: RxPolicy::default(),
        arp: ArpConfig::default(),
    })
    .unwrap();
    let mut engine = BringupNetEngine::new(local_ip);
    engine.update_diag_snapshot(WireDiagSnapshot {
        iommu_name: "AMD-Vi",
        neg_ctrl_passed: true,
        nic_label: active_nic.driver_name(),
        nic_vendor: 0x10ec,
        nic_device: 0x8125,
        nic_bus: 4,
        nic_dev: 0,
        nic_func: 0,
        mac: active_nic.mac_addr(),
        link_up: true,
        rx_frames: 0,
        tx_frames: 0,
        runtime_iommu_faults: 0,
    });
    let mut runner = PmdRunner::new(active_nic, eth, engine);

    let mut arp_payload = [0u8; 28];
    ArpPacket::new_request(peer_mac, peer_ip, local_ip).encode(&mut arp_payload).unwrap();
    let mut arp_wire = [0u8; 60];
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: peer_mac, ethertype: EtherType::ARP },
        &arp_payload,
        ETH_STANDARD_MTU,
        &mut arp_wire,
    )
    .unwrap();
    sim_rtl8125_rx_dma(amd_tables, tbl_phys, rtl_bdf, arena, 0, &arp_wire);

    let udp_echo_pkt = build_udp_ipv4_packet(peer_ip, local_ip, 54321, 7, b"PING7", b"SURPLS");
    let udp_echo_frame = wrap_eth_ipv4(peer_mac, runner.nic.mac_addr(), &udp_echo_pkt);
    sim_rtl8125_rx_dma(amd_tables, tbl_phys, rtl_bdf, arena, 1, &udp_echo_frame);

    let udp_diag_pkt = build_udp_ipv4_packet(peer_ip, local_ip, 54322, UDP_PORT_WIRE_DIAG, b"STATUS\n", b"");
    let udp_diag_frame = wrap_eth_ipv4(peer_mac, runner.nic.mac_addr(), &udp_diag_pkt);
    sim_rtl8125_rx_dma(amd_tables, tbl_phys, rtl_bdf, arena, 2, &udp_diag_frame);

    let udp_closed_pkt = build_udp_ipv4_packet(peer_ip, local_ip, 54323, 33434, b"PROBE", b"");
    let udp_closed_frame = wrap_eth_ipv4(peer_mac, runner.nic.mac_addr(), &udp_closed_pkt);
    sim_rtl8125_rx_dma(amd_tables, tbl_phys, rtl_bdf, arena, 3, &udp_closed_frame);

    runner.step_once(42_000, 16);

    assert_eq!(runner.l3.udp_surplus_packets, 1);
    assert_eq!(runner.l3.udp_echo_replies, 1);
    assert_eq!(runner.l3.udp_diag_replies, 1);
    assert_eq!(runner.l3.icmp_port_unreach_built, 1);

    // TX[0]: ARP Reply
    let tx0 = sim_rtl8125_tx_dma_read(amd_tables, tbl_phys, rtl_bdf, arena, 0);
    let arp_rep = ArpPacket::parse(parse_ethernet_ii(&tx0, peer_mac, RxPolicy::default()).unwrap().payload).unwrap();
    assert_eq!(arp_rep.oper, ArpOperation::Reply);

    // TX[1]: UDP `:7` Echo Reply (exact 5-byte `"PING7"` payload, surplus stripped, valid non-zero RFC 768 checksum)
    let tx1 = sim_rtl8125_tx_dma_read(amd_tables, tbl_phys, rtl_bdf, arena, 1);
    let tx1_eth = parse_ethernet_ii(&tx1, peer_mac, RxPolicy::default()).unwrap();
    let tx1_ip_len = u16::from_be_bytes([tx1_eth.payload[2], tx1_eth.payload[3]]) as usize;
    let tx1_udp = &tx1_eth.payload[20..tx1_ip_len];
    assert_eq!(tx1_udp.len(), 8 + 5);
    assert!(verify_udp_checksum(local_ip, peer_ip, tx1_udp));
    assert_eq!(&tx1_udp[8..], b"PING7");

    // TX[2]: UDP `:9100` Headless Wire Status Report
    let tx2 = sim_rtl8125_tx_dma_read(amd_tables, tbl_phys, rtl_bdf, arena, 2);
    let tx2_eth = parse_ethernet_ii(&tx2, peer_mac, RxPolicy::default()).unwrap();
    let tx2_ip_len = u16::from_be_bytes([tx2_eth.payload[2], tx2_eth.payload[3]]) as usize;
    let tx2_udp = &tx2_eth.payload[20..tx2_ip_len];
    assert!(verify_udp_checksum(local_ip, peer_ip, tx2_udp));
    let status_txt = core::str::from_utf8(&tx2_udp[8..]).unwrap();
    assert!(status_txt.contains("iommu=AMD-Vi"), "got: {}", status_txt);
    assert!(status_txt.contains("neg_ctrl=PASS(0xDEAD0000)"), "got: {}", status_txt);
    assert!(status_txt.contains("nic=Realtek-RTL8125(10ec:8125@04:00.0)"), "got: {}", status_txt);

    // TX[3]: ICMPv4 Type 3 Code 3 (`Destination Port Unreachable`)
    let tx3 = sim_rtl8125_tx_dma_read(amd_tables, tbl_phys, rtl_bdf, arena, 3);
    let tx3_eth = parse_ethernet_ii(&tx3, peer_mac, RxPolicy::default()).unwrap();
    let tx3_ip_len = u16::from_be_bytes([tx3_eth.payload[2], tx3_eth.payload[3]]) as usize;
    let tx3_icmp = &tx3_eth.payload[20..tx3_ip_len];
    assert_eq!(tx3_icmp[0], 3);
    assert_eq!(tx3_icmp[1], 3);
    assert_eq!(rfc1071_checksum(tx3_icmp), 0);

    stop_asic.store(true, Ordering::Relaxed);
    asic_thread.join().unwrap();
}

#[test]
fn core_bridge_bare_metal_rng_and_fn_l3_adapter_drive_stateful_l4_over_pmd() {
    let mac = MacAddr::new(0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01);
    let (hw0, _) = sample_hw_entropy_u64();
    let mut rng = BareMetalRng::from_boot_entropy([hw0, hw0 ^ 1, hw0 ^ 2, hw0 ^ 3], mac, 3_400_000);
    let mut seed_a = [0u8; 32];
    let mut seed_b = [0u8; 32];
    rng.fill_bytes(&mut seed_a);
    rng.fill_bytes(&mut seed_b);
    assert_ne!(seed_a, [0u8; 32]);
    assert_ne!(seed_a, seed_b);

    // Simulate a `Vec<u8>`-emitting `rnet_core::Stack` TCP SYN -> SYN-ACK responder bridged via `FnL3Bridge`.
    #[derive(Debug)]
    struct MockRnetCoreStack {
        local_ip: Ipv4Addr,
        isn_secret: u32,
        out_q: VecDeque<Vec<u8>>,
        syns_seen: u64,
    }

    let local_ip = Ipv4Addr::new(192, 168, 77, 2);
    let peer_ip = Ipv4Addr::new(192, 168, 77, 1);
    let peer_mac = MacAddr::new(0x02, 0xde, 0xad, 0xbe, 0xef, 0x01);

    let mock_core = MockRnetCoreStack { local_ip, isn_secret: rng.next_u32(), out_q: VecDeque::new(), syns_seen: 0 };

    let bridge = FnL3Bridge::new(
        mock_core,
        |st, ipv4_pkt, _now_ms| {
            // Minimal TCP SYN check (`proto == 6`, `flags == 0x02` SYN on port 80).
            if ipv4_pkt.len() >= 40 && ipv4_pkt[9] == 6 && (ipv4_pkt[33] & 0x02) != 0 {
                st.syns_seen += 1;
                let mut reply = vec![0u8; 40];
                reply[0] = 0x45;
                reply[2..4].copy_from_slice(&40u16.to_be_bytes());
                reply[8] = 64;
                reply[9] = 6;
                reply[12..16].copy_from_slice(&st.local_ip.octets());
                reply[16..20].copy_from_slice(&ipv4_pkt[12..16]);
                let ip_csum = rfc1071_checksum(&reply[..20]).to_be_bytes();
                reply[10..12].copy_from_slice(&ip_csum);
                reply[20..22].copy_from_slice(&ipv4_pkt[22..24]); // src port 80
                reply[22..24].copy_from_slice(&ipv4_pkt[20..22]); // dst port
                reply[24..28].copy_from_slice(&st.isn_secret.to_be_bytes());
                let cli_seq = u32::from_be_bytes([ipv4_pkt[24], ipv4_pkt[25], ipv4_pkt[26], ipv4_pkt[27]]);
                reply[28..32].copy_from_slice(&cli_seq.wrapping_add(1).to_be_bytes());
                reply[32] = 0x50; // 20B TCP header
                reply[33] = 0x12; // SYN | ACK
                reply[34..36].copy_from_slice(&65535u16.to_be_bytes());
                st.out_q.push_back(reply);
            }
        },
        |st, _now_ms, out_ipv4| {
            let pkt = st.out_q.pop_front()?;
            copy_tx_packet_checked(&pkt, out_ipv4)
        },
    );

    // Wire `FnL3Bridge` into `PmdRunner` over a simulated VT-d + I225 setup.
    let fake_i225_bar0 = HeapAlignedRegion::new_pages(16);
    let real_arena_mem = HeapAlignedRegion::new_pages(ARENA_ALLOC_PAGES);
    let vtd_tbl_mem = HeapAlignedRegion::new_pages(7);
    let bar0_base = fake_i225_bar0.base_addr();
    let arena = BounceArenaLayout::new(real_arena_mem.base_addr() as u64).unwrap();
    let nic_bdf = PciBdf::new(0, 1, 0, 0);
    let vtd_tbl_phys = vtd_tbl_mem.base_addr() as u64;
    let vtd_tables = unsafe { &mut *(vtd_tbl_mem.ptr as *mut VtDTableStorage) };
    vtd_tables.populate(vtd_tbl_phys, nic_bdf, arena, false);

    unsafe {
        core::ptr::write_volatile((bar0_base + IGC_RAL0) as *mut u32, 0xccbb_aa02);
        core::ptr::write_volatile((bar0_base + IGC_RAH0) as *mut u32, 0x8000_01dd);
        core::ptr::write_volatile((bar0_base + IGC_STATUS) as *mut u32, 1 << 1);
    }
    let stop_asic = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_asic);
    let asic_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            unsafe {
                let ctrl_ptr = (bar0_base + IGC_CTRL) as *mut u32;
                let ctrl = core::ptr::read_volatile(ctrl_ptr);
                if (ctrl & (1 << 26)) != 0 {
                    core::ptr::write_volatile(ctrl_ptr, ctrl & !(1 << 26));
                }
            }
            thread::yield_now();
        }
    });

    let i225 = unsafe { I225Pmd::init(bar0_base, arena, 1_000_000) }.unwrap();
    let eth = EthInterface::<16>::new(InterfaceConfig {
        local_mac: i225.mac_addr(),
        local_ip,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        gateway: Some(peer_ip),
        rx_policy: RxPolicy::default(),
        arp: ArpConfig::default(),
    })
    .unwrap();
    let mut runner = PmdRunner::new(i225, eth, bridge);

    // Seed peer ARP via an inbound ARP Request, then send an inbound TCP SYN to port 80.
    let mut arp_payload = [0u8; 28];
    ArpPacket::new_request(peer_mac, peer_ip, local_ip).encode(&mut arp_payload).unwrap();
    let mut arp_wire = [0u8; 60];
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: peer_mac, ethertype: EtherType::ARP },
        &arp_payload,
        ETH_STANDARD_MTU,
        &mut arp_wire,
    )
    .unwrap();
    sim_nic_rx_dma(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 0, &arp_wire);

    let mut syn_ip = [0u8; 40];
    syn_ip[0] = 0x45;
    syn_ip[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn_ip[8] = 64;
    syn_ip[9] = 6;
    syn_ip[12..16].copy_from_slice(&peer_ip.octets());
    syn_ip[16..20].copy_from_slice(&local_ip.octets());
    let csum = rfc1071_checksum(&syn_ip[..20]).to_be_bytes();
    syn_ip[10..12].copy_from_slice(&csum);
    syn_ip[20..22].copy_from_slice(&49152u16.to_be_bytes());
    syn_ip[22..24].copy_from_slice(&80u16.to_be_bytes());
    syn_ip[24..28].copy_from_slice(&0x1020_3040u32.to_be_bytes());
    syn_ip[32] = 0x50;
    syn_ip[33] = 0x02; // SYN
    let syn_wire = wrap_eth_ipv4(peer_mac, runner.nic.mac_addr(), &syn_ip);
    sim_nic_rx_dma(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 1, &syn_wire);

    runner.step_once(1_500, 16);

    assert_eq!(runner.l3.stack().syns_seen, 1);
    assert_eq!(runner.l3.rx_packets(), 1);
    assert_eq!(runner.l3.tx_packets(), 1);

    let tx1 = sim_nic_tx_dma_read(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 1);
    let parsed_synack = parse_ethernet_ii(&tx1, peer_mac, RxPolicy::default()).unwrap();
    assert_eq!(parsed_synack.payload[9], 6);
    assert_eq!(parsed_synack.payload[33], 0x12); // SYN | ACK
    assert_eq!(
        u32::from_be_bytes([
            parsed_synack.payload[28],
            parsed_synack.payload[29],
            parsed_synack.payload[30],
            parsed_synack.payload[31]
        ]),
        0x1020_3041
    );

    stop_asic.store(true, Ordering::Relaxed);
    asic_thread.join().unwrap();
}

#[test]
fn gop_framebuffer_hud_renders_2x_scaled_dashboard_without_touching_scanline_padding() {
    let width = 1024u32;
    let height = 768u32;
    let stride = 1088u32;
    let fb_bytes = (stride as usize) * (height as usize) * 4;
    let pages = fb_bytes.div_ceil(PAGE_SIZE);
    let vram = HeapAlignedRegion::new_pages(pages);

    let vram_u32 = vram.ptr as *mut u32;
    for i in 0..((stride * height) as usize) {
        unsafe { core::ptr::write_volatile(vram_u32.add(i), 0xcafe_babe) };
    }

    let fb_info =
        GopFbInfo::validate_new(vram.base_addr() as u64, fb_bytes, width, height, stride, GopPixelFormat::Bgrx8)
            .unwrap();

    let mut hud = unsafe { GopStatusHud::init(fb_info) };
    hud.render_identity(&HudHardwareIdentity {
        iommu_name: "AMD-Vi",
        iommu_mmio_phys: 0xfeb0_0000,
        neg_ctrl: NegCtrlState::Passed,
        nic_vendor: 0x10ec,
        nic_device: 0x8125,
        nic_bdf: PciBdf::new(0, 4, 0, 0),
        mac: MacAddr::new(0x02, 0x99, 0x88, 0x77, 0x66, 0x55),
        local_ip: Ipv4Addr::new(192, 168, 77, 2),
        gateway_ip: Ipv4Addr::new(192, 168, 77, 1),
    });
    hud.render_telemetry(&HudLiveTelemetry {
        uptime_secs: 42,
        link_up: true,
        eth: EthStats {
            rx_frames: 1280,
            tx_frames: 1280,
            arp_rx_requests: 3,
            arp_tx_replies: 3,
            ..EthStats::default()
        },
        icmp_echo_replies: 1200,
        udp_replies: 77,
        runtime_iommu_faults: 0,
    });
    let _ =
        writeln!(DualConsole { hud: Some(&mut hud) }, "[rnet-efi] AMD-Vi + RTL8125 negative control PASSED on 04:00.0");

    for y in 0..height {
        for x in width..stride {
            let p = unsafe { core::ptr::read_volatile(vram_u32.add((y * stride + x) as usize)) };
            assert_eq!(p, 0xcafe_babe, "GOP HUD wrote into GPU scanline padding at ({}, {})", x, y);
        }
    }

    let emerald = pack_rgb(GopPixelFormat::Bgrx8, 0x2e, 0xcc, 0x71);
    let primary = pack_rgb(GopPixelFormat::Bgrx8, 0xe6, 0xed, 0xf3);
    let mut saw_emerald = false;
    let mut saw_primary = false;
    for y in 0..height {
        for x in 0..width {
            let p = unsafe { core::ptr::read_volatile(vram_u32.add((y * stride + x) as usize)) };
            if p == emerald {
                saw_emerald = true;
            } else if p == primary {
                saw_primary = true;
            }
        }
    }
    assert!(saw_emerald, "expected emerald PASS/LINK UP badge pixels in GOP VRAM");
    assert!(saw_primary, "expected primary text glyph pixels in GOP VRAM");
}

#[test]
fn vtd_i225_pmd_boot_negative_control_and_live_arp_icmp_echo_roundtrip() {
    let fake_vtd_mmio = HeapAlignedRegion::new_pages(1);
    let fake_i225_bar0 = HeapAlignedRegion::new_pages(16);
    let real_arena_mem = HeapAlignedRegion::new_pages(ARENA_ALLOC_PAGES);
    let vtd_tbl_mem = HeapAlignedRegion::new_pages(7);

    let vtd_base = fake_vtd_mmio.base_addr();
    let bar0_base = fake_i225_bar0.base_addr();
    let arena_phys = real_arena_mem.base_addr() as u64;
    let arena = BounceArenaLayout::new(arena_phys).unwrap();
    let nic_bdf = PciBdf::new(0, 1, 0, 0);

    let vtd_tbl_phys = vtd_tbl_mem.base_addr() as u64;
    let vtd_tables = unsafe { &mut *(vtd_tbl_mem.ptr as *mut VtDTableStorage) };
    vtd_tables.populate(vtd_tbl_phys, nic_bdf, arena, false);

    let tx_slot0_iova = ARENA_IOVA_BASE + (TX_SLOTS_START_PAGE as u64) * 4096;
    assert_eq!(vtd_tables.simulate_walk(vtd_tbl_phys, nic_bdf, tx_slot0_iova, true), None);

    unsafe {
        core::ptr::write_volatile((vtd_base + 0x08) as *mut u64, (16u64 << 24) | (1u64 << 10));
        core::ptr::write_volatile((vtd_base + 0x10) as *mut u64, 8u64 << 8);
        core::ptr::write_volatile((bar0_base + IGC_RAL0) as *mut u32, 0x7788_9902);
        core::ptr::write_volatile((bar0_base + IGC_RAH0) as *mut u32, 0x8000_5566);
        core::ptr::write_volatile((bar0_base + IGC_STATUS) as *mut u32, 1 << 1);
    }

    let hung_res = unsafe { I225Pmd::init(bar0_base, arena, 32) };
    assert_eq!(hung_res.unwrap_err(), I225Error::ResetTimeout);

    unsafe { core::ptr::write_volatile((bar0_base + IGC_CTRL) as *mut u32, 0) };
    let stop_asic = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_asic);
    let asic_thread = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            unsafe {
                let ctrl_ptr = (bar0_base + IGC_CTRL) as *mut u32;
                let ctrl = core::ptr::read_volatile(ctrl_ptr);
                if (ctrl & (1 << 26)) != 0 {
                    core::ptr::write_volatile(ctrl_ptr, ctrl & !(1 << 26));
                }
            }
            thread::yield_now();
        }
    });

    let vtd_ctrl = unsafe { VtDController::new(vtd_base) };
    let mut i225 = unsafe { I225Pmd::init(bar0_base, arena, 1_000_000) }.unwrap();

    let fail_res = i225.verify_vtd_negative_control(&vtd_ctrl, nic_bdf.source_id(), 64, || {});
    assert_eq!(fail_res, Err(I225Error::NegativeControlFailedNoIommuFault));

    let pass_res = i225.verify_vtd_negative_control(&vtd_ctrl, nic_bdf.source_id(), 1024, || unsafe {
        let probed_iova = core::ptr::read_volatile(arena.tx_ring_phys() as *const u64);
        if vtd_tables.simulate_walk(vtd_tbl_phys, nic_bdf, probed_iova, false).is_none() {
            core::ptr::write_volatile((vtd_base + 0x100) as *mut u64, probed_iova & !0xfff);
            core::ptr::write_volatile((vtd_base + 0x108) as *mut u64, (1u64 << 63) | u64::from(nic_bdf.source_id()));
            core::ptr::write_volatile((vtd_base + 0x34) as *mut u32, 0x02);
        }
    });
    assert_eq!(pass_res, Ok(()));

    let local_ip = Ipv4Addr::new(192, 168, 77, 2);
    let peer_ip = Ipv4Addr::new(192, 168, 77, 1);
    let peer_mac = MacAddr::new(0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee);

    let eth = EthInterface::<16>::new(InterfaceConfig {
        local_mac: i225.mac_addr(),
        local_ip,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        gateway: Some(peer_ip),
        rx_policy: RxPolicy::default(),
        arp: ArpConfig::default(),
    })
    .unwrap();
    let mut runner = PmdRunner::new(i225, eth, IcmpEchoBringupEngine::new(local_ip));

    let mut arp_payload = [0u8; 28];
    ArpPacket::new_request(peer_mac, peer_ip, local_ip).encode(&mut arp_payload).unwrap();
    let mut arp_wire = [0u8; 60];
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: peer_mac, ethertype: EtherType::ARP },
        &arp_payload,
        ETH_STANDARD_MTU,
        &mut arp_wire,
    )
    .unwrap();
    sim_nic_rx_dma(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 0, &arp_wire);

    let mut icmp_pkt = [0u8; 36];
    icmp_pkt[0] = 0x45;
    icmp_pkt[2..4].copy_from_slice(&36u16.to_be_bytes());
    icmp_pkt[8] = 64;
    icmp_pkt[9] = 1;
    icmp_pkt[12..16].copy_from_slice(&peer_ip.octets());
    icmp_pkt[16..20].copy_from_slice(&local_ip.octets());
    let ip_csum = rfc1071_checksum(&icmp_pkt[..20]).to_be_bytes();
    icmp_pkt[10..12].copy_from_slice(&ip_csum);
    icmp_pkt[20] = 8;
    icmp_pkt[21] = 0;
    icmp_pkt[24..28].copy_from_slice(&0x1234_0001u32.to_be_bytes());
    icmp_pkt[28..36].copy_from_slice(b"RNETBARE");
    let ic_csum = rfc1071_checksum(&icmp_pkt[20..36]).to_be_bytes();
    icmp_pkt[22..24].copy_from_slice(&ic_csum);

    let ping_wire = wrap_eth_ipv4(peer_mac, runner.nic.mac_addr(), &icmp_pkt);
    sim_nic_rx_dma(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 1, &ping_wire);

    runner.step_once(1_000, 16);

    let rdt_after = unsafe { core::ptr::read_volatile((bar0_base + IGC_RDT0) as *const u32) };
    let tdt_after = unsafe { core::ptr::read_volatile((bar0_base + IGC_TDT0) as *const u32) };
    assert_eq!(rdt_after, 1);
    assert_eq!(tdt_after, 2);

    let tx0 = sim_nic_tx_dma_read(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 0);
    let parsed_arp_rep = parse_ethernet_ii(&tx0, peer_mac, RxPolicy::default()).unwrap();
    let arp_rep = ArpPacket::parse(parsed_arp_rep.payload).unwrap();
    assert_eq!(arp_rep.oper, ArpOperation::Reply);

    let tx1 = sim_nic_tx_dma_read(vtd_tables, vtd_tbl_phys, nic_bdf, arena, 1);
    let parsed_echo = parse_ethernet_ii(&tx1, peer_mac, RxPolicy::default()).unwrap();
    let ip_reply = &parsed_echo.payload[..36];
    assert_eq!(ip_reply[20], 0);
    assert_eq!(&ip_reply[28..36], b"RNETBARE");

    stop_asic.store(true, Ordering::Relaxed);
    asic_thread.join().unwrap();
}

fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    surplus: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_ip_len = 20 + udp_len + surplus.len();
    let mut pkt = vec![0u8; total_ip_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = rfc1071_checksum(&pkt[..20]).to_be_bytes();
    pkt[10..12].copy_from_slice(&ip_csum);

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..(28 + payload.len())].copy_from_slice(payload);
    let udp_csum = rfc768_udp_checksum(src_ip, dst_ip, &pkt[20..(20 + udp_len)]).to_be_bytes();
    pkt[26..28].copy_from_slice(&udp_csum);
    if !surplus.is_empty() {
        pkt[(20 + udp_len)..].copy_from_slice(surplus);
    }
    pkt
}

fn wrap_eth_ipv4(src_mac: MacAddr, dst_mac: MacAddr, ip_pkt: &[u8]) -> Vec<u8> {
    let mut wire = [0u8; 1514];
    let (n, _) = encode_ethernet_ii(
        EthHeader { dst: dst_mac, src: src_mac, ethertype: EtherType::IPV4 },
        ip_pkt,
        ETH_STANDARD_MTU,
        &mut wire,
    )
    .unwrap();
    wire[..n].to_vec()
}

fn sim_nic_rx_dma(
    vtd: &VtDTableStorage,
    vtd_phys: u64,
    bdf: PciBdf,
    arena: BounceArenaLayout,
    desc_idx: usize,
    frame: &[u8],
) {
    let ring_iova = arena.rx_ring_iova() + (desc_idx as u64) * 16;
    let desc_phys = vtd.simulate_walk(vtd_phys, bdf, ring_iova, true).unwrap() as *mut u64;
    let buf_iova = unsafe { core::ptr::read_volatile(desc_phys) };
    let buf_phys = vtd.simulate_walk(vtd_phys, bdf, buf_iova, true).unwrap() as *mut u8;
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buf_phys, frame.len());
        let wb = 0x3u64 | ((frame.len() as u64) << 32);
        core::ptr::write_volatile(desc_phys.add(1), wb);
    }
}

fn sim_nic_tx_dma_read(
    vtd: &VtDTableStorage,
    vtd_phys: u64,
    bdf: PciBdf,
    arena: BounceArenaLayout,
    desc_idx: usize,
) -> Vec<u8> {
    let ring_iova = arena.tx_ring_iova() + (desc_idx as u64) * 16;
    let desc_phys = vtd.simulate_walk(vtd_phys, bdf, ring_iova, true).unwrap() as *mut u64;
    let buf_iova = unsafe { core::ptr::read_volatile(desc_phys) };
    let cmd_word = unsafe { core::ptr::read_volatile(desc_phys.add(1)) };
    let len = (cmd_word & 0xffff) as usize;
    let buf_phys = vtd.simulate_walk(vtd_phys, bdf, buf_iova, false).unwrap() as *const u8;
    let mut out = vec![0u8; len];
    unsafe {
        core::ptr::copy_nonoverlapping(buf_phys, out.as_mut_ptr(), len);
        core::ptr::write_volatile(desc_phys.add(1), cmd_word | (1u64 << 32));
    }
    out
}

fn sim_rtl8125_rx_dma<const DEV_PAGES: usize>(
    amd: &AmdViTableStorage<DEV_PAGES>,
    amd_phys: u64,
    bdf: PciBdf,
    arena: BounceArenaLayout,
    desc_idx: usize,
    frame_without_fcs: &[u8],
) {
    let ring_iova = arena.rx_ring_iova() + (desc_idx as u64) * 16;
    let desc_phys = amd.simulate_walk(amd_phys, bdf, ring_iova, true).unwrap();
    let opts1_before = unsafe { core::ptr::read_volatile(desc_phys as *const u32) };
    assert_ne!(opts1_before & RTL_DESC_OWN, 0);
    let eor = opts1_before & RTL_DESC_EOR;
    let buf_iova = unsafe { core::ptr::read_volatile((desc_phys + 8) as *const u64) };
    let buf_phys = amd.simulate_walk(amd_phys, bdf, buf_iova, true).unwrap() as *mut u8;

    // Realtek DMA writes the Ethernet frame PLUS 4 trailing FCS bytes (`0xde, 0xad, 0xfc, 0x55`)
    // and reports `frame.len() + 4` in `opts1[13:0]` while clearing `RTL_DESC_OWN`.
    let dma_len = frame_without_fcs.len() + 4;
    unsafe {
        core::ptr::copy_nonoverlapping(frame_without_fcs.as_ptr(), buf_phys, frame_without_fcs.len());
        core::ptr::copy_nonoverlapping([0xdeu8, 0xad, 0xfc, 0x55].as_ptr(), buf_phys.add(frame_without_fcs.len()), 4);
        let wb_opts1 = eor | RTL_DESC_FS | RTL_DESC_LS | (dma_len as u32);
        core::ptr::write_volatile(desc_phys as *mut u32, wb_opts1);
    }
}

fn sim_rtl8125_tx_dma_read<const DEV_PAGES: usize>(
    amd: &AmdViTableStorage<DEV_PAGES>,
    amd_phys: u64,
    bdf: PciBdf,
    arena: BounceArenaLayout,
    desc_idx: usize,
) -> Vec<u8> {
    let ring_iova = arena.tx_ring_iova() + (desc_idx as u64) * 16;
    let desc_phys = amd.simulate_walk(amd_phys, bdf, ring_iova, true).unwrap();
    let opts1 = unsafe { core::ptr::read_volatile(desc_phys as *const u32) };
    assert_ne!(opts1 & RTL_DESC_OWN, 0);
    let len = (opts1 & 0xffff) as usize;
    let buf_iova = unsafe { core::ptr::read_volatile((desc_phys + 8) as *const u64) };
    // Verify TX bounce slot is readable by DMA (`is_write = false`) and NOT writable (`is_write = true`).
    assert_eq!(amd.simulate_walk(amd_phys, bdf, buf_iova, true), None);
    let buf_phys = amd.simulate_walk(amd_phys, bdf, buf_iova, false).unwrap() as *const u8;
    let mut out = vec![0u8; len];
    unsafe {
        core::ptr::copy_nonoverlapping(buf_phys, out.as_mut_ptr(), len);
        // Clear `RTL_DESC_OWN` while preserving `EOR`.
        core::ptr::write_volatile(desc_phys as *mut u32, opts1 & !RTL_DESC_OWN);
    }
    out
}
