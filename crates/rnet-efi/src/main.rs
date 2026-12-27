#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Bootable `/EFI/BOOT/BOOTX64.EFI` entry point (`cargo build --release --target x86_64-unknown-uefi`).
//!
//! Automatically detects:
//! - IOMMU: Intel VT-d (`DMAR`) or AMD-Vi (`IVRS`),
//! - NIC: Intel I225/I226 (`8086:15f2..125d`, `BAR0`) or Realtek RTL8125/8126/8127/E3100 (`10ec:8125..3000`, `BAR2`),
//! disables UEFI's 5-minute boot watchdog, captures the UEFI GOP linear framebuffer (while teeing logs to `COM1` `0x3F8`),
//! executes the mandatory `0xDEAD_0000` DMA fault negative control, seeds [`BareMetalRng`] from hardware `RDRAND`+`RDTSC`,
//! and runs the polled PMD loop answering ARP, ICMP Echo, UDP `:7` Echo, and UDP `:9100` live wire telemetry
//! (or `rnet-core` TCP/UDP via [`rnet_efi::core_bridge::FnL3Bridge`]).

#[cfg(any(target_os = "uefi", feature = "host-check-uefi-entry"))]
pub mod uefi_boot {
    use core::fmt::Write;
    #[cfg(target_os = "uefi")]
    use core::panic::PanicInfo;
    use core::ptr::null;
    use core::slice;

    use rnet_efi::acpi::{
        parse_dmar_for_bdf, parse_ivrs_for_bdf, parse_mcfg_for_segment, parse_rsdp_xsdt_addr, parse_xsdt_entries,
        McfgRegion,
    };
    use rnet_efi::alloc_arena::StaticArenaAllocator;
    use rnet_efi::clock::{sample_hw_entropy_u64, TscClock};
    use rnet_efi::core_bridge::BareMetalRng;
    use rnet_efi::dma::{BounceArenaLayout, ARENA_ALLOC_PAGES, PAGE_SIZE};
    use rnet_efi::gop_hud::{DualConsole, GopStatusHud, HudHardwareIdentity, HudLiveTelemetry, NegCtrlState};
    use rnet_efi::iommu::{ActiveIommu, AmdViController, AmdViTableStorage, VtDController, VtDTableStorage};
    use rnet_efi::nic::ActiveNicPmd;
    use rnet_efi::pci::scan_ecam_for_nic;
    use rnet_efi::pmd::{BringupNetEngine, NicDriver, PmdRunner, WireDiagSnapshot};
    use rnet_efi::serial::Com1Serial;
    use rnet_efi::uefi_ffi::{
        discover_gop_framebuffer, find_acpi2_rsdp_phys, EfiHandle, EfiStatus, EfiSystemTable, EFI_ALLOCATE_ANY_PAGES,
        EFI_LOADER_DATA, EFI_SUCCESS,
    };
    use rnet_eth::{ArpConfig, EthInterface, InterfaceConfig, Ipv4Addr, RxPolicy};

    #[cfg_attr(target_os = "uefi", global_allocator)]
    static KERNEL_HEAP: StaticArenaAllocator = StaticArenaAllocator::uninitialized();

    const HEAP_PAGES: usize = 4096; // 16 MiB unmapped-from-IOMMU heap for rnet-core
    const AMDVI_DEV_PAGES: usize = 512; // Full 2 MiB (all 65,536 BDFs across buses 0x00..=0xFF)
    const BENCH_LOCAL_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 2);
    const BENCH_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const BENCH_GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 1);

    #[cfg(target_os = "uefi")]
    #[panic_handler]
    fn panic(info: &PanicInfo<'_>) -> ! {
        let mut com1 = Com1Serial;
        let _ = writeln!(com1, "\n[rnet-efi] PANIC: {}", info);
        loop {
            core::hint::spin_loop();
        }
    }

    #[cfg_attr(target_os = "uefi", no_mangle)]
    pub unsafe extern "win64" fn efi_main(image_handle: EfiHandle, system_table: *mut EfiSystemTable) -> EfiStatus {
        Com1Serial::init();

        // SAFETY: UEFI passes a valid `system_table` on entry.
        let rsdp_phys = match unsafe { find_acpi2_rsdp_phys(system_table) } {
            Some(p) => p,
            None => return 1,
        };
        // SAFETY: Valid BootServices table before ExitBootServices.
        let bs_ptr = unsafe { (*system_table).boot_services };
        let bs = unsafe { &*bs_ptr };

        // Disable UEFI's default 5-minute boot watchdog so long bare-metal soak runs never reset.
        // SAFETY: Valid UEFI `SetWatchdogTimer` call before `ExitBootServices`.
        let _ = unsafe { (bs.set_watchdog_timer)(0, 0, 0, null()) };

        // Discover optional UEFI GOP linear framebuffer before exiting BootServices.
        // SAFETY: Valid BootServices pointer before `ExitBootServices`.
        let gop_fb = unsafe { discover_gop_framebuffer(bs_ptr) };

        // Pre-allocate Heap, 2 MiB Bounce Arena, and IOMMU table storage sized for the larger of VT-d or 256-bus AMD-Vi.
        let mut heap_phys = 0u64;
        let mut arena_phys = 0u64;
        let mut iommu_tbl_phys = 0u64;
        let iommu_bytes =
            core::mem::size_of::<AmdViTableStorage<AMDVI_DEV_PAGES>>().max(core::mem::size_of::<VtDTableStorage>());
        let iommu_pages = (iommu_bytes + PAGE_SIZE - 1) / PAGE_SIZE;

        // SAFETY: UEFI BootServices AllocatePages calls with valid output pointers.
        unsafe {
            if (bs.allocate_pages)(EFI_ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, HEAP_PAGES, &mut heap_phys) != EFI_SUCCESS
                || (bs.allocate_pages)(EFI_ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, ARENA_ALLOC_PAGES, &mut arena_phys)
                    != EFI_SUCCESS
                || (bs.allocate_pages)(EFI_ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, iommu_pages, &mut iommu_tbl_phys)
                    != EFI_SUCCESS
            {
                return 2;
            }
            KERNEL_HEAP.init(heap_phys as usize, HEAP_PAGES * PAGE_SIZE);
        }

        // Calibrate lockless TSC over a 10,000 us UEFI stall.
        let t0 = TscClock::read_tsc();
        // SAFETY: Valid UEFI BootServices Stall call.
        let _ = unsafe { (bs.stall)(10_000) };
        let t1 = TscClock::read_tsc();
        let clock = TscClock::from_calibration(t1, t1.saturating_sub(t0) / 10);

        // Exit UEFI BootServices cleanly.
        let mut mmap_buf = [0u8; 16384];
        let mut exited = false;
        for _ in 0..4 {
            let mut mmap_size = mmap_buf.len();
            let mut map_key = 0usize;
            let mut desc_size = 0usize;
            let mut desc_ver = 0u32;
            // SAFETY: Valid stack buffers passed to UEFI GetMemoryMap + ExitBootServices.
            unsafe {
                if (bs.get_memory_map)(
                    &mut mmap_size,
                    mmap_buf.as_mut_ptr(),
                    &mut map_key,
                    &mut desc_size,
                    &mut desc_ver,
                ) == EFI_SUCCESS
                    && (bs.exit_boot_services)(image_handle, map_key) == EFI_SUCCESS
                {
                    exited = true;
                    break;
                }
            }
        }
        if !exited {
            return 3;
        }

        // Initialize post-boot GOP HUD if a linear framebuffer was discovered.
        // SAFETY: `gop_fb` was validated before `ExitBootServices` and remains identity-mapped in x86_64 UEFI.
        let mut hud_opt = match gop_fb {
            Some(fb) => Some(unsafe { GopStatusHud::init(fb) }),
            None => None,
        };

        let has_gop = hud_opt.is_some();
        let _ = writeln!(
            DualConsole { hud: hud_opt.as_mut() },
            "[rnet-efi] BootServices exited; GOP={} TSC={} cyc/ms",
            has_gop,
            clock.cycles_per_ms()
        );

        // Parse ACPI RSDP -> XSDT -> MCFG + (DMAR | IVRS).
        // SAFETY: UEFI x86_64 leaves firmware ACPI physical pages identity-mapped.
        let rsdp_slice = unsafe { slice::from_raw_parts(rsdp_phys as *const u8, 36) };
        let xsdt_phys = match parse_rsdp_xsdt_addr(rsdp_slice) {
            Ok(p) => p,
            Err(e) => fatal_halt(&mut hud_opt, "invalid ACPI RSDP", e),
        };
        let xsdt_len = unsafe { read_sdt_len(xsdt_phys) };
        let xsdt_slice = unsafe { slice::from_raw_parts(xsdt_phys as *const u8, xsdt_len) };
        let mut sdt_ptrs = [0u64; 64];
        let n_sdts = match parse_xsdt_entries(xsdt_slice, &mut sdt_ptrs) {
            Ok(n) => n,
            Err(e) => fatal_halt(&mut hud_opt, "invalid ACPI XSDT", e),
        };

        let mut mcfg_opt: Option<McfgRegion> = None;
        let mut dmar_slice_opt: Option<&[u8]> = None;
        let mut ivrs_slice_opt: Option<&[u8]> = None;
        for &ptr in sdt_ptrs.get(..n_sdts).unwrap_or(&[]) {
            if ptr == 0 {
                continue;
            }
            // SAFETY: Identity-mapped ACPI table pointer from XSDT.
            let len = unsafe { read_sdt_len(ptr) };
            let tbl = unsafe { slice::from_raw_parts(ptr as *const u8, len) };
            if tbl.get(..4) == Some(b"MCFG") {
                if let Ok(m) = parse_mcfg_for_segment(tbl, 0) {
                    mcfg_opt = Some(m);
                }
            } else if tbl.get(..4) == Some(b"DMAR") {
                dmar_slice_opt = Some(tbl);
            } else if tbl.get(..4) == Some(b"IVRS") {
                ivrs_slice_opt = Some(tbl);
            }
        }

        let mcfg = match mcfg_opt {
            Some(m) => m,
            None => fatal_halt(&mut hud_opt, "ACPI MCFG missing", 10),
        };

        // Auto-discover Intel I225/I226 (BAR0) or Realtek RTL8125/8126/8127 (BAR2) and IMMEDIATELY clear Bus Master!
        // SAFETY: Identity-mapped ECAM window from ACPI MCFG.
        let nic_pci = match unsafe { scan_ecam_for_nic(mcfg) } {
            Some(n) => n,
            None => fatal_halt(&mut hud_opt, "no Intel I225/I226 or Realtek RTL8125/8126 found on PCIe seg 0", 11),
        };
        // SAFETY: Valid ECAM function address for discovered NIC.
        unsafe { nic_pci.disable_bus_master_enable_mmio() };

        let arena = match BounceArenaLayout::new(arena_phys) {
            Some(a) => a,
            None => fatal_halt(&mut hud_opt, "unaligned bounce arena", 12),
        };

        // Program whichever IOMMU hardware unit exists on this motherboard: Intel VT-d (DMAR) or AMD-Vi (IVRS).
        let active_iommu: ActiveIommu = if let Some(dmar_bytes) = dmar_slice_opt {
            let drhd = match parse_dmar_for_bdf(dmar_bytes, nic_pci.bdf) {
                Ok(d) => d,
                Err(_) => fatal_halt(&mut hud_opt, "no VT-d DRHD covers NIC BDF", 20),
            };
            // SAFETY: Valid identity-mapped DRHD MMIO base and pre-allocated VT-d page-table memory.
            let vtd = unsafe { VtDController::new(drhd.register_base_phys as usize) };
            let vtd_storage = unsafe { &mut *(iommu_tbl_phys as *mut VtDTableStorage) };
            vtd_storage.populate(iommu_tbl_phys, nic_pci.bdf, arena, vtd.prefers_3_level_agaw());
            let raw_bytes =
                unsafe { slice::from_raw_parts(iommu_tbl_phys as *const u8, core::mem::size_of::<VtDTableStorage>()) };
            if !vtd.enable_translation(iommu_tbl_phys, raw_bytes, 1_000_000) {
                fatal_halt(&mut hud_opt, "VT-d enable_translation timed out", 21);
            }
            ActiveIommu::VtD(vtd)
        } else if let Some(ivrs_bytes) = ivrs_slice_opt {
            let ivhd = match parse_ivrs_for_bdf(ivrs_bytes, nic_pci.bdf) {
                Ok(d) => d,
                Err(_) => fatal_halt(&mut hud_opt, "no AMD-Vi IVHD covers NIC segment", 30),
            };
            // SAFETY: Valid identity-mapped IVHD MMIO base and pre-allocated 256-bus AMD-Vi table storage.
            let amd_storage = unsafe { &mut *(iommu_tbl_phys as *mut AmdViTableStorage<AMDVI_DEV_PAGES>) };
            if !amd_storage.populate(iommu_tbl_phys, nic_pci.bdf, arena) {
                fatal_halt(&mut hud_opt, "AMD-Vi table populate failed", 31);
            }
            let cmd_phys = AmdViTableStorage::<AMDVI_DEV_PAGES>::cmd_buf_phys(iommu_tbl_phys);
            let evt_phys = AmdViTableStorage::<AMDVI_DEV_PAGES>::evt_buf_phys(iommu_tbl_phys);
            let amdvi = unsafe {
                AmdViController::new(
                    ivhd.register_base_phys as usize,
                    iommu_tbl_phys,
                    AMDVI_DEV_PAGES,
                    cmd_phys,
                    evt_phys,
                )
            };
            let raw_bytes = unsafe {
                slice::from_raw_parts(
                    iommu_tbl_phys as *const u8,
                    core::mem::size_of::<AmdViTableStorage<AMDVI_DEV_PAGES>>(),
                )
            };
            if !amdvi.enable_translation(nic_pci.bdf, 1, raw_bytes, 1_000_000, || clock.delay_us(10)) {
                fatal_halt(&mut hud_opt, "AMD-Vi COMPLETION_WAIT timed out", 32);
            }
            ActiveIommu::AmdVi(amdvi)
        } else {
            fatal_halt(&mut hud_opt, "neither DMAR (VT-d) nor IVRS (AMD-Vi) found in BIOS", 40);
        };

        let _ = writeln!(
            DualConsole { hud: hud_opt.as_mut() },
            "[rnet-efi] {} LIVE @ 0x{:x} -> {} {:02x}:{:02x}.{} (BAR{})",
            active_iommu.backend_name(),
            active_iommu.mmio_base_phys(),
            nic_pci.kind.label(),
            nic_pci.bdf.bus,
            nic_pci.bdf.device,
            nic_pci.bdf.function,
            nic_pci.mmio_bar_slot
        );

        // Initialize discovered NIC (I225 or RTL8125) and run mandatory `0xDEAD_0000` DMA fault negative control!
        // SAFETY: Valid `mmio_bar_phys` and `arena` pages.
        let mut nic = match unsafe { ActiveNicPmd::init_discovered(nic_pci, arena, 2_000_000) } {
            Ok(d) => d,
            Err(_) => fatal_halt(&mut hud_opt, "NIC PMD init/reset failed", 50),
        };

        let mut hud_id = HudHardwareIdentity {
            iommu_name: active_iommu.backend_name(),
            iommu_mmio_phys: active_iommu.mmio_base_phys(),
            neg_ctrl: NegCtrlState::Pending,
            nic_vendor: nic_pci.vendor_id,
            nic_device: nic_pci.device_id,
            nic_bdf: nic_pci.bdf,
            mac: nic.mac_addr(),
            local_ip: BENCH_LOCAL_IP,
            gateway_ip: BENCH_GATEWAY,
        };
        if let Some(ref mut h) = hud_opt {
            h.render_identity(&hud_id);
        }

        // SAFETY: IOMMU translation is verified live for `nic_pci.bdf`.
        unsafe { nic_pci.enable_bus_master() };

        if let Err(e) =
            nic.verify_iommu_negative_control(&active_iommu, nic_pci.bdf.source_id(), 2_000_000, || clock.delay_us(50))
        {
            // SAFETY: Revoke Bus Master immediately on negative-control failure!
            unsafe { nic_pci.disable_bus_master_enable_mmio() };
            hud_id.neg_ctrl = NegCtrlState::Failed;
            if let Some(ref mut h) = hud_opt {
                h.render_identity(&hud_id);
            }
            let _ =
                writeln!(DualConsole { hud: hud_opt.as_mut() }, "[rnet-efi] FATAL: negative control failed: {:?}", e);
            halt_forever();
        }

        hud_id.neg_ctrl = NegCtrlState::Passed;
        if let Some(ref mut h) = hud_opt {
            h.render_identity(&hud_id);
        }

        // Seed BareMetalRng from CPUID-gated RDRAND + RDTSC ready for `rnet_core` TCP ISN / port secrets.
        let (s0, rdrand_ok) = sample_hw_entropy_u64();
        let mut _boot_rng = BareMetalRng::from_boot_entropy(
            [s0, sample_hw_entropy_u64().0, sample_hw_entropy_u64().0, sample_hw_entropy_u64().0],
            nic.mac_addr(),
            clock.cycles_per_ms(),
        );

        let _ = writeln!(
            DualConsole { hud: hud_opt.as_mut() },
            "[rnet-efi] NegCtrl PASS! MAC={} IP={} RDRAND={}",
            nic.mac_addr(),
            BENCH_LOCAL_IP,
            rdrand_ok
        );

        // Start deterministic PMD loop (`BringupNetEngine` by default; swap in `FnL3Bridge::new(rnet_core_stack, ..)`
        // once linked inside your `rnet` workspace).
        let eth = match EthInterface::<16>::new(InterfaceConfig {
            local_mac: nic.mac_addr(),
            local_ip: BENCH_LOCAL_IP,
            netmask: BENCH_NETMASK,
            gateway: Some(BENCH_GATEWAY),
            rx_policy: RxPolicy::default(),
            arp: ArpConfig::default(),
        }) {
            Ok(e) => e,
            Err(_) => fatal_halt(&mut hud_opt, "invalid EthInterface config", 60),
        };

        let mut garp_sent = false;
        let mut garp_buf = [0u8; 64];
        let mut runner = PmdRunner::new(nic, eth, BringupNetEngine::new(BENCH_LOCAL_IP));
        let mut last_hud_ms = 0u64;
        let mut last_serial_ms = 0u64;
        let mut runtime_faults = 0u64;

        loop {
            let now = clock.now_ms();
            let link_up = runner.nic.is_link_up();
            if !garp_sent && link_up {
                if let Ok(n) = runner.eth.encode_gratuitous_arp(&mut garp_buf) {
                    if let Some(s) = garp_buf.get(..n) {
                        let _ = runner.nic.submit_tx(s);
                        garp_sent = true;
                        let _ = writeln!(
                            DualConsole { hud: hud_opt.as_mut() },
                            "[rnet-efi] PHY link UP — GARP sent (UDP :7 echo, :9100 diag)"
                        );
                    }
                }
            }

            let eth_st = *runner.eth.stats();
            runner.l3.update_diag_snapshot(WireDiagSnapshot {
                iommu_name: active_iommu.backend_name(),
                neg_ctrl_passed: true,
                nic_label: runner.nic.driver_name(),
                nic_vendor: nic_pci.vendor_id,
                nic_device: nic_pci.device_id,
                nic_bus: nic_pci.bdf.bus,
                nic_dev: nic_pci.bdf.device,
                nic_func: nic_pci.bdf.function,
                mac: runner.nic.mac_addr(),
                link_up,
                rx_frames: eth_st.rx_frames,
                tx_frames: eth_st.tx_frames,
                runtime_iommu_faults: runtime_faults,
            });

            runner.step_once(now, 32);

            if let Some(fault) = active_iommu.poll_and_clear_fault() {
                runtime_faults = runtime_faults.saturating_add(1);
                let _ = writeln!(
                    DualConsole { hud: hud_opt.as_mut() },
                    "[rnet-efi] RUNTIME IOMMU FAULT BDF=0x{:04x} IOVA=0x{:x}",
                    fault.source_id,
                    fault.fault_page_iova
                );
            }

            if now.saturating_sub(last_hud_ms) >= 250 {
                last_hud_ms = now;
                if let Some(ref mut h) = hud_opt {
                    h.render_telemetry(&HudLiveTelemetry {
                        uptime_secs: now / 1000,
                        link_up,
                        eth: *runner.eth.stats(),
                        icmp_echo_replies: runner.l3.echo_replies_built,
                        udp_replies: runner.l3.total_udp_replies(),
                        runtime_iommu_faults: runtime_faults,
                    });
                }
            }

            if now.saturating_sub(last_serial_ms) >= 5_000 {
                last_serial_ms = now;
                let st = runner.eth.stats();
                let mut com1 = Com1Serial;
                let _ = writeln!(
                    com1,
                    "[rnet-efi t={}s] nic={} link={} rx={} tx={} icmp={} udp={} faults={}",
                    now / 1000,
                    runner.nic.driver_name(),
                    link_up,
                    st.rx_frames,
                    st.tx_frames,
                    runner.l3.echo_replies_built,
                    runner.l3.total_udp_replies(),
                    runtime_faults
                );
            }
            core::hint::spin_loop();
        }
    }

    unsafe fn read_sdt_len(phys: u64) -> usize {
        // SAFETY: Reads 32-bit length at offset 4 of an identity-mapped ACPI SDT header, clamped to >= 36.
        let hdr = unsafe { slice::from_raw_parts(phys as *const u8, 36) };
        let mut arr = [0u8; 4];
        if let Some(s) = hdr.get(4..8) {
            arr.copy_from_slice(s);
        }
        (u32::from_le_bytes(arr) as usize).max(36)
    }

    fn fatal_halt(hud: &mut Option<GopStatusHud>, msg: &str, code: impl core::fmt::Debug) -> ! {
        let _ = writeln!(DualConsole { hud: hud.as_mut() }, "[rnet-efi] FATAL ({:?}): {} — HALTED", code, msg);
        halt_forever();
    }

    fn halt_forever() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    // Host target stub so `cargo test --all-targets` and `cargo clippy --all-targets` succeed cleanly on Linux.
}
