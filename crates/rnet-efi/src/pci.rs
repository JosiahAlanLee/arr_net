//! Volatile PCIe ECAM configuration space scanner, BAR resolver, and Bus-Master DMA lockdown.
//!
//! Supports both Intel I225 / I226 (`8086:15f2..125d`, MMIO on `BAR0`) and Realtek RTL8125 / RTL8126 /
//! RTL8127 / Killer E3100 (`10ec:8125..3000`, where `BAR0` is legacy I/O space and 64-bit MMIO lives on `BAR2`).

use core::ptr::{read_volatile, write_volatile};

use crate::acpi::{McfgRegion, PciBdf};

pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_VENDOR_REALTEK: u16 = 0x10ec;

/// Known Intel I225 / I226 (`igc`) 2.5GbE PCI Device IDs.
pub const INTEL_I225_I226_DEVICE_IDS: [u16; 8] = [
    0x15f2, // I225-LM
    0x15f3, // I225-V
    0x15f7, // I225-I
    0x15f8, // I225-IT
    0x3100, // I225-K
    0x125b, // I226-LM
    0x125c, // I226-V
    0x125d, // I226-IT
];

/// Known Realtek RTL8125 2.5GbE / RTL8126 5GbE / RTL8127 10GbE PCI Device IDs (`r8169` family).
pub const REALTEK_RTL8125_DEVICE_IDS: [u16; 4] = [
    0x8125, // RTL8125 / RTL8125B / RTL8125BG / RTL8125BP 2.5GbE
    0x8126, // RTL8126 5GbE (compatible Queue-0 descriptor & MMIO ring layout)
    0x8127, // RTL8127 10GbE
    0x3000, // Killer E3100 2.5GbE (rebadged RTL8125)
];

/// Supported bare-metal NIC ASIC families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NicKind {
    IntelI225,
    RealtekRtl8125,
}

impl NicKind {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::IntelI225 => "Intel-I225/I226",
            Self::RealtekRtl8125 => "Realtek-RTL8125",
        }
    }
}

/// Classifies a `(vendor_id, device_id)` pair if supported by `rnet-efi`.
#[inline]
pub fn classify_nic(vendor_id: u16, device_id: u16) -> Option<NicKind> {
    if vendor_id == PCI_VENDOR_INTEL && INTEL_I225_I226_DEVICE_IDS.contains(&device_id) {
        Some(NicKind::IntelI225)
    } else if vendor_id == PCI_VENDOR_REALTEK && REALTEK_RTL8125_DEVICE_IDS.contains(&device_id) {
        Some(NicKind::RealtekRtl8125)
    } else {
        None
    }
}

/// Discovered PCIe NIC endpoint and its resolved 32/64-bit Memory BAR (`BAR0` on Intel, `BAR2` on Realtek).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredNic {
    pub kind: NicKind,
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    /// Physical base address of the first non-zero PCI Memory BAR (`BAR0` on I225, `BAR2` on RTL8125).
    /// Retained under the `bar0_phys` field name for backwards compatibility; prefer [`Self::mmio_bar_phys`].
    pub bar0_phys: u64,
    /// PCI Type-0 BAR slot index (`0..=5`) where the MMIO region was found (`0` for I225, `2` for RTL8125).
    pub mmio_bar_slot: u8,
    pub ecam_fn_phys: u64,
}

impl DiscoveredNic {
    /// Physical base address of the NIC's primary MMIO register BAR.
    #[inline]
    pub const fn mmio_bar_phys(&self) -> u64 {
        self.bar0_phys
    }

    /// Clears PCI Command Bit 2 (`Bus Master Enable`) while keeping Bit 1 (`Memory Space Enable`)
    /// active so MMIO registers remain accessible while pre-IOMMU firmware/PXE DMA is locked out,
    /// and sets Bit 10 (`Interrupt Disable`) to suppress legacy INTx lines in polled PMD mode.
    ///
    /// # Safety
    /// `self.ecam_fn_phys` must point to a valid identity-mapped PCIe ECAM function header.
    pub unsafe fn disable_bus_master_enable_mmio(&self) {
        let cmd_ptr = (self.ecam_fn_phys + 0x04) as *mut u16;
        // SAFETY: Caller guarantees `ecam_fn_phys` is a valid mapped ECAM header.
        let cmd = unsafe { read_volatile(cmd_ptr) };
        let updated = (cmd & !(1 << 2)) | (1 << 1) | (1 << 10);
        // SAFETY: Volatile store to PCI Command register.
        unsafe { write_volatile(cmd_ptr, updated) };
    }

    /// Re-enables PCI Command Bit 2 (`Bus Master Enable`) once the IOMMU domain for `self.bdf` is active.
    ///
    /// # Safety
    /// Must only be called after the VT-d / AMD-Vi translation tables for `self.bdf` are live.
    pub unsafe fn enable_bus_master(&self) {
        let cmd_ptr = (self.ecam_fn_phys + 0x04) as *mut u16;
        // SAFETY: Caller guarantees `ecam_fn_phys` is a valid mapped ECAM header.
        let cmd = unsafe { read_volatile(cmd_ptr) };
        // SAFETY: Volatile store to PCI Command register.
        unsafe { write_volatile(cmd_ptr, cmd | (1 << 2) | (1 << 1) | (1 << 10)) };
    }
}

/// Scans `mcfg` across `[start_bus..=end_bus]` for the first supported NIC (Intel I225/I226 or Realtek RTL8125/8126/8127).
///
/// # Safety
/// `mcfg.ecam_base_phys` must point to the identity-mapped PCIe ECAM window after `ExitBootServices`.
pub unsafe fn scan_ecam_for_nic(mcfg: McfgRegion) -> Option<DiscoveredNic> {
    // SAFETY: Forwarded from caller.
    unsafe { scan_ecam_filtered(mcfg, |_| true) }
}

/// Scans `mcfg` across `[start_bus..=end_bus]` specifically for an Intel I225 / I226 controller.
///
/// # Safety
/// `mcfg.ecam_base_phys` must point to the identity-mapped PCIe ECAM window after `ExitBootServices`.
pub unsafe fn scan_ecam_for_i225(mcfg: McfgRegion) -> Option<DiscoveredNic> {
    // SAFETY: Forwarded from caller.
    unsafe { scan_ecam_filtered(mcfg, |k| k == NicKind::IntelI225) }
}

/// Scans `mcfg` across `[start_bus..=end_bus]` specifically for a Realtek RTL8125 / RTL8126 / RTL8127 controller.
///
/// # Safety
/// `mcfg.ecam_base_phys` must point to the identity-mapped PCIe ECAM window after `ExitBootServices`.
pub unsafe fn scan_ecam_for_rtl8125(mcfg: McfgRegion) -> Option<DiscoveredNic> {
    // SAFETY: Forwarded from caller.
    unsafe { scan_ecam_filtered(mcfg, |k| k == NicKind::RealtekRtl8125) }
}

unsafe fn scan_ecam_filtered(mcfg: McfgRegion, accept: impl Fn(NicKind) -> bool) -> Option<DiscoveredNic> {
    let mut result = None;
    // SAFETY: Same ECAM window and mapping as the caller.
    unsafe { visit_nics(mcfg, |nic| {
        if !accept(nic.kind) { return false; }
        result = Some(nic);
        true
    }) };
    result
}

/// Discover supported PCIe endpoints in bus/device/function order.
/// # Safety
/// The full MCFG ECAM range must be identity mapped and readable.
pub unsafe fn scan_ecam_for_nics(mcfg: McfgRegion, output: &mut [DiscoveredNic]) -> usize {
    if output.is_empty() { return 0; }
    let mut count = 0;
    // SAFETY: Caller supplies the mapped ECAM region.
    unsafe { visit_nics(mcfg, |nic| {
        output[count] = nic;
        count += 1;
        count == output.len()
    }) };
    count
}

unsafe fn visit_nics(mcfg: McfgRegion, mut done: impl FnMut(DiscoveredNic) -> bool) {
    for bus in mcfg.start_bus..=mcfg.end_bus {
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let bdf = PciBdf::new(mcfg.segment, bus, dev, func);
                let fn_phys = match mcfg.config_phys(bdf) {
                    Some(p) => p,
                    None => continue,
                };
                // SAFETY: Reading 32-bit Vendor/Device ID at offset 0x00 of ECAM function window.
                let id_dword = unsafe { read_volatile(fn_phys as *const u32) };
                let vendor = (id_dword & 0xffff) as u16;
                if vendor == 0xffff || vendor == 0x0000 {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                let device = (id_dword >> 16) as u16;
                // SAFETY: Valid ECAM header offset 0x0E (`Header Type`).
                let hdr_type = unsafe { read_volatile((fn_phys + 0x0e) as *const u8) };
                let is_type0_endpoint = (hdr_type & 0x7f) == 0x00;

                if is_type0_endpoint {
                    if let Some(kind) = classify_nic(vendor, device) {
                        // SAFETY: Valid Type-0 BAR block.
                        if let Some((slot, bar_phys)) = unsafe { find_first_mmio_bar(fn_phys) } {
                            if done(DiscoveredNic {
                                kind, bdf, vendor_id: vendor, device_id: device,
                                bar0_phys: bar_phys, mmio_bar_slot: slot, ecam_fn_phys: fn_phys,
                            }) { return; }
                        }
                    }
                }
                if func == 0 && (hdr_type & 0x80) == 0 {
                    break;
                }
            }
        }
    }
}

/// Walks Type-0 BAR slots `0..6` (`0x10..0x28`), skipping legacy I/O port BARs (`bit 0 == 1`, such as
/// Realtek's `BAR0`), and returns `(slot_index, mmio_base_phys)` for the first populated 32-bit or 64-bit Memory BAR.
unsafe fn find_first_mmio_bar(fn_phys: u64) -> Option<(u8, u64)> {
    let mut slot = 0u8;
    while slot < 6 {
        let off = 0x10 + (slot as u64) * 4;
        // SAFETY: `off` is within `0x10..0x28` of a Type-0 PCIe function header.
        let bar_lo = unsafe { read_volatile((fn_phys + off) as *const u32) };
        if (bar_lo & 0x1) == 0 {
            let mem_type = (bar_lo >> 1) & 0x3;
            let is_64bit = mem_type == 0x2;
            let bar_hi = if is_64bit && slot + 1 < 6 {
                // SAFETY: `off + 4` is within `0x14..0x28` for upper 32 bits of a 64-bit BAR.
                unsafe { read_volatile((fn_phys + off + 4) as *const u32) as u64 }
            } else {
                0u64
            };
            let bar_phys = (bar_hi << 32) | ((bar_lo & 0xffff_fff0) as u64);
            if bar_phys != 0 {
                return Some((slot, bar_phys));
            }
            slot += if is_64bit { 2 } else { 1 };
        } else {
            slot += 1;
        }
    }
    None
}
