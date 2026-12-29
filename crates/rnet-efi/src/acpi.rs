#![forbid(unsafe_code)]
//! Clean-room, panic-free, `#![forbid(unsafe_code)]` parsers for ACPI 2.0+ `RSDP`, `XSDT`,
//! PCIe `MCFG`, Intel VT-d `DMAR`, and AMD-Vi `IVRS` tables over borrowed byte slices.

use rnet_eth::{Reader, WireError};

/// Standard 36-byte ACPI System Description Table header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiSdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
}

/// Errors encountered while validating ACPI firmware tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    Truncated,
    InvalidSignature,
    BadChecksum,
    UnsupportedRevision(u8),
    NoMatchingUnit,
}

impl From<WireError> for AcpiError {
    #[inline]
    fn from(_: WireError) -> Self {
        Self::Truncated
    }
}

/// PCI Segment + 16-bit `Bus:Device.Function` identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PciBdf {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciBdf {
    #[inline]
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self { segment, bus, device, function }
    }

    /// Packed 16-bit `(bus << 8) | (dev << 3) | func` Source-ID / DeviceID used by VT-d and AMD-Vi.
    #[inline]
    pub const fn source_id(&self) -> u16 {
        ((self.bus as u16) << 8) | (((self.device & 0x1f) as u16) << 3) | ((self.function & 0x07) as u16)
    }

    /// Packed 8-bit `(dev << 3) | func` index into a VT-d Context Table.
    #[inline]
    pub const fn devfn(&self) -> u8 {
        ((self.device & 0x1f) << 3) | (self.function & 0x07)
    }
}

/// Verifies that the wrapping byte sum of `bytes` equals `0`.
#[inline]
pub fn verify_checksum(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

/// Parses an ACPI 2.0+ `RSDP` (`"RSD PTR "`, 36 bytes) and returns the 64-bit physical `XSDT` address.
pub fn parse_rsdp_xsdt_addr(rsdp: &[u8]) -> Result<u64, AcpiError> {
    let first_20 = rsdp.get(..20).ok_or(AcpiError::Truncated)?;
    let sig = rsdp.get(..8).ok_or(AcpiError::Truncated)?;
    if sig != b"RSD PTR " {
        return Err(AcpiError::InvalidSignature);
    }
    if !verify_checksum(first_20) {
        return Err(AcpiError::BadChecksum);
    }
    let rev = *rsdp.get(15).ok_or(AcpiError::Truncated)?;
    if rev < 2 {
        return Err(AcpiError::UnsupportedRevision(rev));
    }
    let full_36 = rsdp.get(..36).ok_or(AcpiError::Truncated)?;
    if !verify_checksum(full_36) {
        return Err(AcpiError::BadChecksum);
    }
    let xsdt_bytes = rsdp.get(24..32).ok_or(AcpiError::Truncated)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(xsdt_bytes);
    let addr = u64::from_le_bytes(arr);
    if addr == 0 {
        return Err(AcpiError::NoMatchingUnit);
    }
    Ok(addr)
}

/// Parses and checksum-verifies a 36-byte ACPI SDT header and returns `(header, payload_slice)`.
pub fn parse_sdt<'a>(table: &'a [u8], expected_sig: &[u8; 4]) -> Result<(AcpiSdtHeader, &'a [u8]), AcpiError> {
    let hdr_bytes = table.get(..36).ok_or(AcpiError::Truncated)?;
    let mut sig = [0u8; 4];
    sig.copy_from_slice(hdr_bytes.get(..4).ok_or(AcpiError::Truncated)?);
    if &sig != expected_sig {
        return Err(AcpiError::InvalidSignature);
    }
    let mut len_arr = [0u8; 4];
    len_arr.copy_from_slice(hdr_bytes.get(4..8).ok_or(AcpiError::Truncated)?);
    let length = u32::from_le_bytes(len_arr);
    let total_len = length as usize;
    if total_len < 36 {
        return Err(AcpiError::Truncated);
    }
    let full = table.get(..total_len).ok_or(AcpiError::Truncated)?;
    if !verify_checksum(full) {
        return Err(AcpiError::BadChecksum);
    }
    let revision = *hdr_bytes.get(8).ok_or(AcpiError::Truncated)?;
    let checksum = *hdr_bytes.get(9).ok_or(AcpiError::Truncated)?;
    let body = full.get(36..).ok_or(AcpiError::Truncated)?;
    Ok((AcpiSdtHeader { signature: sig, length, revision, checksum }, body))
}

/// Extracts up to `out.len()` 64-bit physical SDT pointers from a validated `XSDT` table.
pub fn parse_xsdt_entries(xsdt: &[u8], out: &mut [u64]) -> Result<usize, AcpiError> {
    let (_, body) = parse_sdt(xsdt, b"XSDT")?;
    if body.len() % 8 != 0 {
        return Err(AcpiError::Truncated);
    }
    let mut count = 0usize;
    for chunk in body.as_chunks::<8>().0 {
        if let Some(dst) = out.get_mut(count) {
            *dst = u64::from_le_bytes(*chunk);
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    Ok(count)
}

/// One PCIe Enhanced Configuration Access Mechanism (`MCFG`) bus range allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McfgRegion {
    pub ecam_base_phys: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl McfgRegion {
    /// Computes the physical address of the 4 KiB PCIe config space for `bdf` if covered by this region.
    #[inline]
    pub const fn config_phys(&self, bdf: PciBdf) -> Option<u64> {
        if bdf.device >= 32 || bdf.function >= 8 {
            return None;
        }
        if bdf.segment != self.segment || bdf.bus < self.start_bus || bdf.bus > self.end_bus {
            return None;
        }
        let bus_offset = (bdf.bus as u64) << 20;
        let dev_offset = ((bdf.device & 0x1f) as u64) << 15;
        let fn_offset = ((bdf.function & 0x07) as u64) << 12;
        self.ecam_base_phys.checked_add(bus_offset | dev_offset | fn_offset)
    }
}

/// Parses the first matching `MCFG` ECAM region for `segment` (typically `0`).
pub fn parse_mcfg_for_segment(mcfg: &[u8], segment: u16) -> Result<McfgRegion, AcpiError> {
    let (_, body) = parse_sdt(mcfg, b"MCFG")?;
    // First 8 bytes of MCFG body are reserved.
    let allocs = body.get(8..).ok_or(AcpiError::Truncated)?;
    for entry in allocs.as_chunks::<16>().0 {
        let mut base_arr = [0u8; 8];
        base_arr.copy_from_slice(entry.get(0..8).ok_or(AcpiError::Truncated)?);
        let mut seg_arr = [0u8; 2];
        seg_arr.copy_from_slice(entry.get(8..10).ok_or(AcpiError::Truncated)?);
        let entry_seg = u16::from_le_bytes(seg_arr);
        let start_bus = *entry.get(10).ok_or(AcpiError::Truncated)?;
        let end_bus = *entry.get(11).ok_or(AcpiError::Truncated)?;
        if entry_seg == segment {
            return Ok(McfgRegion {
                ecam_base_phys: u64::from_le_bytes(base_arr),
                segment: entry_seg,
                start_bus,
                end_bus,
            });
        }
    }
    Err(AcpiError::NoMatchingUnit)
}

/// Resolved Intel VT-d DMA Remapping Hardware Unit (`DRHD`) from ACPI `DMAR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtDDrhdInfo {
    pub register_base_phys: u64,
    pub segment: u16,
    pub include_pci_all: bool,
    /// Host physical address width (`HAW + 1`, typically 39..52 bits).
    pub host_addr_width_bits: u8,
}

/// Finds the Intel VT-d `DRHD` hardware unit governing `target_bdf` inside an ACPI `DMAR` table.
/// Per Intel VT-d Spec §8.3, an explicit Device Scope endpoint match takes precedence over `INCLUDE_PCI_ALL`.
pub fn parse_dmar_for_bdf(dmar: &[u8], target_bdf: PciBdf) -> Result<VtDDrhdInfo, AcpiError> {
    let (_, body) = parse_sdt(dmar, b"DMAR")?;
    let dmar_hdr = body.get(..12).ok_or(AcpiError::Truncated)?;
    let haw = (*dmar_hdr.first().ok_or(AcpiError::Truncated)?).saturating_add(1);

    let mut pos = 12usize;
    let mut fallback_all: Option<VtDDrhdInfo> = None;

    while pos < body.len() {
        let rem = body.get(pos..).ok_or(AcpiError::Truncated)?;
        let mut r = Reader::new(rem);
        let st_type = read_u16_le(&mut r)?;
        let st_len = usize::from(read_u16_le(&mut r)?);
        if st_len < 4 {
            return Err(AcpiError::Truncated);
        }
        let st_bytes = rem.get(..st_len).ok_or(AcpiError::Truncated)?;

        // Type 0 == DRHD (DMA Remapping Hardware Unit Definition)
        if st_type == 0 {
            if st_len < 16 {
                return Err(AcpiError::Truncated);
            }
            let flags = *st_bytes.get(4).ok_or(AcpiError::Truncated)?;
            let include_all = (flags & 0x01) != 0;
            let mut seg_arr = [0u8; 2];
            seg_arr.copy_from_slice(st_bytes.get(6..8).ok_or(AcpiError::Truncated)?);
            let seg = u16::from_le_bytes(seg_arr);
            let mut base_arr = [0u8; 8];
            base_arr.copy_from_slice(st_bytes.get(8..16).ok_or(AcpiError::Truncated)?);
            let reg_base = u64::from_le_bytes(base_arr);

            if seg == target_bdf.segment && reg_base != 0 {
                let info = VtDDrhdInfo {
                    register_base_phys: reg_base,
                    segment: seg,
                    include_pci_all: include_all,
                    host_addr_width_bits: haw,
                };
                if include_all {
                    fallback_all = Some(info);
                } else if drhd_scope_matches(st_bytes.get(16..).unwrap_or(&[]), target_bdf)? {
                    return Ok(info);
                }
            }
        }
        pos = pos.checked_add(st_len).ok_or(AcpiError::Truncated)?;
    }

    fallback_all.ok_or(AcpiError::NoMatchingUnit)
}

fn drhd_scope_matches(mut scopes: &[u8], target: PciBdf) -> Result<bool, AcpiError> {
    while !scopes.is_empty() {
        if scopes.len() < 6 {
            return Err(AcpiError::Truncated);
        }
        let entry_type = *scopes.first().ok_or(AcpiError::Truncated)?;
        let entry_len = usize::from(*scopes.get(1).ok_or(AcpiError::Truncated)?);
        if entry_len < 6 || entry_len > scopes.len() {
            return Err(AcpiError::Truncated);
        }
        let start_bus = *scopes.get(5).ok_or(AcpiError::Truncated)?;
        // Type 0x01 == PCI Endpoint Device with 1 `(Device, Function)` path pair (length == 8).
        if entry_type == 0x01 && entry_len == 8 && start_bus == target.bus {
            let dev = *scopes.get(6).ok_or(AcpiError::Truncated)?;
            let func = *scopes.get(7).ok_or(AcpiError::Truncated)?;
            if dev == target.device && func == target.function {
                return Ok(true);
            }
        }
        scopes = scopes.get(entry_len..).ok_or(AcpiError::Truncated)?;
    }
    Ok(false)
}

/// Resolved AMD-Vi hardware block (`IVHD`) from ACPI `IVRS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViIvhdInfo {
    pub register_base_phys: u64,
    pub segment: u16,
    pub iommu_device_id: u16,
}

/// Finds the AMD-Vi `IVHD` block (`0x10`, `0x11`, or `0x40`) covering `target_bdf.segment` inside `IVRS`.
pub fn parse_ivrs_for_bdf(ivrs: &[u8], target_bdf: PciBdf) -> Result<AmdViIvhdInfo, AcpiError> {
    let (_, body) = parse_sdt(ivrs, b"IVRS")?;
    // First 12 bytes of IVRS body: IVinfo (4B) + Reserved (8B).
    let mut pos = 12usize;
    if body.len() < 12 {
        return Err(AcpiError::Truncated);
    }

    while pos < body.len() {
        let rem = body.get(pos..).ok_or(AcpiError::Truncated)?;
        if rem.len() < 24 {
            return Err(AcpiError::Truncated);
        }
        let blk_type = *rem.first().ok_or(AcpiError::Truncated)?;
        let mut len_arr = [0u8; 2];
        len_arr.copy_from_slice(rem.get(2..4).ok_or(AcpiError::Truncated)?);
        let blk_len = usize::from(u16::from_le_bytes(len_arr));
        if blk_len < 24 || blk_len > rem.len() {
            return Err(AcpiError::Truncated);
        }

        // IVHD types: 0x10 (legacy), 0x11 (extended), 0x40 (ACPI HID).
        if blk_type == 0x10 || blk_type == 0x11 || blk_type == 0x40 {
            let mut devid_arr = [0u8; 2];
            devid_arr.copy_from_slice(rem.get(4..6).ok_or(AcpiError::Truncated)?);
            let mut base_arr = [0u8; 8];
            base_arr.copy_from_slice(rem.get(8..16).ok_or(AcpiError::Truncated)?);
            let mut seg_arr = [0u8; 2];
            seg_arr.copy_from_slice(rem.get(16..18).ok_or(AcpiError::Truncated)?);
            let seg = u16::from_le_bytes(seg_arr);
            let base = u64::from_le_bytes(base_arr);
            if seg == target_bdf.segment && base != 0 {
                return Ok(AmdViIvhdInfo {
                    register_base_phys: base,
                    segment: seg,
                    iommu_device_id: u16::from_le_bytes(devid_arr),
                });
            }
        }
        pos = pos.checked_add(blk_len).ok_or(AcpiError::Truncated)?;
    }

    Err(AcpiError::NoMatchingUnit)
}

#[inline]
fn read_u16_le(r: &mut Reader<'_>) -> Result<u16, AcpiError> {
    let s = r.read_slice(2)?;
    match *s {
        [a, b] => Ok(u16::from_le_bytes([a, b])),
        _ => Err(AcpiError::Truncated),
    }
}
