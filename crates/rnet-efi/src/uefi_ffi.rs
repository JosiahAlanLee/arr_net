//! Self-contained, zero-dependency UEFI 2.10 C-ABI raw FFI definitions (`x86_64-unknown-uefi`),
//! including `SetWatchdogTimer`, `LocateProtocol`, and `EFI_GRAPHICS_OUTPUT_PROTOCOL` (`GOP`).

use core::ffi::c_void;
use core::fmt;
use core::ptr::null_mut;

pub type EfiStatus = usize;
pub type EfiHandle = *mut c_void;

pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_ALLOCATE_ANY_PAGES: u32 = 0;
pub const EFI_LOADER_DATA: u32 = 2;

/// `EFI_ACPI_20_TABLE_GUID` (`8868e871-e4f1-11d3-bc22-0080c73c8881`).
pub const EFI_ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (`9042a9de-23dc-4a38-96fb-7aded080516a`).
pub const EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_a9de,
    data2: 0x23dc,
    data3: 0x4a38,
    data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiConfigurationTable {
    pub vendor_guid: EfiGuid,
    pub vendor_table: *const c_void,
}

#[repr(C)]
#[derive(Debug)]
pub struct EfiSystemTable {
    pub hdr: EfiTableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut EfiSimpleTextOutputProtocol,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut EfiSimpleTextOutputProtocol,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const EfiConfigurationTable,
}

#[repr(C)]
pub struct EfiSimpleTextOutputProtocol {
    pub reset: usize,
    pub output_string: unsafe extern "win64" fn(this: *mut Self, string: *const u16) -> EfiStatus,
}

impl fmt::Debug for EfiSimpleTextOutputProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EfiSimpleTextOutputProtocol")
            .field("reset", &self.reset)
            .field("output_string", &(self.output_string as usize))
            .finish()
    }
}

/// Complete UEFI 2.10 `EFI_BOOT_SERVICES` dispatch table (`UefiSpec.h`).
#[repr(C)]
pub struct EfiBootServices {
    pub hdr: EfiTableHeader, // offset 0..24
    pub raise_tpl: usize,    // 24
    pub restore_tpl: usize,  // 32
    pub allocate_pages:
        unsafe extern "win64" fn(alloc_type: u32, mem_type: u32, pages: usize, memory: *mut u64) -> EfiStatus, // 40
    pub free_pages: usize,   // 48
    pub get_memory_map: unsafe extern "win64" fn(
        memory_map_size: *mut usize,
        memory_map: *mut u8,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> EfiStatus, // 56
    pub allocate_pool: usize, // 64
    pub free_pool: usize,    // 72
    pub create_event: usize, // 80
    pub set_timer: usize,    // 88
    pub wait_for_event: usize, // 96
    pub signal_event: usize, // 104
    pub close_event: usize,  // 112
    pub check_event: usize,  // 120
    pub install_protocol_interface: usize, // 128
    pub reinstall_protocol_interface: usize, // 136
    pub uninstall_protocol_interface: usize, // 144
    pub handle_protocol: usize, // 152
    pub reserved: *mut c_void, // 160
    pub register_protocol_notify: usize, // 168
    pub locate_handle: usize, // 176
    pub locate_device_path: usize, // 184
    pub install_configuration_table: usize, // 192
    pub load_image: usize,   // 200
    pub start_image: usize,  // 208
    pub exit: usize,         // 216
    pub unload_image: usize, // 224
    pub exit_boot_services: unsafe extern "win64" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus, // 232
    pub get_next_monotonic_count: usize, // 240
    pub stall: unsafe extern "win64" fn(microseconds: usize) -> EfiStatus, // 248
    pub set_watchdog_timer: unsafe extern "win64" fn(
        timeout: usize,
        watchdog_code: u64,
        data_size: usize,
        watchdog_data: *const u16,
    ) -> EfiStatus, // 256
    pub connect_controller: usize, // 264
    pub disconnect_controller: usize, // 272
    pub open_protocol: usize, // 280
    pub close_protocol: usize, // 288
    pub open_protocol_information: usize, // 296
    pub protocols_per_handle: usize, // 304
    pub locate_handle_buffer: usize, // 312
    pub locate_protocol: unsafe extern "win64" fn(
        protocol: *const EfiGuid,
        registration: *mut c_void,
        interface: *mut *mut c_void,
    ) -> EfiStatus, // 320
    pub install_multiple_protocol_interfaces: usize, // 328
    pub uninstall_multiple_protocol_interfaces: usize, // 336
    pub calculate_crc32: usize, // 344
    pub copy_mem: usize,     // 352
    pub set_mem: usize,      // 360
    pub create_event_ex: usize, // 368
}

impl fmt::Debug for EfiBootServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EfiBootServices").field("hdr", &self.hdr).finish_non_exhaustive()
    }
}

/// UEFI `EFI_PIXEL_BITMASK` (`GraphicsOutput.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiPixelBitmask {
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
}

/// UEFI `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION` (`GraphicsOutput.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiGraphicsOutputModeInformation {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    /// `0` = RGBX8, `1` = BGRX8, `2` = BitMask, `3` = BltOnly (no linear framebuffer).
    pub pixel_format: u32,
    pub pixel_information: EfiPixelBitmask,
    pub pixels_per_scan_line: u32,
}

/// UEFI `EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE` (`GraphicsOutput.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiGraphicsOutputProtocolMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *const EfiGraphicsOutputModeInformation,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

/// UEFI `EFI_GRAPHICS_OUTPUT_PROTOCOL` (`GraphicsOutput.h`).
#[repr(C)]
#[derive(Debug)]
pub struct EfiGraphicsOutputProtocol {
    pub query_mode: usize,
    pub set_mode: usize,
    pub blt: usize,
    pub mode: *const EfiGraphicsOutputProtocolMode,
}

/// Pixel packing format for a post-`ExitBootServices` linear GOP framebuffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GopPixelFormat {
    /// `PixelBlueGreenRedReserved8BitPerColor` (standard x86_64 UEFI BGRX little-endian `0x00RRGGBB`).
    Bgrx8,
    /// `PixelRedGreenBlueReserved8BitPerColor` (`0x00BBGGRR`).
    Rgbx8,
    /// Custom `PixelBitMask` masks.
    Bitmask { red_mask: u32, green_mask: u32, blue_mask: u32 },
}

/// Validated linear framebuffer geometry captured before `ExitBootServices`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GopFbInfo {
    pub fb_base_phys: u64,
    pub fb_size_bytes: usize,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub format: GopPixelFormat,
}

impl GopFbInfo {
    /// Validates that `fb_base_phys` is non-zero, `stride >= width`, and `fb_size_bytes` covers
    /// at least `height * stride_pixels * 4` bytes so scanline writes can never overrun VRAM.
    pub const fn validate_new(
        fb_base_phys: u64,
        fb_size_bytes: usize,
        width: u32,
        height: u32,
        stride_pixels: u32,
        format: GopPixelFormat,
    ) -> Option<Self> {
        if fb_base_phys == 0 || (fb_base_phys & 0x3) != 0 || width < 320 || height < 200 {
            return None;
        }
        if stride_pixels < width {
            return None;
        }
        let needed = (height as usize).saturating_mul(stride_pixels as usize).saturating_mul(4);
        if needed == 0 || fb_size_bytes < needed {
            return None;
        }
        Some(Self { fb_base_phys, fb_size_bytes, width, height, stride_pixels, format })
    }
}

/// Scans the UEFI Configuration Table array for `EFI_ACPI_20_TABLE_GUID` and returns the physical `RSDP` address.
///
/// # Safety
/// Must be called before `ExitBootServices` with a valid `system_table` pointer provided by UEFI firmware.
pub unsafe fn find_acpi2_rsdp_phys(system_table: *const EfiSystemTable) -> Option<u64> {
    if system_table.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `system_table` is valid before `ExitBootServices`.
    let st = unsafe { &*system_table };
    if st.configuration_table.is_null() {
        return None;
    }
    for i in 0..st.number_of_table_entries {
        // SAFETY: `i < number_of_table_entries` inside UEFI Configuration Table array.
        let entry = unsafe { &*st.configuration_table.add(i) };
        if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID && !entry.vendor_table.is_null() {
            return Some(entry.vendor_table as u64);
        }
    }
    None
}

/// Queries `BootServices->LocateProtocol(EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID)` before `ExitBootServices`
/// and extracts a bounds-validated [`GopFbInfo`] if a linear 32-bpp framebuffer is active.
/// Returns `None` cleanly on headless or `PixelBltOnly` systems.
///
/// # Safety
/// Must be called before `ExitBootServices` with a valid `bs` pointer.
pub unsafe fn discover_gop_framebuffer(bs: *const EfiBootServices) -> Option<GopFbInfo> {
    if bs.is_null() {
        return None;
    }
    let mut raw_iface: *mut c_void = null_mut();
    // SAFETY: Calling UEFI `LocateProtocol` with valid GUID pointer and output pointer.
    let status = unsafe { ((*bs).locate_protocol)(&EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID, null_mut(), &mut raw_iface) };
    if status != EFI_SUCCESS || raw_iface.is_null() {
        return None;
    }
    // SAFETY: `LocateProtocol` returned `EFI_SUCCESS` with a non-null `EFI_GRAPHICS_OUTPUT_PROTOCOL`.
    let gop = unsafe { &*(raw_iface as *const EfiGraphicsOutputProtocol) };
    if gop.mode.is_null() {
        return None;
    }
    // SAFETY: `gop.mode` is populated by the firmware GOP driver.
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() {
        return None;
    }
    // SAFETY: `mode.info` points to active mode metadata.
    let info = unsafe { &*mode.info };
    let format = match info.pixel_format {
        0 => GopPixelFormat::Rgbx8,
        1 => GopPixelFormat::Bgrx8,
        2 => {
            let m = info.pixel_information;
            if (m.red_mask | m.green_mask | m.blue_mask) == 0 {
                return None;
            }
            GopPixelFormat::Bitmask { red_mask: m.red_mask, green_mask: m.green_mask, blue_mask: m.blue_mask }
        }
        _ => return None, // PixelBltOnly (3) or unknown has no linear framebuffer
    };

    GopFbInfo::validate_new(
        mode.frame_buffer_base,
        mode.frame_buffer_size,
        info.horizontal_resolution,
        info.vertical_resolution,
        info.pixels_per_scan_line,
        format,
    )
}
