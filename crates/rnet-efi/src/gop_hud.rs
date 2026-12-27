//! Post-`ExitBootServices` UEFI GOP linear framebuffer status HUD and dual-sink (`COM1` + GOP) console.
//!
//! Never forms `&mut [u32]` references over VRAM MMIO: all pixel writes go through `write_volatile`
//! with strict `(x < width, y < height)` bounds checks and `stride_pixels` scanline pitch.

use core::fmt::{self, Write};
use core::ptr::write_volatile;

use rnet_eth::{EthStats, Ipv4Addr, MacAddr};

use crate::acpi::PciBdf;
use crate::pci::classify_nic;
use crate::serial::Com1Serial;
use crate::uefi_ffi::{GopFbInfo, GopPixelFormat};

/// Status of the mandatory boot-time `0xDEAD_0000` IOMMU DMA fault negative control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegCtrlState {
    Pending,
    Passed,
    Failed,
}

/// Static hardware + network identity displayed in the top card of [`GopStatusHud`].
#[derive(Clone, Copy, Debug)]
pub struct HudHardwareIdentity {
    pub iommu_name: &'static str,
    pub iommu_mmio_phys: u64,
    pub neg_ctrl: NegCtrlState,
    pub nic_vendor: u16,
    pub nic_device: u16,
    pub nic_bdf: PciBdf,
    pub mac: MacAddr,
    pub local_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
}

/// Live telemetry snapshot updated in-place on the HUD without full-screen clears or flicker.
#[derive(Clone, Copy, Debug, Default)]
pub struct HudLiveTelemetry {
    pub uptime_secs: u64,
    pub link_up: bool,
    pub eth: EthStats,
    pub icmp_echo_replies: u64,
    pub udp_replies: u64,
    pub runtime_iommu_faults: u64,
}

const LOG_LINES: usize = 6;
const LOG_COLS: usize = 76;

/// Zero-allocation, volatile-MMIO UEFI GOP status dashboard and rolling 6-line boot log.
#[derive(Debug)]
pub struct GopStatusHud {
    fb: GopFbInfo,
    scale: u32,
    bg_dark: u32,
    bg_panel: u32,
    border_col: u32,
    fg_primary: u32,
    fg_muted: u32,
    col_ok: u32,
    col_warn: u32,
    col_err: u32,
    col_accent: u32,
    log_ring: [[u8; LOG_COLS]; LOG_LINES],
    log_lens: [usize; LOG_LINES],
    log_head: usize,
    cur_col: usize,
}

impl GopStatusHud {
    /// Initializes the HUD palette for `fb` (selecting `2x` `16×16` integer glyph scaling on `>= 1024×720`
    /// displays and `1x` `8×8` scaling on compact framebuffers) and paints the static chrome frame.
    ///
    /// # Safety
    /// `fb.fb_base_phys` must point to the identity-mapped UEFI GOP linear framebuffer of size `fb.fb_size_bytes`.
    pub unsafe fn init(fb: GopFbInfo) -> Self {
        let scale = if fb.width >= 1024 && fb.height >= 720 { 2 } else { 1 };
        let mut hud = Self {
            fb,
            scale,
            bg_dark: pack_rgb(fb.format, 0x0d, 0x11, 0x17),
            bg_panel: pack_rgb(fb.format, 0x16, 0x1b, 0x22),
            border_col: pack_rgb(fb.format, 0x30, 0x36, 0x3d),
            fg_primary: pack_rgb(fb.format, 0xe6, 0xed, 0xf3),
            fg_muted: pack_rgb(fb.format, 0x8b, 0x94, 0x9e),
            col_ok: pack_rgb(fb.format, 0x2e, 0xcc, 0x71),
            col_warn: pack_rgb(fb.format, 0xf3, 0x9c, 0x12),
            col_err: pack_rgb(fb.format, 0xe7, 0x4c, 0x3c),
            col_accent: pack_rgb(fb.format, 0x58, 0xa6, 0xff),
            log_ring: [[b' '; LOG_COLS]; LOG_LINES],
            log_lens: [0; LOG_LINES],
            log_head: 0,
            cur_col: 0,
        };
        hud.paint_static_frame();
        hud
    }

    #[inline]
    pub const fn fb_info(&self) -> GopFbInfo {
        self.fb
    }

    #[inline]
    const fn cell_w(&self) -> u32 {
        8 * self.scale
    }

    #[inline]
    const fn line_h(&self) -> u32 {
        12 * self.scale
    }

    fn paint_static_frame(&mut self) {
        self.fill_rect(0, 0, self.fb.width, self.fb.height, self.bg_dark);

        let pad = 12 * self.scale;
        let inner_w = self.fb.width.saturating_sub(pad * 2);
        let lh = self.line_h();

        // Top title bar
        self.fill_rect(pad, pad, inner_w, lh + 8 * self.scale, self.bg_panel);
        self.stroke_rect(pad, pad, inner_w, lh + 8 * self.scale, self.border_col);
        self.draw_str(
            pad + 8 * self.scale,
            pad + 6 * self.scale,
            "RNET-EFI BARE-METAL HARNESS // DUAL IOMMU + I225/RTL8125 PMD",
            self.col_accent,
            self.bg_panel,
        );

        // Identity panel
        let id_y = pad + lh + 16 * self.scale;
        let id_h = lh * 5 + 10 * self.scale;
        self.fill_rect(pad, id_y, inner_w, id_h, self.bg_panel);
        self.stroke_rect(pad, id_y, inner_w, id_h, self.border_col);

        // Telemetry grid panel
        let tel_y = id_y + id_h + 8 * self.scale;
        let tel_h = lh * 6 + 10 * self.scale;
        self.fill_rect(pad, tel_y, inner_w, tel_h, self.bg_panel);
        self.stroke_rect(pad, tel_y, inner_w, tel_h, self.border_col);
        self.draw_str(
            pad + 8 * self.scale,
            tel_y + 6 * self.scale,
            "LIVE RING & PROTOCOL TELEMETRY (ICMP + UDP :7 ECHO + UDP :9100 DIAG)",
            self.fg_muted,
            self.bg_panel,
        );

        // Boot & event log panel
        let log_y = tel_y + tel_h + 8 * self.scale;
        let log_h = lh * (LOG_LINES as u32 + 1) + 10 * self.scale;
        if log_y + log_h <= self.fb.height {
            self.fill_rect(pad, log_y, inner_w, log_h, self.bg_panel);
            self.stroke_rect(pad, log_y, inner_w, log_h, self.border_col);
            self.draw_str(
                pad + 8 * self.scale,
                log_y + 6 * self.scale,
                "BOOT & HARDWARE AUDIT LOG",
                self.fg_muted,
                self.bg_panel,
            );
        }
    }

    /// Renders the static hardware identity and IOMMU negative-control result into the top card.
    pub fn render_identity(&mut self, id: &HudHardwareIdentity) {
        let pad = 12 * self.scale;
        let lh = self.line_h();
        let x0 = pad + 8 * self.scale;
        let y0 = pad + lh + 22 * self.scale;

        let mut line = StackLine::<78>::new();
        let _ = write!(line, "IOMMU BACKEND : {:<14} MMIO 0x{:012X}", id.iommu_name, id.iommu_mmio_phys);
        self.draw_padded_line(x0, y0, line.as_str(), 72, self.fg_primary, self.bg_panel);

        line.clear();
        let (nc_text, nc_col) = match id.neg_ctrl {
            NegCtrlState::Pending => ("PENDING (PROBING UNMAPPED IOVA 0xDEAD0000...)", self.col_warn),
            NegCtrlState::Passed => ("PASS    (0xDEAD0000 DMA READ TRAPPED & BLOCKED)", self.col_ok),
            NegCtrlState::Failed => ("FAIL    (NO IOMMU FAULT - BUS MASTER REVOKED!)", self.col_err),
        };
        self.draw_str(x0, y0 + lh, "NEG-CONTROL   : ", self.fg_primary, self.bg_panel);
        self.draw_padded_line(x0 + 16 * self.cell_w(), y0 + lh, nc_text, 56, nc_col, self.bg_panel);

        let nic_chip = classify_nic(id.nic_vendor, id.nic_device).map(|k| k.label()).unwrap_or("PCIe-NIC");
        line.clear();
        let _ = write!(
            line,
            "NIC ENDPOINT  : {} ({:04X}:{:04X}) @ {:02X}:{:02X}.{} MAC {}",
            nic_chip, id.nic_vendor, id.nic_device, id.nic_bdf.bus, id.nic_bdf.device, id.nic_bdf.function, id.mac
        );
        self.draw_padded_line(x0, y0 + lh * 2, line.as_str(), 76, self.fg_primary, self.bg_panel);

        line.clear();
        let _ = write!(line, "IPV4 CONFIG   : {}   GW {}   UDP :7/:9100   IOVA 0x10000000", id.local_ip, id.gateway_ip);
        self.draw_padded_line(x0, y0 + lh * 3, line.as_str(), 76, self.fg_primary, self.bg_panel);
    }

    /// Updates live counters in-place without clearing panels (zero flicker, bounded VRAM writes).
    pub fn render_telemetry(&mut self, t: &HudLiveTelemetry) {
        let pad = 12 * self.scale;
        let lh = self.line_h();
        let id_y = pad + lh + 16 * self.scale;
        let id_h = lh * 5 + 10 * self.scale;
        let tel_y = id_y + id_h + 8 * self.scale;
        let x0 = pad + 8 * self.scale;
        let y0 = tel_y + 6 * self.scale + lh;

        let (link_str, link_col) =
            if t.link_up { ("UP (2.5G/1G)", self.col_ok) } else { ("DOWN        ", self.col_warn) };
        self.draw_str(x0, y0, "PHY LINK : ", self.fg_muted, self.bg_panel);
        self.draw_padded_line(x0 + 11 * self.cell_w(), y0, link_str, 14, link_col, self.bg_panel);

        let mut line = StackLine::<78>::new();
        let _ =
            write!(line, "UPTIME : {:>8} s     RUNTIME IOMMU FAULTS : {:>6}", t.uptime_secs, t.runtime_iommu_faults);
        let fault_col = if t.runtime_iommu_faults == 0 { self.fg_primary } else { self.col_err };
        self.draw_padded_line(x0 + 27 * self.cell_w(), y0, line.as_str(), 48, fault_col, self.bg_panel);

        let rows: [(&str, u64, &str, u64); 4] = [
            ("RX FRAMES     ", t.eth.rx_frames, "TX FRAMES      ", t.eth.tx_frames),
            ("L2 PAD STRIP  ", t.eth.rx_l2_pad_stripped, "TX ZERO-PADDED ", t.eth.tx_zero_padded_frames),
            ("ARP TX REPLIES", t.eth.arp_tx_replies, "ARP CACHE HITS ", t.eth.arp_cache_hits),
            ("ICMP ECHO REP ", t.icmp_echo_replies, "UDP ECHO/DIAG  ", t.udp_replies),
        ];

        for (i, &(k1, v1, k2, v2)) in rows.iter().enumerate() {
            line.clear();
            let _ = write!(line, "{}: {:>12}      {}: {:>12}", k1, v1, k2, v2);
            self.draw_padded_line(x0, y0 + lh * ((i as u32) + 1), line.as_str(), 72, self.fg_primary, self.bg_panel);
        }
    }

    /// Appends text to the rolling 6-line on-screen log panel.
    pub fn push_log_str(&mut self, s: &str) {
        let mut dirty = false;
        for b in s.bytes() {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                self.log_head = (self.log_head + 1) % LOG_LINES;
                if let Some(row) = self.log_ring.get_mut(self.log_head) {
                    row.fill(b' ');
                }
                if let Some(len_slot) = self.log_lens.get_mut(self.log_head) {
                    *len_slot = 0;
                }
                self.cur_col = 0;
                dirty = true;
            } else if self.cur_col < LOG_COLS {
                let ch = if (0x20..=0x7e).contains(&b) { b } else { b'?' };
                if let Some(row) = self.log_ring.get_mut(self.log_head) {
                    if let Some(cell) = row.get_mut(self.cur_col) {
                        *cell = ch;
                    }
                }
                self.cur_col += 1;
                if let Some(len_slot) = self.log_lens.get_mut(self.log_head) {
                    *len_slot = self.cur_col;
                }
                dirty = true;
            }
        }
        if dirty {
            self.repaint_logs();
        }
    }

    fn repaint_logs(&self) {
        let pad = 12 * self.scale;
        let lh = self.line_h();
        let id_y = pad + lh + 16 * self.scale;
        let id_h = lh * 5 + 10 * self.scale;
        let tel_y = id_y + id_h + 8 * self.scale;
        let tel_h = lh * 6 + 10 * self.scale;
        let log_y = tel_y + tel_h + 8 * self.scale;
        let log_h = lh * (LOG_LINES as u32 + 1) + 10 * self.scale;
        if log_y + log_h > self.fb.height {
            return;
        }
        let x0 = pad + 8 * self.scale;
        let y0 = log_y + 6 * self.scale + lh;

        for row_vis in 0..LOG_LINES {
            let ring_idx = (self.log_head + 1 + row_vis) % LOG_LINES;
            if let Some(buf) = self.log_ring.get(ring_idx) {
                let len = self.log_lens.get(ring_idx).copied().unwrap_or(0);
                let text = core::str::from_utf8(buf.get(..len).unwrap_or(&[])).unwrap_or("");
                self.draw_padded_line(
                    x0,
                    y0 + (row_vis as u32) * lh,
                    text,
                    LOG_COLS as u32,
                    self.fg_primary,
                    self.bg_panel,
                );
            }
        }
    }

    fn draw_padded_line(&self, x: u32, y: u32, s: &str, width_chars: u32, fg: u32, bg: u32) {
        let cw = self.cell_w();
        let mut col = 0u32;
        for b in s.bytes() {
            if col >= width_chars {
                break;
            }
            self.draw_glyph(x + col * cw, y, b, fg, bg);
            col += 1;
        }
        while col < width_chars {
            self.draw_glyph(x + col * cw, y, b' ', fg, bg);
            col += 1;
        }
    }

    fn draw_str(&self, x: u32, y: u32, s: &str, fg: u32, bg: u32) {
        let cw = self.cell_w();
        for (i, b) in s.bytes().enumerate() {
            self.draw_glyph(x + (i as u32) * cw, y, b, fg, bg);
        }
    }

    fn draw_glyph(&self, x0: u32, y0: u32, ascii: u8, fg: u32, bg: u32) {
        let idx = if (0x20..=0x7e).contains(&ascii) { (ascii - 0x20) as usize } else { (b'?' - 0x20) as usize };
        let glyph = FONT8X8_ASCII.get(idx).copied().unwrap_or([0u8; 8]);
        let s = self.scale;

        for row in 0..8u32 {
            let bits = glyph.get(row as usize).copied().unwrap_or(0);
            for col in 0..8u32 {
                let on = ((bits >> (7 - col)) & 1) != 0;
                let pix = if on { fg } else { bg };
                for dy in 0..s {
                    for dx in 0..s {
                        self.put_pixel(x0 + col * s + dx, y0 + row * s + dy, pix);
                    }
                }
            }
        }
        for extra_y in (8 * s)..(10 * s) {
            for dx in 0..(8 * s) {
                self.put_pixel(x0 + dx, y0 + extra_y, bg);
            }
        }
    }

    fn fill_rect(&self, x0: u32, y0: u32, w: u32, h: u32, color: u32) {
        let x_end = x0.saturating_add(w).min(self.fb.width);
        let y_end = y0.saturating_add(h).min(self.fb.height);
        let mut y = y0;
        while y < y_end {
            let mut x = x0;
            while x < x_end {
                self.put_pixel(x, y, color);
                x += 1;
            }
            y += 1;
        }
    }

    fn stroke_rect(&self, x0: u32, y0: u32, w: u32, h: u32, color: u32) {
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x0, y0, w, 1, color);
        self.fill_rect(x0, y0 + h - 1, w, 1, color);
        self.fill_rect(x0, y0, 1, h, color);
        self.fill_rect(x0 + w - 1, y0, 1, h, color);
    }

    #[inline]
    fn put_pixel(&self, x: u32, y: u32, raw_pixel: u32) {
        if x >= self.fb.width || y >= self.fb.height {
            return;
        }
        let pix_idx = (y as usize).saturating_mul(self.fb.stride_pixels as usize).saturating_add(x as usize);
        let byte_off = pix_idx.saturating_mul(4);
        if byte_off.saturating_add(4) <= self.fb.fb_size_bytes {
            let dst = (self.fb.fb_base_phys as usize).saturating_add(byte_off) as *mut u32;
            // SAFETY: Bounds checked against `width`, `height`, `stride_pixels`, and `fb_size_bytes`;
            // volatile 32-bit write avoids forming `&mut` references over PCIe VRAM MMIO.
            unsafe {
                write_volatile(dst, raw_pixel);
            }
        }
    }
}

/// Tees formatted diagnostic lines simultaneously to `COM1` (`0x3F8`) and an optional [`GopStatusHud`].
#[derive(Debug)]
pub struct DualConsole<'a> {
    pub hud: Option<&'a mut GopStatusHud>,
}

impl<'a> fmt::Write for DualConsole<'a> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut com1 = Com1Serial;
        let _ = com1.write_str(s);
        if let Some(ref mut h) = self.hud {
            h.push_log_str(s);
        }
        Ok(())
    }
}

/// Packs 8-bit `(r, g, b)` into the exact 32-bit pixel word required by `format`.
#[inline]
pub const fn pack_rgb(format: GopPixelFormat, r: u8, g: u8, b: u8) -> u32 {
    match format {
        GopPixelFormat::Bgrx8 => ((r as u32) << 16) | ((g as u32) << 8) | (b as u32),
        GopPixelFormat::Rgbx8 => ((b as u32) << 16) | ((g as u32) << 8) | (r as u32),
        GopPixelFormat::Bitmask { red_mask, green_mask, blue_mask } => {
            scale_channel(r, red_mask) | scale_channel(g, green_mask) | scale_channel(b, blue_mask)
        }
    }
}

#[inline]
const fn scale_channel(val8: u8, mask: u32) -> u32 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let shifted_mask = mask >> shift;
    let width = 32 - shifted_mask.leading_zeros();
    let scaled = if width >= 8 { (val8 as u32) << (width - 8) } else { (val8 as u32) >> (8 - width) };
    (scaled & shifted_mask) << shift
}

struct StackLine<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackLine<N> {
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for StackLine<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = if (0x20..=0x7e).contains(&b) { b } else { b'?' };
                self.len += 1;
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// Clean-room 8×8 printable ASCII (`0x20..=0x7E`, MSB = left pixel) bitmap font.
const FONT8X8_ASCII: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3c, 0x3c, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x6c, 0x6c, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x6c, 0x6c, 0xfe, 0x6c, 0xfe, 0x6c, 0x6c, 0x00], // '#'
    [0x18, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x18, 0x00], // '$'
    [0x00, 0xc6, 0xcc, 0x18, 0x30, 0x66, 0xc6, 0x00], // '%'
    [0x38, 0x6c, 0x38, 0x76, 0xdc, 0xcc, 0x76, 0x00], // '&'
    [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x0c, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0c, 0x00], // '('
    [0x30, 0x18, 0x0c, 0x0c, 0x0c, 0x18, 0x30, 0x00], // ')'
    [0x00, 0x66, 0x3c, 0xff, 0x3c, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x18, 0x18, 0x7e, 0x18, 0x18, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // ','
    [0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
    [0x06, 0x0c, 0x18, 0x30, 0x60, 0xc0, 0x80, 0x00], // '/'
    [0x3c, 0x66, 0x6e, 0x76, 0x66, 0x66, 0x3c, 0x00], // '0'
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7e, 0x00], // '1'
    [0x3c, 0x66, 0x06, 0x1c, 0x30, 0x66, 0x7e, 0x00], // '2'
    [0x3c, 0x66, 0x06, 0x1c, 0x06, 0x66, 0x3c, 0x00], // '3'
    [0x0c, 0x1c, 0x3c, 0x6c, 0x7e, 0x0c, 0x1e, 0x00], // '4'
    [0x7e, 0x60, 0x7c, 0x06, 0x06, 0x66, 0x3c, 0x00], // '5'
    [0x1c, 0x30, 0x60, 0x7c, 0x66, 0x66, 0x3c, 0x00], // '6'
    [0x7e, 0x66, 0x06, 0x0c, 0x18, 0x18, 0x18, 0x00], // '7'
    [0x3c, 0x66, 0x66, 0x3c, 0x66, 0x66, 0x3c, 0x00], // '8'
    [0x3c, 0x66, 0x66, 0x3e, 0x06, 0x0c, 0x38, 0x00], // '9'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00], // ':'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30], // ';'
    [0x0c, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0c, 0x00], // '<'
    [0x00, 0x00, 0x7e, 0x00, 0x00, 0x7e, 0x00, 0x00], // '='
    [0x30, 0x18, 0x0c, 0x06, 0x0c, 0x18, 0x30, 0x00], // '>'
    [0x3c, 0x66, 0x06, 0x0c, 0x18, 0x00, 0x18, 0x00], // '?'
    [0x3c, 0x66, 0x6e, 0x6e, 0x60, 0x62, 0x3c, 0x00], // '@'
    [0x18, 0x3c, 0x66, 0x66, 0x7e, 0x66, 0x66, 0x00], // 'A'
    [0x7c, 0x66, 0x66, 0x7c, 0x66, 0x66, 0x7c, 0x00], // 'B'
    [0x3c, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3c, 0x00], // 'C'
    [0x78, 0x6c, 0x66, 0x66, 0x66, 0x6c, 0x78, 0x00], // 'D'
    [0x7e, 0x60, 0x60, 0x7c, 0x60, 0x60, 0x7e, 0x00], // 'E'
    [0x7e, 0x60, 0x60, 0x7c, 0x60, 0x60, 0x60, 0x00], // 'F'
    [0x3c, 0x66, 0x60, 0x6e, 0x66, 0x66, 0x3e, 0x00], // 'G'
    [0x66, 0x66, 0x66, 0x7e, 0x66, 0x66, 0x66, 0x00], // 'H'
    [0x3c, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3c, 0x00], // 'I'
    [0x1e, 0x0c, 0x0c, 0x0c, 0xcc, 0xcc, 0x78, 0x00], // 'J'
    [0x66, 0x6c, 0x78, 0x70, 0x78, 0x6c, 0x66, 0x00], // 'K'
    [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7e, 0x00], // 'L'
    [0xc6, 0xee, 0xfe, 0xd6, 0xc6, 0xc6, 0xc6, 0x00], // 'M'
    [0x66, 0x76, 0x7e, 0x7e, 0x6e, 0x66, 0x66, 0x00], // 'N'
    [0x3c, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x00], // 'O'
    [0x7c, 0x66, 0x66, 0x7c, 0x60, 0x60, 0x60, 0x00], // 'P'
    [0x3c, 0x66, 0x66, 0x66, 0x6a, 0x6c, 0x36, 0x00], // 'Q'
    [0x7c, 0x66, 0x66, 0x7c, 0x6c, 0x66, 0x66, 0x00], // 'R'
    [0x3c, 0x66, 0x60, 0x3c, 0x06, 0x66, 0x3c, 0x00], // 'S'
    [0x7e, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00], // 'T'
    [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x00], // 'U'
    [0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x18, 0x00], // 'V'
    [0xc6, 0xc6, 0xc6, 0xd6, 0xfe, 0xee, 0xc6, 0x00], // 'W'
    [0x66, 0x66, 0x3c, 0x18, 0x3c, 0x66, 0x66, 0x00], // 'X'
    [0x66, 0x66, 0x66, 0x3c, 0x18, 0x18, 0x18, 0x00], // 'Y'
    [0x7e, 0x06, 0x0c, 0x18, 0x30, 0x60, 0x7e, 0x00], // 'Z'
    [0x3c, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3c, 0x00], // '['
    [0xc0, 0x60, 0x30, 0x18, 0x0c, 0x06, 0x02, 0x00], // '\\'
    [0x3c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x3c, 0x00], // ']'
    [0x10, 0x38, 0x6c, 0xc6, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], // '_'
    [0x30, 0x18, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x3c, 0x06, 0x3e, 0x66, 0x3e, 0x00], // 'a'
    [0x60, 0x60, 0x7c, 0x66, 0x66, 0x66, 0x7c, 0x00], // 'b'
    [0x00, 0x00, 0x3c, 0x66, 0x60, 0x66, 0x3c, 0x00], // 'c'
    [0x06, 0x06, 0x3e, 0x66, 0x66, 0x66, 0x3e, 0x00], // 'd'
    [0x00, 0x00, 0x3c, 0x66, 0x7e, 0x60, 0x3c, 0x00], // 'e'
    [0x1c, 0x30, 0x7c, 0x30, 0x30, 0x30, 0x30, 0x00], // 'f'
    [0x00, 0x00, 0x3e, 0x66, 0x66, 0x3e, 0x06, 0x3c], // 'g'
    [0x60, 0x60, 0x7c, 0x66, 0x66, 0x66, 0x66, 0x00], // 'h'
    [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3c, 0x00], // 'i'
    [0x06, 0x00, 0x0e, 0x06, 0x06, 0x66, 0x66, 0x3c], // 'j'
    [0x60, 0x60, 0x66, 0x6c, 0x78, 0x6c, 0x66, 0x00], // 'k'
    [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3c, 0x00], // 'l'
    [0x00, 0x00, 0xec, 0xfe, 0xd6, 0xc6, 0xc6, 0x00], // 'm'
    [0x00, 0x00, 0x7c, 0x66, 0x66, 0x66, 0x66, 0x00], // 'n'
    [0x00, 0x00, 0x3c, 0x66, 0x66, 0x66, 0x3c, 0x00], // 'o'
    [0x00, 0x00, 0x7c, 0x66, 0x66, 0x7c, 0x60, 0x60], // 'p'
    [0x00, 0x00, 0x3e, 0x66, 0x66, 0x3e, 0x06, 0x06], // 'q'
    [0x00, 0x00, 0x7c, 0x66, 0x60, 0x60, 0x60, 0x00], // 'r'
    [0x00, 0x00, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x00], // 's'
    [0x30, 0x30, 0x7c, 0x30, 0x30, 0x36, 0x1c, 0x00], // 't'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3e, 0x00], // 'u'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x3c, 0x18, 0x00], // 'v'
    [0x00, 0x00, 0xc6, 0xc6, 0xd6, 0xfe, 0x6c, 0x00], // 'w'
    [0x00, 0x00, 0x66, 0x3c, 0x18, 0x3c, 0x66, 0x00], // 'x'
    [0x00, 0x00, 0x66, 0x66, 0x66, 0x3e, 0x06, 0x3c], // 'y'
    [0x00, 0x00, 0x7e, 0x0c, 0x18, 0x30, 0x7e, 0x00], // 'z'
    [0x0e, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0e, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x70, 0x18, 0x18, 0x0e, 0x18, 0x18, 0x70, 0x00], // '}'
    [0x76, 0xdc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];
