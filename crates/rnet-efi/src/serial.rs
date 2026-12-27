//! Minimal 16550 UART (`COM1`, `0x3F8`, `115200 8N1`) diagnostic logger for bare-metal UEFI runs.

use core::fmt;

/// Polled x86_64 `0x3F8` (`COM1`) serial port writer (no-op in Ring-3 host `cargo test` builds).
#[derive(Clone, Copy, Debug, Default)]
pub struct Com1Serial;

impl Com1Serial {
    #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
    const BASE: u16 = 0x3f8;

    /// Initializes `COM1` to `115200 8N1` with FIFOs enabled and interrupts disabled.
    pub fn init() {
        #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
        // SAFETY: Standard legacy x86_64 `0x3F8..0x3FF` UART I/O ports in ring 0 after UEFI handover.
        unsafe {
            outb(Self::BASE + 1, 0x00);
            outb(Self::BASE + 3, 0x80);
            outb(Self::BASE + 0, 0x01);
            outb(Self::BASE + 1, 0x00);
            outb(Self::BASE + 3, 0x03);
            outb(Self::BASE + 2, 0xc7);
            outb(Self::BASE + 4, 0x0b);
        }
    }

    pub fn write_byte(byte: u8) {
        #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
        // SAFETY: Polls LSR THRE bit (bit 5) at `0x3FD` before writing THR `0x3F8` in ring 0.
        unsafe {
            for _ in 0..100_000u32 {
                if (inb(Self::BASE + 5) & 0x20) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            outb(Self::BASE, byte);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "uefi")))]
        {
            let _ = byte;
        }
    }
}

impl fmt::Write for Com1Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                Self::write_byte(b'\r');
            }
            Self::write_byte(b);
        }
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
#[inline]
unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Caller ensures `port` is a valid ring-0 I/O port.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Caller ensures `port` is a valid ring-0 I/O port.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            out("al") val,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}
