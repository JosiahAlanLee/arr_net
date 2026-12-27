//! Lockless monotonic x86_64 TSC clock calibrated against UEFI `BootServices->Stall()`
//! plus CPUID-gated hardware `RDRAND` + `RDTSC` entropy sampling for bare-metal `rnet-core` seeding.
//!
//! Uses inline `core::arch::asm!` rather than `_mm_*` intrinsics so `x86_64-unknown-uefi`'s
//! `-mmx,-sse,+soft-float` target specification compiles cleanly without vector target features.

/// Monotonic millisecond clock driven by `lfence; rdtsc`.
#[derive(Clone, Copy, Debug)]
pub struct TscClock {
    origin_cycles: u64,
    cycles_per_ms: u64,
}

impl TscClock {
    /// Creates a `TscClock` given an initial `origin_cycles` reading and calibrated `cycles_per_ms`.
    pub const fn from_calibration(origin_cycles: u64, cycles_per_ms: u64) -> Self {
        let safe_rate = if cycles_per_ms == 0 { 1_000_000 } else { cycles_per_ms };
        Self { origin_cycles, cycles_per_ms: safe_rate }
    }

    #[inline]
    pub const fn cycles_per_ms(&self) -> u64 {
        self.cycles_per_ms
    }

    /// Reads the current x86_64 Time Stamp Counter (`lfence; rdtsc`) without SSE2 intrinsics.
    #[inline]
    pub fn read_tsc() -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            let lo: u32;
            let hi: u32;
            // SAFETY: `lfence` and `rdtsc` are base x86_64 instructions valid in Ring 0 UEFI and Ring 3 Linux.
            unsafe {
                core::arch::asm!(
                    "lfence",
                    "rdtsc",
                    out("eax") lo,
                    out("edx") hi,
                    options(nomem, nostack, preserves_flags),
                );
            }
            ((hi as u64) << 32) | (lo as u64)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }

    /// Current elapsed milliseconds since `origin_cycles`.
    #[inline]
    pub fn now_ms(&self) -> u64 {
        Self::read_tsc().saturating_sub(self.origin_cycles).checked_div(self.cycles_per_ms).unwrap_or(0)
    }

    /// Busy-waits for `micros` microseconds using the calibrated TSC rate.
    pub fn delay_us(&self, micros: u64) {
        let target_cycles = (self.cycles_per_ms.saturating_mul(micros)) / 1_000;
        let start = Self::read_tsc();
        while Self::read_tsc().saturating_sub(start) < target_cycles {
            core::hint::spin_loop();
        }
    }
}

/// Samples a 64-bit hardware entropy word on x86_64 by checking `CPUID.01H:ECX.RDRAND[bit 30]`
/// and mixing `RDRAND` (up to 10 retries per Intel SDM Vol. 1 §7.3.17) with `RDTSC`.
/// Returns `(entropy_word, used_rdrand)`.
pub fn sample_hw_entropy_u64() -> (u64, bool) {
    let tsc = TscClock::read_tsc();
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `__cpuid(1)` is supported on all 64-bit x86 processors.
        #[allow(unused_unsafe)] // The workspace MSRV still requires unsafe for CPUID.
        let cpuid1 = unsafe { core::arch::x86_64::__cpuid(1) };
        if (cpuid1.ecx & (1 << 30)) != 0 {
            // SAFETY: Guarded by `CPUID.01H:ECX[30] == 1` check above.
            if let Some(hw) = unsafe { try_rdrand64_asm() } {
                return (hw ^ tsc.rotate_left(17), true);
            }
        }
    }
    (tsc, false)
}

#[cfg(target_arch = "x86_64")]
unsafe fn try_rdrand64_asm() -> Option<u64> {
    for _ in 0..10 {
        let val: u64;
        let ok: u8;
        // SAFETY: Caller verified `CPUID.01H:ECX.RDRAND == 1`. `setc` captures `CF == 1` validity flag.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok == 1 && val != 0 && val != u64::MAX {
            return Some(val);
        }
    }
    None
}
