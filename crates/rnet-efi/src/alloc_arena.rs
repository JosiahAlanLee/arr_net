//! Firmware allocators for exclusive preallocated RAM. StaticArenaAllocator is
//! bump-only. ReclaimingArenaAllocator supports reuse and live heap statistics.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Deterministic post-boot arena allocator backed by unmapped-from-IOMMU physical RAM.
#[derive(Debug)]
pub struct StaticArenaAllocator {
    base: AtomicUsize,
    end: AtomicUsize,
    cursor: AtomicUsize,
}

impl StaticArenaAllocator {
    pub const fn uninitialized() -> Self {
        Self { base: AtomicUsize::new(0), end: AtomicUsize::new(0), cursor: AtomicUsize::new(0) }
    }

    /// Initializes the allocator once before `ExitBootServices` with a dedicated physical region
    /// `[region_base .. region_base + region_len)` that is NEVER mapped into any IOMMU domain.
    ///
    /// # Safety
    /// Caller must ensure `[region_base .. region_base + region_len)` is exclusively-owned valid RAM.
    pub unsafe fn init(&self, region_base: usize, region_len: usize) {
        self.base.store(region_base, Ordering::SeqCst);
        self.cursor.store(region_base, Ordering::SeqCst);
        self.end.store(region_base.saturating_add(region_len), Ordering::SeqCst);
    }

    /// Bytes remaining in the pre-allocated heap arena.
    pub fn remaining_bytes(&self) -> usize {
        let end = self.end.load(Ordering::Relaxed);
        let cur = self.cursor.load(Ordering::Relaxed);
        end.saturating_sub(cur)
    }
}

// SAFETY: Uses atomic CAS loop on `cursor` within fixed `[base, end)` bounds.
unsafe impl GlobalAlloc for StaticArenaAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let end = self.end.load(Ordering::Acquire);
        if end == 0 {
            return null_mut();
        }
        let align_mask = layout.align().saturating_sub(1);
        loop {
            let cur = self.cursor.load(Ordering::Relaxed);
            let aligned = match cur.checked_add(align_mask) {
                Some(v) => v & !align_mask,
                None => return null_mut(),
            };
            let next = match aligned.checked_add(layout.size()) {
                Some(v) if v <= end => v,
                _ => return null_mut(),
            };
            if self.cursor.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed).is_ok() {
                return aligned as *mut u8;
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Long-lived ring/socket slabs in `rnet-core` pre-reserve capacity at startup.
    }
}

mod reclaim;
pub use reclaim::{ArenaStats, ReclaimingArenaAllocator};
