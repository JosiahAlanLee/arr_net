//! Reclaiming arena for the polling firmware. The firmware must not allocate
//! from interrupts. Operations are serialized and never call another allocator.
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr::null_mut,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaStats {
    pub capacity_bytes: usize,
    pub live_bytes: usize,
    pub peak_live_bytes: usize,
    pub slab_cached_bytes: usize,
    pub large_free_bytes: usize,
    pub unallocated_tail_bytes: usize,
    pub free_segments: usize,
    pub alloc_count: u64,
    pub dealloc_count: u64,
    pub oom_failures: u64,
}

const Q: usize = 16;
const BINS: usize = 9;
const EMPTY: ArenaStats = ArenaStats {
    capacity_bytes: 0,
    live_bytes: 0,
    peak_live_bytes: 0,
    slab_cached_bytes: 0,
    large_free_bytes: 0,
    unallocated_tail_bytes: 0,
    free_segments: 0,
    alloc_count: 0,
    dealloc_count: 0,
    oom_failures: 0,
};

// Links only occupy free memory. Every fragment is at least one quantum.
#[derive(Clone, Copy)]
struct Node {
    next: usize,
    bytes: usize,
}
const _: () = assert!(core::mem::size_of::<Node>() <= Q);
fn load(addr: usize) -> Node {
    // SAFETY: only non-null entries written by store under the arena lock.
    unsafe { (addr as *const Node).read() }
}
fn store(addr: usize, n: Node) {
    // SAFETY: a disjoint, quantum-aligned free extent under the arena lock.
    unsafe { (addr as *mut Node).write(n) }
}
fn align(n: usize, a: usize) -> Option<usize> {
    Some(n.checked_add(a - 1)? & !(a - 1))
}
fn shape(l: Layout) -> (usize, Option<usize>) {
    let n = (l.size() + Q - 1) & !(Q - 1);
    if n <= 4096 && l.align() <= Q {
        let bytes = n.max(Q).next_power_of_two();
        (bytes, Some((bytes / Q).trailing_zeros() as usize))
    } else {
        (n, None)
    }
}
#[derive(Debug)]
struct Heap {
    tail: usize,
    free: usize,
    bins: [usize; BINS],
    stats: ArenaStats,
}
impl Heap {
    fn link(&mut self, prev: usize, next: usize) {
        if prev == 0 {
            self.free = next;
        } else {
            store(prev, Node { next, ..load(prev) });
        }
    }
    fn insert(&mut self, addr: usize, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut prev = 0;
        let mut next = self.free;
        while next != 0 && next < addr {
            prev = next;
            next = load(next).next;
        }
        self.stats.large_free_bytes += bytes;
        self.stats.free_segments += 1;
        let mut node = Node { next, bytes };
        if addr + bytes == next {
            let r = load(next);
            node.bytes += r.bytes;
            node.next = r.next;
            self.stats.free_segments -= 1;
        }
        if prev != 0 && prev + load(prev).bytes == addr {
            node.bytes += load(prev).bytes;
            store(prev, node);
            self.stats.free_segments -= 1;
        } else {
            store(addr, node);
            self.link(prev, addr);
        }
    }
    fn find(&mut self, n: usize, a: usize) -> Option<usize> {
        let mut prev = 0;
        let mut cur = self.free;
        while cur != 0 {
            let node = load(cur);
            let start = align(cur, a)?;
            let end = start.checked_add(n)?;
            if end <= cur + node.bytes {
                self.link(prev, node.next);
                self.stats.large_free_bytes -= node.bytes;
                self.stats.free_segments -= 1;
                self.insert(cur, start - cur);
                self.insert(end, cur + node.bytes - end);
                return Some(start);
            }
            prev = cur;
            cur = node.next;
        }
        None
    }
    fn take(&mut self, n: usize, a: usize, bin: Option<usize>) -> Option<usize> {
        if let Some(i) = bin {
            let p = self.bins[i];
            if p != 0 {
                self.bins[i] = load(p).next;
                self.stats.slab_cached_bytes -= n;
                return Some(p);
            }
        }
        if let Some(p) = self.find(n, a) {
            return Some(p);
        }
        let start = align(self.tail, a)?;
        let end = start.checked_add(n)?;
        if end - self.tail <= self.stats.unallocated_tail_bytes {
            self.insert(self.tail, start - self.tail);
            self.stats.unallocated_tail_bytes -= end - self.tail;
            self.tail = end;
            return Some(start);
        }
        // Pressure path: make the tail and cached blocks available to larger requests.
        self.insert(self.tail, self.stats.unallocated_tail_bytes);
        self.tail += self.stats.unallocated_tail_bytes;
        self.stats.unallocated_tail_bytes = 0;
        for i in 0..BINS {
            while self.bins[i] != 0 {
                let p = self.bins[i];
                let node = load(p);
                self.bins[i] = node.next;
                self.stats.slab_cached_bytes -= node.bytes;
                self.insert(p, node.bytes);
            }
        }
        self.find(n, a)
    }
}

#[derive(Debug)]
pub struct ReclaimingArenaAllocator {
    busy: AtomicBool,
    heap: UnsafeCell<Heap>,
}
// SAFETY: every access to the heap and free lists is under the same lock.
unsafe impl Sync for ReclaimingArenaAllocator {}
impl ReclaimingArenaAllocator {
    pub const fn uninitialized() -> Self {
        Self {
            busy: AtomicBool::new(false),
            heap: UnsafeCell::new(Heap { tail: 0, free: 0, bins: [0; BINS], stats: EMPTY }),
        }
    }
    fn with<T>(&self, f: impl FnOnce(&mut Heap) -> T) -> T {
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop()
        }
        // SAFETY: exclusive access until release. No closures return heap references.
        let result = f(unsafe { &mut *self.heap.get() });
        self.busy.store(false, Ordering::Release);
        result
    }
    /// # Safety
    /// Supply exclusive writable RAM valid for the allocator's lifetime, outside
    /// all DMA windows. Initialize once, before allocation and without interrupts.
    pub unsafe fn init(&self, base: usize, len: usize) {
        let Some(start) = align(base, Q) else { return };
        let Some(end) = base.checked_add(len) else { return };
        if start == 0 || start >= end {
            return;
        }
        self.with(|h| {
            if h.stats.capacity_bytes == 0 {
                h.tail = start;
                h.stats.capacity_bytes = (end - start) & !(Q - 1);
                h.stats.unallocated_tail_bytes = h.stats.capacity_bytes;
            }
        });
    }
    pub fn stats(&self) -> ArenaStats {
        self.with(|h| h.stats)
    }
}
// SAFETY: exclusively owned extents are disjoint. Both operations derive the
// exact same charged size from Layout. No pointers to live blocks are retained.
unsafe impl GlobalAlloc for ReclaimingArenaAllocator {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let (n, i) = shape(l);
        self.with(|h| {
            if let Some(p) = h.take(n, l.align().max(Q), i) {
                h.stats.live_bytes += n;
                h.stats.peak_live_bytes = h.stats.peak_live_bytes.max(h.stats.live_bytes);
                h.stats.alloc_count = h.stats.alloc_count.saturating_add(1);
                p as *mut u8
            } else {
                h.stats.oom_failures = h.stats.oom_failures.saturating_add(1);
                null_mut()
            }
        })
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (n, i) = shape(l);
        self.with(|h| {
            h.stats.live_bytes -= n;
            h.stats.dealloc_count = h.stats.dealloc_count.saturating_add(1);
            if let Some(i) = i {
                store(p as usize, Node { next: h.bins[i], bytes: n });
                h.bins[i] = p as usize;
                h.stats.slab_cached_bytes += n;
            } else {
                h.insert(p as usize, n)
            }
        });
    }
}
