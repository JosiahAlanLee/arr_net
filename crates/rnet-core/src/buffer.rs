use alloc::vec::Vec;

/// Most separate out-of-order ranges kept per connection. Bounds the work an
/// attacker can cause by sending many tiny segments with gaps between them.
const MAX_RANGES: usize = 32;

/// Receive buffer: a ring holding in-order data ready for the application,
/// followed by out-of-order data waiting for a gap to be filled.
pub(crate) struct RecvBuffer {
    ring: Vec<u8>,
    cap: usize,
    head: usize,
    readable: usize,
    /// Sorted, disjoint, non-touching `(start, end)` offsets past the readable data.
    ranges: Vec<(usize, usize)>,
}

impl RecvBuffer {
    pub fn new(cap: usize) -> Self {
        RecvBuffer { ring: Vec::new(), cap, head: 0, readable: 0, ranges: Vec::new() }
    }
    pub fn readable(&self) -> usize {
        self.readable
    }
    pub fn free(&self) -> usize {
        self.cap - self.readable
    }
    pub fn has_gap(&self) -> bool {
        !self.ranges.is_empty()
    }

    pub fn ranges(&self) -> &[(usize, usize)] {
        &self.ranges
    }

    /// Store `data` at `offset` bytes past the in-order data. Returns how many
    /// bytes became in-order as a result. Data that doesn't fit is ignored.
    pub fn insert(&mut self, offset: usize, data: &[u8]) -> usize {
        let room = self.free().saturating_sub(offset);
        let data = data.get(..data.len().min(room)).unwrap_or(&[]);
        if data.is_empty() || !self.add_range(offset, offset + data.len()) {
            return 0;
        }
        // Memory is committed only once a peer has completed a handshake and sent data.
        if self.ring.is_empty() {
            self.ring.resize(self.cap, 0);
        }
        let at = (self.head + self.readable + offset) % self.cap;
        let first = data.len().min(self.cap - at);
        let (a, b) = data.split_at(first);
        if let Some(d) = self.ring.get_mut(at..at + a.len()) {
            d.copy_from_slice(a);
        }
        if let Some(d) = self.ring.get_mut(..b.len()) {
            d.copy_from_slice(b);
        }
        match self.ranges.first().copied() {
            Some((0, end)) => {
                self.ranges.remove(0);
                for r in &mut self.ranges {
                    r.0 -= end;
                    r.1 -= end;
                }
                self.readable += end;
                end
            }
            _ => 0,
        }
    }

    fn add_range(&mut self, mut start: usize, mut end: usize) -> bool {
        let first = self.ranges.partition_point(|r| r.1 < start);
        let last = self.ranges.partition_point(|r| r.0 <= end);
        if first == last && start != 0 && self.ranges.len() >= MAX_RANGES {
            return false;
        }
        for r in self.ranges.drain(first..last) {
            start = start.min(r.0);
            end = end.max(r.1);
        }
        self.ranges.insert(first, (start, end));
        true
    }

    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.readable);
        if n == 0 {
            return 0;
        }
        let first = n.min(self.cap - self.head);
        if let (Some(d), Some(s)) = (out.get_mut(..first), self.ring.get(self.head..self.head + first)) {
            d.copy_from_slice(s);
        }
        if let (Some(d), Some(s)) = (out.get_mut(first..n), self.ring.get(..n - first)) {
            d.copy_from_slice(s);
        }
        self.head = (self.head + n) % self.cap;
        self.readable -= n;
        n
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::hash::Prf;

    #[test]
    fn reorders_and_overlaps() {
        let mut b = RecvBuffer::new(16);
        assert_eq!(b.insert(4, b"efgh"), 0);
        assert_eq!(b.insert(2, b"cdef"), 0);
        assert!(b.has_gap());
        assert_eq!(b.insert(0, b"ab"), 8);
        assert!(!b.has_gap());
        let mut out = [0; 16];
        assert_eq!(b.read(&mut out), 8);
        assert_eq!(&out[..8], b"abcdefgh");
    }

    /// Random chunks in random order must always rebuild the original stream.
    #[test]
    fn matches_model() {
        let mut rng = Prf::new([7; 16]);
        for _ in 0..300 {
            let cap = 1 + (rng.next() % 200) as usize;
            let stream: Vec<u8> = (0..1000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
            let (mut b, mut nxt, mut got) = (RecvBuffer::new(cap), 0usize, Vec::new());
            let mut steps = 0;
            while got.len() < stream.len() {
                steps += 1;
                assert!(steps < 200_000);
                let off = (rng.next() % 50) as usize;
                let from = (nxt + off).min(stream.len());
                let to = (from + (rng.next() % 40) as usize).min(stream.len());
                nxt += b.insert(off, &stream[from..to]);
                let mut out = [0; 64];
                let want = (rng.next() % 64) as usize;
                let n = b.read(&mut out[..want]);
                got.extend_from_slice(&out[..n]);
                assert!(b.ranges.len() <= MAX_RANGES + 1);
                assert!(b.readable() <= cap);
            }
            assert_eq!(got, stream);
        }
    }
}
