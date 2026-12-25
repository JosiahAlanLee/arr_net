/// Monotonic time in microseconds since an arbitrary start, supplied by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(pub u64);

pub(crate) const MS: u64 = 1_000;
pub(crate) const SEC: u64 = 1_000_000;

impl Instant {
    pub const fn from_micros(us: u64) -> Self {
        Instant(us)
    }
    pub(crate) fn after(self, us: u64) -> Self {
        Instant(self.0.saturating_add(us))
    }
    pub(crate) fn since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}
