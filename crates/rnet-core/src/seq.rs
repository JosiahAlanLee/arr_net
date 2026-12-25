use core::cmp::Ordering;

/// A TCP sequence number. Ordering is modulo 2^32 (RFC 9293 section 3.4), so it
/// is only meaningful between numbers less than 2^31 apart. That isn't a total
/// order, which is why `Ord` is deliberately not implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seq(pub u32);

#[allow(clippy::should_implement_trait)] // `+` would hide that this wraps
impl Seq {
    pub fn add(self, n: u32) -> Seq {
        Seq(self.0.wrapping_add(n))
    }
    pub fn sub(self, n: u32) -> Seq {
        Seq(self.0.wrapping_sub(n))
    }
    /// Distance from `earlier` to `self`, or 0 if `self` is behind it.
    pub fn since(self, earlier: Seq) -> u32 {
        if self.lt(earlier) {
            0
        } else {
            self.0.wrapping_sub(earlier.0)
        }
    }
    pub fn cmp_mod(self, other: Seq) -> Ordering {
        (self.0.wrapping_sub(other.0) as i32).cmp(&0)
    }
    pub fn lt(self, o: Seq) -> bool {
        self.cmp_mod(o) == Ordering::Less
    }
    pub fn le(self, o: Seq) -> bool {
        self.cmp_mod(o) != Ordering::Greater
    }
    pub fn gt(self, o: Seq) -> bool {
        self.cmp_mod(o) == Ordering::Greater
    }
    pub fn max(self, o: Seq) -> Seq {
        if self.lt(o) {
            o
        } else {
            self
        }
    }
    pub fn min(self, o: Seq) -> Seq {
        if self.lt(o) {
            self
        } else {
            o
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wraps() {
        let a = Seq(u32::MAX - 5);
        let b = a.add(10);
        assert!(a.lt(b) && b.gt(a) && a.le(a));
        assert_eq!(b.since(a), 10);
        assert_eq!(a.since(b), 0);
        assert_eq!(a.max(b), b);
        assert_eq!(a.min(b), a);
    }
}
