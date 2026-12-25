//! RFC 6675 §§4–5. All ranges are half-open offsets from SND.UNA.
//! A SACK block is below every hole to its right. Visiting blocks in
//! reverse lets us count the evidence above each hole in a single pass.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Send {
    Retry(u32, u32),
    Fresh(u32),
    Rescue(u32, u32),
}

#[derive(Default)]
pub(super) struct Map {
    pub pipe: u32,
    pub head_lost: bool,
    lost: Option<(u32, u32)>,
    other: Option<(u32, u32)>,
    last: Option<(u32, u32)>,
}

impl Map {
    pub fn scan(blocks: &[(u32, u32)], flight: u32, high_rxt: u32, smss: u32) -> Self {
        let mut map = Self::default();
        let mut right = flight;
        let mut bytes = 0;
        for (count, &(left, end)) in blocks.iter().rev().chain(core::iter::once(&(0, 0))).enumerate() {
            let lost = count >= 3 || bytes > 2 * smss;
            if end < right {
                map.last.get_or_insert((end, right));
                if !lost {
                    map.pipe += right - end;
                }
                // Include a second copy for retransmissions not deemed lost.
                map.pipe += high_rxt.min(right).saturating_sub(end);
                let from = end.max(high_rxt);
                if from < right && count > 0 {
                    if lost {
                        map.lost = Some((from, right));
                    } else {
                        map.other = Some((from, right));
                    }
                }
            }
            if end == 0 {
                map.head_lost = lost;
                break;
            }
            bytes += end - left;
            right = left;
        }
        map
    }

    pub fn next(&self, fresh: u32, max_len: u32, rescue: bool) -> Option<Send> {
        if let Some((a, b)) = self.lost {
            return Some(Send::Retry(a, (b - a).min(max_len)));
        }
        if fresh > 0 {
            return Some(Send::Fresh(fresh.min(max_len)));
        }
        if let Some((a, b)) = self.other {
            return Some(Send::Retry(a, (b - a).min(max_len)));
        }
        if rescue {
            let (a, b) = self.last?;
            let len = (b - a).min(max_len);
            return Some(Send::Rescue(b - len, len));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loss_thresholds_and_pipe_count_both_copies() {
        let map = Map::scan(&[(500, 2500)], 3000, 500, 1000);
        assert!(!map.head_lost);
        assert_eq!(map.pipe, 1500);
        assert!(Map::scan(&[(500, 2501)], 3000, 0, 1000).head_lost);
        let three = Map::scan(&[(1, 2), (3, 4), (5, 6)], 7, 1, 1000);
        assert!(three.head_lost);
        assert_eq!(three.pipe, 4);
    }

    #[test]
    fn next_seg_priorities() {
        let blocks = [(1000, 2000), (3000, 6000), (7000, 8000)];
        let map = Map::scan(&blocks, 10000, 1000, 1000);
        assert_eq!(map.next(2000, 1000, false), Some(Send::Retry(2000, 1000)));
        let map = Map::scan(&blocks, 10000, 3000, 1000);
        assert_eq!(map.next(500, 1000, true), Some(Send::Fresh(500)));
        assert_eq!(map.next(0, 1000, true), Some(Send::Retry(6000, 1000)));
        let map = Map::scan(&blocks, 10000, 7000, 1000);
        assert_eq!(map.next(0, 1000, true), Some(Send::Rescue(9000, 1000)));
        assert_eq!(map.next(0, 1000, false), None);
    }
}
