//! SipHash-2-4, used as a keyed PRF for initial sequence numbers (RFC 9293
//! section 3.4.1, which obsoletes RFC 6528), ephemeral ports (RFC 6056), and
//! rate-limit jitter.

#[derive(Clone)]
pub(crate) struct Prf {
    k0: u64,
    k1: u64,
    counter: u64,
}

impl Prf {
    pub fn new(key: [u8; 16]) -> Self {
        let k = u128::from_le_bytes(key);
        Prf { k0: k as u64, k1: (k >> 64) as u64, counter: 0 }
    }

    pub fn hash(&self, data: &[u8]) -> u64 {
        let mut v = [
            self.k0 ^ 0x736f_6d65_7073_6575,
            self.k1 ^ 0x646f_7261_6e64_6f6d,
            self.k0 ^ 0x6c79_6765_6e65_7261,
            self.k1 ^ 0x7465_6462_7974_6573,
        ];
        let (words, rest) = data.as_chunks::<8>();
        for w in words {
            absorb(&mut v, u64::from_le_bytes(*w));
        }
        let mut last = [0u8; 8];
        for (d, s) in last.iter_mut().zip(rest) {
            *d = *s;
        }
        absorb(&mut v, u64::from_le_bytes(last) | ((data.len() as u64 & 0xff) << 56));
        let [_, _, v2, _] = &mut v;
        *v2 ^= 0xff;
        for _ in 0..4 {
            round(&mut v);
        }
        v.iter().fold(0, |a, b| a ^ b)
    }

    /// Next value of a keyed counter stream.
    pub fn next(&mut self) -> u64 {
        self.counter = self.counter.wrapping_add(1);
        self.hash(&self.counter.to_le_bytes())
    }
}

fn absorb(v: &mut [u64; 4], m: u64) {
    let [_, _, _, v3] = v;
    *v3 ^= m;
    round(v);
    round(v);
    let [v0, _, _, _] = v;
    *v0 ^= m;
}

fn round(v: &mut [u64; 4]) {
    let [v0, v1, v2, v3] = v;
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    /// Vectors from the SipHash reference implementation (key 00..0f, input 00..n).
    #[test]
    fn reference_vectors() {
        let mut key = [0u8; 16];
        let mut msg = [0u8; 16];
        for i in 0..16 {
            key[i] = i as u8;
            msg[i] = i as u8;
        }
        let p = Prf::new(key);
        assert_eq!(p.hash(&msg[..0]), 0x726f_db47_dd0e_0e31);
        assert_eq!(p.hash(&msg[..1]), 0x74f8_39c5_93dc_67fd);
        assert_eq!(p.hash(&msg[..8]), 0x93f5_f579_9a93_2462);
        assert_eq!(p.hash(&msg[..15]), 0xa129_ca61_49be_45e5);
    }
}
