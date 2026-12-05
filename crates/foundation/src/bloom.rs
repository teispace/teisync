//! A Bloom filter over fingerprints ([`crate::fingerprint`]), for telling a server "these are the versions I
//! hold" in about 10 bits each instead of 64.
//!
//! **[frozen]** wire format: `[1, k, bits…]`: a version byte, the number of probes `k` (1 to 16), then the bit
//! array, least significant bit first in each byte, at least 8 bytes. Probe `j` of fingerprint `f` sets bit
//! `(lo + j·hi) mod m`, where `lo` is the low 32 bits of `f`, `hi` the high 32 bits with the lowest bit set, and
//! `m` the number of bits. Fingerprints are already uniform (SHA-256), so no further hashing is needed.
//!
//! A filter can say "held" for a version the device doesn't hold (a false positive, about 1 % at the default
//! size); never the other way round. Whoever trusts a filter must be able to detect that and fall back (windows
//! compare a checksum, design §6.4).

/// The format version.
const VERSION: u8 = 1;
/// Probes per element: about 1 % false positives at [`BITS_PER_ITEM`].
const PROBES: u8 = 7;
/// Bits per element at the default size.
const BITS_PER_ITEM: usize = 10;
/// The smallest bit array, in bytes.
const MIN_BYTES: usize = 8;
/// The largest bit array a filter may have, in bytes (64 KiB: about 52,000 elements at 1 %).
pub const BLOOM_MAX_BYTES: usize = 64 * 1024;

/// A Bloom filter of 64-bit fingerprints.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Bloom {
    k: u8,
    bits: Vec<u8>,
}

impl Bloom {
    /// An empty filter sized for `items` elements at about 1 % false positives (capped at
    /// [`BLOOM_MAX_BYTES`]).
    #[must_use]
    pub fn with_capacity(items: usize) -> Self {
        let bytes = items.saturating_mul(BITS_PER_ITEM).div_ceil(8).clamp(MIN_BYTES, BLOOM_MAX_BYTES);
        Self { k: PROBES, bits: vec![0; bytes] }
    }

    /// A filter holding every fingerprint of `items`.
    #[must_use]
    pub fn of(items: &[u64]) -> Self {
        let mut b = Self::with_capacity(items.len());
        for &f in items {
            b.insert(f);
        }
        b
    }

    fn probes(&self, fp: u64) -> impl Iterator<Item = usize> + '_ {
        let m = (self.bits.len() * 8) as u64;
        let lo = fp & 0xffff_ffff;
        let hi = (fp >> 32) | 1;
        (0..u64::from(self.k)).map(move |j| (lo.wrapping_add(j.wrapping_mul(hi)) % m) as usize)
    }

    /// Adds a fingerprint.
    pub fn insert(&mut self, fp: u64) {
        let idx: Vec<usize> = self.probes(fp).collect();
        for i in idx {
            self.bits[i / 8] |= 1 << (i % 8);
        }
    }

    /// Whether the filter may hold `fp` (`false`: it surely doesn't).
    #[must_use]
    pub fn contains(&self, fp: u64) -> bool {
        self.probes(fp).all(|i| self.bits[i / 8] & (1 << (i % 8)) != 0)
    }

    /// The wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.bits.len());
        out.push(VERSION);
        out.push(self.k);
        out.extend_from_slice(&self.bits);
        out
    }

    /// A filter from its wire bytes; `None` when they aren't a filter this version reads.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let (&[v, k], bits) = b.split_first_chunk::<2>()?;
        (v == VERSION && (1..=16).contains(&k) && (MIN_BYTES..=BLOOM_MAX_BYTES).contains(&bits.len()))
            .then(|| Self { k, bits: bits.to_vec() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint;

    #[test]
    fn holds_what_it_was_given() {
        let fps: Vec<u64> = (0..1000u32).map(|i| fingerprint(&i.to_le_bytes())).collect();
        let b = Bloom::of(&fps);
        assert!(fps.iter().all(|&f| b.contains(f)));
        let back = Bloom::from_bytes(&b.to_bytes()).unwrap();
        assert_eq!(back, b);
    }

    #[test]
    fn false_positives_are_about_one_percent() {
        let fps: Vec<u64> = (0..2000u32).map(|i| fingerprint(&i.to_le_bytes())).collect();
        let b = Bloom::of(&fps);
        let wrong = (2000..102_000u32).filter(|i| b.contains(fingerprint(&i.to_le_bytes()))).count();
        assert!(wrong < 2000, "{wrong} false positives in 100,000");
        assert_eq!(b.to_bytes().len(), 2 + 2500);
    }

    #[test]
    fn the_format_is_frozen() {
        let mut b = Bloom::with_capacity(1);
        b.insert(fingerprint(b"teisync"));
        let bytes = b.to_bytes();
        assert_eq!(bytes[..2], [1, 7]);
        assert_eq!(bytes.len(), 10);
        // The probes of 0x82b8_b493_2528_a1b8: lo 0x2528a1b8, hi 0x82b8b493, mod 64.
        let set: Vec<usize> = (0..64).filter(|i| bytes[2 + i / 8] & (1 << (i % 8)) != 0).collect();
        assert_eq!(set, [4, 11, 23, 30, 42, 49, 56]);
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(Bloom::from_bytes(&[]).is_none());
        assert!(Bloom::from_bytes(&[2, 7, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(Bloom::from_bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(Bloom::from_bytes(&[1, 7, 0]).is_none());
        assert!(Bloom::from_bytes(&[1, 7, 0, 0, 0, 0, 0, 0, 0, 0]).is_some());
    }
}
