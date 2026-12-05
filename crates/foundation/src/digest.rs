//! Short content fingerprints, for telling "I already have this exact version" without sending it.

use sha2::{Digest, Sha256};

/// A 64-bit fingerprint of `bytes` (the first 8 bytes of SHA-256, little-endian) **[frozen]**. Devices and servers
/// compare fingerprints of a record's encoded state to skip sending records the other side already holds; a
/// mismatch only costs a resend, never a stale record.
#[must_use]
pub fn fingerprint(bytes: &[u8]) -> u64 {
    let d = Sha256::digest(bytes);
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_le_bytes(b)
}

/// The wrapping sum of fingerprints **[frozen]**: a window's checksum (design §6.4). Order doesn't matter, so both
/// sides can compute it from sets.
#[must_use]
pub fn fingerprint_sum(fps: impl IntoIterator<Item = u64>) -> u64 {
    fps.into_iter().fold(0, u64::wrapping_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_frozen() {
        assert_eq!(fingerprint(b""), 0x141c_fc98_42c4_b0e3);
        assert_eq!(fingerprint(b"teisync"), 0x82b8_b493_2528_a1b8);
    }
}
