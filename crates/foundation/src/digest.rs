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

/// The first 16 bytes of SHA-256 over the space ids, sorted first **[frozen]**: the digest of an account's whole
/// list of spaces that a partial `Welcome` carries (design §6.3), so a device can check the list it merged.
#[must_use]
pub fn spaces_digest(spaces: impl IntoIterator<Item = crate::SpaceId>) -> [u8; 16] {
    let mut ids: Vec<crate::SpaceId> = spaces.into_iter().collect();
    ids.sort_unstable();
    ids.dedup();
    let mut h = Sha256::new();
    for id in &ids {
        h.update(id.as_bytes());
    }
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaces_digests_are_frozen_and_ignore_order() {
        let (a, b) = (crate::SpaceId::from_bytes([1; 16]), crate::SpaceId::from_bytes([2; 16]));
        assert_eq!(spaces_digest([a, b]), spaces_digest([b, a, b]));
        assert_ne!(spaces_digest([a]), spaces_digest([a, b]));
        assert_eq!(spaces_digest([b, a]), *b"\xf0\x3f\x70\x2d\x60\x16\xa1\x9c\x16\xff\x01\x1e\xa6\x0a\x8f\x81");
        assert_eq!(spaces_digest([]), *b"\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24");
    }

    #[test]
    fn fingerprints_are_frozen() {
        assert_eq!(fingerprint(b""), 0x141c_fc98_42c4_b0e3);
        assert_eq!(fingerprint(b"teisync"), 0x82b8_b493_2528_a1b8);
    }
}
