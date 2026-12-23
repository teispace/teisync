//! The proof a share link's holder gives to follow its live part (#173, design §14.2 B4): that they opened the
//! link. `SHA-256("teisync/v1/link/live" ‖ id (16) ‖ sealed body)`. The sealed body comes only from a counted open
//! (with the PIN, when the link has one), so only someone who opened the link computes it. The server computes it
//! when the link is made and keeps it, since the body may be gone after the last open. Needs no key, so it isn't
//! behind the `share` feature: the server computes it too.

use crate::prim::sha256;

/// The label the proof and the live copies' associated data start with.
pub const LIVE_LABEL: &[u8] = b"teisync/v1/link/live";

/// The largest sealed copy of a message relayed for a link, on a channel that declares `max_bytes`: room for the
/// value as JSON (up to twice its size as sent), the copy's wrapper (`{"v": 1, "at_ms", "value"}`) and its seal,
/// and never more than fits the bus inline (3.5 KiB). Devices don't seal larger ones; the server drops them.
pub fn max_copy_bytes(max_bytes: u32) -> usize {
    usize::try_from(max_bytes).unwrap_or(usize::MAX).saturating_mul(2).saturating_add(160).min(3584)
}

/// The bytes of a link's copy of a file of `size` plaintext bytes (`teisync_crypto::share::FileKey`): a version
/// byte, then a 12-byte nonce and a 16-byte tag for each 64 KiB chunk (at least one). Needs no key: the server
/// bounds copies with it.
pub fn file_copy_len(size: u64) -> u64 {
    let chunks = size.div_ceil(64 << 10).max(1);
    1u64.saturating_add(size).saturating_add(chunks.saturating_mul(28))
}

/// The proof of having opened link `id`, whose sealed body is `body`.
pub fn live_proof(id: &[u8; 16], body: &[u8]) -> [u8; 32] {
    sha256(&[LIVE_LABEL, id, body])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed values, computed apart from this code (Python's `hashlib`), that a reader in another language must
    /// match.
    #[test]
    fn known_answer() {
        let id: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let proof = live_proof(&id, b"\x01sealed");
        let hex = proof.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
        assert_eq!(hex, KNOWN);
        assert_ne!(live_proof(&id, b"\x01sealee"), proof, "bound to the body");
        assert_ne!(live_proof(&[1; 16], b"\x01sealed"), proof, "and to the id");
        assert_eq!((max_copy_bytes(64), max_copy_bytes(3072)), (288, 3584));
    }

    const KNOWN: &str = "0fa863bacf1b57fa0ac47173c665119c44c3b812b3b28df052b5f6c424f460e6";
}
