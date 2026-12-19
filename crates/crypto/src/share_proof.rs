//! The proof a share link's holder gives to follow its live part (#173, design §14.2 B4): that they opened the
//! link. `SHA-256("teisync/v1/link/live" ‖ id (16) ‖ sealed body)`. The sealed body comes only from a counted open
//! (with the PIN, when the link has one), so only someone who opened the link computes it. The server computes it
//! when the link is made and keeps it, since the body may be gone after the last open. Needs no key, so it isn't
//! behind the `share` feature: the server computes it too.

use crate::prim::sha256;

/// The label the proof and the live copies' associated data start with.
pub const LIVE_LABEL: &[u8] = b"teisync/v1/link/live";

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
    }

    const KNOWN: &str = "0fa863bacf1b57fa0ac47173c665119c44c3b812b3b28df052b5f6c424f460e6";
}
