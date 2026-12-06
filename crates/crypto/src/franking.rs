//! Message franking (design §7.6): a server tag that binds a sealed message to the account that sent it, so a
//! recipient can report it and the operator can check who sent it, without the server reading any message.
//!
//! ```text
//! sender:    opening key k (32 random bytes, inside the encrypted record)
//!            commitment c = HMAC-SHA256(k, plaintext), in the record and in the sealed header's ext[1]
//! server:    tag = HMAC-SHA256(secret, "teisync/franking/v1\n" ‖ c ‖ space ‖ sender ‖ record)
//!            (ids as their 16 raw bytes; sender = the account of the device that pushed the change)
//! reporter:  hands the operator plaintext, k, c and the tag; the operator's backend checks c against the
//!            plaintext and the tag against (space, sender, record) with the shared secret
//! ```
//!
//! The commitment binds the plaintext (the sender can't later claim other words), the tag binds the commitment to
//! the space, the record and the account the server authenticated (the recipient can't forge it). The server
//! only ever sees the commitment, which says nothing of the plaintext without the opening key.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use teisync_foundation::{AccountId, RecordId, SpaceId};

/// The domain separation prefix of a franking tag.
pub const CONTEXT: &[u8] = b"teisync/franking/v1\n";

/// What a sealed header's `ext[1]` holds for a franked change: the record and the commitment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Franking {
    /// The franked record (the message).
    pub record: RecordId,
    /// The sender's commitment to the plaintext.
    pub commitment: [u8; 32],
}

impl Franking {
    /// The encoded size: the record id (16 bytes), then the commitment (32 bytes).
    pub const LEN: usize = 48;

    /// `record ‖ commitment`.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..16].copy_from_slice(self.record.as_bytes());
        out[16..].copy_from_slice(&self.commitment);
        out
    }

    /// Reads [`Franking::to_bytes`]; `None` for any other length.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let record: [u8; 16] = b.get(..16)?.try_into().ok()?;
        let commitment: [u8; 32] = b.get(16..)?.try_into().ok()?;
        Some(Self { record: RecordId::from_bytes(record), commitment })
    }
}

/// A new opening key for one message (32 random bytes). Keep it inside the encrypted record, never in the clear.
pub fn opening_key() -> Result<[u8; 32], crate::CryptoError> {
    crate::prim::random::<32>()
}

/// The sender's commitment to a message: HMAC-SHA256 keyed with the opening key.
pub fn commitment(opening_key: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    mac(opening_key, &[plaintext])
}

/// The server's tag on a commitment, for `record` sent by `sender` in `space`.
pub fn tag(secret: &[u8], commitment: &[u8; 32], space: SpaceId, sender: AccountId, record: RecordId) -> [u8; 32] {
    mac(secret, &[CONTEXT, commitment, space.as_bytes(), sender.as_bytes(), record.as_bytes()])
}

/// Whether `tag` is the server's tag on `commitment` for `record` sent by `sender` in `space` (constant time).
pub fn verify_tag(
    secret: &[u8],
    commitment: &[u8; 32],
    space: SpaceId,
    sender: AccountId,
    record: RecordId,
    tag: &[u8],
) -> bool {
    let mut m = new_mac(secret);
    for part in [CONTEXT, commitment, space.as_bytes(), sender.as_bytes(), record.as_bytes()] {
        m.update(part);
    }
    m.verify_slice(tag).is_ok()
}

/// Whether a report holds: the opening key opens `commitment` to `plaintext`, and `tag` is the server's tag on it
/// for `record` sent by `sender` in `space` (both checks constant time).
#[allow(clippy::too_many_arguments)]
pub fn verify_report(
    secret: &[u8],
    plaintext: &[u8],
    opening_key: &[u8; 32],
    commitment: &[u8; 32],
    space: SpaceId,
    sender: AccountId,
    record: RecordId,
    tag: &[u8],
) -> bool {
    let mut m = new_mac(opening_key);
    m.update(plaintext);
    let opens = m.verify_slice(commitment).is_ok();
    let tagged = verify_tag(secret, commitment, space, sender, record, tag);
    opens & tagged
}

fn new_mac(key: &[u8]) -> Hmac<Sha256> {
    <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).unwrap_or_else(|_| crate::prim::unreachable_hmac())
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = new_mac(key);
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"ssssssssssssssssssssssssssssssss";

    fn ids() -> (SpaceId, AccountId, RecordId) {
        (
            "0193f6a2-7c1e-7d3a-9b1f-2c4d5e6f7a8b".parse().unwrap(),
            "0193f6a2-7c1e-7d3a-9b1f-2c4d5e6f7a01".parse().unwrap(),
            "0193f6a2-7c1e-7d3a-9b1f-2c4d5e6f7a02".parse().unwrap(),
        )
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    fn opening_key() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    /// Fixed vectors: any implementation (the operator's backend) must produce the same bytes.
    #[test]
    fn vectors_are_stable() {
        let (space, sender, record) = ids();
        let c = commitment(&opening_key(), b"see you at the pass");
        assert_eq!(hex(&c), VECTOR_COMMITMENT);
        assert_eq!(hex(&tag(SECRET, &c, space, sender, record)), VECTOR_TAG);
        assert_eq!(hex(&tag(SECRET, &[0; 32], space, sender, record)), VECTOR_TAG_ZERO_COMMITMENT);
    }

    #[test]
    fn a_report_verifies_and_forgeries_do_not() {
        let (space, sender, record) = ids();
        let text = b"see you at the pass";
        let c = commitment(&opening_key(), text);
        let t = tag(SECRET, &c, space, sender, record);
        assert!(verify_report(SECRET, text, &opening_key(), &c, space, sender, record, &t));

        // A forged tag, one bit off, or truncated.
        let mut forged = t;
        forged[0] ^= 1;
        assert!(!verify_report(SECRET, text, &opening_key(), &c, space, sender, record, &forged));
        assert!(!verify_tag(SECRET, &c, space, sender, record, &t[..31]));
        // A tag made with another secret (the reporter guessing one).
        let other = tag(b"tttttttttttttttttttttttttttttttt", &c, space, sender, record);
        assert!(!verify_tag(SECRET, &c, space, sender, record, &other));
        // The wrong sender, space or record: the tag binds all three.
        assert!(!verify_tag(SECRET, &c, space, AccountId::new_random(), record, &t));
        assert!(!verify_tag(SECRET, &c, space, record_as_account(record), record, &t));
        assert!(!verify_tag(SECRET, &c, SpaceId::new_v7(1), sender, record, &t));
        assert!(!verify_tag(SECRET, &c, space, sender, RecordId::new_v7(1), &t));
        // Other words than the sender committed to, or another opening key.
        assert!(!verify_report(SECRET, b"something else", &opening_key(), &c, space, sender, record, &t));
        assert!(!verify_report(SECRET, text, &[7; 32], &c, space, sender, record, &t));
    }

    #[test]
    fn the_header_slot_round_trips() {
        let (_, _, record) = ids();
        let f = Franking { record, commitment: [9; 32] };
        assert_eq!(Franking::from_bytes(&f.to_bytes()), Some(f));
        assert_eq!(Franking::from_bytes(&f.to_bytes()[..47]), None);
        assert_eq!(Franking::from_bytes(&[0; 49]), None);
    }

    fn record_as_account(r: RecordId) -> AccountId {
        AccountId::from_bytes(*r.as_bytes())
    }

    // Computed independently (Node's crypto.createHmac) from the formula in the module docs.
    const VECTOR_COMMITMENT: &str = "99771cf5e0638b671b0be359e18c93c784bd0cd0a1c56876e3273cfb4b82802e";
    const VECTOR_TAG: &str = "4d58696415d7d6ca953fb537d80e716f06be79785bc17478b95fbc4713f04862";
    const VECTOR_TAG_ZERO_COMMITMENT: &str = "6418c95b0013e3d2f0580f340c6f46cac78aec749cf3c77620b93158da36ab6f";
}
