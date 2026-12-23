//! API keys for server devices (#191): `tsk_<key id>_<secret>`, where the key id (16 bytes, hex) names the stored
//! key and the secret is 256 random bits (base64url). The server stores only [`api_key_hash`] of the secret.
//!
//! The secret is never derived from anything, so a plain hash is enough: guessing 256 random bits offline is out of
//! reach whatever the hash, and a slow hash (argon2) would only cost CPU on every connect and request.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::AuthError;

/// Every API key starts with this, so secret scanners can match it and the server can tell it from a JWT.
pub const API_KEY_PREFIX: &str = "tsk_";

/// The secret's length in bytes.
const SECRET_BYTES: usize = 32;

/// A new API key: its id, the token shown once, and the hash to store.
pub struct NewApiKey {
    /// The key id, stored and shown in lists.
    pub id: [u8; 16],
    /// The whole key, `tsk_<id>_<secret>`: give it to the server device once, never store or log it.
    pub token: String,
    /// [`api_key_hash`] of the secret: what the server stores.
    pub hash: [u8; 32],
}

impl fmt::Debug for NewApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewApiKey").field("id", &hex(&self.id)).finish_non_exhaustive()
    }
}

/// The opaque bearer tokens the server issues: `<prefix><id>_<secret>`, each kind with its own prefix and hash
/// domain, so one kind can never stand in for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpaqueKind {
    /// An API key of a server device (`tsk_`).
    ApiKey,
    /// A support request, which the app's backend exchanges once the user approves (`tsr_`).
    SupportRequest,
    /// Support access acting for a user (`tss_`).
    SupportAccess,
}

impl OpaqueKind {
    /// The prefix every token of this kind starts with.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::ApiKey => API_KEY_PREFIX,
            Self::SupportRequest => "tsr_",
            Self::SupportAccess => "tss_",
        }
    }

    const fn domain(self) -> &'static [u8] {
        match self {
            Self::ApiKey => b"teisync/v1/api-key",
            Self::SupportRequest => b"teisync/v1/support-request",
            Self::SupportAccess => b"teisync/v1/support-access",
        }
    }
}

/// A fresh key with a random id and secret.
pub fn new_api_key() -> Result<NewApiKey, AuthError> {
    new_opaque(OpaqueKind::ApiKey)
}

/// A fresh token of `kind` with a random id and secret.
pub fn new_opaque(kind: OpaqueKind) -> Result<NewApiKey, AuthError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| AuthError::Config("no randomness".into()))?;
    new_opaque_for(kind, id)
}

/// A fresh token of `kind` under a given id (a support request's tokens share its id).
pub fn new_opaque_for(kind: OpaqueKind, id: [u8; 16]) -> Result<NewApiKey, AuthError> {
    let mut secret = [0u8; SECRET_BYTES];
    getrandom::fill(&mut secret).map_err(|_| AuthError::Config("no randomness".into()))?;
    let token = format!("{}{}_{}", kind.prefix(), hex(&id), URL_SAFE_NO_PAD.encode(secret));
    Ok(NewApiKey { id, token, hash: opaque_hash(kind, &id, &secret) })
}

/// The key id and the hash of the secret in `token`, or `None` when it isn't an API key's shape.
pub fn parse_api_key(token: &str) -> Option<([u8; 16], [u8; 32])> {
    parse_opaque(OpaqueKind::ApiKey, token)
}

/// The id and the hash of the secret in a token of `kind`, or `None` when it isn't that kind's shape.
pub fn parse_opaque(kind: OpaqueKind, token: &str) -> Option<([u8; 16], [u8; 32])> {
    let rest = token.strip_prefix(kind.prefix())?;
    let (id, secret) = rest.split_once('_')?;
    if id.len() != 32 || secret.len() != 43 {
        return None;
    }
    let mut raw = [0u8; 16];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(id.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    let secret = URL_SAFE_NO_PAD.decode(secret).ok()?;
    let secret: [u8; SECRET_BYTES] = secret.try_into().ok()?;
    Some((raw, opaque_hash(kind, &raw, &secret)))
}

/// `SHA-256("teisync/v1/api-key" ‖ id ‖ secret)`: what the server stores for a key.
pub fn api_key_hash(id: &[u8; 16], secret: &[u8; SECRET_BYTES]) -> [u8; 32] {
    opaque_hash(OpaqueKind::ApiKey, id, secret)
}

/// `SHA-256(domain ‖ id ‖ secret)` with the kind's domain (`teisync/v1/api-key`, `teisync/v1/support-request`,
/// `teisync/v1/support-access`).
fn opaque_hash(kind: OpaqueKind, id: &[u8; 16], secret: &[u8; SECRET_BYTES]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(kind.domain());
    h.update(id);
    h.update(secret);
    h.finalize().into()
}

/// Whether two hashes are equal, in time independent of where they differ.
pub fn hashes_match(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_parse_back_and_only_their_own_shape() {
        let k = new_api_key().unwrap();
        assert!(k.token.starts_with("tsk_") && k.token.len() == 4 + 32 + 1 + 43);
        assert_eq!(parse_api_key(&k.token), Some((k.id, k.hash)));
        assert!(!format!("{k:?}").contains(&k.token[37..]), "Debug never shows the secret");
        // Another secret under the same id hashes differently.
        let mut other = k.token.clone();
        other.replace_range(40..41, if &k.token[40..41] == "A" { "B" } else { "A" });
        let (id, hash) = parse_api_key(&other).unwrap();
        assert!(id == k.id && !hashes_match(&hash, &k.hash));
        for bad in ["", "tsk_", "tsk_00_aa", "eyJhbGciOi.x.y", &k.token[1..], &format!("{}x", k.token)] {
            assert!(parse_api_key(bad).is_none(), "{bad}");
        }
        assert_ne!(new_api_key().unwrap().id, k.id);
    }

    #[test]
    fn kinds_never_stand_in_for_each_other() {
        let id = [3; 16];
        let request = new_opaque_for(OpaqueKind::SupportRequest, id).unwrap();
        assert!(request.token.starts_with("tsr_"));
        assert_eq!(parse_opaque(OpaqueKind::SupportRequest, &request.token), Some((id, request.hash)));
        assert_eq!(parse_opaque(OpaqueKind::SupportAccess, &request.token), None);
        // The same secret under another kind's prefix hashes differently.
        let as_access = format!("tss_{}", &request.token[4..]);
        let (same_id, hash) = parse_opaque(OpaqueKind::SupportAccess, &as_access).unwrap();
        assert!(same_id == id && !hashes_match(&hash, &request.hash));
    }
}
