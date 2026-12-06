//! Message franking on the server (design §7.6): on accept, a sealed change whose header names a franked record and
//! commitment (`ext[1]`) gets the server's tag, `HMAC-SHA256(secret, "teisync/franking/v1\n" ‖ commitment ‖ space
//! ‖ sender ‖ record)` with the sender the account of the device that pushed it. The tag is stamped on the stored
//! change and travels with it to every member, and to the event feed in `change.accepted`. The secret is shared
//! with the operator's backend, which checks reports; teisync never checks a tag itself.

use std::collections::BTreeMap;

use teisync_crypto::franking::{Franking, tag};
use teisync_foundation::{AccountId, ErrorKind, SpaceId};
use zeroize::Zeroizing;

/// The franking settings: the secret and the space kinds whose private spaces are franked. Off unless set.
#[derive(Clone)]
pub struct FrankingConfig {
    secret: Zeroizing<Vec<u8>>,
    space_kinds: Vec<String>,
}

impl std::fmt::Debug for FrankingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrankingConfig").field("secret", &"…").field("space_kinds", &self.space_kinds).finish()
    }
}

/// The fewest bytes of a franking secret.
pub const MIN_FRANKING_SECRET: usize = 32;

impl FrankingConfig {
    /// Franking for spaces of `space_kinds` with `secret` (at least 32 bytes; the operator's backend holds the same
    /// bytes). Every kind must be named: an empty list franks nothing.
    pub fn new(secret: impl Into<Vec<u8>>, space_kinds: Vec<String>) -> Result<Self, String> {
        let secret = Zeroizing::new(secret.into());
        if secret.len() < MIN_FRANKING_SECRET || secret.len() > 256 {
            return Err(format!("the franking secret is {MIN_FRANKING_SECRET} to 256 bytes"));
        }
        if space_kinds.is_empty() || space_kinds.iter().any(|k| k.is_empty() || k.len() > 128) {
            return Err("franking needs the space kinds it applies to (1 to 128 bytes each)".into());
        }
        Ok(Self { secret, space_kinds })
    }

    /// Whether spaces of `kind` are franked.
    pub fn franks(&self, kind: &str) -> bool {
        self.space_kinds.iter().any(|k| k == kind)
    }

    /// The tag for a change's franking slot `ext` (the header's `ext[1]`), sent by `sender` in `space`.
    pub(crate) fn tag(&self, ext: &[u8], space: SpaceId, sender: AccountId) -> Result<[u8; 32], (ErrorKind, String)> {
        let f = Franking::from_bytes(ext).ok_or_else(|| {
            (ErrorKind::Invalid, "the franking slot holds the record and the commitment (48 bytes)".to_owned())
        })?;
        Ok(tag(&self.secret, &f.commitment, space, sender, f.record))
    }
}

/// The stamps a franked change carries: its tag.
pub(crate) fn stamps(tag: [u8; 32]) -> BTreeMap<u32, Vec<u8>> {
    BTreeMap::from([(teisync_proto::STAMP_FRANKING_TAG, tag.to_vec())])
}
