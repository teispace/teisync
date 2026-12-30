//! What tells one change from another when members' devices judge private spaces: all its device signed.

use std::cell::OnceCell;

use prost::Message as _;
use sha2::{Digest, Sha256};
use teisync_merge::ChangeSet;

use crate::StoreError;

/// A change with the digest of its contents, computed once, when something first asks for it.
///
/// A change id, a stamp or a seq doesn't say what a change holds. The digest covers the encoded change set (ids, stamp,
/// every op), which its device signed. An op of a kind this build doesn't know is encoded as it came, so a newer build
/// finds the same digest.
#[derive(Debug)]
pub struct Contents<'a> {
    cs: &'a ChangeSet,
    digest: OnceCell<[u8; 32]>,
}

impl<'a> Contents<'a> {
    /// The contents of `cs`.
    #[must_use]
    pub fn of(cs: &'a ChangeSet) -> Self {
        Self { cs, digest: OnceCell::new() }
    }

    /// The change.
    pub(crate) fn change(&self) -> &'a ChangeSet {
        self.cs
    }

    /// The SHA-256 of the encoded change set.
    pub(crate) fn digest(&self) -> Result<[u8; 32], StoreError> {
        if let Some(d) = self.digest.get() {
            return Ok(*d);
        }
        let msg = teisync_proto::pb::ChangeSetMsg::try_from(self.cs.clone())
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(*self.digest.get_or_init(|| Sha256::digest(msg.encode_to_vec()).into()))
    }
}
