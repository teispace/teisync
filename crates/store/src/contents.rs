//! What tells one change from another when members' devices judge private spaces: all its device signed.

use std::cell::OnceCell;
use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use teisync_merge::ChangeSet;

use crate::StoreError;

/// A change with the digest of its contents.
///
/// A change id, a stamp or a seq doesn't say what a change holds. The digest is of the bytes its device signed: the
/// sealed body, which is the encoded change set. For a change that came sealed those are the bytes as they came
/// ([`Opened`]), whatever this build reads of them: encoded again they would lack a field only a newer build
/// knows, and the digests a device keeps would no longer match after its upgrade. For this device's own they are the
/// change set encoded as sealing encodes it ([`teisync_proto::change_bytes`]), computed when something first asks.
#[derive(Debug)]
pub struct Contents<'a> {
    cs: &'a ChangeSet,
    digest: OnceCell<[u8; 32]>,
}

impl<'a> Contents<'a> {
    /// The contents of `cs`, this device's own.
    #[must_use]
    pub fn of(cs: &'a ChangeSet) -> Self {
        Self { cs, digest: OnceCell::new() }
    }

    /// The change.
    #[must_use]
    pub fn change(&self) -> &'a ChangeSet {
        self.cs
    }

    /// The SHA-256 of the bytes the change's device signed.
    pub(crate) fn digest(&self) -> Result<[u8; 32], StoreError> {
        if let Some(d) = self.digest.get() {
            return Ok(*d);
        }
        let body = teisync_proto::change_bytes(self.cs).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(*self.digest.get_or_init(|| Sha256::digest(body).into()))
    }
}

/// A change of a private space, as this device opened it.
#[derive(Clone, PartialEq, Debug)]
pub struct Opened {
    /// The change.
    pub change: ChangeSet,
    /// The months its index named (load by recency, design §6.3): with which records the server hands it back. None
    /// for a change without an index.
    pub months: BTreeSet<u32>,
    digest: [u8; 32],
}

impl Opened {
    /// `change`, read from `body` (the bytes its device signed), whose index named `months`.
    #[must_use]
    pub fn new(change: ChangeSet, body: &[u8], months: BTreeSet<u32>) -> Self {
        Self { change, months, digest: Sha256::digest(body).into() }
    }

    /// Its contents.
    #[must_use]
    pub fn contents(&self) -> Contents<'_> {
        Contents { cs: &self.change, digest: OnceCell::from(self.digest) }
    }
}
