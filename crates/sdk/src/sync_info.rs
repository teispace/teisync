//! For app screens: where sync stands (an offline badge, a settings row) and the open conflicts of `review` fields
//! (a "pick one" view). Both are reads; [`Client::status`] and [`Client::changes`] say when to read them again.

use std::sync::{Arc, Mutex, PoisonError};

use teisync_foundation::{ErrorKind, RecordId, SpaceId};
use teisync_store::{Conflict, Store};

use crate::{Client, Error, SyncStatus};

/// Where sync stands ([`Client::sync_info`]).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SyncInfo {
    /// Offline, connecting, live, stopped or revoked.
    pub status: SyncStatus,
    /// Local changes waiting to reach the server.
    pub pending: u64,
    /// File uploads waiting to go (their bytes are only on this device).
    pub uploads: u64,
    /// Changes the server refused, kept for the app to show ([`Store::couldnt_sync`]).
    pub couldnt_sync: u64,
    /// Why sync last stopped working (an unreachable server, a refused token, a rate limit), until it is live again.
    /// Also while live: the server refused to register this device, so its changes to private spaces can't go up.
    pub last_error: Option<SyncError>,
}

/// Why sync stopped working, as [`SyncInfo`] tells it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SyncError {
    /// The stable kind (`Unauthorized` asks for a new token, `UpgradeRequired` for an app update, `Io` for a server
    /// that couldn't be reached).
    pub kind: ErrorKind,
    /// The server's message, or a short description of a local failure. For developers, not for display.
    pub message: String,
}

impl SyncError {
    pub(crate) fn local(kind: ErrorKind, message: &str) -> Self {
        Self { kind, message: message.to_owned() }
    }
}

/// The driver writes it, [`Client::sync_info`] reads it.
pub(crate) type LastError = Arc<Mutex<Option<SyncError>>>;

impl Client {
    /// Where sync stands, for an offline badge or a settings screen: the status, how many local changes and file
    /// uploads wait to reach the server, how many changes it refused, and why sync last stopped working. Works
    /// offline. Read it again when [`Client::status`] or [`Client::changes`] says something moved.
    pub fn sync_info(&self) -> Result<SyncInfo, Error> {
        let (pending, couldnt_sync, uploads) = self.read(|s: &Store| {
            let (p, c) = s.sync_counts()?;
            Ok((p, c, u64::try_from(s.pending_uploads()?).unwrap_or(u64::MAX)))
        })?;
        let last_error = self.last_error.lock().unwrap_or_else(PoisonError::into_inner).clone();
        Ok(SyncInfo { status: *self.status.borrow(), pending, uploads, couldnt_sync, last_error })
    }

    /// A record's open conflicts: `review` fields with values written concurrently waiting beside the one shown, for
    /// a "pick one" UI. Empty when it has none (or doesn't exist). Settle one with [`crate::Writer::resolve`];
    /// [`Client::changes`] says when to look again.
    pub fn conflicts(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Vec<Conflict>, Error> {
        self.read(|s| s.conflicts(space, coll, id))
    }

    /// The records of a collection in a space with open conflicts, oldest first (Trash left out).
    pub fn conflicted(&self, space: SpaceId, coll: &str) -> Result<Vec<RecordId>, Error> {
        self.read(|s| s.conflicted(space, coll))
    }
}
