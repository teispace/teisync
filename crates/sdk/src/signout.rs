//! Sign-out without losing unsynced edits: flush with a deadline, what is still pending, discarding it on request,
//! and a full local wipe.
//!
//! An app signs out like this: [`Client::flush`] for a few seconds; if anything is left, show "3 changes not
//! synced" from [`Client::pending_summary`] and let the person sync (flush again), discard
//! ([`Client::discard_pending`]) or stay signed in; then [`Client::wipe`] and remove the account root key from the
//! platform key store.

use std::sync::PoisonError;
use std::time::Duration;

use teisync_store::PendingChange;

use crate::{ChangeId, Client, Error, Store};

/// How often [`Client::flush`] looks at the outbox while it waits.
const FLUSH_POLL: Duration = Duration::from_millis(50);

/// What hasn't reached the server yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct Unsynced {
    /// Changes waiting in the outbox.
    pub changes: usize,
    /// File uploads waiting to go (their bytes are only on this device).
    pub uploads: usize,
}

impl Unsynced {
    /// Whether everything reached the server.
    pub fn is_empty(&self) -> bool {
        self.changes == 0 && self.uploads == 0
    }
}

impl Client {
    /// What hasn't reached the server yet; offline too.
    pub fn unsynced(&self) -> Result<Unsynced, Error> {
        self.read(|s| Ok(Unsynced { changes: s.pending_count()?, uploads: s.pending_uploads()? }))
    }

    /// Pushes what is pending and waits until the server has all of it or `timeout` passes, whichever comes first.
    /// Returns what is left: empty when everything synced. Sync must be on ([`Client::start`]); uploads also wait
    /// for the transfer policy (a metered network, low power).
    pub async fn flush(&self, timeout: Duration) -> Result<Unsynced, Error> {
        let deadline = tokio::time::Instant::now() + timeout;
        for space in self.read(Store::pending_spaces)? {
            self.mailbox.wrote(space);
        }
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.nudge();
        }
        loop {
            let left = self.unsynced()?;
            let now = tokio::time::Instant::now();
            if left.is_empty() || now >= deadline {
                return Ok(left);
            }
            tokio::time::sleep_until(deadline.min(now + FLUSH_POLL)).await;
        }
    }

    /// The changes that haven't reached the server, oldest first, each with its space, mutation and the records it
    /// touches: enough to show "3 changes not synced" and what they are.
    pub fn pending_summary(&self) -> Result<Vec<PendingChange>, Error> {
        self.read(Store::pending_summary)
    }

    /// Drops pending changes and undoes them on this device, at the person's request (sign-out: "discard").
    /// Ids no longer pending are skipped. A change already on its way may still reach the server: call
    /// [`Client::stop`] first to be sure. [`Client::changes`] reports what changed.
    pub fn discard_pending(&self, changes: &[ChangeId]) -> Result<(), Error> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner).discard_pending(changes)?;
        Ok(())
    }

    /// Erases everything this device holds for the account, without uploading anything: sync stops, the database
    /// (records, outbox, sealed keys, the device id) is scrubbed and its files removed, the keys held in memory are
    /// dropped and zeroed, and staged uploads and cached downloads are deleted. Flush first, or let the person
    /// choose to discard.
    ///
    /// The client is spent afterwards (it runs on an empty in-memory database): drop every clone, remove the
    /// account root key from the platform key store, and open a new client for the next account.
    pub fn wipe(&self) -> Result<(), Error> {
        self.stop();
        self.store.lock().unwrap_or_else(PoisonError::into_inner).wipe()?;
        if let Some(r) = &self.ring {
            r.forget();
        }
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.wipe().map_err(crate::StoreError::File)?;
        }
        Ok(())
    }

    /// Signs out like [`Client::wipe`] but keeps this device's local spaces (a copy kept with
    /// [`Client::copy_to_local`], guest data) and the files their records refer to. Everything else goes: the
    /// account's records, outbox and keys, other staged and cached files. The store keeps its file with a new
    /// device id, so a new client opened on it for the next account (or none) finds the local spaces.
    pub fn wipe_keeping_local(&self) -> Result<(), Error> {
        self.stop();
        let files = self.store.lock().unwrap_or_else(PoisonError::into_inner).wipe_keeping_local()?;
        if let Some(r) = &self.ring {
            r.forget();
        }
        #[cfg(feature = "files")]
        if let Some(f) = &self.files {
            f.wipe_except(&files).map_err(crate::StoreError::File)?;
        }
        #[cfg(not(feature = "files"))]
        let _ = files;
        Ok(())
    }
}
