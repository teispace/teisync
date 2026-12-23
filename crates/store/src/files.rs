//! The file transfer queue (`_ts_blob`, design §9): uploads waiting for the network, kept across restarts, and the
//! releases (`_ts_blob_release`) that tell the server a space no longer needs a file.
//!
//! The record that refers to a file syncs at once; its bytes follow. A queued upload names the file, the space,
//! the objects to store (chunks and a manifest, or the direct bytes) and the local directory holding them. A
//! worker (the SDK, or the host's background transfer service) takes due uploads, moves the bytes, commits, and
//! marks them done. Failures back off; a refusal stops for good.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::sql::Cached;
use crate::{Store, StoreError};

/// One object of a file, as the files API names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileObject {
    /// `c` chunk, `m` manifest, `d` direct bytes, `v` variant.
    pub kind: String,
    /// The chunk or manifest address (64 hex) or variant name; empty for `d`.
    pub name: String,
    /// Bytes.
    pub size: u64,
}

/// An upload to queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewUpload {
    /// The file's id.
    pub blob: [u8; 16],
    /// The space that holds it.
    pub space: SpaceId,
    /// The file's size.
    pub size: u64,
    /// Its objects.
    pub objects: Vec<FileObject>,
    /// The local directory holding one file per object, named by [`staged_name`].
    pub staged: String,
    /// The blob field the file is for (`collection.field`), whose upload policy the server applies; `None` for a
    /// file attached without one.
    pub field: Option<String>,
    /// The file's media type, sent with the upload (a direct object's `Content-Type`).
    pub media_type: Option<String>,
}

/// A queued upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    /// What was queued.
    pub new: NewUpload,
    /// Failed attempts so far.
    pub attempts: u32,
}

/// Where an upload stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadState {
    /// Waiting for the network (or a retry).
    Queued {
        /// Failed attempts so far.
        attempts: u32,
        /// The last failure.
        error: Option<String>,
    },
    /// Stored and committed; other devices can fetch it.
    Done,
    /// Refused for good (no access, too large).
    Failed(String),
}

/// The file name an object is staged under.
pub fn staged_name(o: &FileObject) -> String {
    if o.name.is_empty() { o.kind.clone() } else { format!("{}-{}", o.kind, o.name) }
}

/// The longest a failed transfer waits before its next try (an hour). A retry time set further ahead than this
/// from now was set before the device's clock went back (the user set the time, NTP): it is due now.
pub const MAX_TRANSFER_WAIT_MS: u64 = 60 * 60 * 1000;

const QUEUED: &str = "queued";
const DONE: &str = "done";
const FAILED: &str = "failed";

fn blob_id(b: &[u8]) -> Result<[u8; 16], StoreError> {
    b.try_into().map_err(|_| StoreError::Corrupt("blob id".into()))
}

fn ms(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

impl Store {
    /// Queues an upload (again, if it was queued before: attempts start over).
    pub fn queue_upload(&mut self, u: &NewUpload) -> Result<(), StoreError> {
        let objects = serde_json::to_string(&u.objects).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let now = self.now_ms();
        self.conn.exec(
            "INSERT OR REPLACE INTO _ts_blob (blob, space, size, objects, staged, state, attempts, next_at_ms, error, \
             created_ms, field, media_type) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL, ?7, ?8, ?9)",
            params![
                &u.blob[..],
                &u.space.as_bytes()[..],
                i64::try_from(u.size).unwrap_or(i64::MAX),
                objects,
                u.staged,
                QUEUED,
                i64::try_from(now).unwrap_or(i64::MAX),
                u.field,
                u.media_type
            ],
        )?;
        Ok(())
    }

    /// Uploads due now, oldest first.
    pub fn due_uploads(&self, limit: usize) -> Result<Vec<Upload>, StoreError> {
        let now = self.now_ms();
        let mut st = self.conn.prepare_cached(
            "SELECT blob, space, size, objects, staged, attempts, field, media_type FROM _ts_blob \
             WHERE state = ?1 AND (next_at_ms <= ?2 OR next_at_ms > ?3) ORDER BY created_ms LIMIT ?4",
        )?;
        let late = ms(now.saturating_add(MAX_TRANSFER_WAIT_MS));
        let rows = st.query_map(params![QUEUED, ms(now), late, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, u32>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (blob, space, size, objects, staged, attempts, field, media_type) = row?;
            Ok(Upload {
                new: NewUpload {
                    blob: blob_id(&blob)?,
                    space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                    size: u64::try_from(size).unwrap_or(0),
                    objects: serde_json::from_str(&objects).map_err(|e| StoreError::Corrupt(e.to_string()))?,
                    staged,
                    field,
                    media_type,
                },
                attempts,
            })
        })
        .collect()
    }

    /// The upload is stored and committed.
    pub fn upload_done(&mut self, blob: [u8; 16]) -> Result<(), StoreError> {
        self.conn.exec("UPDATE _ts_blob SET state = ?2, error = NULL WHERE blob = ?1", params![&blob[..], DONE])?;
        Ok(())
    }

    /// The upload failed; it is tried again at `retry_at_ms` (at most [`MAX_TRANSFER_WAIT_MS`] from now), or never
    /// when `retry_at_ms` is `None`.
    pub fn upload_failed(&mut self, blob: [u8; 16], error: &str, retry_at_ms: Option<u64>) -> Result<(), StoreError> {
        match retry_at_ms {
            Some(at) => self.conn.exec(
                "UPDATE _ts_blob SET attempts = attempts + 1, next_at_ms = ?2, error = ?3 WHERE blob = ?1",
                params![&blob[..], ms(self.retry_at(at)), error],
            )?,
            None => self.conn.exec(
                "UPDATE _ts_blob SET state = ?2, error = ?3 WHERE blob = ?1",
                params![&blob[..], FAILED, error],
            )?,
        };
        Ok(())
    }

    /// How many file uploads wait to go (sign-out: their bytes are only on this device).
    pub fn pending_uploads(&self) -> Result<usize, StoreError> {
        let n: i64 = self.conn.row("SELECT count(*) FROM _ts_blob WHERE state = ?1", [QUEUED], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Where an upload stands; `None` when it was never queued on this device.
    pub fn upload_state(&self, blob: [u8; 16]) -> Result<Option<UploadState>, StoreError> {
        let row = self
            .conn
            .row("SELECT state, attempts, error FROM _ts_blob WHERE blob = ?1", params![&blob[..]], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?, r.get::<_, Option<String>>(2)?))
            })
            .optional()?;
        Ok(row.map(|(state, attempts, error)| match state.as_str() {
            DONE => UploadState::Done,
            FAILED => UploadState::Failed(error.unwrap_or_default()),
            _ => UploadState::Queued { attempts, error },
        }))
    }
}

/// A release waiting to reach the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    /// The file.
    pub blob: [u8; 16],
    /// The space that no longer needs it.
    pub space: SpaceId,
    /// Failed attempts so far.
    pub attempts: u32,
}

impl Store {
    /// Queues telling the server that `space` no longer needs `blob` (idempotent). A queued upload of the file
    /// from this device is dropped, unless it already finished; returns its staging directory to delete.
    pub fn queue_release(&mut self, blob: [u8; 16], space: SpaceId) -> Result<Option<String>, StoreError> {
        let staged: Option<String> = self
            .conn
            .row(
                "SELECT staged FROM _ts_blob WHERE blob = ?1 AND space = ?2 AND state <> ?3",
                params![&blob[..], &space.as_bytes()[..], DONE],
                |r| r.get(0),
            )
            .optional()?;
        if staged.is_some() {
            self.conn.exec("DELETE FROM _ts_blob WHERE blob = ?1", params![&blob[..]])?;
        }
        self.conn.exec(
            "INSERT INTO _ts_blob_release (blob, space) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![&blob[..], &space.as_bytes()[..]],
        )?;
        Ok(staged)
    }

    /// Releases due now, oldest first.
    pub fn due_releases(&self, limit: usize) -> Result<Vec<Release>, StoreError> {
        let now = self.now_ms();
        let mut st = self.conn.prepare_cached(
            "SELECT blob, space, attempts FROM _ts_blob_release WHERE next_at_ms <= ?1 OR next_at_ms > ?2 \
             ORDER BY next_at_ms LIMIT ?3",
        )?;
        let late = ms(now.saturating_add(MAX_TRANSFER_WAIT_MS));
        let rows = st.query_map(params![ms(now), late, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, u32>(2)?))
        })?;
        rows.map(|row| {
            let (blob, space, attempts) = row?;
            Ok(Release {
                blob: blob_id(&blob)?,
                space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                attempts,
            })
        })
        .collect()
    }

    /// The server has the release; or it refused it for good (`retry_at_ms` `None`), which ends it too.
    pub fn release_done(&mut self, blob: [u8; 16], space: SpaceId) -> Result<(), StoreError> {
        self.conn.exec(
            "DELETE FROM _ts_blob_release WHERE blob = ?1 AND space = ?2",
            params![&blob[..], &space.as_bytes()[..]],
        )?;
        Ok(())
    }

    /// The release failed for now; it is tried again at `retry_at_ms` (at most [`MAX_TRANSFER_WAIT_MS`] from now).
    pub fn release_failed(&mut self, blob: [u8; 16], space: SpaceId, retry_at_ms: u64) -> Result<(), StoreError> {
        self.conn.exec(
            "UPDATE _ts_blob_release SET attempts = attempts + 1, next_at_ms = ?3 WHERE blob = ?1 AND space = ?2",
            params![&blob[..], &space.as_bytes()[..], ms(self.retry_at(retry_at_ms))],
        )?;
        Ok(())
    }

    /// A retry time, no later than [`MAX_TRANSFER_WAIT_MS`] from now.
    fn retry_at(&self, at: u64) -> u64 {
        at.min(self.now_ms().saturating_add(MAX_TRANSFER_WAIT_MS))
    }

    /// Records when the server stops keeping `blob` (`None`: it keeps it), as a download told this device.
    pub fn set_file_expiry(&mut self, blob: [u8; 16], expires_ms: Option<u64>) -> Result<(), StoreError> {
        match expires_ms {
            Some(at) => self.conn.exec(
                "INSERT INTO _ts_blob_expiry (blob, expires_ms) VALUES (?1, ?2) \
                 ON CONFLICT (blob) DO UPDATE SET expires_ms = excluded.expires_ms",
                params![&blob[..], ms(at)],
            )?,
            None => self.conn.exec("DELETE FROM _ts_blob_expiry WHERE blob = ?1", params![&blob[..]])?,
        };
        Ok(())
    }

    /// When the server stops keeping `blob`, as last told; `None` when it keeps it or nothing was told.
    pub fn file_expiry(&self, blob: [u8; 16]) -> Result<Option<u64>, StoreError> {
        let at: Option<i64> = self
            .conn
            .row("SELECT expires_ms FROM _ts_blob_expiry WHERE blob = ?1", params![&blob[..]], |r| r.get(0))
            .optional()?;
        Ok(at.map(|a| u64::try_from(a).unwrap_or(0)))
    }

    /// Up to `limit` files whose expiry has passed, forgotten here: the caller drops their copies.
    pub fn take_expired_files(&mut self, limit: usize) -> Result<Vec<[u8; 16]>, StoreError> {
        let now = ms(self.now_ms());
        let ids: Vec<Vec<u8>> = {
            let mut st = self.conn.prepare_cached(
                "SELECT blob FROM _ts_blob_expiry WHERE expires_ms <= ?1 ORDER BY expires_ms LIMIT ?2",
            )?;
            st.query_map(params![now, i64::try_from(limit).unwrap_or(i64::MAX)], |r| r.get(0))?
                .collect::<Result<_, _>>()?
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            self.conn.exec("DELETE FROM _ts_blob_expiry WHERE blob = ?1", params![&id[..]])?;
            out.push(blob_id(&id)?);
        }
        Ok(out)
    }

    /// The earliest file expiry still ahead, for the worker to wake then.
    pub fn next_file_expiry(&self) -> Result<Option<u64>, StoreError> {
        let at: Option<i64> = self.conn.row("SELECT min(expires_ms) FROM _ts_blob_expiry", [], |r| r.get(0))?;
        Ok(at.map(|a| u64::try_from(a).unwrap_or(0)))
    }

    /// When the next queued release, or upload when `uploads`, is due (Unix ms), or `None` when nothing waits: the
    /// transfer worker sleeps until then instead of polling. A retry time further than [`MAX_TRANSFER_WAIT_MS`]
    /// ahead (set before the clock went back) counts as now.
    pub fn next_transfer_at(&self, uploads: bool) -> Result<Option<u64>, StoreError> {
        let now = self.now_ms();
        let at: Option<i64> = self.conn.row(
            "SELECT min(CASE WHEN at > ?4 THEN ?3 ELSE at END) FROM \
             (SELECT next_at_ms AS at FROM _ts_blob WHERE state = ?1 AND ?2 \
             UNION ALL SELECT next_at_ms FROM _ts_blob_release)",
            params![QUEUED, uploads, ms(now), ms(now.saturating_add(MAX_TRANSFER_WAIT_MS))],
            |r| r.get(0),
        )?;
        Ok(at.map(|a| u64::try_from(a).unwrap_or(0)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use teisync_foundation::{Clock, SpaceId};
    use teisync_schema::Schema;

    use super::{FileObject, MAX_TRANSFER_WAIT_MS, NewUpload, Release, UploadState};
    use crate::Store;

    #[derive(Debug, Default)]
    struct Fake(AtomicU64);
    impl Clock for Fake {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn uploads_queue_back_off_and_finish() {
        let clock = Arc::new(Fake::default());
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut s = Store::open_in_memory(schema, clock.clone()).unwrap();
        let up = |b: u8| NewUpload {
            blob: [b; 16],
            space: SpaceId::new_v7(1),
            size: 3,
            objects: vec![FileObject { kind: "d".into(), name: String::new(), size: 3 }],
            staged: format!("/tmp/{b}"),
            field: None,
            media_type: None,
        };
        s.queue_upload(&up(1)).unwrap();
        clock.0.store(1, Ordering::Relaxed);
        s.queue_upload(&up(2)).unwrap();
        assert_eq!(s.due_uploads(10).unwrap().iter().map(|u| u.new.blob[0]).collect::<Vec<_>>(), vec![1, 2]);

        s.upload_failed([1; 16], "offline", Some(100)).unwrap();
        assert_eq!(s.due_uploads(10).unwrap().len(), 1, "1 waits for its retry");
        assert_eq!(
            s.upload_state([1; 16]).unwrap(),
            Some(UploadState::Queued { attempts: 1, error: Some("offline".into()) })
        );
        clock.0.store(100, Ordering::Relaxed);
        assert_eq!(s.due_uploads(10).unwrap()[0].attempts, 1);

        s.upload_done([1; 16]).unwrap();
        s.upload_failed([2; 16], "403 Forbidden", None).unwrap();
        assert_eq!(s.due_uploads(10).unwrap(), vec![]);
        assert_eq!(s.upload_state([1; 16]).unwrap(), Some(UploadState::Done));
        assert_eq!(s.upload_state([2; 16]).unwrap(), Some(UploadState::Failed("403 Forbidden".into())));
        assert_eq!(s.upload_state([3; 16]).unwrap(), None);
    }

    #[test]
    fn file_expiries_are_kept_and_taken_once_passed() {
        let clock = Arc::new(Fake::default());
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut s = Store::open_in_memory(schema, clock.clone()).unwrap();
        assert_eq!(s.next_file_expiry().unwrap(), None);
        s.set_file_expiry([1; 16], Some(100)).unwrap();
        s.set_file_expiry([2; 16], Some(50)).unwrap();
        s.set_file_expiry([3; 16], Some(70)).unwrap();
        s.set_file_expiry([3; 16], None).unwrap();
        assert_eq!((s.file_expiry([1; 16]).unwrap(), s.file_expiry([3; 16]).unwrap()), (Some(100), None));
        assert_eq!(s.next_file_expiry().unwrap(), Some(50));
        assert_eq!(s.take_expired_files(10).unwrap(), Vec::<[u8; 16]>::new());
        clock.0.store(100, Ordering::Relaxed);
        assert_eq!(s.take_expired_files(10).unwrap(), vec![[2; 16], [1; 16]]);
        assert_eq!(s.take_expired_files(10).unwrap(), Vec::<[u8; 16]>::new(), "taken once");
        assert_eq!(s.next_file_expiry().unwrap(), None);
    }

    #[test]
    fn releases_queue_cancel_uploads_and_say_when_to_wake() {
        let clock = Arc::new(Fake::default());
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut s = Store::open_in_memory(schema, clock.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        assert_eq!(s.next_transfer_at(true).unwrap(), None, "nothing waits: no wake-up");
        let up = NewUpload {
            blob: [1; 16],
            space,
            size: 3,
            objects: vec![FileObject { kind: "d".into(), name: String::new(), size: 3 }],
            staged: "/tmp/1".into(),
            field: Some("post.photo".into()),
            media_type: Some("image/png".into()),
        };
        s.queue_upload(&up).unwrap();
        s.upload_failed([1; 16], "offline", Some(500)).unwrap();
        assert_eq!(s.next_transfer_at(true).unwrap(), Some(500));
        assert_eq!(s.next_transfer_at(false).unwrap(), None, "uploads held back: nothing to wake for");

        // Releasing a file whose upload hasn't finished drops the upload; its staging goes too.
        assert_eq!(s.queue_release([1; 16], space).unwrap(), Some("/tmp/1".into()));
        assert_eq!(s.upload_state([1; 16]).unwrap(), None);
        assert_eq!(s.queue_release([1; 16], space).unwrap(), None, "once is enough");
        assert_eq!(s.next_transfer_at(true).unwrap(), Some(0));
        assert_eq!(s.due_releases(10).unwrap(), vec![Release { blob: [1; 16], space, attempts: 0 }]);
        s.release_failed([1; 16], space, 200).unwrap();
        assert_eq!(s.due_releases(10).unwrap(), vec![]);
        assert_eq!(s.next_transfer_at(true).unwrap(), Some(200));
        clock.0.store(200, Ordering::Relaxed);
        assert_eq!(s.due_releases(10).unwrap()[0].attempts, 1);
        s.release_done([1; 16], space).unwrap();
        assert_eq!(s.next_transfer_at(true).unwrap(), None);

        // A finished upload stays finished; the release still goes.
        s.queue_upload(&NewUpload { blob: [2; 16], ..up }).unwrap();
        s.upload_done([2; 16]).unwrap();
        assert_eq!(s.queue_release([2; 16], space).unwrap(), None);
        assert_eq!(s.upload_state([2; 16]).unwrap(), Some(UploadState::Done));
        assert_eq!(s.due_releases(10).unwrap().len(), 1);
    }
    /// A retry time set before the device's clock went back (the user set the time, NTP) doesn't hold a transfer
    /// for the length of the jump: one further ahead than the longest wait is due now.
    #[test]
    fn a_clock_that_goes_back_does_not_hold_a_transfer() {
        const HOUR: u64 = 60 * 60 * 1000;
        let clock = Arc::new(Fake(AtomicU64::new(100 * HOUR)));
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut s = Store::open_in_memory(schema, clock.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        let up = NewUpload {
            blob: [1; 16],
            space,
            size: 3,
            objects: vec![FileObject { kind: "d".into(), name: String::new(), size: 3 }],
            staged: "/tmp/1".into(),
            field: Some("post.photo".into()),
            media_type: Some("image/png".into()),
        };
        s.queue_upload(&up).unwrap();
        s.upload_failed([1; 16], "offline", Some(100 * HOUR + 60_000)).unwrap();
        s.queue_release([2; 16], space).unwrap();
        s.release_failed([2; 16], space, 100 * HOUR + 60_000).unwrap();
        assert_eq!(s.due_uploads(10).unwrap(), vec![]);
        assert_eq!(s.due_releases(10).unwrap(), vec![]);

        clock.0.store(10 * HOUR, Ordering::Relaxed);
        assert_eq!(s.due_uploads(10).unwrap().len(), 1, "the upload is due now");
        assert_eq!(s.due_releases(10).unwrap().len(), 1, "the release is due now");
        assert_eq!(s.next_transfer_at(true).unwrap(), Some(10 * HOUR), "the worker wakes now");

        // A retry asked for further ahead than the longest wait waits that long.
        s.upload_failed([1; 16], "offline", Some(u64::MAX)).unwrap();
        s.release_done([2; 16], space).unwrap();
        assert_eq!(s.next_transfer_at(true).unwrap(), Some(10 * HOUR + MAX_TRANSFER_WAIT_MS));
    }
}
