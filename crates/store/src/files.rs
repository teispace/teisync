//! The file transfer queue (`_ts_blob`, design §9): uploads waiting for the network, kept across restarts, and the
//! releases (`_ts_blob_release`) that tell the server a space no longer needs a file.
//!
//! The record that refers to a file syncs at once; its bytes follow. A queued upload names the file, the space,
//! the objects to store (chunks and a manifest, or the direct bytes) and the local directory holding them. A
//! worker (the SDK, or the host's background transfer service) takes due uploads, moves the bytes, commits, and
//! marks them done. Failures back off; a refusal stops for good.
//!
//! **Background transfers.** A host that moves bytes itself (an iOS background `URLSession`, Android WorkManager)
//! takes a file's objects as tasks (`_ts_blob_task`, one per object): the upload is leased to it for
//! [`BACKGROUND_LEASE_MS`] (state `background`), so the SDK's own worker leaves it alone until the host reports a
//! failure or the lease runs out. Downloads the host runs keep their tasks there too, with the file and its
//! destination.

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

/// How long an upload handed to the host (a background session) stays with it (a day): after that, or once it is
/// set further ahead than this (the clock went back), the file is due again here.
pub const BACKGROUND_LEASE_MS: u64 = 24 * 60 * 60 * 1000;

/// A finished task of a transfer the host runs ([`Store::finish_task`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedTask {
    /// The file.
    pub blob: [u8; 16],
    /// Its tasks not finished yet (none after a failure: they are dropped).
    pub remaining: usize,
    /// For a download, the file (a `blob` field's value) and the path it goes to; `None` for an upload.
    pub download: Option<(Vec<u8>, String)>,
}

const QUEUED: &str = "queued";
const BACKGROUND: &str = "background";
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
        drop_tasks(&self.conn, &u.blob, None)?;
        self.notify(&crate::ChangeTags { outbox: true, ..Default::default() });
        Ok(())
    }

    /// Uploads due now, oldest first.
    pub fn due_uploads(&self, limit: usize) -> Result<Vec<Upload>, StoreError> {
        let now = self.now_ms();
        // Queued ones whose retry time has come, and those handed to the host whose lease ran out.
        let mut st = self.conn.prepare_cached(
            "SELECT blob, space, size, objects, staged, attempts, field, media_type FROM _ts_blob \
             WHERE (state = ?1 AND (next_at_ms <= ?2 OR next_at_ms > ?3)) \
             OR (state = ?5 AND (next_at_ms <= ?2 OR next_at_ms > ?6)) ORDER BY created_ms LIMIT ?4",
        )?;
        let late = ms(now.saturating_add(MAX_TRANSFER_WAIT_MS));
        let lease = ms(now.saturating_add(BACKGROUND_LEASE_MS));
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        st.query_map(params![QUEUED, ms(now), late, limit, BACKGROUND, lease], upload_row)?.map(|row| row?).collect()
    }

    /// The upload of `blob` as queued, unless it finished or failed for good.
    pub fn upload(&self, blob: [u8; 16]) -> Result<Option<Upload>, StoreError> {
        self.conn
            .row(
                "SELECT blob, space, size, objects, staged, attempts, field, media_type FROM _ts_blob \
                 WHERE blob = ?1 AND state IN (?2, ?3)",
                params![&blob[..], QUEUED, BACKGROUND],
                upload_row,
            )
            .optional()?
            .transpose()
    }

    /// Hands the upload of `blob` to the host for [`BACKGROUND_LEASE_MS`], as one task per object file in `paths`
    /// (earlier tasks of it are dropped); returns the tasks' ids.
    pub fn lease_upload(&mut self, blob: [u8; 16], paths: &[String]) -> Result<Vec<u64>, StoreError> {
        let until = ms(self.now_ms().saturating_add(BACKGROUND_LEASE_MS));
        let tx = self.conn.unchecked_transaction()?;
        tx.exec(
            "UPDATE _ts_blob SET state = ?2, next_at_ms = ?3 WHERE blob = ?1 AND state IN (?2, ?4)",
            params![&blob[..], BACKGROUND, until, QUEUED],
        )?;
        let ids = add_tasks(&tx, blob, None, paths)?;
        tx.commit()?;
        Ok(ids)
    }

    /// Whether the upload of `blob` is with the host now (its lease hasn't run out): this device's own worker
    /// leaves it.
    pub fn upload_leased(&self, blob: [u8; 16]) -> Result<bool, StoreError> {
        let now = self.now_ms();
        let leased = self
            .conn
            .row(
                "SELECT 1 FROM _ts_blob WHERE blob = ?1 AND state = ?2 AND next_at_ms > ?3 AND next_at_ms <= ?4",
                params![&blob[..], BACKGROUND, ms(now), ms(now.saturating_add(BACKGROUND_LEASE_MS))],
                |_| Ok(()),
            )
            .optional()?;
        Ok(leased.is_some())
    }

    /// Records a download of `value` (a `blob` field's value) to `dest` that the host runs, as one task per object
    /// file in `paths` (earlier tasks of the file's download to `dest` are dropped); returns the tasks' ids.
    pub fn plan_download(
        &mut self,
        blob: [u8; 16],
        value: &[u8],
        dest: &str,
        paths: &[String],
    ) -> Result<Vec<u64>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let ids = add_tasks(&tx, blob, Some((value, dest)), paths)?;
        tx.commit()?;
        Ok(ids)
    }

    /// A task of a transfer the host runs finished: `ok`, or failed (the other tasks of its upload, or of its
    /// download to the same path, are dropped then). `None` when the task isn't known (the file finished, was
    /// planned again or released since) or was finished before.
    pub fn finish_task(&mut self, id: u64, ok: bool) -> Result<Option<FinishedTask>, StoreError> {
        let id = i64::try_from(id).unwrap_or(-1);
        let tx = self.conn.unchecked_transaction()?;
        let row = tx
            .row("SELECT blob, value, dest FROM _ts_blob_task WHERE id = ?1 AND done = 0", [id], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?, r.get::<_, Option<String>>(2)?))
            })
            .optional()?;
        let Some((blob, value, dest)) = row else { return Ok(None) };
        let remaining: i64 = if ok {
            tx.exec("UPDATE _ts_blob_task SET done = 1 WHERE id = ?1", [id])?;
            tx.row(
                "SELECT count(*) FROM _ts_blob_task WHERE blob = ?1 AND done = 0 AND dest IS ?2",
                params![&blob[..], dest],
                |r| r.get(0),
            )?
        } else {
            drop_tasks(&tx, &blob, dest.as_deref())?;
            0
        };
        tx.commit()?;
        Ok(Some(FinishedTask {
            blob: blob_id(&blob)?,
            remaining: usize::try_from(remaining).unwrap_or(0),
            download: value.zip(dest),
        }))
    }

    /// Drops the tasks of the download of `blob` to `dest` the host ran (it finished, or failed).
    pub fn drop_download_tasks(&mut self, blob: [u8; 16], dest: &str) -> Result<(), StoreError> {
        drop_tasks(&self.conn, &blob, Some(dest))
    }

    /// Whether a download of `blob` the host runs, to any path, still has tasks.
    pub fn downloading(&self, blob: [u8; 16]) -> Result<bool, StoreError> {
        let any = self
            .conn
            .row(
                "SELECT 1 FROM _ts_blob_task WHERE blob = ?1 AND dest IS NOT NULL AND done = 0 LIMIT 1",
                params![&blob[..]],
                |_| Ok(()),
            )
            .optional()?;
        Ok(any.is_some())
    }

    /// The upload is stored and committed.
    pub fn upload_done(&mut self, blob: [u8; 16]) -> Result<(), StoreError> {
        self.conn.exec("UPDATE _ts_blob SET state = ?2, error = NULL WHERE blob = ?1", params![&blob[..], DONE])?;
        drop_tasks(&self.conn, &blob, None)?;
        self.notify(&crate::ChangeTags { outbox: true, ..Default::default() });
        Ok(())
    }

    /// The upload failed; it is tried again at `retry_at_ms` (at most [`MAX_TRANSFER_WAIT_MS`] from now), or never
    /// when `retry_at_ms` is `None`. One the host had goes back to the queue; its tasks are dropped.
    pub fn upload_failed(&mut self, blob: [u8; 16], error: &str, retry_at_ms: Option<u64>) -> Result<(), StoreError> {
        match retry_at_ms {
            Some(at) => self.conn.exec(
                "UPDATE _ts_blob SET state = ?4, attempts = attempts + 1, next_at_ms = ?2, error = ?3 \
                 WHERE blob = ?1 AND state IN (?4, ?5)",
                params![&blob[..], ms(self.retry_at(at)), error, QUEUED, BACKGROUND],
            )?,
            None => self.conn.exec(
                "UPDATE _ts_blob SET state = ?2, error = ?3 WHERE blob = ?1",
                params![&blob[..], FAILED, error],
            )?,
        };
        drop_tasks(&self.conn, &blob, None)?;
        if retry_at_ms.is_none() {
            self.notify(&crate::ChangeTags { outbox: true, ..Default::default() });
        }
        Ok(())
    }

    /// How many file uploads wait to go (sign-out: their bytes are only on this device).
    pub fn pending_uploads(&self) -> Result<usize, StoreError> {
        let n: i64 =
            self.conn
                .row("SELECT count(*) FROM _ts_blob WHERE state IN (?1, ?2)", [QUEUED, BACKGROUND], |r| r.get(0))?;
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
            drop_tasks(&self.conn, &blob, None)?;
        }
        self.conn.exec(
            "INSERT INTO _ts_blob_release (blob, space) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![&blob[..], &space.as_bytes()[..]],
        )?;
        if staged.is_some() {
            // An upload that waited is gone.
            self.notify(&crate::ChangeTags { outbox: true, ..Default::default() });
        }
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
        self.next_at(uploads, true)
    }

    /// When the next upload is due (Unix ms): a queued one's retry, or the end of a host's lease; `None` when no
    /// upload waits. Times set too far ahead (the clock went back) count as now.
    pub fn next_upload_at(&self) -> Result<Option<u64>, StoreError> {
        self.next_at(true, false)
    }

    fn next_at(&self, uploads: bool, releases: bool) -> Result<Option<u64>, StoreError> {
        let now = self.now_ms();
        let at: Option<i64> = self.conn.row(
            "SELECT min(CASE WHEN at > late THEN ?3 ELSE at END) FROM \
             (SELECT next_at_ms AS at, CASE state WHEN ?1 THEN ?4 ELSE ?7 END AS late FROM _ts_blob \
             WHERE state IN (?1, ?6) AND ?2 \
             UNION ALL SELECT next_at_ms, ?4 FROM _ts_blob_release WHERE ?5)",
            params![
                QUEUED,
                uploads,
                ms(now),
                ms(now.saturating_add(MAX_TRANSFER_WAIT_MS)),
                releases,
                BACKGROUND,
                ms(now.saturating_add(BACKGROUND_LEASE_MS))
            ],
            |r| r.get(0),
        )?;
        Ok(at.map(|a| u64::try_from(a).unwrap_or(0)))
    }
}

type UploadRow = Result<Upload, StoreError>;

fn upload_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UploadRow> {
    let (blob, space, size): (Vec<u8>, Vec<u8>, i64) = (r.get(0)?, r.get(1)?, r.get(2)?);
    let (objects, staged, attempts): (String, String, u32) = (r.get(3)?, r.get(4)?, r.get(5)?);
    let (field, media_type) = (r.get(6)?, r.get(7)?);
    Ok((|| {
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
    })())
}

fn add_tasks(
    conn: &rusqlite::Connection,
    blob: [u8; 16],
    download: Option<(&[u8], &str)>,
    paths: &[String],
) -> Result<Vec<u64>, StoreError> {
    drop_tasks(conn, &blob, download.map(|(_, d)| d))?;
    let (value, dest) = download.unzip();
    let mut ids = Vec::with_capacity(paths.len());
    for p in paths {
        conn.exec(
            "INSERT INTO _ts_blob_task (blob, path, value, dest) VALUES (?1, ?2, ?3, ?4)",
            params![&blob[..], p, value, dest],
        )?;
        ids.push(u64::try_from(conn.last_insert_rowid()).unwrap_or(0));
    }
    Ok(ids)
}

/// Drops the tasks of the upload of `blob` (`dest` `None`), or of its download to `dest`.
fn drop_tasks(conn: &rusqlite::Connection, blob: &[u8], dest: Option<&str>) -> Result<(), StoreError> {
    conn.exec("DELETE FROM _ts_blob_task WHERE blob = ?1 AND dest IS ?2", params![blob, dest])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use teisync_foundation::{Clock, SpaceId};
    use teisync_schema::Schema;

    use super::{BACKGROUND_LEASE_MS, FileObject, FinishedTask, MAX_TRANSFER_WAIT_MS, NewUpload, Release, UploadState};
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
    /// An upload handed to the host (a background session) leaves this device's worker for the lease; its tasks
    /// finish one by one, a failure sends it back to the queue, and a lease that runs out makes it due again.
    #[test]
    fn uploads_handed_to_the_host_are_leased_and_finish_by_task() {
        let clock = Arc::new(Fake(AtomicU64::new(1_000)));
        let schema = Arc::new(Schema::from_toml("version = 1").unwrap());
        let mut s = Store::open_in_memory(schema, clock.clone()).unwrap();
        let up = NewUpload {
            blob: [1; 16],
            space: SpaceId::new_v7(1),
            size: 3,
            objects: vec![FileObject { kind: "d".into(), name: String::new(), size: 3 }],
            staged: "/tmp/1".into(),
            field: None,
            media_type: None,
        };
        s.queue_upload(&up).unwrap();
        let ids = s.lease_upload([1; 16], &["/tmp/1/c-a".into(), "/tmp/1/c-b".into()]).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(s.upload_leased([1; 16]).unwrap());
        assert_eq!(s.due_uploads(10).unwrap(), vec![], "the worker leaves it");
        assert_eq!(s.pending_uploads().unwrap(), 1, "still waiting to go");
        assert!(matches!(s.upload_state([1; 16]).unwrap(), Some(UploadState::Queued { attempts: 0, .. })));
        assert_eq!(s.next_upload_at().unwrap(), Some(1_000 + BACKGROUND_LEASE_MS), "due again when the lease ends");
        assert_eq!(s.upload([1; 16]).unwrap().unwrap().new, up);

        let first = s.finish_task(ids[0], true).unwrap();
        assert_eq!(first, Some(FinishedTask { blob: [1; 16], remaining: 1, download: None }));
        assert_eq!(s.finish_task(ids[0], true).unwrap(), None, "reported once");
        assert_eq!(s.finish_task(ids[1], true).unwrap().unwrap().remaining, 0, "the last one");

        // A failure drops the tasks and puts the upload back in the queue.
        let ids = s.lease_upload([1; 16], &["/tmp/1/c-a".into(), "/tmp/1/c-b".into()]).unwrap();
        assert_eq!(s.finish_task(ids[0], false).unwrap().unwrap().remaining, 0);
        s.upload_failed([1; 16], "403", Some(2_000)).unwrap();
        assert_eq!(s.finish_task(ids[1], true).unwrap(), None, "dropped with the failure");
        assert!(!s.upload_leased([1; 16]).unwrap());
        assert_eq!(s.next_upload_at().unwrap(), Some(2_000));
        clock.0.store(2_000, Ordering::Relaxed);
        assert_eq!(s.due_uploads(10).unwrap()[0].attempts, 1);

        // A lease that ran out, or one set before the clock went back, is due again.
        s.lease_upload([1; 16], &["/tmp/1/c-a".into()]).unwrap();
        clock.0.store(2_000 + BACKGROUND_LEASE_MS, Ordering::Relaxed);
        assert!(!s.upload_leased([1; 16]).unwrap());
        assert_eq!(s.due_uploads(10).unwrap().len(), 1);
        s.lease_upload([1; 16], &["/tmp/1/c-a".into()]).unwrap();
        clock.0.store(1_000, Ordering::Relaxed);
        assert_eq!(s.due_uploads(10).unwrap().len(), 1, "the clock went back");
        assert_eq!(s.next_upload_at().unwrap(), Some(1_000));

        // Done: its tasks go.
        let ids = s.lease_upload([1; 16], &["/tmp/1/c-a".into()]).unwrap();
        s.upload_done([1; 16]).unwrap();
        assert_eq!(s.finish_task(ids[0], true).unwrap(), None);
        assert_eq!((s.upload([1; 16]).unwrap(), s.next_upload_at().unwrap()), (None, None));

        // A download's tasks carry the file and where it goes, apart from the upload's.
        let ids = s.plan_download([1; 16], b"ref", "/tmp/out", &["/tmp/d/c-a".into(), "/tmp/d/c-b".into()]).unwrap();
        let done = s.finish_task(ids[0], true).unwrap().unwrap();
        assert_eq!((done.remaining, done.download), (1, Some((b"ref".to_vec(), "/tmp/out".into()))));
        s.queue_upload(&up).unwrap();
        assert_eq!(s.finish_task(ids[1], true).unwrap().unwrap().remaining, 0, "an upload doesn't drop them");
        let other = s.plan_download([1; 16], b"ref", "/tmp/other", &["/tmp/d/c-a".into()]).unwrap();
        assert!(s.downloading([1; 16]).unwrap());
        s.drop_download_tasks([1; 16], "/tmp/out").unwrap();
        assert_eq!(s.finish_task(ids[1], false).unwrap(), None);
        assert!(s.downloading([1; 16]).unwrap(), "another path's download keeps its tasks");
        assert_eq!(s.finish_task(other[0], true).unwrap().unwrap().remaining, 0);
        assert!(!s.downloading([1; 16]).unwrap());
    }
}
