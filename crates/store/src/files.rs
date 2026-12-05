//! The file transfer queue (`_ts_blob`, design §9): uploads waiting for the network, kept across restarts.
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

const QUEUED: &str = "queued";
const DONE: &str = "done";
const FAILED: &str = "failed";

fn blob_id(b: &[u8]) -> Result<[u8; 16], StoreError> {
    b.try_into().map_err(|_| StoreError::Corrupt("blob id".into()))
}

impl Store {
    /// Queues an upload (again, if it was queued before: attempts start over).
    pub fn queue_upload(&mut self, u: &NewUpload) -> Result<(), StoreError> {
        let objects = serde_json::to_string(&u.objects).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let now = self.now_ms();
        self.conn.exec(
            "INSERT OR REPLACE INTO _ts_blob (blob, space, size, objects, staged, state, attempts, next_at_ms, error, \
             created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL, ?7)",
            params![
                &u.blob[..],
                &u.space.as_bytes()[..],
                i64::try_from(u.size).unwrap_or(i64::MAX),
                objects,
                u.staged,
                QUEUED,
                i64::try_from(now).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(())
    }

    /// Uploads due now, oldest first.
    pub fn due_uploads(&self, limit: usize) -> Result<Vec<Upload>, StoreError> {
        let now = i64::try_from(self.now_ms()).unwrap_or(i64::MAX);
        let mut st = self.conn.prepare_cached(
            "SELECT blob, space, size, objects, staged, attempts FROM _ts_blob \
             WHERE state = ?1 AND next_at_ms <= ?2 ORDER BY created_ms LIMIT ?3",
        )?;
        let rows = st.query_map(params![QUEUED, now, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, u32>(5)?,
            ))
        })?;
        rows.map(|row| {
            let (blob, space, size, objects, staged, attempts) = row?;
            Ok(Upload {
                new: NewUpload {
                    blob: blob_id(&blob)?,
                    space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                    size: u64::try_from(size).unwrap_or(0),
                    objects: serde_json::from_str(&objects).map_err(|e| StoreError::Corrupt(e.to_string()))?,
                    staged,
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

    /// The upload failed; it is tried again at `retry_at_ms`, or never when `retry_at_ms` is `None`.
    pub fn upload_failed(&mut self, blob: [u8; 16], error: &str, retry_at_ms: Option<u64>) -> Result<(), StoreError> {
        match retry_at_ms {
            Some(at) => self.conn.exec(
                "UPDATE _ts_blob SET attempts = attempts + 1, next_at_ms = ?2, error = ?3 WHERE blob = ?1",
                params![&blob[..], i64::try_from(at).unwrap_or(i64::MAX), error],
            )?,
            None => self.conn.exec(
                "UPDATE _ts_blob SET state = ?2, error = ?3 WHERE blob = ?1",
                params![&blob[..], FAILED, error],
            )?,
        };
        Ok(())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use teisync_foundation::{Clock, SpaceId};
    use teisync_schema::Schema;

    use super::{FileObject, NewUpload, UploadState};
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
}
