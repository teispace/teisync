//! The device store (design §4.4, §8b).
//!
//! - **Writes** run as one SQLite transaction: the ops apply to the typed tables, and the change set is appended to
//!   the durable outbox in the same commit. Nothing pending lives only in memory.
//! - **Visible state = confirmed base + pending overlay.** Ops commute, so a remote change applies straight onto the
//!   visible state as well as the base, and no rebase runs. The base is only needed when the server rejects or
//!   rewrites one of our pending changes: the touched records are then rebuilt from base plus the remaining
//!   pending ops.
//! - **Live queries** get [`ChangeTags`] (space, collection, record ids) after every commit.
//!
//! The store is synchronous and owns one connection; the client runs it on its own thread.

mod codec;
mod engine;
mod error;
mod export;
mod files;
mod franking;
mod grants;
mod history;
mod import;
mod keys;
mod local;
mod pending;
mod read;
mod rules;
mod series;
mod snapshot;
mod sql;
mod store;
mod tags;
mod windows;
mod write;

pub use error::StoreError;
pub use files::{FileObject, NewUpload, Release, Upload, UploadState, staged_name};
pub use franking::Franked;
pub use history::{FieldChange, HISTORY_PER_RECORD, HistoryEntry, Undone};
pub use import::{Duplicate, IMPORT_BATCH, IMPORT_MUTATION, Imported};
pub use keys::{KeyringRows, KeyringUpdate};
pub use local::{CopyFilter, LocalSpace};
pub use pending::{PendingChange, PendingTarget, PendingTouch};
pub use read::Row;
pub use series::{SeriesPart, SeriesRange, SeriesRead};
pub use snapshot::SnapshotTook;
pub use store::{Quarantined, Store, WINDOW_TTL_MS, is_discarded};
pub use tags::ChangeTags;
pub use teisync_schema::export::{
    EXPORT_FORMAT, EXPORT_JSON, EXPORT_VERSION, Export, ExportedCollection, ExportedEntry, ExportedFile,
    ExportedRecord, ExportedSeries, ZipWriter, read_zip,
};
pub use windows::{Subscription, Window};
pub use write::Writer;
