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

mod again;
mod applied;
mod asof;
mod authors;
mod brought;
mod cipher;
mod claims;
mod codec;
mod conflicts;
mod contents;
mod engine;
mod error;
mod export;
mod files;
mod franking;
mod fts;
mod grants;
mod history;
mod import;
mod keys;
mod leave;
mod leaving;
mod left;
mod local;
mod pending;
mod pin;
mod read;
mod recent;
mod restore;
mod rules;
mod series;
mod signed;
mod snapshot;
mod split;
mod sql;
mod store;
mod tags;
mod unknown;
mod windows;
mod write;

pub use authors::Author;
pub use cipher::StoreKey;
pub use claims::LostClaim;
pub use conflicts::Conflict;
pub use contents::{Contents, Opened};
pub use error::StoreError;
pub use export::{ExportCounts, FileIn, FileOut};
pub use files::{
    BACKGROUND_LEASE_MS, FileObject, FinishedTask, MAX_TRANSFER_WAIT_MS, NewUpload, Release, Upload, UploadState,
    staged_name,
};
pub use franking::Franked;
pub use fts::{SEARCH_DEFAULT_LIMIT, SEARCH_MAX_LIMIT, SNIPPET_MAX_TOKENS, SearchHit, Snippet};
pub use grants::{FeedApplied, FeedList};
pub use history::{FieldChange, HistoryEntry, SkipReason, TrashItem, UndoSkip, Undone};
pub use import::{Duplicate, IMPORT_BATCH, IMPORT_MUTATION, Imported};
pub use keys::{DeviceRow, KeyringRows, KeyringUpdate, MlsRow, MlsWrite};
pub use leave::{LEAVE_CHUNK, LEAVE_MUTATION, RecordRef};
pub use leaving::Leaving;
pub use left::{LEFT_MESSAGE, LeftSpace};
pub use local::{CopyFilter, LocalSpace};
pub use pending::{PendingChange, PendingTarget, PendingTouch};
pub use read::{MAX_REDIRECT_HOPS, Row};
pub use recent::{EVICT_EVERY_MS, recent_months, touches_recent};
pub use restore::{ACKED_RETAIN_BYTES, ACKED_RETAIN_MS};
pub use series::{SeriesPart, SeriesRange, SeriesRead};
pub use signed::RecordSigner;
pub use snapshot::SnapshotTook;
pub use store::{LiveShareRecord, Quarantined, Store, WINDOW_TTL_MS};
pub use tags::ChangeTags;
pub use windows::{Subscription, Window};
pub use write::Writer;
