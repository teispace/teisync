//! The server storage contract (design §8.1, §8.2).
//!
//! A backend implements [`SyncStore`]. One space write is: [`SyncStore::begin_write`] locks the space and reads its
//! head; the engine reads what it needs through the returned [`SpaceWrite`] (dedupe rows, device sequences,
//! materialised records) and decides in memory; then [`SpaceWrite::commit`] writes the whole batch in one
//! transaction and assigns `head+1..=head+n` to the accepted changes, in order. Dropping a write without committing
//! rolls it back.
//!
//! The trait is narrow and batch-oriented and assumes nothing SQL-specific (no `RETURNING`, notify, triggers or
//! database clocks), so ordered key-value stores can implement it too. Change bodies and record bodies are opaque
//! bytes: an encoded change set in readable and server spaces, a sealed change in private ones.
//!
//! Every backend runs the same `conformance` suite (feature `conformance`).

#[cfg(feature = "conformance")]
pub mod conformance;
mod error;
mod plan;
pub mod retry;
pub mod row;
mod store;
mod types;

pub use error::StoreError;
pub use plan::{CommitPlan, KvPlan, expired_plan, plan_commit, plan_kv, reindex_plan};
pub use retry::{RetryObserver, retry_conflicts, set_retry_observer};
pub use store::{SpaceWrite, SyncStore};

/// The tables keyed by `(tenant_id, account_id)` that hold an account's own data; [`SyncStore::account_erase`]
/// deletes its rows from each.
pub const ACCOUNT_TABLES: [&str; 18] = [
    "account_identities",
    "devices",
    "account_cards",
    "account_recovery",
    "sessions",
    "device_links",
    "account_quotas",
    "space_invites",
    "identity_changes",
    "push_targets",
    "share_links",
    "contact_asks",
    "scheduled_notify",
    "account_limits",
    "account_usage",
    "api_keys",
    "support_requests",
    "space_departures",
];
/// The tables keyed by `(tenant_id, space_id)` that hold a space's data; [`SyncStore::space_delete`] deletes its
/// rows from each (`spaces` last).
pub const SPACE_TABLES: [&str; 25] = [
    "changes",
    "change_months",
    "series",
    "series_deleted",
    "kv_latest",
    "kv_stale",
    "records_expired",
    "dedupe",
    "device_seqs",
    "members",
    "records",
    "record_search",
    "bucket_rows",
    "key_events",
    "windows",
    "outbox",
    "blobs",
    "space_invites",
    "share_links",
    "space_limits",
    "scheduled_notify",
    "membership_feeds",
    "space_authors",
    "mls_trees",
    "spaces",
];
/// How many of a space's newest epochs' MLS ratchet trees [`SyncStore::put_mls_tree`] keeps (#186): the same as
/// `teisync_crypto::mls::MLS_TREES_KEPT`.
pub const MLS_TREES_KEPT: u32 = 16;
/// The tables that grow with use, which [`SyncStore::storage_size`] reports on: the change logs, the materialised
/// records, series chunks, sync-rule buckets, the key logs, the event outbox and MLS spaces' ratchet trees.
pub const SIZED_TABLES: [&str; 7] =
    ["changes", "records", "series", "bucket_rows", "key_events", "outbox", "mls_trees"];
pub use types::{
    AccountDevice, AccountFeed, AccountHold, AccountLimits, AccountUsage, ApiKeyRow, AuditEntry, AuditRecord,
    BackendEpoch, BatchEntry, BlobGcDue, BlobHolder, BucketId, BucketPage, BucketPos, BucketRead, BucketRow,
    BucketUpsert, ChangePage, CommitBatch, CommitOutcome, ContactAsk, DeviceLink, DeviceRegistration, Expect, FeedId,
    FeedStats, FeedStep, IdentityRepin, KeyAppend, KeyBatch, KeyEventKind, KeyPage, KnownChange, KnownOutcome, KvKey,
    KvLatest, KvLatestRow, KvPage, Limit, LinkStep, MAX_OUTBOX_ERROR, MAX_REFUSAL_MESSAGE, Member, MemberState,
    MonthsBehind, MutationSwitch, NewChange, NewIdentity, NewKeyEvent, NewOutboxEvent, NewSession, NewSpace, NotifyJob,
    NotifyStats, OutboxEvent, OutboxPick, OutboxPos, OutboxState, PAGE_BYTES, ParentUpdate, PushTarget, RecordHead,
    RecordKey, RecordRow, RecordSlot, RecordUpsert, RecoveryPut, Rejection, RestoreState, SUPPORT_USED_EVERY_MS,
    ScannedRecord, ScheduledNotify, SearchTerm, SearchUpsert, SeriesChunkRow, SeriesKey, SessionRotation, ShareGate,
    ShareLink, ShareLive, ShareOpen, SnapshotPage, SpaceAuthor, SpaceHead, SpaceInfo, SpaceInvite, SpaceLimits,
    SpaceMode, SpaceStatus, SpaceUpdate, StorageSize, StoreCaps, StoredChange, StoredDevice, StoredFeed,
    StoredFieldKey, StoredIdentityChange, StoredKeyEvent, StoredWindow, SupportChange, SupportRequest, SupportState,
    TableSize, WINDOW_VERSIONS_FROM, feed_stats, outbox_error, outbox_ids, storage_size, window_ids, window_ids_from,
};
