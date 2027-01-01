//! teisync server storage on SQLite (design §8.2): small self-hosts, tests and the simulator.
//!
//! One writer connection behind an async mutex is the space lock: [`SyncStore::begin_write`] takes it, so writes to
//! every space are serialised and commit in order. Reads use a second connection (WAL mode), so they never wait for
//! a writer. Every SQLite call runs on Tokio's blocking pool. The database file must not be written by another
//! process.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq,
    SpaceId, TenantId,
};
use teisync_storage::row::{
    self, API_KEY_COLUMNS, ASK_COLUMNS, Columns, INVITE_COLUMNS, KV_LATEST_COLUMNS, LINK_COLUMNS, NOTIFY_COLUMNS,
    OUTBOX_COLUMNS, PUSH_COLUMNS, SCHEDULED_COLUMNS, SHARE_COLUMNS, SPACE_COLUMNS, SUPPORT_COLUMNS, corrupt, kv_latest,
    session_family, session_owner, sql_u64,
};
use teisync_storage::{
    ACCOUNT_TABLES, AccountDevice, AccountFeed, AccountHold, AccountLimits, AccountUsage, ApiKeyRow, AuditEntry,
    AuditRecord, BackendEpoch, BatchEntry, BlobGcDue, BlobHolder, BucketId, BucketPage, BucketRead, BucketRow,
    BucketUpsert, ChangePage, CommitBatch, CommitOutcome, ContactAsk, DeviceLink, DeviceRegistration, FeedId,
    FeedStats, IdentityRepin, KeyAppend, KeyBatch, KeyEventKind, KeyPage, KnownChange, KnownOutcome, KvKey,
    KvLatestRow, KvPage, KvPlan, Limit, LinkStep, MLS_TREES_KEPT, Member, MemberState, MonthsBehind, MutationSwitch,
    NewIdentity, NewOutboxEvent, NewSession, NewSpace, NotifyJob, NotifyStats, OutboxEvent, OutboxPick, OutboxPos,
    OutboxState, PAGE_BYTES, ParentUpdate, PushTarget, RecordHead, RecordKey, RecordRow, RecordSlot, RecordUpsert,
    RecoveryPut, RestoreState, SIZED_TABLES, SPACE_TABLES, ScannedRecord, ScheduledNotify, SearchTerm, SearchUpsert,
    SeriesChunkRow, SeriesKey, SessionRotation, ShareGate, ShareLink, ShareOpen, SnapshotPage, SpaceAuthor, SpaceHead,
    SpaceInfo, SpaceInvite, SpaceLimits, SpaceMode, SpaceStatus, SpaceUpdate, SpaceWrite, StorageSize, StoreCaps,
    StoreError, StoredChange, StoredDevice, StoredFeed, StoredFieldKey, StoredIdentityChange, StoredKeyEvent,
    StoredWindow, SupportChange, SupportRequest, SyncStore, expired_plan, outbox_error, outbox_ids, plan_commit,
    plan_kv, reindex_plan, storage_size,
};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Schema migrations, applied in order; `PRAGMA user_version` records the last one.
const MIGRATIONS: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("0002_blobs.sql"),
    include_str!("0003_devices.sql"),
    include_str!("0004_windows.sql"),
    include_str!("0005_keys.sql"),
    include_str!("0006_recovery.sql"),
    include_str!("0007_audit.sql"),
    include_str!("0008_sessions.sql"),
    include_str!("0009_sessions_device.sql"),
    include_str!("0010_space_bytes.sql"),
    include_str!("0011_buckets.sql"),
    include_str!("0012_events.sql"),
    include_str!("0013_device_links.sql"),
    include_str!("0014_file_lifecycle.sql"),
    include_str!("0015_series.sql"),
    include_str!("0016_space_invites.sql"),
    include_str!("0017_space_limits.sql"),
    include_str!("0018_identity_changes.sql"),
    include_str!("0019_push_targets.sql"),
    include_str!("0020_notify_jobs.sql"),
    include_str!("0021_identity_changes_by_old.sql"),
    include_str!("0022_records_expired.sql"),
    include_str!("0023_share_links.sql"),
    include_str!("0024_contact_asks.sql"),
    include_str!("0025_scheduled_notify.sql"),
    include_str!("0026_space_parents.sql"),
    include_str!("0027_field_keys.sql"),
    include_str!("0028_member_expiry.sql"),
    include_str!("0029_membership_feeds.sql"),
    include_str!("0030_kv_latest.sql"),
    include_str!("0031_kv_latest_by_change.sql"),
    include_str!("0032_scheduled_channel.sql"),
    include_str!("0033_account_limits.sql"),
    include_str!("0034_share_live.sql"),
    include_str!("0035_api_keys.sql"),
    include_str!("0036_support_requests.sql"),
    include_str!("0037_space_authors.sql"),
    include_str!("0038_blob_retention.sql"),
    include_str!("0039_record_search.sql"),
    include_str!("0040_blob_uploaders.sql"),
    include_str!("0041_account_feed.sql"),
    include_str!("0043_restore_marks.sql"),
    include_str!("0044_mutation_switches.sql"),
    include_str!("0047_link_pq_keys.sql"),
    include_str!("0050_mls_trees.sql"),
    include_str!("0051_record_redirects.sql"),
    include_str!("0052_change_months.sql"),
    include_str!("0053_refusal_messages.sql"),
    include_str!("0054_window_versions.sql"),
];

type Shared = Arc<Mutex<Connection>>;

/// The database's clock in Unix milliseconds, as SQL: when a space or membership changed, for the account feed
/// (design §6.3).
macro_rules! now_ms {
    () => {
        "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)"
    };
}
type Guard = OwnedMutexGuard<Connection>;

/// A SQLite server store.
#[derive(Debug)]
pub struct SqliteStore {
    path: PathBuf,
    writer: Shared,
    reader: Shared,
    caps: StoreCaps,
    epoch: OnceLock<BackendEpoch>,
}

impl SqliteStore {
    /// Opens (or creates) the database at `path`. Call [`SyncStore::migrate`] before using it. Every commit is
    /// durable before it returns (WAL, `synchronous = FULL`).
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let p = path.clone();
        let (writer, reader) = tokio::task::spawn_blocking(move || -> Result<_, StoreError> {
            let writer = connect(&p)?;
            writer.pragma_update(None, "journal_mode", "WAL").db()?;
            // A server acknowledges a push only once it is durable: with WAL, NORMAL can lose the last commits on
            // power loss or an OS crash (never corrupt). FULL syncs the log at each commit.
            writer.pragma_update(None, "synchronous", "FULL").db()?;
            Ok((writer, connect(&p)?))
        })
        .await
        .map_err(|e| StoreError::backend(ErrorKind::Internal, e))??;
        Ok(Self {
            path,
            writer: Arc::new(Mutex::new(writer)),
            reader: Arc::new(Mutex::new(reader)),
            caps: StoreCaps::default(),
            epoch: OnceLock::new(),
        })
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// A stored refresh token: family, account, device, expiry, used.
type SessionRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64, bool);

fn connect(path: &Path) -> Result<Connection, StoreError> {
    let c = Connection::open(path).db()?;
    c.pragma_update(None, "synchronous", "NORMAL").db()?;
    c.busy_timeout(std::time::Duration::from_secs(5)).db()?;
    Ok(c)
}

/// Maps SQLite errors to store errors.
trait Db<T> {
    fn db(self) -> Result<T, StoreError>;
}

impl<T> Db<T> for rusqlite::Result<T> {
    fn db(self) -> Result<T, StoreError> {
        self.map_err(|e| {
            let kind = match e.sqlite_error_code() {
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => ErrorKind::Retry,
                Some(rusqlite::ErrorCode::ConstraintViolation) => ErrorKind::Conflict,
                _ => ErrorKind::Io,
            };
            StoreError::backend(kind, e)
        })
    }
}

/// This backend's marker for [`Columns`].
#[derive(Debug)]
enum Sqlite {}

impl Columns<Sqlite> for rusqlite::Row<'_> {
    fn bytes(&self, i: usize) -> Result<Vec<u8>, StoreError> {
        self.get(i).db()
    }
    fn opt_bytes(&self, i: usize) -> Result<Option<Vec<u8>>, StoreError> {
        self.get(i).db()
    }
    fn int(&self, i: usize) -> Result<i64, StoreError> {
        self.get(i).db()
    }
    fn bool(&self, i: usize) -> Result<bool, StoreError> {
        self.get(i).db()
    }
    fn text(&self, i: usize) -> Result<String, StoreError> {
        self.get(i).db()
    }
    fn opt_text(&self, i: usize) -> Result<Option<String>, StoreError> {
        self.get(i).db()
    }
    fn opt_int(&self, i: usize) -> Result<Option<i64>, StoreError> {
        self.get(i).db()
    }
}

/// Every row `stmt` returns for `params`, each decoded by `f`.
fn all<T>(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
    f: impl Fn(&rusqlite::Row<'_>) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    let mut rows = stmt.query(params).db()?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().db()? {
        out.push(f(r)?);
    }
    Ok(out)
}

/// The first rows `stmt` returns for `params`, decoded by `f`: as many as hold `bytes` of bodies (`size` of each), and
/// always one; and whether that left any out. SQLite finds a row when it is stepped to, so the rest aren't read, as
/// long as the statement needs no sort.
fn fitting<T>(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
    bytes: u32,
    f: impl Fn(&rusqlite::Row<'_>) -> Result<T, StoreError>,
    size: impl Fn(&T) -> usize,
) -> Result<(Vec<T>, bool), StoreError> {
    let (mut out, mut read, mut cut) = (Vec::new(), 0, false);
    {
        let mut rows = stmt.query(params).db()?;
        while let Some(r) = rows.next().db()? {
            let row = f(r)?;
            read += size(&row);
            cut = !out.is_empty() && read > bytes as usize;
            if cut {
                break;
            }
            out.push(row);
        }
    }
    debug_assert_eq!(stmt.get_status(rusqlite::StatementStatus::Sort), 0, "a sort reads every row first");
    Ok((out, cut))
}

/// The first row `stmt` returns for `params`, decoded by `f`.
fn one<T>(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
    f: impl Fn(&rusqlite::Row<'_>) -> Result<T, StoreError>,
) -> Result<Option<T>, StoreError> {
    stmt.query(params).db()?.next().db()?.map(f).transpose()
}

fn id<T>(bytes: &[u8], from: fn(&[u8]) -> Option<T>, what: &str) -> Result<T, StoreError> {
    from(bytes).ok_or_else(|| corrupt(what))
}

/// Runs `f` on the blocking pool with the connection behind `guard`, and hands the guard back.
async fn blocking<T, F>(mut guard: Guard, f: F) -> (Option<Guard>, Result<T, StoreError>)
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || {
        let r = f(&mut guard);
        (guard, r)
    })
    .await
    {
        Ok((g, r)) => (Some(g), r),
        Err(e) => (None, Err(StoreError::backend(ErrorKind::Internal, e))),
    }
}

/// The database's size: its pages, and each sized table's rows (counted) and pages with its indexes' (from the
/// `dbstat` table).
fn sqlite_size(conn: &Connection) -> Result<StorageSize, StoreError> {
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0)).db()?;
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0)).db()?;
    let mut names =
        conn.prepare("SELECT name FROM sqlite_schema WHERE tbl_name = ?1 AND type IN ('table', 'index')").db()?;
    let mut pgsize =
        conn.prepare("SELECT coalesce(sum(pgsize), 0) FROM dbstat WHERE name = ?1 AND aggregate = TRUE").db()?;
    let mut rows = Vec::with_capacity(SIZED_TABLES.len());
    for table in SIZED_TABLES {
        // The table names are constants, never input.
        let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).db()?;
        let mut bytes = 0u64;
        for name in all(&mut names, [table], |r| r.text(0))? {
            let b: i64 = pgsize.query_row([name], |r| r.get(0)).db()?;
            bytes += b.max(0) as u64;
        }
        rows.push((table.to_owned(), n.max(0) as u64, bytes));
    }
    Ok(storage_size((page_size.max(0) as u64).saturating_mul(pages.max(0) as u64), rows))
}

async fn call<T, F>(conn: &Shared, f: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
{
    blocking(conn.clone().lock_owned().await, f).await.1
}

/// Writes outbox events about space `s` (nil: none), each carrying the seq `seq` gives it.
fn insert_events(
    conn: &Connection,
    t: TenantId,
    s: SpaceId,
    events: &[NewOutboxEvent],
    seq: impl Fn(&NewOutboxEvent) -> Seq,
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO outbox (feed, tenant_id, space_id, seq, created_ms, next_ms, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6)",
        )
        .db()?;
    for ev in events {
        stmt.execute(params![ev.feed.0, t.as_bytes(), s.as_bytes(), seq(ev).0 as i64, ev.at_ms, ev.payload]).db()?;
    }
    Ok(())
}

/// Schedules a garbage-collection look at `blob` at `due_ms`; a later time already set wins.
/// Stores an API key.
fn insert_api_key(conn: &Connection, k: &ApiKeyRow) -> Result<(), StoreError> {
    conn.execute(
        &format!("INSERT INTO api_keys ({API_KEY_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"),
        params![
            k.id,
            k.tenant.as_bytes(),
            k.account.as_bytes(),
            k.device.as_bytes(),
            k.name,
            k.hash,
            k.read_only,
            k.created_ms,
            k.expires_ms,
            k.ended_ms
        ],
    )
    .db()?;
    Ok(())
}

fn gc_schedule(conn: &Connection, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
    conn.prepare_cached(
        "INSERT INTO blob_gc (tenant_id, blob_id, due_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT (tenant_id, blob_id) DO UPDATE SET due_ms = max(due_ms, excluded.due_ms)",
    )
    .db()?
    .execute(params![t.as_bytes(), blob, due_ms])
    .db()?;
    Ok(())
}

/// Whether some space holds `blob` (a hold, released or not).
fn blob_held(conn: &Connection, t: TenantId, blob: [u8; 16]) -> Result<bool, StoreError> {
    conn.prepare_cached("SELECT EXISTS (SELECT 1 FROM blobs WHERE tenant_id = ?1 AND blob_id = ?2)")
        .db()?
        .query_row(params![t.as_bytes(), blob], |r| r.get(0))
        .db()
}

/// Binds `blob` to `a` unless an account is bound to it already; returns the account bound to it.
fn blob_bind(conn: &Connection, t: TenantId, blob: [u8; 16], a: AccountId) -> Result<AccountId, StoreError> {
    conn.prepare_cached(
        "INSERT INTO blob_uploaders (tenant_id, blob_id, account_id) VALUES (?1, ?2, ?3)
         ON CONFLICT (tenant_id, blob_id) DO NOTHING",
    )
    .db()?
    .execute(params![t.as_bytes(), blob, a.as_bytes()])
    .db()?;
    let owner: Vec<u8> = conn
        .prepare_cached("SELECT account_id FROM blob_uploaders WHERE tenant_id = ?1 AND blob_id = ?2")
        .db()?
        .query_row(params![t.as_bytes(), blob], |r| r.get(0))
        .db()?;
    id(&owner, AccountId::from_slice, "account id")
}

/// The pending events of a feed (`?1`) due at `?2` with no earlier pending event of their space that isn't due,
/// at most `?3`.
const LEASE_DUE: &str =
    "SELECT o.id, length(o.payload) FROM outbox o WHERE o.feed = ?1 AND o.state = 0 AND o.next_ms <= ?2
     AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.tenant_id = o.tenant_id AND p.space_id = o.space_id
       AND p.feed = o.feed AND p.state = 0 AND p.id < o.id AND p.next_ms > ?2)
     ORDER BY o.id LIMIT ?3";

/// Reads a page of outbox events: `tail` is the `WHERE` clause and what follows, over `params`.
fn read_events(conn: &Connection, tail: &str, params: impl rusqlite::Params) -> Result<Vec<OutboxEvent>, StoreError> {
    let sql = format!("SELECT {OUTBOX_COLUMNS} FROM outbox {tail}");
    let (events, _) = fitting(
        &mut *conn.prepare_cached(&sql).db()?,
        params,
        PAGE_BYTES,
        |r| row::outbox_event(r),
        |e| e.payload.len(),
    )?;
    Ok(events)
}

/// Sets the state of pending events of `feed` with `sql` (whose `?1` is the feed and `?2` the position); returns
/// how many changed.
fn update_pending(
    conn: &mut Connection,
    sql: &str,
    feed: &FeedId,
    events: &[OutboxPos],
    rest: &[&dyn rusqlite::ToSql],
) -> Result<u64, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
    let mut n = 0;
    {
        let mut stmt = tx.prepare_cached(sql).db()?;
        for pos in events {
            let pos = pos.0 as i64;
            let mut p: Vec<&dyn rusqlite::ToSql> = vec![&feed.0, &pos];
            p.extend_from_slice(rest);
            n += stmt.execute(p.as_slice()).db()? as u64;
        }
    }
    tx.commit().db()?;
    Ok(n)
}
/// id, at_ms, tenant_id, action, target, request_id, detail.
type AuditRaw = (i64, i64, Option<Vec<u8>>, String, String, Option<String>, String);

fn read_space(conn: &Connection, t: TenantId, s: SpaceId) -> Result<Option<SpaceInfo>, StoreError> {
    let sql = format!("SELECT {SPACE_COLUMNS} FROM spaces WHERE tenant_id = ?1 AND space_id = ?2");
    one(&mut *conn.prepare_cached(&sql).db()?, params![t.as_bytes(), s.as_bytes()], |r| row::space_at(r, s, 0))
}

/// Whether `s` may have `parent` ([`row::check_parent`]).
fn check_parent(conn: &Connection, t: TenantId, s: SpaceId, parent: SpaceId) -> Result<(), StoreError> {
    row::check_parent(s, read_space(conn, t, parent)?.as_ref(), !children(conn, t, s)?.is_empty())
}

fn children(conn: &Connection, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
    let sql = "SELECT space_id FROM spaces WHERE tenant_id = ?1 AND parent = ?2 ORDER BY space_id";
    all(&mut *conn.prepare_cached(sql).db()?, params![t.as_bytes(), s.as_bytes()], |r| {
        r.id(0, SpaceId::from_slice, "space id")
    })
}

fn set_parent(conn: &Connection, t: TenantId, s: SpaceId, update: ParentUpdate) -> Result<(), StoreError> {
    let parent = match update {
        ParentUpdate::Keep => return Ok(()),
        ParentUpdate::Attach(p) => {
            check_parent(conn, t, s, p)?;
            Some(p)
        }
        ParentUpdate::Detach => None,
    };
    // The members of the parent it leaves lose it (the account feed lists it for them).
    conn.execute(
        concat!(
            "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
             SELECT DISTINCT m.tenant_id, m.account_id, c.space_id, ",
            now_ms!(),
            " FROM spaces c JOIN members m ON m.tenant_id = c.tenant_id AND m.space_id = c.parent
             WHERE c.tenant_id = ?1 AND c.space_id = ?2
             ON CONFLICT (tenant_id, account_id, space_id) DO UPDATE SET at_ms = excluded.at_ms"
        ),
        params![t.as_bytes(), s.as_bytes()],
    )
    .db()?;
    conn.execute(
        concat!("UPDATE spaces SET parent = ?3, changed_ms = ", now_ms!(), " WHERE tenant_id = ?1 AND space_id = ?2"),
        params![t.as_bytes(), s.as_bytes(), parent.as_ref().map(SpaceId::as_bytes)],
    )
    .db()?;
    Ok(())
}

/// The active members of `s`'s parent (none without one): all of them, or only `account`.
fn parent_members(
    conn: &Connection,
    t: TenantId,
    s: SpaceId,
    account: Option<AccountId>,
) -> Result<Vec<Member>, StoreError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT p.account_id, p.role, p.state FROM spaces c
             JOIN members p ON p.tenant_id = c.tenant_id AND p.space_id = c.parent
             WHERE c.tenant_id = ?1 AND c.space_id = ?2 AND p.state = ?3
               AND (?4 IS NULL OR p.account_id = ?4)",
        )
        .db()?;
    let account = account.as_ref().map(AccountId::as_bytes);
    all(&mut stmt, params![t.as_bytes(), s.as_bytes(), MemberState::Active.code(), account], |r| row::member_at(r, 0))
}

fn upsert_member(conn: &Connection, t: TenantId, s: SpaceId, m: &Member) -> Result<(), StoreError> {
    conn.prepare_cached(concat!(
        "INSERT INTO members (tenant_id, space_id, account_id, role, state, changed_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ",
        now_ms!(),
        ")
             ON CONFLICT (tenant_id, space_id, account_id) DO UPDATE SET role = excluded.role, state = excluded.state,
               expires_ms = CASE WHEN members.state = excluded.state THEN members.expires_ms END,
               changed_ms = excluded.changed_ms"
    ))
    .db()?
    .execute(params![t.as_bytes(), s.as_bytes(), m.account.as_bytes(), m.role, m.state.code()])
    .db()?;
    Ok(())
}

fn record_row(key: RecordKey, seq: i64, deleted: bool, body: Vec<u8>, redirect: Option<Vec<u8>>) -> RecordRow {
    let redirect_to = redirect.and_then(|b| RecordId::from_slice(&b));
    RecordRow { key, seq: Seq(seq as u64), deleted, body, redirect_to }
}

impl SyncStore for SqliteStore {
    type Write<'a> = SqliteWrite;

    fn caps(&self) -> &StoreCaps {
        &self.caps
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        let epoch = call(&self.writer, |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0)).db()?;
            for (i, sql) in MIGRATIONS.iter().enumerate().skip(usize::try_from(version).unwrap_or(usize::MAX)) {
                tx.execute_batch(sql).db()?;
                tx.pragma_update(None, "user_version", i as i64 + 1).db()?;
            }
            // No epoch in a database that holds device sequences: its `backend_epoch` row was deleted after a
            // restore (design §6.5).
            let restored: bool = tx
                .query_row(
                    "SELECT NOT EXISTS (SELECT 1 FROM meta WHERE key = 'backend_epoch') \
                     AND EXISTS (SELECT 1 FROM device_seqs)",
                    [],
                    |r| r.get(0),
                )
                .db()?;
            if restored {
                mark_restored(&tx, wall_ms())?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('backend_epoch', ?1)",
                params![uuid::Uuid::new_v4().as_bytes()],
            )
            .db()?;
            let epoch: Vec<u8> =
                tx.query_row("SELECT value FROM meta WHERE key = 'backend_epoch'", [], |r| r.get(0)).db()?;
            tx.commit().db()?;
            <[u8; 16]>::try_from(epoch.as_slice()).map(BackendEpoch).map_err(|_| corrupt("backend epoch"))
        })
        .await?;
        let _ = self.epoch.set(epoch);
        Ok(())
    }

    async fn ping(&self) -> Result<(), StoreError> {
        call(&self.reader, |conn| conn.query_row("SELECT 1", [], |_| Ok(())).db()).await
    }

    async fn backend_epoch(&self) -> Result<BackendEpoch, StoreError> {
        if let Some(e) = self.epoch.get() {
            return Ok(*e);
        }
        let epoch = call(&self.reader, |conn| {
            let v: Option<Vec<u8>> = conn
                .query_row("SELECT value FROM meta WHERE key = 'backend_epoch'", [], |r| r.get(0))
                .optional()
                .db()?;
            let v = v.ok_or_else(|| StoreError::Invalid("the store isn't migrated yet".into()))?;
            <[u8; 16]>::try_from(v.as_slice()).map(BackendEpoch).map_err(|_| corrupt("backend epoch"))
        })
        .await?;
        let _ = self.epoch.set(epoch);
        Ok(epoch)
    }

    async fn new_epoch(&self, now_ms: i64) -> Result<BackendEpoch, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let fresh = *uuid::Uuid::new_v4().as_bytes();
            mark_restored(&tx, now_ms)?;
            // The epoch the restored database had: the deletion ledger's lines of it compare with its log.
            tx.execute(
                "INSERT INTO meta (key, value) SELECT 'restored_from', value FROM meta WHERE key = 'backend_epoch' \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                [],
            )
            .db()?;
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('backend_epoch', ?1) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![fresh],
            )
            .db()?;
            tx.commit().db()?;
            Ok(BackendEpoch(fresh))
        })
        .await
    }

    async fn restore_state(&self) -> Result<RestoreState, StoreError> {
        call(&self.reader, |conn| {
            let at = |k: &str| -> Result<Option<i64>, StoreError> {
                let v: Option<Vec<u8>> =
                    conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0)).optional().db()?;
                Ok(v.and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok()).map(i64::from_be_bytes))
            };
            let from: Option<Vec<u8>> = conn
                .query_row("SELECT value FROM meta WHERE key = 'restored_from'", [], |r| r.get(0))
                .optional()
                .db()?;
            Ok(RestoreState {
                restored_ms: at("restored_ms")?,
                replayed_ms: at("ledger_replayed_ms")?,
                restored_from: from.and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok()),
            })
        })
        .await
    }

    async fn set_ledger_replayed(&self, restored_ms: i64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('ledger_replayed_ms', ?1) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![restored_ms.to_be_bytes()],
            )
            .db()
            .map(drop)
        })
        .await
    }

    async fn create_space_with(
        &self,
        t: TenantId,
        space: NewSpace,
        events: Vec<NewOutboxEvent>,
    ) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            if read_space(&tx, t, space.id)?.is_some() {
                return Err(StoreError::SpaceExists);
            }
            let parent = space.parent.map(|p| read_space(&tx, t, p)).transpose()?.flatten();
            let account = space.account.or_else(|| parent.and_then(|p| p.account));
            if let Some(a) = account {
                let cap = read_account_limits(&tx, t, a)?.spaces.filter(|_| space.capped);
                let held = read_usage(&tx, t, a)?.spaces;
                if let Some(cap) = cap
                    && held >= cap
                {
                    return Err(StoreError::LimitReached(format!(
                        "limit_reached: the account holds {held} of {cap} spaces"
                    )));
                }
                add_usage(&tx, t, a, &[(AccountLimits::SPACES_ITEM, 1)])?;
            }
            tx.execute(
                concat!(
                    "INSERT INTO spaces (tenant_id, space_id, kind, mode, status, parent, seq, floor, created, account_id,
                       changed_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 1, ?7, ?8, ",
                    now_ms!(),
                    ")"
                ),
                params![
                    t.as_bytes(),
                    space.id.as_bytes(),
                    space.kind,
                    space.mode.code(),
                    SpaceStatus::Active.code(),
                    space.parent.as_ref().map(SpaceId::as_bytes),
                    space.created_ms,
                    account.as_ref().map(AccountId::as_bytes)
                ],
            )
            .db()?;
            if let Some(p) = space.parent {
                check_parent(&tx, t, space.id, p)?;
            }
            for m in &space.members {
                upsert_member(&tx, t, space.id, m)?;
            }
            insert_events(&tx, t, space.id, &events, |_| Seq::ZERO)?;
            tx.commit().db()
        })
        .await
    }

    async fn space(&self, t: TenantId, s: SpaceId) -> Result<Option<SpaceInfo>, StoreError> {
        call(&self.reader, move |conn| read_space(conn, t, s)).await
    }

    async fn update_space(&self, t: TenantId, s: SpaceId, u: SpaceUpdate) -> Result<SpaceInfo, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            if let Some(f) = &u.feed {
                let last: Option<i64> = tx
                    .query_row(
                        "SELECT seq FROM membership_feeds WHERE tenant_id = ?1 AND space_id = ?2 AND source = ?3",
                        params![t.as_bytes(), s.as_bytes(), f.source],
                        |r| r.get(0),
                    )
                    .optional()
                    .db()?;
                let expected = last.map_or(1, |n| n as u64 + 1);
                if f.seq != expected {
                    return Err(StoreError::FeedOrder { expected });
                }
                tx.execute(
                    "INSERT INTO membership_feeds (tenant_id, space_id, source, seq) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (tenant_id, space_id, source) DO UPDATE SET seq = excluded.seq",
                    params![t.as_bytes(), s.as_bytes(), f.source, row::sql_u64(f.seq)],
                )
                .db()?;
            }
            for e in &u.expect {
                let row: Option<(Member, Option<i64>)> = tx
                    .query_row(
                        "SELECT account_id, role, state, expires_ms FROM members
                         WHERE tenant_id = ?1 AND space_id = ?2 AND account_id = ?3",
                        params![t.as_bytes(), s.as_bytes(), e.account.as_bytes()],
                        |r| Ok((row::member_at(r, 0), r.get::<_, Option<i64>>(3)?)),
                    )
                    .optional()
                    .db()?
                    .map(|(m, at)| m.map(|m| (m, at)))
                    .transpose()?;
                let (m, at) = row.map_or((None, None), |(m, at)| (Some(m), at));
                if !e.holds(m, at) {
                    return Err(StoreError::MemberChanged);
                }
            }
            if let Some(status) = u.status {
                tx.execute(
                    concat!(
                        "UPDATE spaces SET status = ?3, changed_ms = ",
                        now_ms!(),
                        " WHERE tenant_id = ?1 AND space_id = ?2"
                    ),
                    params![t.as_bytes(), s.as_bytes(), status.code()],
                )
                .db()?;
            }
            set_parent(&tx, t, s, u.parent)?;
            for m in &u.members {
                upsert_member(&tx, t, s, m)?;
            }
            for (a, at) in &u.expiries {
                tx.execute(
                    "UPDATE members SET expires_ms = ?4 WHERE tenant_id = ?1 AND space_id = ?2 AND account_id = ?3",
                    params![t.as_bytes(), s.as_bytes(), a.as_bytes(), at],
                )
                .db()?;
            }
            insert_events(&tx, t, s, &u.events, |_| info.seq)?;
            tx.commit().db()?;
            Ok(info)
        })
        .await
    }

    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<SqliteWrite, StoreError> {
        let guard = self.writer.clone().lock_owned().await;
        let (guard, info) = blocking(guard, move |conn| read_space(conn, t, s)).await;
        let info = info?.ok_or(StoreError::SpaceNotFound)?;
        if info.status != SpaceStatus::Active {
            return Err(StoreError::NotWritable(info.status));
        }
        Ok(SqliteWrite { guard, tenant: t, info, caps: self.caps.clone() })
    }

    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: Limit) -> Result<ChangePage, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            if after.0.saturating_add(1) < info.floor.0 {
                return Err(StoreError::Pruned { floor: info.floor });
            }
            let mut stmt = tx
                .prepare_cached(
                    "SELECT seq, change_id, device_id, device_seq, hlc, body FROM changes
                     WHERE tenant_id = ?1 AND space_id = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4",
                )
                .db()?;
            let p = params![t.as_bytes(), s.as_bytes(), after.0 as i64, limit.rows.max(1)];
            let (changes, _) = fitting(&mut stmt, p, limit.bytes, |r| row::change_at(r, 0), StoredChange::size)?;
            let last = changes.last().map_or(after, |c| c.seq);
            Ok(ChangePage { has_more: last < info.seq, head: info.seq, changes })
        })
        .await
    }

    async fn months_behind(
        &self,
        t: TenantId,
        after: Option<SpaceId>,
        limit: u32,
    ) -> Result<Vec<MonthsBehind>, StoreError> {
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT space_id, {SPACE_COLUMNS}, months_seq FROM spaces
                 WHERE tenant_id = ?1 AND space_id > ?2 AND mode = ?3 AND seq > months_seq ORDER BY space_id LIMIT ?4"
            );
            let mut stmt = conn.prepare_cached(&sql).db()?;
            let after = after.map_or_else(Vec::new, |a| a.as_bytes().to_vec());
            all(&mut stmt, params![t.as_bytes(), after, SpaceMode::Private.code(), limit], |r| row::behind_at(r))
        })
        .await
    }

    async fn index_months(
        &self,
        t: TenantId,
        behind: &MonthsBehind,
        through: Seq,
        rows: &[(Seq, [u8; 16])],
    ) -> Result<Option<u64>, StoreError> {
        let (s, created_ms, from, rows) = (behind.space.id, behind.space.created_ms, behind.indexed, rows.to_vec());
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let moved = tx
                .prepare_cached(
                    "UPDATE spaces SET months_seq = ?3 WHERE tenant_id = ?1 AND space_id = ?2 AND months_seq = ?4
                       AND created = ?5 AND seq >= ?3",
                )
                .db()?
                .execute(params![t.as_bytes(), s.as_bytes(), through.0 as i64, from.0 as i64, created_ms])
                .db()?;
            if moved == 0 {
                return Ok(None);
            }
            let mut added = 0u64;
            {
                let mut st = tx
                    .prepare_cached(
                        "INSERT OR IGNORE INTO change_months (tenant_id, space_id, month, change_seq)
                         VALUES (?1, ?2, ?3, ?4)",
                    )
                    .db()?;
                for (seq, month) in &rows {
                    added +=
                        st.execute(params![t.as_bytes(), s.as_bytes(), month.as_slice(), seq.0 as i64]).db()? as u64;
                }
            }
            tx.commit().db()?;
            Ok(Some(added))
        })
        .await
    }

    async fn month_changes(
        &self,
        t: TenantId,
        s: SpaceId,
        months: &[[u8; 16]],
        after: Seq,
        limit: Limit,
    ) -> Result<ChangePage, StoreError> {
        let months = months.to_vec();
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            if months.is_empty() {
                return Ok(ChangePage { changes: Vec::new(), head: info.seq, has_more: false });
            }
            let marks = (0..months.len()).map(|i| format!("?{}", i + 5)).collect::<Vec<_>>().join(", ");
            let sql = format!(
                "SELECT c.seq, c.change_id, c.device_id, c.device_seq, c.hlc, c.body FROM changes c
                 WHERE c.tenant_id = ?1 AND c.space_id = ?2 AND c.seq IN (SELECT m.change_seq FROM change_months m
                 WHERE m.tenant_id = ?1 AND m.space_id = ?2 AND m.change_seq > ?3 AND m.month IN ({marks}))
                 ORDER BY c.seq LIMIT ?4"
            );
            let mut stmt = tx.prepare(&sql).db()?;
            let max = limit.rows.max(1) as usize;
            let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![
                Box::new(t.as_bytes().to_vec()),
                Box::new(s.as_bytes().to_vec()),
                Box::new(after.0 as i64),
                Box::new(max as i64 + 1),
            ];
            args.extend(months.iter().map(|m| Box::new(m.to_vec()) as Box<dyn rusqlite::ToSql>));
            let p = rusqlite::params_from_iter(args.iter());
            let (mut changes, cut) = fitting(&mut stmt, p, limit.bytes, |r| row::change_at(r, 0), StoredChange::size)?;
            let has_more = cut || changes.len() > max;
            changes.truncate(max);
            Ok(ChangePage { changes, head: info.seq, has_more })
        })
        .await
    }

    async fn space_head(&self, t: TenantId, s: SpaceId) -> Result<SpaceHead, StoreError> {
        let backend_epoch = self.backend_epoch().await?;
        let info = self.space(t, s).await?.ok_or(StoreError::SpaceNotFound)?;
        Ok(SpaceHead { seq: info.seq, floor: info.floor, backend_epoch })
    }

    async fn snapshot_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: Limit,
    ) -> Result<SnapshotPage, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let after: &[u8] = after.as_ref().map_or(&[], |r| r.as_bytes());
            let rows = limit.rows.max(1);
            let mut stmt = tx
                .prepare_cached(
                    "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec > ?4 ORDER BY rec LIMIT ?5",
                )
                .db()?;
            let p = params![t.as_bytes(), s.as_bytes(), coll.0, after, i64::from(rows) + 1];
            let (records, cut) = fitting(&mut stmt, p, limit.bytes, |r| row::record_at(r, 0), |r| r.body.len())?;
            Ok(row::snapshot(info.seq, records, rows, cut))
        })
        .await
    }

    async fn expired_members(&self, now_ms: i64, limit: u32) -> Result<Vec<(TenantId, SpaceId, Member)>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT tenant_id, space_id, account_id, role, state FROM members
                     WHERE state = ?1 AND expires_ms IS NOT NULL AND expires_ms <= ?2 ORDER BY expires_ms LIMIT ?3",
                )
                .db()?;
            all(&mut stmt, params![MemberState::Active.code(), now_ms, limit], |r| {
                Ok((
                    r.id(0, TenantId::from_slice, "tenant id")?,
                    r.id(1, SpaceId::from_slice, "space id")?,
                    row::member_at(r, 2)?,
                ))
            })
        })
        .await
    }

    async fn member_expiries(&self, t: TenantId, s: SpaceId) -> Result<Vec<(AccountId, i64)>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT account_id, expires_ms FROM members
                     WHERE tenant_id = ?1 AND space_id = ?2 AND expires_ms IS NOT NULL ORDER BY account_id",
                )
                .db()?;
            all(&mut stmt, params![t.as_bytes(), s.as_bytes()], |r| {
                Ok((r.id(0, AccountId::from_slice, "account id")?, r.int(1)?))
            })
        })
        .await
    }

    async fn own_membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT account_id, role, state FROM members WHERE tenant_id = ?1 AND space_id = ?2 AND account_id = ?3",
                )
                .db()?;
            one(&mut stmt, params![t.as_bytes(), s.as_bytes(), a.as_bytes()], |r| row::member_at(r, 0))
        })
        .await
    }

    async fn membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        let own = self.own_membership(t, s, a).await?;
        if own.is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Banned)) {
            return Ok(own);
        }
        Ok(call(&self.reader, move |conn| parent_members(conn, t, s, Some(a))).await?.pop().or(own))
    }

    async fn account_space_count(
        &self,
        t: TenantId,
        a: AccountId,
        mode: SpaceMode,
        role: u16,
    ) -> Result<u64, StoreError> {
        call(&self.reader, move |conn| {
            let n: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                     WHERE m.tenant_id = ?1 AND m.account_id = ?2 AND m.state = ?3 AND m.role = ?4 AND s.mode = ?5",
                )
                .db()?
                .query_row(
                    params![t.as_bytes(), a.as_bytes(), MemberState::Active.code(), role, mode.code()],
                    |r| r.get(0),
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn account_spaces_since(
        &self,
        t: TenantId,
        a: AccountId,
        since_ms: Option<i64>,
    ) -> Result<AccountFeed, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let now: i64 = tx.query_row(concat!("SELECT ", now_ms!()), [], |r| r.get(0)).db()?;
            let Some(since) = since_ms else { return Ok(AccountFeed { changed: Vec::new(), now_ms: Some(now) }) };
            let mut stmt = tx
                .prepare_cached(
                    "SELECT m.space_id FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                     WHERE m.tenant_id = ?1 AND m.account_id = ?2 AND (m.changed_ms >= ?3 OR s.changed_ms >= ?3)
                     UNION
                     SELECT c.space_id FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
                     WHERE m.tenant_id = ?1 AND m.account_id = ?2 AND (m.changed_ms >= ?3 OR c.changed_ms >= ?3)
                     UNION
                     SELECT space_id FROM space_departures WHERE tenant_id = ?1 AND account_id = ?2 AND at_ms >= ?3
                     ORDER BY 1",
                )
                .db()?;
            let changed = all(&mut stmt, params![t.as_bytes(), a.as_bytes(), since], |r| {
                r.id(0, SpaceId::from_slice, "space id")
            })?;
            Ok(AccountFeed { changed, now_ms: Some(now) })
        })
        .await
    }

    async fn account_space_infos(&self, t: TenantId, a: AccountId) -> Result<Vec<(SpaceInfo, Member)>, StoreError> {
        call(&self.reader, move |conn| {
            let read = |sql: &str| {
                all(
                    &mut *conn.prepare_cached(sql).db()?,
                    params![t.as_bytes(), a.as_bytes(), MemberState::Active.code()],
                    |r| Ok((row::space_at(r, r.id(0, SpaceId::from_slice, "space id")?, 1)?, row::member_at(r, 10)?)),
                )
            };
            let own = read(
                "SELECT s.space_id, s.kind, s.mode, s.status, s.parent, s.seq, s.floor, s.created, s.bytes, s.account_id,
                     m.account_id, m.role, m.state
                     FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                     WHERE m.tenant_id = ?1 AND m.account_id = ?2 AND m.state = ?3",
            )?;
            let children = read(
                "SELECT c.space_id, c.kind, c.mode, c.status, c.parent, c.seq, c.floor, c.created, c.bytes, c.account_id,
                 m.account_id, m.role, m.state
                 FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
                 WHERE m.tenant_id = ?1 AND m.account_id = ?2 AND m.state = ?3
                   AND NOT EXISTS (SELECT 1 FROM members b WHERE b.tenant_id = c.tenant_id AND b.space_id = c.space_id
                     AND b.account_id = m.account_id AND b.state = 5)",
            )?;
            Ok(row::with_children(own, children))
        })
        .await
    }

    async fn space_children(&self, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
        call(&self.reader, move |conn| children(conn, t, s)).await
    }

    async fn known_changes(&self, t: TenantId, s: SpaceId, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        let ids = ids.to_vec();
        call(&self.reader, move |conn| known_all(conn, t, s, ids)).await
    }

    async fn account_spaces_in(
        &self,
        t: TenantId,
        a: AccountId,
        state: MemberState,
    ) -> Result<Vec<(SpaceId, Member)>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT space_id, account_id, role, state FROM members
                     WHERE tenant_id = ?1 AND account_id = ?2 AND state = ?3 ORDER BY space_id",
                )
                .db()?;
            all(&mut stmt, params![t.as_bytes(), a.as_bytes(), state.code()], |r| {
                Ok((r.id(0, SpaceId::from_slice, "space id")?, row::member_at(r, 1)?))
            })
        })
        .await
    }

    async fn blob_attach(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        size: u64,
        a: AccountId,
        now_ms: i64,
        expires_ms: Option<i64>,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            // A file no space holds goes only to the account its upload is bound to (`blob_claim`).
            if !blob_held(&tx, t, blob)? && blob_bind(&tx, t, blob, a)? != a {
                return Err(StoreError::BlobTaken);
            }
            let prior: Option<(Option<i64>, Option<i64>)> = tx
                .prepare_cached(
                    "SELECT released_ms, expires_ms FROM blobs WHERE tenant_id = ?1 AND blob_id = ?2 AND space_id = ?3",
                )
                .db()?
                .query_row(params![t.as_bytes(), blob, s.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
                .db()?;
            // A hold whose retention ended is gone for reads: committing again takes it back, as a released one.
            let still_held = |(released, expires): (Option<i64>, Option<i64>)| {
                released.is_none() && expires.is_none_or(|at| at > now_ms)
            };
            let added = match prior {
                Some(p) if still_held(p) => false,
                Some(_) => {
                    tx.execute(
                        "UPDATE blobs SET released_ms = NULL, account_id = ?4, expires_ms = ?5
                         WHERE tenant_id = ?1 AND blob_id = ?2 AND space_id = ?3",
                        params![t.as_bytes(), blob, s.as_bytes(), a.as_bytes(), expires_ms],
                    )
                    .db()?;
                    true
                }
                None => {
                    tx.execute(
                        "INSERT INTO blobs (tenant_id, blob_id, space_id, size, created_ms, account_id, expires_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![t.as_bytes(), blob, s.as_bytes(), size as i64, now_ms, a.as_bytes(), expires_ms],
                    )
                    .db()?;
                    true
                }
            };
            if added && let Some(at) = expires_ms {
                gc_schedule(&tx, t, blob, at)?;
            }
            if added {
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            // A space holds it now: the upload's binding has done its work.
            tx.execute("DELETE FROM blob_uploaders WHERE tenant_id = ?1 AND blob_id = ?2", params![t.as_bytes(), blob])
                .db()?;
            tx.commit().db()?;
            Ok(added)
        })
        .await
    }

    async fn blob_claim(
        &self,
        t: TenantId,
        blob: [u8; 16],
        a: AccountId,
        gc_due_ms: i64,
    ) -> Result<Option<AccountId>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            gc_schedule(&tx, t, blob, gc_due_ms)?;
            let owner = if blob_held(&tx, t, blob)? { None } else { Some(blob_bind(&tx, t, blob, a)?) };
            tx.commit().db()?;
            Ok(owner)
        })
        .await
    }

    async fn blob_release(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        gc_due_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "UPDATE blobs SET released_ms = ?4
                     WHERE tenant_id = ?1 AND blob_id = ?2 AND space_id = ?3 AND released_ms IS NULL",
                    params![t.as_bytes(), blob, s.as_bytes(), now_ms],
                )
                .db()?;
            if n > 0 {
                gc_schedule(&tx, t, blob, gc_due_ms)?;
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn blob_holders(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<BlobHolder>, StoreError> {
        call(&self.reader, move |conn| {
            type Raw = (Vec<u8>, i64, Option<Vec<u8>>, Option<i64>, Option<i64>);
            let raw: Vec<Raw> = conn
                .prepare_cached(
                    "SELECT space_id, size, account_id, released_ms, expires_ms FROM blobs
                     WHERE tenant_id = ?1 AND blob_id = ?2 ORDER BY space_id",
                )
                .db()?
                .query_map(params![t.as_bytes(), blob], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.into_iter()
                .map(|(s, size, a, released_ms, expires_ms)| {
                    Ok(BlobHolder {
                        space: id(&s, SpaceId::from_slice, "space id")?,
                        size: size as u64,
                        account: a.map(|a| id(&a, AccountId::from_slice, "account id")).transpose()?,
                        released_ms,
                        expires_ms,
                    })
                })
                .collect()
        })
        .await
    }

    async fn blob_purge(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        released_before: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "DELETE FROM blobs WHERE tenant_id = ?1 AND blob_id = ?2 AND space_id = ?3
                     AND released_ms IS NOT NULL AND released_ms <= ?4",
                    params![t.as_bytes(), blob, s.as_bytes(), released_before],
                )
                .db()?;
            if n > 0 {
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn blob_expire(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "DELETE FROM blobs WHERE tenant_id = ?1 AND blob_id = ?2 AND space_id = ?3
                     AND expires_ms IS NOT NULL AND expires_ms <= ?4",
                    params![t.as_bytes(), blob, s.as_bytes(), now_ms],
                )
                .db()?;
            if n > 0 {
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn blob_gc_schedule(&self, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| gc_schedule(conn, t, blob, due_ms)).await
    }

    async fn blob_gc_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<BlobGcDue>, StoreError> {
        call(&self.writer, move |conn| {
            let until = now_ms.saturating_add(lease_ms);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let raw: Vec<(Vec<u8>, Vec<u8>)> = tx
                .prepare_cached("SELECT tenant_id, blob_id FROM blob_gc WHERE due_ms <= ?1 ORDER BY due_ms LIMIT ?2")
                .db()?
                .query_map(params![now_ms, limit], |r| Ok((r.get(0)?, r.get(1)?)))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            let mut out = Vec::with_capacity(raw.len());
            {
                let mut set =
                    tx.prepare_cached("UPDATE blob_gc SET due_ms = ?3 WHERE tenant_id = ?1 AND blob_id = ?2").db()?;
                for (tenant, blob) in raw {
                    set.execute(params![tenant, blob, until]).db()?;
                    out.push(BlobGcDue {
                        tenant: id(&tenant, TenantId::from_slice, "tenant id")?,
                        blob: blob.as_slice().try_into().map_err(|_| corrupt("blob id"))?,
                        leased_until_ms: until,
                    });
                }
            }
            tx.commit().db()?;
            Ok(out)
        })
        .await
    }

    async fn blob_gc_done(&self, t: TenantId, blob: [u8; 16], leased_until_ms: i64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute(
                "DELETE FROM blob_gc WHERE tenant_id = ?1 AND blob_id = ?2 AND due_ms <= ?3",
                params![t.as_bytes(), blob, leased_until_ms],
            )
            .db()?;
            // Unless a new upload moved the schedule, the upload's binding goes with it.
            tx.execute(
                "DELETE FROM blob_uploaders WHERE tenant_id = ?1 AND blob_id = ?2
                 AND NOT EXISTS (SELECT 1 FROM blob_gc WHERE tenant_id = ?1 AND blob_id = ?2)",
                params![t.as_bytes(), blob],
            )
            .db()?;
            tx.commit().db()?;
            Ok(())
        })
        .await
    }

    async fn account_blob_bytes(&self, t: TenantId, a: AccountId) -> Result<u64, StoreError> {
        call(&self.reader, move |conn| {
            let n: i64 = conn
                .prepare_cached(
                    "SELECT coalesce(sum(size), 0) FROM (SELECT max(size) AS size FROM blobs
                       WHERE tenant_id = ?1 AND account_id = ?2 AND released_ms IS NULL GROUP BY blob_id)",
                )
                .db()?
                .query_row(params![t.as_bytes(), a.as_bytes()], |r| r.get(0))
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn account_file_quota(&self, t: TenantId, a: AccountId) -> Result<Option<u64>, StoreError> {
        call(&self.reader, move |conn| {
            let n: Option<i64> = conn
                .prepare_cached("SELECT file_bytes FROM account_quotas WHERE tenant_id = ?1 AND account_id = ?2")
                .db()?
                .query_row(params![t.as_bytes(), a.as_bytes()], |r| r.get(0))
                .optional()
                .db()?;
            Ok(n.map(|n| n as u64))
        })
        .await
    }

    async fn set_account_file_quota(&self, t: TenantId, a: AccountId, bytes: Option<u64>) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            match bytes {
                Some(n) => conn.execute(
                    "INSERT INTO account_quotas (tenant_id, account_id, file_bytes) VALUES (?1, ?2, ?3)
                     ON CONFLICT (tenant_id, account_id) DO UPDATE SET file_bytes = excluded.file_bytes",
                    params![t.as_bytes(), a.as_bytes(), i64::try_from(n).unwrap_or(i64::MAX)],
                ),
                None => conn.execute(
                    "DELETE FROM account_quotas WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                ),
            }
            .db()?;
            Ok(())
        })
        .await
    }

    async fn space_limits(&self, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
        call(&self.reader, move |conn| read_limits(conn, t, s)).await
    }

    async fn set_space_limits(&self, t: TenantId, s: SpaceId, limits: &SpaceLimits) -> Result<(), StoreError> {
        let rows = limits.to_rows();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let key = params![t.as_bytes(), s.as_bytes()];
            tx.execute("DELETE FROM space_limits WHERE tenant_id = ?1 AND space_id = ?2", key).db()?;
            for (item, cap) in rows {
                tx.prepare_cached("INSERT INTO space_limits (tenant_id, space_id, item, cap) VALUES (?1, ?2, ?3, ?4)")
                    .db()?
                    .execute(params![t.as_bytes(), s.as_bytes(), item, cap])
                    .db()?;
            }
            tx.commit().db()
        })
        .await
    }

    async fn account_limits(&self, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
        call(&self.reader, move |conn| read_account_limits(conn, t, a)).await
    }

    async fn set_account_limits(&self, t: TenantId, a: AccountId, limits: &AccountLimits) -> Result<(), StoreError> {
        let rows = limits.to_rows();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = params![t.as_bytes(), a.as_bytes()];
            tx.execute("DELETE FROM account_limits WHERE tenant_id = ?1 AND account_id = ?2", key).db()?;
            for (item, cap) in rows {
                tx.prepare_cached(
                    "INSERT INTO account_limits (tenant_id, account_id, item, cap) VALUES (?1, ?2, ?3, ?4)",
                )
                .db()?
                .execute(params![t.as_bytes(), a.as_bytes(), item, cap])
                .db()?;
            }
            tx.commit().db()
        })
        .await
    }

    async fn account_usage(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        call(&self.reader, move |conn| read_usage(conn, t, a)).await
    }

    async fn account_usage_rebuild(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            rebuild_usage(&tx, t, a)?;
            let usage = read_usage(&tx, t, a)?;
            tx.commit().db()?;
            Ok(usage)
        })
        .await
    }

    async fn set_space_account(
        &self,
        t: TenantId,
        s: SpaceId,
        account: Option<AccountId>,
    ) -> Result<Option<AccountId>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            if info.account == account {
                return Ok(account);
            }
            let held = space_usage(&tx, t, s, info.bytes)?;
            if let Some(a) = info.account {
                let gone: Vec<(i64, i64)> = held.iter().map(|(item, n)| (*item, -n)).collect();
                add_usage(&tx, t, a, &gone)?;
            }
            if let Some(a) = account {
                add_usage(&tx, t, a, &held)?;
            }
            tx.execute(
                "UPDATE spaces SET account_id = ?3 WHERE tenant_id = ?1 AND space_id = ?2",
                params![t.as_bytes(), s.as_bytes(), account.as_ref().map(AccountId::as_bytes)],
            )
            .db()?;
            tx.commit().db()?;
            Ok(info.account)
        })
        .await
    }

    async fn device_register(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        d: DeviceId,
        sign_key: [u8; 32],
        cert: Vec<u8>,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<DeviceRegistration, StoreError> {
        call(&self.writer, move |conn| {
            // Immediate: it reads, then writes. A deferred transaction would have to upgrade its lock, and with a
            // second process on the same file that upgrade fails with SQLITE_BUSY instead of waiting.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute(
                "INSERT INTO account_identities (tenant_id, account_id, identity, created_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO NOTHING",
                params![t.as_bytes(), a.as_bytes(), identity, now_ms],
            )
            .db()?;
            let pinned: Vec<u8> = tx
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            if pinned != identity {
                return Ok(DeviceRegistration::OtherIdentity);
            }
            let known: Option<(Vec<u8>, Option<i64>)> = tx
                .query_row(
                    "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .db()?;
            let out = match known {
                Some((_, Some(_))) => DeviceRegistration::Revoked,
                Some((key, None)) if key != sign_key => DeviceRegistration::KeyChanged,
                Some(_) => {
                    // The same device re-certified itself (with an ML-KEM key, say): keep the newest certificate.
                    tx.execute(
                        "UPDATE devices SET cert = ?4 WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                        params![t.as_bytes(), a.as_bytes(), d.as_bytes(), cert],
                    )
                    .db()?;
                    DeviceRegistration::Registered
                }
                None => {
                    tx.execute(
                        "INSERT INTO devices (tenant_id, account_id, device_id, sign_key, cert, created_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![t.as_bytes(), a.as_bytes(), d.as_bytes(), sign_key, cert, now_ms],
                    )
                    .db()?;
                    insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO)?;
                    DeviceRegistration::Registered
                }
            };
            tx.commit().db()?;
            Ok(out)
        })
        .await
    }

    async fn device_revoke(
        &self,
        t: TenantId,
        a: AccountId,
        d: DeviceId,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "UPDATE devices SET revoked_ms = ?4
                     WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3 AND revoked_ms IS NULL",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes(), now_ms],
                )
                .db()?;
            tx.execute(
                "DELETE FROM push_targets WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                params![t.as_bytes(), a.as_bytes(), d.as_bytes()],
            )
            .db()?;
            if n > 0 {
                insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn account_erase(
        &self,
        t: TenantId,
        a: AccountId,
        window_key: String,
        existed: bool,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = params![t.as_bytes(), a.as_bytes()];
            let mut n = usize::from(existed);
            n +=
                tx.execute("UPDATE spaces SET account_id = NULL WHERE tenant_id = ?1 AND account_id = ?2", key).db()?;
            for table in ACCOUNT_TABLES {
                n += tx.execute(&format!("DELETE FROM {table} WHERE tenant_id = ?1 AND account_id = ?2"), key).db()?;
            }
            let gone = tx
                .prepare_cached("SELECT stream, 1, version FROM windows WHERE tenant_id = ?1 AND key = ?2")
                .db()?
                .query_map(params![t.as_bytes(), window_key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .db()?
                .collect::<Result<Vec<_>, _>>()
                .db()?;
            raise_windows(&tx, t, &gone)?;
            n += tx
                .execute("DELETE FROM windows WHERE tenant_id = ?1 AND key = ?2", params![t.as_bytes(), window_key])
                .db()?;
            n += tx.execute("UPDATE blobs SET account_id = NULL WHERE tenant_id = ?1 AND account_id = ?2", key).db()?;
            n += tx.execute("DELETE FROM space_invites WHERE tenant_id = ?1 AND claimed_by = ?2", key).db()?;
            // Its devices stay bound, to no account, so no other account takes their ids.
            n += tx
                .execute(
                    "UPDATE space_authors SET account_id = ?3 WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes(), AccountId::nil().as_bytes()],
                )
                .db()?;
            // Its uploads no space holds yet stay bound, to no account, so nobody takes their bytes before collection.
            n += tx
                .execute(
                    "UPDATE blob_uploaders SET account_id = ?3 WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes(), AccountId::nil().as_bytes()],
                )
                .db()?;
            if n > 0 {
                insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn push_target_put(
        &self,
        t: TenantId,
        a: AccountId,
        p: &PushTarget,
        max_per_device: u32,
    ) -> Result<bool, StoreError> {
        let p = p.clone();
        call(&self.writer, move |conn| {
            // One writer, in an immediate transaction: the count and the insert can't interleave with another put.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let others: i64 = tx
                .query_row(
                    "SELECT count(*) FROM push_targets
                     WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3 AND target_id <> ?4",
                    params![t.as_bytes(), a.as_bytes(), p.device.as_bytes(), p.id],
                    |r| r.get(0),
                )
                .db()?;
            if others >= i64::from(max_per_device) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO push_targets (tenant_id, account_id, device_id, target_id, platform, token, topic, kind,
                                           updated_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (tenant_id, account_id, device_id, target_id) DO UPDATE SET platform = excluded.platform,
                     token = excluded.token, topic = excluded.topic, kind = excluded.kind,
                     updated_ms = excluded.updated_ms",
                params![
                    t.as_bytes(),
                    a.as_bytes(),
                    p.device.as_bytes(),
                    p.id,
                    p.platform,
                    p.token,
                    p.topic,
                    p.kind,
                    p.updated_ms
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn push_target_delete(&self, t: TenantId, a: AccountId, d: DeviceId, id: &str) -> Result<bool, StoreError> {
        let id = id.to_owned();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM push_targets
                     WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3 AND target_id = ?4",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes(), id],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn push_targets(&self, t: TenantId, a: AccountId) -> Result<Vec<PushTarget>, StoreError> {
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT {PUSH_COLUMNS} FROM push_targets WHERE tenant_id = ?1 AND account_id = ?2
                 ORDER BY device_id, target_id"
            );
            all(&mut *conn.prepare_cached(&sql).db()?, params![t.as_bytes(), a.as_bytes()], |r| row::push_target(r))
        })
        .await
    }

    async fn notify_enqueue(&self, t: TenantId, payload: Vec<u8>, now_ms: i64) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES (?1, ?2, ?2, ?3)",
                params![t.as_bytes(), now_ms, payload],
            )
            .db()?;
            u64::try_from(conn.last_insert_rowid()).map_err(|_| corrupt("notify job id"))
        })
        .await
    }

    async fn notify_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<NotifyJob>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let jobs = {
                let sql = format!(
                    "UPDATE notify_jobs SET due_ms = ?2, attempts = attempts + 1
                     WHERE job_id IN (SELECT job_id FROM notify_jobs WHERE due_ms <= ?1 ORDER BY due_ms, job_id
                                      LIMIT ?3)
                     RETURNING {NOTIFY_COLUMNS}"
                );
                let mut stmt = tx.prepare_cached(&sql).db()?;
                all(&mut stmt, params![now_ms, now_ms.saturating_add(lease_ms), i64::from(limit)], |r| {
                    row::notify_job(r)
                })?
            };
            tx.commit().db()?;
            let mut jobs = jobs;
            jobs.sort_by_key(|j| j.id);
            Ok(jobs)
        })
        .await
    }

    async fn notify_finish(
        &self,
        id: u64,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let gone = tx.execute("DELETE FROM notify_jobs WHERE job_id = ?1", params![sql_u64(id)]).db()? > 0;
            if gone && !events.is_empty() {
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            tx.commit().db()?;
            Ok(gone)
        })
        .await
    }

    async fn notify_retry(
        &self,
        id: u64,
        due_ms: i64,
        payload: Vec<u8>,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "UPDATE notify_jobs SET due_ms = ?2, payload = ?3 WHERE job_id = ?1",
                    params![sql_u64(id), due_ms, payload],
                )
                .db()?;
            if n > 0 && !events.is_empty() {
                let head = read_space(&tx, t, s)?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head)?;
            }
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn scheduled_put(&self, s: &ScheduledNotify, max_per_account: u32) -> Result<bool, StoreError> {
        let s = s.clone();
        call(&self.writer, move |conn| {
            // One writer, in an immediate transaction: the count and the insert can't interleave with another put.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let others: i64 = tx
                .query_row(
                    "SELECT count(*) FROM scheduled_notify WHERE tenant_id = ?1 AND account_id = ?2 AND name <> ?3",
                    params![s.tenant.as_bytes(), s.account.as_bytes(), s.name],
                    |r| r.get(0),
                )
                .db()?;
            if others >= i64::from(max_per_account) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO scheduled_notify (tenant_id, account_id, name, space_id, due_ms, silence_ms, generation,
                                               created_ms, payload, channel, heard_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10)
                 ON CONFLICT (tenant_id, account_id, name) DO UPDATE SET space_id = excluded.space_id,
                     due_ms = excluded.due_ms, silence_ms = excluded.silence_ms,
                     generation = scheduled_notify.generation + 1, payload = excluded.payload,
                     channel = excluded.channel, heard_ms = excluded.heard_ms",
                params![
                    s.tenant.as_bytes(),
                    s.account.as_bytes(),
                    s.name,
                    s.space.as_bytes(),
                    s.due_ms,
                    s.silence_ms,
                    s.created_ms,
                    s.payload,
                    s.channel,
                    s.heard_ms
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn scheduled_get(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
    ) -> Result<Option<ScheduledNotify>, StoreError> {
        let name = name.to_owned();
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE tenant_id = ?1 AND account_id = ?2 AND name = ?3"
            );
            one(&mut *conn.prepare_cached(&sql).db()?, params![t.as_bytes(), a.as_bytes(), name], |r| {
                row::scheduled(r)
            })
        })
        .await
    }

    async fn scheduled_list(&self, t: TenantId, a: AccountId) -> Result<Vec<ScheduledNotify>, StoreError> {
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE tenant_id = ?1 AND account_id = ?2 ORDER BY name"
            );
            all(&mut *conn.prepare_cached(&sql).db()?, params![t.as_bytes(), a.as_bytes()], |r| row::scheduled(r))
        })
        .await
    }

    async fn scheduled_extend(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
        generation: i64,
        due_ms: i64,
    ) -> Result<bool, StoreError> {
        let name = name.to_owned();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "UPDATE scheduled_notify SET due_ms = ?4, generation = generation + 1
                     WHERE tenant_id = ?1 AND account_id = ?2 AND name = ?3 AND generation = ?5",
                    params![t.as_bytes(), a.as_bytes(), name, due_ms, generation],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn scheduled_heard(
        &self,
        t: TenantId,
        a: AccountId,
        space: SpaceId,
        channel: &str,
        heard_ms: i64,
    ) -> Result<Option<i64>, StoreError> {
        let channel = channel.to_owned();
        call(&self.writer, move |conn| {
            let key = params![t.as_bytes(), a.as_bytes(), space.as_bytes(), channel, heard_ms];
            conn.execute(
                "UPDATE scheduled_notify SET heard_ms = ?5
                 WHERE tenant_id = ?1 AND account_id = ?2 AND space_id = ?3 AND channel = ?4 AND silence_ms > 0
                   AND heard_ms < ?5",
                key,
            )
            .db()?;
            conn.query_row(
                "SELECT min(silence_ms) FROM scheduled_notify
                 WHERE tenant_id = ?1 AND account_id = ?2 AND space_id = ?3 AND channel = ?4 AND silence_ms > 0",
                params![t.as_bytes(), a.as_bytes(), space.as_bytes(), channel],
                |r| r.get(0),
            )
            .db()
        })
        .await
    }

    async fn scheduled_cancel(&self, t: TenantId, a: AccountId, name: &str) -> Result<bool, StoreError> {
        let name = name.to_owned();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM scheduled_notify WHERE tenant_id = ?1 AND account_id = ?2 AND name = ?3",
                    params![t.as_bytes(), a.as_bytes(), name],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn scheduled_lease(
        &self,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> Result<Vec<ScheduledNotify>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let mut due = {
                let sql = format!(
                    "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE due_ms <= ?1 ORDER BY due_ms LIMIT ?2"
                );
                let mut stmt = tx.prepare_cached(&sql).db()?;
                all(&mut stmt, params![now_ms, i64::from(limit)], |r| row::scheduled(r))?
            };
            let until = now_ms.saturating_add(lease_ms);
            for s in &mut due {
                tx.execute(
                    "UPDATE scheduled_notify SET due_ms = ?4 WHERE tenant_id = ?1 AND account_id = ?2 AND name = ?3",
                    params![s.tenant.as_bytes(), s.account.as_bytes(), s.name, until],
                )
                .db()?;
                s.due_ms = until;
            }
            tx.commit().db()?;
            Ok(due)
        })
        .await
    }

    async fn scheduled_fire(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
        generation: i64,
        notify: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let name = name.to_owned();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx
                .execute(
                    "DELETE FROM scheduled_notify
                     WHERE tenant_id = ?1 AND account_id = ?2 AND name = ?3 AND generation = ?4
                       AND heard_ms + silence_ms <= ?5",
                    params![t.as_bytes(), a.as_bytes(), name, generation, now_ms],
                )
                .db()?;
            if n == 0 {
                return Ok(false);
            }
            if let Some(payload) = notify {
                tx.execute(
                    "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES (?1, ?2, ?2, ?3)",
                    params![t.as_bytes(), now_ms, payload],
                )
                .db()?;
            }
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn device_key(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        call(&self.reader, move |conn| {
            let key: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT sign_key FROM devices
                     WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3 AND revoked_ms IS NULL",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes()],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            key.map(|k| <[u8; 32]>::try_from(k.as_slice()).map_err(|_| StoreError::Corrupt("device key".into())))
                .transpose()
        })
        .await
    }

    async fn space_authors(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        call(&self.reader, move |conn| {
            let after = after.map_or_else(Vec::new, |d| d.as_bytes().to_vec());
            let mut st = conn
                .prepare_cached(
                    "SELECT device_id, account_id FROM space_authors
                     WHERE tenant_id = ?1 AND space_id = ?2 AND device_id > ?3 AND account_id <> ?5
                     ORDER BY device_id LIMIT ?4",
                )
                .db()?;
            let nil = AccountId::nil();
            let rows = st
                .query_map(params![t.as_bytes(), s.as_bytes(), after, i64::from(limit), nil.as_bytes()], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .db()?;
            rows.map(|r| {
                let (d, a) = r.db()?;
                space_author(&d, &a)
            })
            .collect()
        })
        .await
    }

    async fn space_authors_of(
        &self,
        t: TenantId,
        s: SpaceId,
        devices: &[DeviceId],
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        let devices = devices.to_vec();
        call(&self.reader, move |conn| {
            Ok(authors_of(conn, t, s, &devices)?.into_iter().filter(|a| a.account != AccountId::nil()).collect())
        })
        .await
    }

    async fn account_devices(&self, t: TenantId, a: AccountId) -> Result<Vec<AccountDevice>, StoreError> {
        call(&self.reader, move |conn| {
            let mut st = conn
                .prepare(
                    "SELECT device_id, cert, created_ms, revoked_ms FROM devices
                     WHERE tenant_id = ?1 AND account_id = ?2 ORDER BY created_ms, device_id",
                )
                .db()?;
            let rows = st
                .query_map(params![t.as_bytes(), a.as_bytes()], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                    ))
                })
                .db()?;
            rows.map(|r| {
                let (d, cert, created_ms, revoked_ms) = r.db()?;
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(d.as_slice()).map_err(|_| corrupt("device id"))?);
                Ok(AccountDevice { device, cert, created_ms, revoked_ms })
            })
            .collect()
        })
        .await
    }

    async fn device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<StoredDevice>, StoreError> {
        call(&self.reader, move |conn| {
            let row: Option<(Vec<u8>, Option<i64>)> = conn
                .query_row(
                    "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .db()?;
            row.map(|(key, revoked_ms)| {
                let sign_key = <[u8; 32]>::try_from(key.as_slice()).map_err(|_| corrupt("device key"))?;
                Ok(StoredDevice { sign_key, revoked_ms })
            })
            .transpose()
        })
        .await
    }

    async fn window_put(
        &self,
        t: TenantId,
        stream: &str,
        key: &str,
        s: SpaceId,
        ids: &[RecordKey],
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        let (stream, key) = (stream.to_owned(), key.to_owned());
        let list = teisync_storage::window_ids(ids);
        call(&self.writer, move |conn| {
            let v: i64 = conn
                .query_row(
                    "INSERT INTO windows (tenant_id, stream, key, space_id, version, ids, updated_ms)
                     VALUES (?1, ?2, ?3, ?4,
                             max(?6, 1 + coalesce((SELECT version FROM windows WHERE tenant_id = ?1 AND stream = ?2
                                                   AND key = '' AND ?3 <> ''), 0)),
                             ?5, ?6)
                     ON CONFLICT (tenant_id, stream, key) DO UPDATE
                     SET space_id = excluded.space_id, ids = excluded.ids, updated_ms = excluded.updated_ms,
                         version = max(windows.version + 1, excluded.version)
                     RETURNING version",
                    params![t.as_bytes(), stream, key, s.as_bytes(), list, now_ms],
                    |r| r.get(0),
                )
                .db()?;
            Ok(v as u64)
        })
        .await
    }

    async fn window_get(&self, t: TenantId, stream: &str, key: &str) -> Result<Option<StoredWindow>, StoreError> {
        let (stream, key) = (stream.to_owned(), key.to_owned());
        call(&self.reader, move |conn| {
            let row: Option<(Vec<u8>, i64, Vec<u8>)> = conn
                .query_row(
                    "SELECT space_id, version, ids FROM windows WHERE tenant_id = ?1 AND stream = ?2 AND key = ?3",
                    params![t.as_bytes(), stream, key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .db()?;
            row.map(|(space, version, ids)| {
                Ok(StoredWindow {
                    space: SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                    version: version as u64,
                    ids: teisync_storage::window_ids_from(&ids)?,
                })
            })
            .transpose()
        })
        .await
    }

    async fn recovery_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
    ) -> Result<bool, StoreError> {
        let method = method.to_owned();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let pinned: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (tenant_id, account_id, method) DO UPDATE SET envelope = excluded.envelope",
                params![t.as_bytes(), a.as_bytes(), method, envelope],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn session_create(&self, t: TenantId, s: NewSession, now_ms: u64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute(
                "DELETE FROM sessions WHERE tenant_id = ?1 AND expires_ms <= ?2",
                params![t.as_bytes(), i64::try_from(now_ms).unwrap_or(i64::MAX)],
            )
            .db()?;
            tx.execute(
                "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    t.as_bytes(),
                    s.hash,
                    s.family,
                    s.account.as_bytes(),
                    s.device.map(|d| d.as_bytes().to_vec()),
                    i64::try_from(s.expires_at_ms).unwrap_or(i64::MAX)
                ],
            )
            .db()?;
            tx.commit().db()
        })
        .await
    }

    async fn session_rotate(
        &self,
        t: TenantId,
        old: [u8; 32],
        next: [u8; 32],
        next_expires_at_ms: u64,
        now_ms: u64,
        grace_ms: u64,
    ) -> Result<SessionRotation, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let row: Option<SessionRow> = tx
                .query_row(
                    "SELECT family, account_id, device_id, expires_ms, used FROM sessions
                     WHERE tenant_id = ?1 AND hash = ?2",
                    params![t.as_bytes(), old],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .db()?;
            let Some((family, account, device, expires, used)) = row else { return Ok(SessionRotation::Unknown) };
            if u64::try_from(expires).unwrap_or(0) <= now_ms {
                return Ok(SessionRotation::Unknown);
            }
            if used {
                // A retry within the grace window finds its successor unused and young enough.
                let successor: Option<i64> = tx
                    .query_row(
                        "SELECT expires_ms FROM sessions
                         WHERE tenant_id = ?1 AND hash = ?2 AND family = ?3 AND used = 0 AND expires_ms >= ?4
                           AND expires_ms > ?5",
                        params![
                            t.as_bytes(),
                            next,
                            family,
                            i64::try_from(next_expires_at_ms.saturating_sub(grace_ms)).unwrap_or(i64::MAX),
                            i64::try_from(now_ms).unwrap_or(i64::MAX)
                        ],
                        |r| r.get(0),
                    )
                    .optional()
                    .db()?;
                if let Some(expires) = successor {
                    let (account, device) = session_owner(&account, device.as_deref())?;
                    return Ok(SessionRotation::Repeated {
                        family: session_family(&family)?,
                        account,
                        device,
                        expires_at_ms: u64::try_from(expires).unwrap_or(0),
                    });
                }
                tx.execute("DELETE FROM sessions WHERE tenant_id = ?1 AND family = ?2", params![t.as_bytes(), family])
                    .db()?;
                tx.commit().db()?;
                return Ok(SessionRotation::Reused);
            }
            tx.execute("UPDATE sessions SET used = 1 WHERE tenant_id = ?1 AND hash = ?2", params![t.as_bytes(), old])
                .db()?;
            tx.execute(
                "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    t.as_bytes(),
                    next,
                    family,
                    account,
                    device,
                    i64::try_from(next_expires_at_ms).unwrap_or(i64::MAX)
                ],
            )
            .db()?;
            tx.commit().db()?;
            let (account, device) = session_owner(&account, device.as_deref())?;
            Ok(SessionRotation::Rotated { account, device, family: session_family(&family)? })
        })
        .await
    }

    async fn session_end_account(&self, t: TenantId, a: AccountId, unbound_only: bool) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = ?1 AND account_id = ?2 AND (NOT ?3 OR device_id IS NULL)",
                    params![t.as_bytes(), a.as_bytes(), unbound_only],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn session_end_device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                    params![t.as_bytes(), a.as_bytes(), d.as_bytes()],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn api_key_create(&self, k: ApiKeyRow) -> Result<(), StoreError> {
        call(&self.writer, move |conn| insert_api_key(conn, &k)).await
    }

    async fn api_key_rotate(
        &self,
        t: TenantId,
        old: [u8; 16],
        new: ApiKeyRow,
        old_ends_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let select = format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ?1 AND id = ?2");
            let current = {
                let mut stmt = tx.prepare_cached(&select).db()?;
                one(&mut stmt, params![t.as_bytes(), old], |r| row::api_key(r))?
            };
            if !current.is_some_and(|k| k.live_at(now_ms)) {
                return Ok(None);
            }
            insert_api_key(&tx, &new)?;
            tx.execute(
                "UPDATE api_keys SET ended_ms = MIN(COALESCE(ended_ms, ?3), ?3) WHERE tenant_id = ?1 AND id = ?2",
                params![t.as_bytes(), old, old_ends_ms],
            )
            .db()?;
            let ended = {
                let mut stmt = tx.prepare_cached(&select).db()?;
                one(&mut stmt, params![t.as_bytes(), old], |r| row::api_key(r))?
            };
            tx.commit().db()?;
            ended.ok_or_else(|| corrupt("API key")).map(Some)
        })
        .await
    }

    async fn api_key(&self, id: [u8; 16]) -> Result<Option<ApiKeyRow>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt =
                conn.prepare_cached(&format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE id = ?1")).db()?;
            one(&mut stmt, params![id], |r| row::api_key(r))
        })
        .await
    }

    async fn api_keys(&self, t: TenantId, a: Option<AccountId>, limit: u32) -> Result<Vec<ApiKeyRow>, StoreError> {
        call(&self.reader, move |conn| {
            // A NULL account matches every key of the tenant.
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ?1 AND (?2 IS NULL OR account_id = ?2)
                     ORDER BY created_ms DESC, id LIMIT ?3"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), a.as_ref().map(AccountId::as_bytes), limit], |r| row::api_key(r))
        })
        .await
    }

    async fn api_key_end(&self, t: TenantId, id: [u8; 16], at_ms: i64) -> Result<Option<ApiKeyRow>, StoreError> {
        call(&self.writer, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "UPDATE api_keys SET ended_ms = MIN(COALESCE(ended_ms, ?3), ?3) WHERE tenant_id = ?1 AND id = ?2
                     RETURNING {API_KEY_COLUMNS}"
                ))
                .db()?;
            one(&mut stmt, params![t.as_bytes(), id, at_ms], |r| row::api_key(r))
        })
        .await
    }

    async fn support_create(&self, r: SupportRequest) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            conn.execute(
                &format!(
                    "INSERT INTO support_requests ({SUPPORT_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
                ),
                params![
                    r.id,
                    r.tenant.as_bytes(),
                    r.account.as_bytes(),
                    r.device.as_bytes(),
                    r.operator,
                    r.reason,
                    r.read_only,
                    r.ttl_ms,
                    r.created_ms,
                    r.expires_ms,
                    r.state.code(),
                    r.decided_ms,
                    r.ends_ms,
                    r.request_hash,
                    r.token_hash,
                    r.used_ms
                ],
            )
            .db()?;
            Ok(())
        })
        .await
    }

    async fn support_request(&self, id: [u8; 16]) -> Result<Option<SupportRequest>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt =
                conn.prepare_cached(&format!("SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE id = ?1")).db()?;
            one(&mut stmt, params![id], |r| row::support_request(r))
        })
        .await
    }

    async fn support_requests(
        &self,
        t: TenantId,
        a: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<SupportRequest>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE tenant_id = ?1 AND (?2 IS NULL OR account_id = ?2)
                     ORDER BY created_ms DESC, id LIMIT ?3"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), a.as_ref().map(AccountId::as_bytes), limit], |r| {
                row::support_request(r)
            })
        })
        .await
    }

    async fn support_update(
        &self,
        t: TenantId,
        id: [u8; 16],
        change: SupportChange,
        now_ms: i64,
    ) -> Result<Option<SupportRequest>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let current = {
                let mut stmt = tx
                    .prepare_cached(&format!(
                        "SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE tenant_id = ?1 AND id = ?2"
                    ))
                    .db()?;
                one(&mut stmt, params![t.as_bytes(), id], |r| row::support_request(r))?
            };
            let Some(next) = current.and_then(|r| r.apply(&change, now_ms)) else { return Ok(None) };
            tx.execute(
                "UPDATE support_requests SET state = ?3, decided_ms = ?4, ends_ms = ?5, token_hash = ?6, used_ms = ?7
                 WHERE tenant_id = ?1 AND id = ?2",
                params![
                    t.as_bytes(),
                    id,
                    next.state.code(),
                    next.decided_ms,
                    next.ends_ms,
                    next.token_hash,
                    next.used_ms
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(Some(next))
        })
        .await
    }

    async fn session_revoke(&self, t: TenantId, token: [u8; 32]) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = ?1 AND family =
                       (SELECT family FROM sessions WHERE tenant_id = ?1 AND hash = ?2)",
                    params![t.as_bytes(), token],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn link_create(
        &self,
        t: TenantId,
        a: AccountId,
        link: DeviceLink,
        max_open: u32,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = params![t.as_bytes(), a.as_bytes(), now_ms];
            tx.execute("DELETE FROM device_links WHERE tenant_id = ?1 AND account_id = ?2 AND expires_ms <= ?3", key)
                .db()?;
            let open: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM device_links WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            if open >= i64::from(max_open) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO device_links (tenant_id, account_id, link_id, public, commitment, created_ms, expires_ms, pq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    t.as_bytes(),
                    a.as_bytes(),
                    link.id,
                    link.public,
                    link.commitment,
                    link.created_ms,
                    link.expires_ms,
                    link.pq
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn links(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<DeviceLink>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {LINK_COLUMNS} FROM device_links WHERE tenant_id = ?1 AND account_id = ?2 AND expires_ms > ?3
                     ORDER BY created_ms, link_id"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), a.as_bytes(), now_ms], |r| row::link(r))
        })
        .await
    }

    async fn link(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        now_ms: i64,
    ) -> Result<Option<DeviceLink>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {LINK_COLUMNS} FROM device_links
                     WHERE tenant_id = ?1 AND account_id = ?2 AND link_id = ?3 AND expires_ms > ?4"
                ))
                .db()?;
            one(&mut stmt, params![t.as_bytes(), a.as_bytes(), id, now_ms], |r| row::link(r))
        })
        .await
    }

    async fn link_step(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let (col, after) = step.columns();
        let after = after.map_or_else(String::new, |c| format!(" AND {c} IS NOT NULL"));
        let sql = format!(
            "UPDATE device_links SET {col} = ?5
             WHERE tenant_id = ?1 AND account_id = ?2 AND link_id = ?3 AND expires_ms > ?4 AND {col} IS NULL{after}"
        );
        call(&self.writer, move |conn| {
            let n = conn.execute(&sql, params![t.as_bytes(), a.as_bytes(), id, now_ms, value]).db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn link_delete(&self, t: TenantId, a: AccountId, id: [u8; 16]) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM device_links WHERE tenant_id = ?1 AND account_id = ?2 AND link_id = ?3",
                    params![t.as_bytes(), a.as_bytes(), id],
                )
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn ask_create(&self, t: TenantId, ask: ContactAsk, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let owner = params![t.as_bytes(), ask.owner.as_bytes()];
            tx.execute(
                "DELETE FROM contact_asks WHERE tenant_id = ?1 AND account_id = ?2 AND expires_ms <= ?3",
                params![t.as_bytes(), ask.owner.as_bytes(), now_ms],
            )
            .db()?;
            let open: i64 = tx
                .query_row("SELECT COUNT(*) FROM contact_asks WHERE tenant_id = ?1 AND account_id = ?2", owner, |r| {
                    r.get(0)
                })
                .db()?;
            if open >= i64::from(max_open) {
                return Ok(false);
            }
            let l = &ask.link;
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO contact_asks
                     (tenant_id, link_id, account_id, contact_id, public, commitment, created_ms, expires_ms, pq)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        t.as_bytes(),
                        l.id,
                        ask.owner.as_bytes(),
                        ask.contact.as_bytes(),
                        l.public,
                        l.commitment,
                        l.created_ms,
                        l.expires_ms,
                        l.pq
                    ],
                )
                .db()?;
            tx.commit().db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn asks(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<ContactAsk>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks
                     WHERE tenant_id = ?1 AND (account_id = ?2 OR contact_id = ?2) AND expires_ms > ?3
                     ORDER BY created_ms, link_id"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), a.as_bytes(), now_ms], |r| row::contact_ask(r))
        })
        .await
    }

    async fn ask(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ContactAsk>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks WHERE tenant_id = ?1 AND link_id = ?2 AND expires_ms > ?3"
                ))
                .db()?;
            one(&mut stmt, params![t.as_bytes(), id, now_ms], |r| row::contact_ask(r))
        })
        .await
    }

    async fn ask_step(
        &self,
        t: TenantId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let (col, after) = step.columns();
        let after = after.map_or_else(String::new, |c| format!(" AND {c} IS NOT NULL"));
        let sql = format!(
            "UPDATE contact_asks SET {col} = ?4
             WHERE tenant_id = ?1 AND link_id = ?2 AND expires_ms > ?3 AND {col} IS NULL{after}"
        );
        call(&self.writer, move |conn| {
            let n = conn.execute(&sql, params![t.as_bytes(), id, now_ms, value]).db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn ask_delete(&self, t: TenantId, id: [u8; 16]) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute("DELETE FROM contact_asks WHERE tenant_id = ?1 AND link_id = ?2", params![t.as_bytes(), id])
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invite_create(&self, t: TenantId, i: SpaceInvite, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let space = params![t.as_bytes(), i.space.as_bytes()];
            tx.execute(
                "DELETE FROM space_invites WHERE tenant_id = ?1 AND space_id = ?2 AND expires_ms <= ?3",
                params![t.as_bytes(), i.space.as_bytes(), now_ms],
            )
            .db()?;
            let open: i64 = tx
                .query_row("SELECT COUNT(*) FROM space_invites WHERE tenant_id = ?1 AND space_id = ?2", space, |r| {
                    r.get(0)
                })
                .db()?;
            let taken: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM space_invites WHERE tenant_id = ?1 AND invite_id = ?2",
                    params![t.as_bytes(), i.id],
                    |r| r.get(0),
                )
                .db()?;
            if open >= i64::from(max_open) || taken > 0 {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO space_invites
                   (tenant_id, invite_id, space_id, account_id, created_ms, expires_ms, epoch, offer, escrow)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    t.as_bytes(),
                    i.id,
                    i.space.as_bytes(),
                    i.created_by.as_bytes(),
                    i.created_ms,
                    i.expires_ms,
                    i64::from(i.epoch),
                    i.offer,
                    i.escrow
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn invite(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<SpaceInvite>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = ?1 AND invite_id = ?2 AND expires_ms > ?3"
                ))
                .db()?;
            one(&mut stmt, params![t.as_bytes(), id, now_ms], |r| row::invite(r))
        })
        .await
    }

    async fn invite_claim(&self, t: TenantId, id: [u8; 16], a: AccountId, now_ms: i64) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "UPDATE space_invites SET claimed_by = ?3
                     WHERE tenant_id = ?1 AND invite_id = ?2 AND expires_ms > ?4 AND (claimed_by IS NULL OR claimed_by = ?3)",
                    params![t.as_bytes(), id, a.as_bytes(), now_ms],
                )
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invites(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<SpaceInvite>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = ?1 AND space_id = ?2 AND expires_ms > ?3
                     ORDER BY created_ms, invite_id"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), s.as_bytes(), now_ms], |r| row::invite(r))
        })
        .await
    }

    async fn invite_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM space_invites WHERE tenant_id = ?1 AND space_id = ?2 AND invite_id = ?3",
                    params![t.as_bytes(), s.as_bytes(), id],
                )
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn share_create(
        &self,
        t: TenantId,
        l: ShareLink,
        body: Vec<u8>,
        max_live: u32,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute(
                "DELETE FROM share_links WHERE tenant_id = ?1 AND space_id = ?2 AND expires_ms <= ?3",
                params![t.as_bytes(), l.space.as_bytes(), now_ms],
            )
            .db()?;
            let live: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM share_links WHERE tenant_id = ?1 AND space_id = ?2",
                    params![t.as_bytes(), l.space.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            if live >= i64::from(max_live) {
                return Ok(false);
            }
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO share_links
                       (tenant_id, link_id, space_id, account_id, created_ms, expires_ms, max_opens, opens, pin_check,
                        pin_failures, body, live_channel, live_proof)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        t.as_bytes(),
                        l.id,
                        l.space.as_bytes(),
                        l.created_by.as_bytes(),
                        l.created_ms,
                        l.expires_ms,
                        l.max_opens_column(),
                        i64::from(l.opens),
                        l.pin_check.as_ref().map(|p| &p[..]),
                        i64::from(l.pin_failures),
                        body,
                        l.live_channel_column(),
                        l.live_proof_column()
                    ],
                )
                .db()?;
            tx.commit().db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn share(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ShareLink>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ?1 AND link_id = ?2 AND expires_ms > ?3"
                ))
                .db()?;
            one(&mut stmt, params![t.as_bytes(), id, now_ms], |r| row::share_link(r))
        })
        .await
    }

    async fn shares(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<ShareLink>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ?1 AND space_id = ?2 AND expires_ms > ?3
                     ORDER BY created_ms, link_id"
                ))
                .db()?;
            all(&mut stmt, params![t.as_bytes(), s.as_bytes(), now_ms], |r| row::share_link(r))
        })
        .await
    }

    async fn share_open(
        &self,
        t: TenantId,
        id: [u8; 16],
        pin: Option<[u8; 32]>,
        max_pin_failures: u32,
        now_ms: i64,
    ) -> Result<ShareOpen, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = params![t.as_bytes(), id];
            let link = {
                let mut stmt = tx
                    .prepare_cached(&format!(
                        "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ?1 AND link_id = ?2"
                    ))
                    .db()?;
                one(&mut stmt, key, |r| row::share_link(r))?
            };
            let Some(link) = link else { return Ok(ShareOpen::Gone) };
            let out = match link.gate(pin.as_ref(), max_pin_failures, now_ms) {
                ShareGate::Gone => return Ok(ShareOpen::Gone),
                ShareGate::NeedsPin => return Ok(ShareOpen::NeedsPin),
                ShareGate::WrongPin => {
                    tx.execute(
                        "UPDATE share_links SET pin_failures = pin_failures + 1 WHERE tenant_id = ?1 AND link_id = ?2",
                        key,
                    )
                    .db()?;
                    ShareOpen::WrongPin { left: max_pin_failures.saturating_sub(link.pin_failures.saturating_add(1)) }
                }
                ShareGate::Open => {
                    let body: Vec<u8> = tx
                        .query_row("SELECT body FROM share_links WHERE tenant_id = ?1 AND link_id = ?2", key, |r| {
                            r.get(0)
                        })
                        .db()?;
                    let spent = link.max_opens.is_some_and(|max| link.opens.saturating_add(1) >= max);
                    tx.execute(
                        "UPDATE share_links SET opens = opens + 1, body = CASE WHEN ?3 THEN X'' ELSE body END
                         WHERE tenant_id = ?1 AND link_id = ?2",
                        params![t.as_bytes(), id, spent],
                    )
                    .db()?;
                    ShareOpen::Opened(body)
                }
            };
            tx.commit().db()?;
            Ok(out)
        })
        .await
    }

    async fn share_purge(&self, t: TenantId, now_ms: i64, limit: u32) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM share_links WHERE tenant_id = ?1 AND link_id IN
                       (SELECT link_id FROM share_links WHERE tenant_id = ?1 AND expires_ms <= ?2 LIMIT ?3)",
                    params![t.as_bytes(), now_ms, i64::from(limit)],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn share_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM share_links WHERE tenant_id = ?1 AND space_id = ?2 AND link_id = ?3",
                    params![t.as_bytes(), s.as_bytes(), id],
                )
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn recovery_put_capped(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        method: &str,
        envelope: Vec<u8>,
        prefix: &str,
        max: u32,
    ) -> Result<RecoveryPut, StoreError> {
        let (method, like) = (method.to_owned(), format!("{prefix}%"));
        call(&self.writer, move |conn| {
            // IMMEDIATE: one writer at a time, so the count below holds until the insert.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let pinned: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(RecoveryPut::NotPinned);
            }
            let (held, this): (i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(method = ?3), 0) FROM account_recovery
                     WHERE tenant_id = ?1 AND account_id = ?2 AND method LIKE ?4",
                    params![t.as_bytes(), a.as_bytes(), method, like],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .db()?;
            if this == 0 && held >= i64::from(max) {
                return Ok(RecoveryPut::Full);
            }
            tx.execute(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (tenant_id, account_id, method) DO UPDATE SET envelope = excluded.envelope",
                params![t.as_bytes(), a.as_bytes(), method, envelope],
            )
            .db()?;
            tx.commit().db()?;
            Ok(RecoveryPut::Stored)
        })
        .await
    }

    async fn identity_repin(&self, t: TenantId, a: AccountId, repin: NewIdentity) -> Result<IdentityRepin, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = params![t.as_bytes(), a.as_bytes()];
            let pinned: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    key,
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            if pinned.as_deref() != Some(repin.old.as_slice()) {
                return Ok(IdentityRepin::NotPinned);
            }
            tx.execute(
                "UPDATE account_identities SET identity = ?3 WHERE tenant_id = ?1 AND account_id = ?2",
                params![t.as_bytes(), a.as_bytes(), repin.new],
            )
            .db()?;
            tx.execute(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES (?1, ?2, ?3)
                 ON CONFLICT (tenant_id, account_id) DO UPDATE SET card = excluded.card",
                params![t.as_bytes(), a.as_bytes(), repin.card],
            )
            .db()?;
            tx.execute("DELETE FROM account_recovery WHERE tenant_id = ?1 AND account_id = ?2", key).db()?;
            let active: Vec<Vec<u8>> = {
                let mut st = tx
                    .prepare(
                        "SELECT device_id FROM devices
                         WHERE tenant_id = ?1 AND account_id = ?2 AND revoked_ms IS NULL ORDER BY device_id",
                    )
                    .db()?;
                let rows = st.query_map(key, |r| r.get(0)).db()?;
                rows.collect::<Result<_, _>>().db()?
            };
            let mut revoked = Vec::new();
            for d in active {
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(d.as_slice()).map_err(|_| corrupt("device id"))?);
                if repin.keep.contains(&device) {
                    continue;
                }
                let k = params![t.as_bytes(), a.as_bytes(), device.as_bytes()];
                tx.execute(
                    "UPDATE devices SET revoked_ms = ?4 WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3",
                    params![t.as_bytes(), a.as_bytes(), device.as_bytes(), repin.now_ms],
                )
                .db()?;
                tx.execute("DELETE FROM sessions WHERE tenant_id = ?1 AND account_id = ?2 AND device_id = ?3", k)
                    .db()?;
                if let Some((_, events)) = repin.events.iter().find(|(d, _)| *d == device) {
                    insert_events(&tx, t, SpaceId::nil(), events, |_| Seq::ZERO)?;
                }
                revoked.push(device);
            }
            let seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM identity_changes WHERE tenant_id = ?1 AND account_id = ?2",
                    key,
                    |r| r.get(0),
                )
                .db()?;
            tx.execute(
                "INSERT INTO identity_changes
                     (tenant_id, account_id, seq, old_identity, new_identity, statement, signed, created_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    t.as_bytes(),
                    a.as_bytes(),
                    seq,
                    repin.old,
                    repin.new,
                    repin.statement,
                    repin.signed,
                    repin.now_ms
                ],
            )
            .db()?;
            tx.commit().db()?;
            Ok(IdentityRepin::Repinned { revoked })
        })
        .await
    }

    async fn identity_changes(&self, t: TenantId, a: AccountId) -> Result<Vec<StoredIdentityChange>, StoreError> {
        call(&self.reader, move |conn| {
            let mut st = conn
                .prepare(
                    "SELECT old_identity, new_identity, statement, signed, created_ms FROM identity_changes
                     WHERE tenant_id = ?1 AND account_id = ?2 ORDER BY seq",
                )
                .db()?;
            let rows = st
                .query_map(params![t.as_bytes(), a.as_bytes()], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .db()?;
            rows.map(|r| {
                let (old, new, statement, signed, created_ms) = r.db()?;
                let key = |b: Vec<u8>| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| corrupt("identity key"));
                Ok(StoredIdentityChange { old: key(old)?, new: key(new)?, statement, signed, created_ms })
            })
            .collect()
        })
        .await
    }

    async fn recovery_list(
        &self,
        t: TenantId,
        a: AccountId,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let like = format!("{prefix}%");
        call(&self.reader, move |conn| {
            let mut st = conn
                .prepare_cached(
                    "SELECT method, envelope FROM account_recovery
                     WHERE tenant_id = ?1 AND account_id = ?2 AND method LIKE ?3 ORDER BY method",
                )
                .db()?;
            let rows = st.query_map(params![t.as_bytes(), a.as_bytes(), like], |r| Ok((r.get(0)?, r.get(1)?))).db()?;
            rows.collect::<Result<Vec<_>, _>>().db()
        })
        .await
    }

    async fn recovery_delete(&self, t: TenantId, a: AccountId, method: &str) -> Result<bool, StoreError> {
        let method = method.to_owned();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM account_recovery WHERE tenant_id = ?1 AND account_id = ?2 AND method = ?3",
                    params![t.as_bytes(), a.as_bytes(), method],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn recovery(&self, t: TenantId, a: AccountId, method: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let method = method.to_owned();
        call(&self.reader, move |conn| {
            conn.query_row(
                "SELECT envelope FROM account_recovery WHERE tenant_id = ?1 AND account_id = ?2 AND method = ?3",
                params![t.as_bytes(), a.as_bytes(), method],
                |r| r.get(0),
            )
            .optional()
            .db()
        })
        .await
    }

    async fn account_card_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        card: Vec<u8>,
    ) -> Result<bool, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let pinned: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES (?1, ?2, ?3)
                 ON CONFLICT (tenant_id, account_id) DO UPDATE SET card = excluded.card",
                params![t.as_bytes(), a.as_bytes(), card],
            )
            .db()?;
            tx.commit().db()?;
            Ok(true)
        })
        .await
    }

    async fn records(&self, t: TenantId, s: SpaceId, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        let keys = keys.to_vec();
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT seq, deleted, body, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4",
                )
                .db()?;
            keys.into_iter()
                .map(|key| {
                    stmt.query_row(params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()], |r| {
                        Ok(record_row(key, r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .optional()
                    .db()
                })
                .collect()
        })
        .await
    }

    async fn records_within(
        &self,
        t: TenantId,
        s: SpaceId,
        keys: &[RecordKey],
        bytes: u32,
    ) -> Result<Vec<RecordSlot>, StoreError> {
        let keys = keys.to_vec();
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4",
                )
                .db()?;
            let (mut any, mut read, mut full) = (false, 0, false);
            let mut out = Vec::with_capacity(keys.len());
            for key in &keys {
                if full {
                    out.push(RecordSlot::Left);
                    continue;
                }
                let p = params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()];
                out.push(match one(&mut stmt, p, |r| row::record_at(r, 0))? {
                    None => RecordSlot::Missing,
                    Some(row) => {
                        read += row.body.len();
                        full = any && read > bytes as usize;
                        any = true;
                        if full { RecordSlot::Left } else { RecordSlot::Read(row) }
                    }
                });
            }
            Ok(out)
        })
        .await
    }

    async fn account_identity(&self, t: TenantId, a: AccountId) -> Result<Option<[u8; 32]>, StoreError> {
        call(&self.reader, move |conn| {
            let k: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT identity FROM account_identities WHERE tenant_id = ?1 AND account_id = ?2",
                    params![t.as_bytes(), a.as_bytes()],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            k.map(|k| <[u8; 32]>::try_from(k.as_slice()).map_err(|_| corrupt("identity key"))).transpose()
        })
        .await
    }

    async fn account_card(&self, t: TenantId, a: AccountId) -> Result<Option<Vec<u8>>, StoreError> {
        call(&self.reader, move |conn| {
            conn.query_row(
                "SELECT card FROM account_cards WHERE tenant_id = ?1 AND account_id = ?2",
                params![t.as_bytes(), a.as_bytes()],
                |r| r.get(0),
            )
            .optional()
            .db()
        })
        .await
    }

    async fn identities_page(
        &self,
        t: TenantId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<AccountId>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT account_id FROM account_identities
                     WHERE tenant_id = ?1 AND account_id > ?2 ORDER BY account_id LIMIT ?3",
                )
                .db()?;
            let after = after.map_or_else(Vec::new, |a| a.as_bytes().to_vec());
            let raw: Vec<Vec<u8>> = stmt
                .query_map(params![t.as_bytes(), after, limit], |r| r.get(0))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.iter().map(|a| id(a, AccountId::from_slice, "account id")).collect()
        })
        .await
    }

    async fn account_by_identity(&self, t: TenantId, identity: [u8; 32]) -> Result<Option<AccountId>, StoreError> {
        call(&self.reader, move |conn| {
            let a: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT account_id FROM account_identities WHERE tenant_id = ?1 AND identity = ?2
                     ORDER BY created_ms LIMIT 1",
                    params![t.as_bytes(), identity],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            // An identity the account moved away from still names it.
            let a = match a {
                Some(a) => Some(a),
                None => conn
                    .query_row(
                        "SELECT account_id FROM identity_changes WHERE tenant_id = ?1 AND old_identity = ?2
                         ORDER BY created_ms LIMIT 1",
                        params![t.as_bytes(), identity],
                        |r| r.get(0),
                    )
                    .optional()
                    .db()?,
            };
            a.map(|a| id(&a, AccountId::from_slice, "account id")).transpose()
        })
        .await
    }

    async fn key_append(&self, t: TenantId, s: SpaceId, batch: KeyBatch) -> Result<KeyAppend, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let space_head = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?.seq;
            let (tb, sb) = (t.as_bytes(), s.as_bytes());
            for e in &batch.events {
                if let Some(i) = e.member_index {
                    let taken: Option<i64> = tx
                        .query_row(
                            "SELECT seq FROM key_events WHERE tenant_id = ?1 AND space_id = ?2 AND member_index = ?3",
                            params![tb, sb, i as i64],
                            |r| r.get(0),
                        )
                        .optional()
                        .db()?;
                    if taken.is_some() {
                        return Ok(KeyAppend::IndexTaken);
                    }
                }
            }
            if let Some(after) = batch.policy_after {
                let newest: i64 = tx
                    .query_row(
                        "SELECT coalesce(max(seq), 0) FROM key_events WHERE tenant_id = ?1 AND space_id = ?2 AND kind = ?3",
                        params![tb, sb, KeyEventKind::Policy.code()],
                        |r| r.get(0),
                    )
                    .db()?;
                if newest as u64 != after.0 {
                    return Ok(KeyAppend::IndexTaken);
                }
            }
            let head: i64 = tx
                .query_row(
                    "SELECT coalesce(max(seq), 0) FROM key_events WHERE tenant_id = ?1 AND space_id = ?2",
                    params![tb, sb],
                    |r| r.get(0),
                )
                .db()?;
            let mut seqs = Vec::with_capacity(batch.events.len());
            for (n, e) in batch.events.iter().enumerate() {
                let seq = head + 1 + n as i64;
                tx.prepare_cached(
                    "INSERT INTO key_events
                     (tenant_id, space_id, seq, kind, member_index, recipient, sender, epoch, payload, created_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .db()?
                .execute(params![
                    tb,
                    sb,
                    seq,
                    e.kind.code(),
                    e.member_index.map(|i| i as i64),
                    e.recipient.as_ref().map(AccountId::as_bytes),
                    e.sender.as_bytes(),
                    i64::from(e.epoch),
                    e.payload,
                    e.created_ms
                ])
                .db()?;
                seqs.push(Seq(seq as u64));
            }
            set_parent(&tx, t, s, batch.parent)?;
            for m in &batch.members {
                upsert_member(&tx, t, s, m)?;
            }
            insert_events(&tx, t, s, &batch.outbox, |_| space_head)?;
            // The account feed lists the space again, so a member offline meanwhile learns of the new key events.
            tx.execute(
                concat!("UPDATE spaces SET changed_ms = ", now_ms!(), " WHERE tenant_id = ?1 AND space_id = ?2"),
                params![t.as_bytes(), s.as_bytes()],
            )
            .db()?;
            tx.commit().db()?;
            Ok(KeyAppend::Appended(seqs))
        })
        .await
    }

    async fn key_events_after(
        &self,
        t: TenantId,
        s: SpaceId,
        a: AccountId,
        after: Seq,
        limit: Limit,
    ) -> Result<KeyPage, StoreError> {
        call(&self.reader, move |conn| {
            let (tb, sb) = (t.as_bytes(), s.as_bytes());
            let tx = conn.transaction().db()?;
            // The head first: events committed after it are left for the next read.
            let head: i64 = tx
                .query_row(
                    "SELECT coalesce(max(seq), 0) FROM key_events WHERE tenant_id = ?1 AND space_id = ?2",
                    params![tb, sb],
                    |r| r.get(0),
                )
                .db()?;
            let (events, cut) = fitting(
                &mut *tx
                    .prepare_cached(
                        "SELECT seq, kind, epoch, payload FROM key_events
                         WHERE tenant_id = ?1 AND space_id = ?2 AND seq > ?3 AND seq <= ?4
                           AND (recipient IS NULL OR recipient = ?5)
                         ORDER BY seq LIMIT ?6",
                    )
                    .db()?,
                params![tb, sb, after.0 as i64, head, a.as_bytes(), i64::from(limit.rows) + 1],
                limit.bytes,
                |r| row::key_event(r),
                |e| e.payload.len(),
            )?;
            Ok(row::key_page(events, limit.rows, cut, Seq((head as u64).max(after.0))))
        })
        .await
    }

    async fn membership_log(&self, t: TenantId, s: SpaceId) -> Result<Vec<Vec<u8>>, StoreError> {
        call(&self.reader, move |conn| {
            conn.prepare_cached(
                "SELECT payload FROM key_events WHERE tenant_id = ?1 AND space_id = ?2 AND member_index IS NOT NULL
                 ORDER BY member_index",
            )
            .db()?
            .query_map(params![t.as_bytes(), s.as_bytes()], |r| r.get(0))
            .db()?
            .collect::<rusqlite::Result<_>>()
            .db()
        })
        .await
    }

    async fn key_event_last(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        epoch: Option<u32>,
    ) -> Result<Option<StoredKeyEvent>, StoreError> {
        call(&self.reader, move |conn| {
            let (tb, sb, k) = (t.as_bytes(), s.as_bytes(), kind.code());
            let mut stmt = conn
                .prepare_cached(
                    "SELECT seq, kind, epoch, payload FROM key_events
                     WHERE tenant_id = ?1 AND space_id = ?2 AND kind = ?3 AND (?4 IS NULL OR epoch = ?4)
                     ORDER BY seq DESC LIMIT 1",
                )
                .db()?;
            Ok(all(&mut stmt, params![tb, sb, k, epoch.map(i64::from)], |r| row::key_event(r))?.pop())
        })
        .await
    }

    async fn key_event_count(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        sender: AccountId,
        since_ms: i64,
    ) -> Result<u64, StoreError> {
        call(&self.reader, move |conn| {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM key_events
                     WHERE tenant_id = ?1 AND space_id = ?2 AND kind = ?3 AND sender = ?4 AND created_ms >= ?5",
                    params![t.as_bytes(), s.as_bytes(), kind.code(), sender.as_bytes(), since_ms],
                    |r| r.get(0),
                )
                .db()?;
            Ok(n.max(0) as u64)
        })
        .await
    }

    async fn key_head(&self, t: TenantId, s: SpaceId) -> Result<Seq, StoreError> {
        call(&self.reader, move |conn| {
            let head: i64 = conn
                .query_row(
                    "SELECT coalesce(max(seq), 0) FROM key_events WHERE tenant_id = ?1 AND space_id = ?2",
                    params![t.as_bytes(), s.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            Ok(Seq(head as u64))
        })
        .await
    }

    async fn put_mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32, tree: &[u8]) -> Result<(), StoreError> {
        let tree = tree.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let key = (t.as_bytes(), s.as_bytes(), i64::from(epoch));
            tx.execute(
                "INSERT INTO mls_trees (tenant_id, space_id, epoch, tree) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (tenant_id, space_id, epoch) DO UPDATE SET tree = excluded.tree",
                params![key.0, key.1, key.2, tree],
            )
            .db()?;
            tx.execute(
                "DELETE FROM mls_trees WHERE tenant_id = ?1 AND space_id = ?2 AND epoch <= ?3 - ?4",
                params![key.0, key.1, key.2, i64::from(MLS_TREES_KEPT)],
            )
            .db()?;
            tx.commit().db()
        })
        .await
    }

    async fn mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, StoreError> {
        call(&self.reader, move |conn| {
            conn.query_row(
                "SELECT tree FROM mls_trees WHERE tenant_id = ?1 AND space_id = ?2 AND epoch = ?3",
                params![t.as_bytes(), s.as_bytes(), i64::from(epoch)],
                |r| r.get(0),
            )
            .optional()
            .db()
        })
        .await
    }

    async fn blob_spaces(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<SpaceId>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached("SELECT space_id FROM blobs WHERE tenant_id = ?1 AND blob_id = ?2 ORDER BY space_id")
                .db()?;
            let raw: Vec<Vec<u8>> = stmt
                .query_map(params![t.as_bytes(), blob], |r| r.get(0))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.iter().map(|s| id(s, SpaceId::from_slice, "space id")).collect()
        })
        .await
    }

    async fn space_blob_bytes(&self, t: TenantId, s: SpaceId) -> Result<u64, StoreError> {
        call(&self.reader, move |conn| {
            let n: i64 = conn
                .query_row(
                    "SELECT coalesce(sum(size), 0) FROM blobs
                     WHERE tenant_id = ?1 AND space_id = ?2 AND released_ms IS NULL",
                    params![t.as_bytes(), s.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn tenant_blob_bytes(&self, t: TenantId) -> Result<u64, StoreError> {
        call(&self.reader, move |conn| {
            // The primary key orders a tenant's rows by blob, so each file's rows are adjacent.
            let n: i64 = conn
                .query_row(
                    "SELECT coalesce(sum(size), 0) FROM
                       (SELECT max(size) AS size FROM blobs WHERE tenant_id = ?1 AND released_ms IS NULL GROUP BY blob_id)",
                    params![t.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn spaces_page(&self, t: TenantId, after: Option<SpaceId>, limit: u32) -> Result<Vec<SpaceInfo>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT space_id, kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces
                     WHERE tenant_id = ?1 AND space_id > ?2 ORDER BY space_id LIMIT ?3",
                )
                .db()?;
            let after = after.map_or_else(Vec::new, |a| a.as_bytes().to_vec());
            all(&mut stmt, params![t.as_bytes(), after, limit], |r| {
                row::space_at(r, r.id(0, SpaceId::from_slice, "space id")?, 1)
            })
        })
        .await
    }

    async fn members_page(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<Member>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT account_id, role, state FROM members
                     WHERE tenant_id = ?1 AND space_id = ?2 AND account_id > ?3 ORDER BY account_id LIMIT ?4",
                )
                .db()?;
            let after = after.map_or_else(Vec::new, |a| a.as_bytes().to_vec());
            all(&mut stmt, params![t.as_bytes(), s.as_bytes(), after, limit], |r| row::member_at(r, 0))
        })
        .await
    }

    async fn space_delete(
        &self,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<Vec<[u8; 16]>, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let billed = info.account.map(|a| space_usage(&tx, t, s, info.bytes).map(|u| (a, u))).transpose()?;
            let key = params![t.as_bytes(), s.as_bytes()];
            let orphans: Vec<Vec<u8>> = tx
                .prepare(
                    "SELECT b.blob_id FROM blobs b WHERE b.tenant_id = ?1 AND b.space_id = ?2 AND NOT EXISTS
                       (SELECT 1 FROM blobs o WHERE o.tenant_id = ?1 AND o.blob_id = b.blob_id AND o.space_id <> ?2)",
                )
                .db()?
                .query_map(key, |r| r.get(0))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            // Everyone who could reach the space or its children through it loses them (the account feed lists them).
            tx.execute(
                concat!("DELETE FROM space_departures WHERE tenant_id = ?1 AND at_ms < ", now_ms!(), " - 691200000"),
                [t.as_bytes()],
            )
            .db()?;
            tx.execute(
                concat!(
                    "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
                     SELECT DISTINCT m.tenant_id, m.account_id, x.space_id, ",
                    now_ms!(),
                    " FROM spaces x JOIN members m
                       ON m.tenant_id = x.tenant_id AND (m.space_id = x.space_id OR m.space_id = x.parent)
                     WHERE x.tenant_id = ?1 AND (x.space_id = ?2 OR x.parent = ?2)
                     ON CONFLICT (tenant_id, account_id, space_id) DO UPDATE SET at_ms = excluded.at_ms"
                ),
                key,
            )
            .db()?;
            let mut gone: Vec<(String, bool, i64)> = Vec::new();
            for table in SPACE_TABLES {
                if table == "windows" {
                    gone = tx
                        .prepare_cached(
                            "SELECT stream, key GLOB 'account:*', max(version) FROM windows
                             WHERE tenant_id = ?1 AND space_id = ?2 AND key <> '' GROUP BY 1, 2",
                        )
                        .db()?
                        .query_map(key, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                        .db()?
                        .collect::<Result<Vec<_>, _>>()
                        .db()?;
                }
                tx.execute(&format!("DELETE FROM {table} WHERE tenant_id = ?1 AND space_id = ?2"), key).db()?;
            }
            raise_windows(&tx, t, &gone)?;
            tx.execute(
                concat!(
                    "UPDATE spaces SET parent = NULL, changed_ms = ",
                    now_ms!(),
                    " WHERE tenant_id = ?1 AND parent = ?2"
                ),
                key,
            )
            .db()?;
            if let Some((a, held)) = billed {
                let gone: Vec<(i64, i64)> = held.into_iter().map(|(item, n)| (item, -n)).collect();
                add_usage(&tx, t, a, &gone)?;
            }
            insert_events(&tx, t, s, &events, |_| head)?;
            tx.commit().db()?;
            orphans.iter().map(|b| <[u8; 16]>::try_from(b.as_slice()).map_err(|_| corrupt("blob id"))).collect()
        })
        .await
    }

    async fn purge_trash(&self, t: TenantId, before: Hlc) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM records WHERE tenant_id = ?1 AND deleted AND EXISTS
                       (SELECT 1 FROM changes c WHERE c.tenant_id = records.tenant_id AND c.space_id = records.space_id
                          AND c.seq = records.seq AND c.hlc < ?2)",
                    params![t.as_bytes(), before.as_u64() as i64],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn audit_append(&self, e: AuditEntry) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT INTO admin_audit (at_ms, tenant_id, action, target, request_id, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![e.at_ms, e.tenant.map(|t| t.as_bytes().to_vec()), e.action, e.target, e.request_id, e.detail],
            )
            .db()?;
            Ok(conn.last_insert_rowid() as u64)
        })
        .await
    }

    async fn audit_page(&self, t: Option<TenantId>, after: u64, limit: u32) -> Result<Vec<AuditRecord>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, at_ms, tenant_id, action, target, request_id, detail FROM admin_audit
                     WHERE id > ?1 AND (?2 IS NULL OR tenant_id = ?2) ORDER BY id LIMIT ?3",
                )
                .db()?;
            let raw: Vec<AuditRaw> = stmt
                .query_map(params![after as i64, t.map(|t| t.as_bytes().to_vec()), limit], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
                })
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.into_iter()
                .map(|(id_, at_ms, tenant, action, target, request_id, detail)| {
                    let tenant = tenant.map(|b| id(&b, TenantId::from_slice, "tenant id")).transpose()?;
                    let entry = AuditEntry { at_ms, tenant, action, target, request_id, detail };
                    Ok(AuditRecord { id: id_ as u64, entry })
                })
                .collect()
        })
        .await
    }

    async fn field_key_put(&self, name: FieldKeyName, wrapped: Vec<u8>, now_ms: i64) -> Result<bool, StoreError> {
        let (kind, scope) = name.scope.to_parts();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "INSERT OR IGNORE INTO field_keys (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![name.tenant.as_bytes(), kind, scope, name.generation, wrapped, now_ms],
                )
                .db()?;
            Ok(n == 1)
        })
        .await
    }

    async fn field_keys(&self, t: TenantId, scope: FieldKeyScope) -> Result<Vec<StoredFieldKey>, StoreError> {
        let (kind, scope) = scope.to_parts();
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT {} FROM field_keys WHERE tenant_id = ?1 AND scope_kind = ?2 AND scope_id = ?3
                 ORDER BY generation",
                row::FIELD_KEY_COLUMNS
            );
            let mut stmt = conn.prepare_cached(&sql).db()?;
            all(&mut stmt, params![t.as_bytes(), kind, scope], |r| row::field_key(r))
        })
        .await
    }

    async fn field_keys_shred(&self, t: TenantId, scope: FieldKeyScope, now_ms: i64) -> Result<Vec<u32>, StoreError> {
        let (kind, scope) = scope.to_parts();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute(
                "INSERT OR IGNORE INTO field_keys
                     (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms, shredded_ms)
                 VALUES (?1, ?2, ?3, 1, x'', ?4, ?4)",
                params![t.as_bytes(), kind, scope, now_ms],
            )
            .db()?;
            tx.execute(
                "UPDATE field_keys SET wrapped = x'', shredded_ms = ?4
                 WHERE tenant_id = ?1 AND scope_kind = ?2 AND scope_id = ?3 AND shredded_ms = 0",
                params![t.as_bytes(), kind, scope, now_ms],
            )
            .db()?;
            let generations = {
                let mut stmt = tx
                    .prepare_cached(
                        "SELECT generation FROM field_keys
                         WHERE tenant_id = ?1 AND scope_kind = ?2 AND scope_id = ?3 ORDER BY generation",
                    )
                    .db()?;
                all(&mut stmt, params![t.as_bytes(), kind, scope], |r| r.get(0).db())?
            };
            tx.commit().db()?;
            Ok(generations)
        })
        .await
    }

    async fn field_keys_shredded(
        &self,
        after: Option<FieldKeyName>,
        limit: u32,
    ) -> Result<Vec<FieldKeyName>, StoreError> {
        // Before every key: no tenant, the first scope code, generation 0.
        let after =
            after.unwrap_or(FieldKeyName { tenant: TenantId::nil(), scope: FieldKeyScope::Check, generation: 0 });
        let (kind, scope) = after.scope.to_parts();
        call(&self.reader, move |conn| {
            let sql = format!(
                "SELECT {} FROM field_keys
                 WHERE shredded_ms <> 0 AND (tenant_id, scope_kind, scope_id, generation) > (?1, ?2, ?3, ?4)
                 ORDER BY tenant_id, scope_kind, scope_id, generation LIMIT ?5",
                row::FIELD_KEY_NAME_COLUMNS
            );
            let mut stmt = conn.prepare_cached(&sql).db()?;
            let from = params![after.tenant.as_bytes(), kind, scope, after.generation, limit];
            all(&mut stmt, from, |r| row::field_key_name(r))
        })
        .await
    }

    async fn switch_put(&self, sw: MutationSwitch) -> Result<(), StoreError> {
        let (tenant, version) = row::switch_key(sw.tenant, sw.version);
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT INTO mutation_switches (tenant_id, name, version, retryable, message, updated_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (tenant_id, name, version) DO UPDATE SET
                    retryable = excluded.retryable, message = excluded.message, updated_ms = excluded.updated_ms",
                params![tenant, sw.name, version, sw.retryable, sw.message, sw.updated_ms],
            )
            .db()?;
            Ok(())
        })
        .await
    }

    async fn switch_delete(
        &self,
        tenant: Option<TenantId>,
        name: &str,
        version: Option<u32>,
    ) -> Result<bool, StoreError> {
        let (tenant, version) = row::switch_key(tenant, version);
        let name = name.to_owned();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM mutation_switches WHERE tenant_id = ?1 AND name = ?2 AND version = ?3",
                    params![tenant, name, version],
                )
                .db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn switches(&self) -> Result<Vec<MutationSwitch>, StoreError> {
        call(&self.reader, move |conn| {
            let sql =
                format!("SELECT {} FROM mutation_switches ORDER BY tenant_id, name, version", row::SWITCH_COLUMNS);
            let mut stmt = conn.prepare_cached(&sql).db()?;
            all(&mut stmt, [], |r| row::mutation_switch(r))
        })
        .await
    }

    async fn members(&self, t: TenantId, s: SpaceId) -> Result<Vec<Member>, StoreError> {
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT account_id, role, state FROM members WHERE tenant_id = ?1 AND space_id = ?2
                     ORDER BY account_id",
                )
                .db()?;
            let own = all(&mut stmt, params![t.as_bytes(), s.as_bytes()], |r| row::member_at(r, 0))?;
            Ok(row::with_inherited(own, parent_members(conn, t, s, None)?))
        })
        .await
    }

    async fn feed_put(&self, feed: &FeedId, spec: &str, now_ms: i64) -> Result<(), StoreError> {
        let (feed, spec) = (feed.0.clone(), spec.to_owned());
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT INTO event_feeds (feed, spec, updated_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT (feed) DO UPDATE SET spec = excluded.spec, updated_ms = excluded.updated_ms",
                params![feed, spec, now_ms],
            )
            .db()
            .map(drop)
        })
        .await
    }

    async fn feed_delete(&self, feed: &FeedId) -> Result<bool, StoreError> {
        let feed = feed.0.clone();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            tx.execute("DELETE FROM outbox WHERE feed = ?1", params![feed]).db()?;
            let n = tx.execute("DELETE FROM event_feeds WHERE feed = ?1", params![feed]).db()?;
            tx.commit().db()?;
            Ok(n > 0)
        })
        .await
    }

    async fn bucket_page(
        &self,
        t: TenantId,
        s: SpaceId,
        b: BucketId,
        read: BucketRead,
    ) -> Result<BucketPage, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            // Without a record, nothing more of the position's commit: a collection past every real one.
            let (coll, rec) = read
                .after
                .key
                .map_or((i64::from(u32::MAX) + 1, Vec::new()), |(c, r)| (i64::from(c.0), r.as_bytes().to_vec()));
            let max = read.limit.rows.max(1) as usize;
            let mut stmt = tx
                .prepare_cached(
                    "SELECT b.coll, b.rec, b.seq, b.present, b.sort, r.body FROM bucket_rows b
                     LEFT JOIN records r ON r.tenant_id = b.tenant_id AND r.space_id = b.space_id
                       AND r.coll = b.coll AND r.rec = b.rec
                     WHERE b.tenant_id = ?1 AND b.space_id = ?2 AND b.bucket = ?3
                       AND (b.seq > ?4 OR (b.seq = ?4 AND (b.coll > ?5 OR (b.coll = ?5 AND b.rec > ?6))))
                       AND (?7 = 0 OR (b.present = 1 AND (?8 IS NULL OR b.sort >= ?8)))
                     ORDER BY b.seq, b.coll, b.rec LIMIT ?9",
                )
                .db()?;
            let p = params![
                t.as_bytes(),
                s.as_bytes(),
                b.0,
                read.after.seq.0 as i64,
                coll,
                rec,
                read.present_only,
                read.min_sort,
                max as i64 + 1
            ];
            let in_bucket = |r: &rusqlite::Row<'_>| {
                let present = r.bool(3)?;
                let body = if present { r.opt_bytes(5)? } else { None };
                Ok(BucketRow {
                    key: RecordKey {
                        coll: CollectionId(r.int_as(0, "collection id")?),
                        rec: Columns::id(r, 1, RecordId::from_slice, "record id")?,
                    },
                    seq: r.seq(2)?,
                    present: body.is_some(),
                    sort: r.opt_int(4)?,
                    body,
                })
            };
            let size = |r: &BucketRow| r.body.as_ref().map_or(0, Vec::len);
            let (mut rows, cut) = fitting(&mut stmt, p, read.limit.bytes, in_bucket, size)?;
            let more = cut || rows.len() > max;
            rows.truncate(max);
            Ok(BucketPage { rows, head: info.seq, floor: info.floor, more })
        })
        .await
    }

    async fn bucket_index(&self, t: TenantId, s: SpaceId, rows: &[(BucketUpsert, Seq)]) -> Result<(), StoreError> {
        let rows = rows.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            for (b, seq) in &rows {
                upsert_bucket_row(&tx, t, s, b, *seq, true)?;
            }
            tx.commit().db()
        })
        .await
    }

    async fn records_scan(
        &self,
        coll: CollectionId,
        after: Option<(TenantId, SpaceId, RecordId)>,
        limit: u32,
    ) -> Result<Vec<ScannedRecord>, StoreError> {
        call(&self.reader, move |conn| {
            let (at, asp, ar) = after.map_or((Vec::new(), Vec::new(), Vec::new()), |(t, s, r)| {
                (t.as_bytes().to_vec(), s.as_bytes().to_vec(), r.as_bytes().to_vec())
            });
            // `+coll`: with it, SQLite sees that the primary key's order is the one asked for, and sorts nothing.
            let mut stmt = conn
                .prepare_cached(
                    "SELECT coll, rec, seq, deleted, body, redirect_to, tenant_id, space_id FROM records
                     WHERE +coll = ?1 AND (tenant_id, space_id, rec) > (?2, ?3, ?4)
                     ORDER BY tenant_id, space_id, coll, rec LIMIT ?5",
                )
                .db()?;
            let scanned = |r: &rusqlite::Row<'_>| {
                Ok(ScannedRecord {
                    tenant: r.id(6, TenantId::from_slice, "tenant id")?,
                    space: r.id(7, SpaceId::from_slice, "space id")?,
                    row: row::record_at(r, 0)?,
                })
            };
            let p = params![coll.0, at, asp, ar, limit.max(1)];
            Ok(fitting(&mut stmt, p, PAGE_BYTES, scanned, |r| r.row.body.len())?.0)
        })
        .await
    }

    async fn search_index(&self, t: TenantId, s: SpaceId, rows: &[(SearchUpsert, Seq)]) -> Result<(), StoreError> {
        let rows = rows.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            // A space deleted since the scan keeps no rows.
            let there: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM spaces WHERE tenant_id = ?1 AND space_id = ?2)",
                    params![t.as_bytes(), s.as_bytes()],
                    |r| r.get(0),
                )
                .db()?;
            if there {
                for (u, seq) in &rows {
                    write_search(&tx, t, s, u, *seq, true)?;
                }
            }
            tx.commit().db()
        })
        .await
    }

    async fn search(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        terms: &[SearchTerm],
        limit: u32,
    ) -> Result<Vec<RecordId>, StoreError> {
        let Some(query) = search_match(terms) else { return Ok(Vec::new()) };
        call(&self.reader, move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT r.rec FROM record_search_fts JOIN record_search r ON r.id = record_search_fts.rowid
                     WHERE record_search_fts MATCH ?4 AND r.tenant_id = ?1 AND r.space_id = ?2 AND r.coll = ?3
                     ORDER BY r.rec LIMIT ?5",
                )
                .db()?;
            let rows = stmt
                .query_map(params![t.as_bytes(), s.as_bytes(), coll.0, query, limit.clamp(1, 1000)], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .db()?
                .collect::<rusqlite::Result<Vec<_>>>()
                .db()?;
            rows.iter().map(|rec| RecordId::from_slice(rec).ok_or_else(|| corrupt("record id"))).collect()
        })
        .await
    }

    async fn search_built(&self) -> Result<Vec<(CollectionId, [u8; 16])>, StoreError> {
        call(&self.reader, move |conn| {
            let raw: Vec<(u32, Vec<u8>)> = conn
                .prepare_cached("SELECT coll, spec FROM search_builds ORDER BY coll")
                .db()?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.into_iter()
                .map(|(c, spec)| {
                    let spec = <[u8; 16]>::try_from(spec.as_slice()).map_err(|_| corrupt("search spec"))?;
                    Ok((CollectionId(c), spec))
                })
                .collect()
        })
        .await
    }

    async fn search_mark(&self, coll: CollectionId, spec: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO search_builds (coll, spec, built_ms) VALUES (?1, ?2, ?3)",
                params![coll.0, spec, now_ms],
            )
            .db()?;
            Ok(())
        })
        .await
    }

    async fn search_forget(&self, coll: CollectionId) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let n = tx.execute("DELETE FROM record_search WHERE coll = ?1", [coll.0]).db()?;
            tx.execute("DELETE FROM search_builds WHERE coll = ?1", [coll.0]).db()?;
            tx.commit().db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn rules_built(&self) -> Result<Vec<[u8; 16]>, StoreError> {
        call(&self.reader, move |conn| {
            let raw: Vec<Vec<u8>> = conn
                .prepare_cached("SELECT rule FROM rules_built")
                .db()?
                .query_map([], |r| r.get(0))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            raw.iter().map(|b| <[u8; 16]>::try_from(b.as_slice()).map_err(|_| corrupt("rule id"))).collect()
        })
        .await
    }

    async fn rule_built(&self, rule: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        call(&self.writer, move |conn| {
            conn.execute("INSERT OR REPLACE INTO rules_built (rule, built_ms) VALUES (?1, ?2)", params![rule, now_ms])
                .db()?;
            Ok(())
        })
        .await
    }

    async fn rules_retire(&self, keep: &[[u8; 16]]) -> Result<u64, StoreError> {
        let keep = keep.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let marks = (1..=keep.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
            let args = rusqlite::params_from_iter(keep.iter());
            let n = if keep.is_empty() {
                tx.execute("DELETE FROM rules_built", []).db()?;
                tx.execute("DELETE FROM bucket_rows", []).db()?
            } else {
                tx.execute(&format!("DELETE FROM rules_built WHERE rule NOT IN ({marks})"), args).db()?;
                let args = rusqlite::params_from_iter(keep.iter());
                tx.execute(&format!("DELETE FROM bucket_rows WHERE rule NOT IN ({marks})"), args).db()?
            };
            tx.commit().db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn feeds(&self) -> Result<Vec<StoredFeed>, StoreError> {
        call(&self.reader, |conn| {
            conn.prepare_cached("SELECT feed, spec, updated_ms FROM event_feeds ORDER BY feed")
                .db()?
                .query_map([], |r| Ok(StoredFeed { feed: FeedId(r.get(0)?), spec: r.get(1)?, updated_ms: r.get(2)? }))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()
        })
        .await
    }

    async fn outbox_read(
        &self,
        feed: &FeedId,
        state: OutboxState,
        after: OutboxPos,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        let feed = feed.0.clone();
        call(&self.reader, move |conn| {
            read_events(
                conn,
                "WHERE feed = ?1 AND state = ?2 AND id > ?3 ORDER BY id LIMIT ?4",
                params![feed, state.code(), after.0 as i64, limit],
            )
        })
        .await
    }

    async fn outbox_lease(
        &self,
        feed: &FeedId,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        let feed = feed.0.clone();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let known: Option<i64> = tx
                .query_row("SELECT 1 FROM event_feeds WHERE feed = ?1", params![feed], |r| r.get(0))
                .optional()
                .db()?;
            if known.is_none() {
                return Ok(Vec::new());
            }
            let due: Vec<(i64, i64)> = tx
                .prepare_cached(LEASE_DUE)
                .db()?
                .query_map(params![feed, now_ms, limit], |r| Ok((r.get(0)?, r.get(1)?)))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            let mut out = Vec::with_capacity(due.len());
            let mut bytes = 0;
            for (id, len) in due {
                bytes += len;
                if !out.is_empty() && bytes > i64::from(PAGE_BYTES) {
                    break;
                }
                tx.prepare_cached("UPDATE outbox SET next_ms = ?2, attempts = attempts + 1 WHERE id = ?1")
                    .db()?
                    .execute(params![id, now_ms.saturating_add(lease_ms)])
                    .db()?;
                out.extend(read_events(&tx, "WHERE id = ?1", params![id])?);
            }
            tx.commit().db()?;
            Ok(out)
        })
        .await
    }

    async fn outbox_ack(&self, feed: &FeedId, events: &[OutboxPos], now_ms: i64) -> Result<u64, StoreError> {
        let (feed, events) = (feed.clone(), events.to_vec());
        call(&self.writer, move |conn| {
            let sql = "UPDATE outbox SET state = 1, done_ms = ?3 WHERE feed = ?1 AND id = ?2 AND state = 0";
            update_pending(conn, sql, &feed, &events, &[&now_ms])
        })
        .await
    }

    async fn outbox_fail(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        retry_at_ms: Option<i64>,
        error: &str,
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        let (feed, events, error) = (feed.clone(), events.to_vec(), outbox_error(error).to_owned());
        call(&self.writer, move |conn| {
            if let Some(at) = retry_at_ms {
                let sql = "UPDATE outbox SET next_ms = ?3, last_error = ?4 WHERE feed = ?1 AND id = ?2 AND state = 0";
                update_pending(conn, sql, &feed, &events, &[&at, &error])
            } else {
                let sql = "UPDATE outbox SET state = 2, done_ms = ?3, last_error = ?4
                           WHERE feed = ?1 AND id = ?2 AND state = 0";
                update_pending(conn, sql, &feed, &events, &[&now_ms, &error])
            }
        })
        .await
    }

    async fn outbox_requeue(&self, feed: &FeedId, now_ms: i64) -> Result<u64, StoreError> {
        let feed = feed.0.clone();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "UPDATE outbox SET state = 0, attempts = 0, next_ms = ?2, done_ms = NULL WHERE feed = ?1 AND state = 2",
                    params![feed, now_ms],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn outbox_redo(&self, feed: &FeedId, pick: &OutboxPick, now_ms: i64) -> Result<Vec<OutboxPos>, StoreError> {
        if pick.limit == 0 || pick.events.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        let (feed, pick) = (feed.0.clone(), pick.clone());
        call(&self.writer, move |conn| {
            let listed = pick.events.as_deref().map_or(String::new(), |e| format!(" AND id IN ({})", outbox_ids(e)));
            let sql = format!(
                "SELECT id FROM outbox WHERE feed = ?1 AND (state = 2 OR (?2 AND state = 1)) AND id > ?3
                   AND (?4 IS NULL OR id <= ?4) AND (?5 IS NULL OR created_ms >= ?5){listed} ORDER BY id LIMIT ?6"
            );
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let until = pick.until.map(|u| u.0 as i64);
            let ids: Vec<i64> = tx
                .prepare(&sql)
                .db()?
                .query_map(params![feed, pick.delivered, pick.after.0 as i64, until, pick.since_ms, pick.limit], |r| {
                    r.get(0)
                })
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()?;
            for id in &ids {
                // Not due while a later event of its space is out (leased, or waiting for a retry): one space's
                // events never go to two consumers at once.
                tx.prepare_cached(
                    "UPDATE outbox SET state = 0, attempts = 0, done_ms = NULL, next_ms = max(?2, coalesce((
                       SELECT max(p.next_ms) FROM outbox p WHERE p.feed = outbox.feed AND p.tenant_id = outbox.tenant_id
                         AND p.space_id = outbox.space_id AND p.state = 0), ?2)) WHERE id = ?1",
                )
                .db()?
                .execute(params![id, now_ms])
                .db()?;
            }
            tx.commit().db()?;
            Ok(ids.into_iter().map(|i| OutboxPos(i as u64)).collect())
        })
        .await
    }

    async fn outbox_discard(&self, feed: &FeedId, events: Option<&[OutboxPos]>) -> Result<u64, StoreError> {
        let feed = feed.0.clone();
        let listed = events.map_or(String::new(), |e| format!(" AND id IN ({})", outbox_ids(e)));
        call(&self.writer, move |conn| {
            let sql = format!("DELETE FROM outbox WHERE feed = ?1 AND state = 2{listed}");
            Ok(conn.execute(&sql, params![feed]).db()? as u64)
        })
        .await
    }

    async fn outbox_purge(
        &self,
        feed: &FeedId,
        delivered_before_ms: i64,
        dead_before_ms: i64,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let feed = feed.0.clone();
        call(&self.writer, move |conn| {
            let n = conn
                .execute(
                    "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE feed = ?1
                       AND ((state = 1 AND done_ms < ?2) OR (state = 2 AND done_ms < ?3)) ORDER BY id LIMIT ?4)",
                    params![feed, delivered_before_ms, dead_before_ms, limit],
                )
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn notify_stats(&self) -> Result<NotifyStats, StoreError> {
        type Row = (i64, Option<i64>, Option<i64>, i64, Option<i64>);
        let (jobs, oldest_job_ms, next_job_ms, timers, next_timer_ms): Row = call(&self.reader, |conn| {
            conn.prepare_cached(
                "SELECT (SELECT count(*) FROM notify_jobs), (SELECT min(created_ms) FROM notify_jobs), \
                 (SELECT min(due_ms) FROM notify_jobs), (SELECT count(*) FROM scheduled_notify), \
                 (SELECT min(due_ms) FROM scheduled_notify)",
            )
            .db()?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .db()
        })
        .await?;
        Ok(NotifyStats {
            jobs: jobs.max(0) as u64,
            oldest_job_ms,
            next_job_ms,
            timers: timers.max(0) as u64,
            next_timer_ms,
        })
    }

    async fn outbox_stats(&self) -> Result<Vec<FeedStats>, StoreError> {
        let rows: Vec<(String, i16, i64, Option<i64>)> = call(&self.reader, |conn| {
            conn.prepare_cached("SELECT feed, state, count(*), min(created_ms) FROM outbox GROUP BY feed, state")
                .db()?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .db()?
                .collect::<rusqlite::Result<_>>()
                .db()
        })
        .await?;
        Ok(teisync_storage::feed_stats(rows.into_iter().map(|(f, st, n, oldest)| (f, st, n as u64, oldest))))
    }

    async fn storage_size(&self) -> Result<StorageSize, StoreError> {
        // Counting reads the tables, so it runs on a connection of its own: the shared reader stays free for sync.
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).db()?;
            conn.busy_timeout(std::time::Duration::from_secs(5)).db()?;
            sqlite_size(&conn)
        })
        .await
        .map_err(|e| StoreError::backend(ErrorKind::Internal, e))?
    }

    async fn series_chunks(
        &self,
        t: TenantId,
        s: SpaceId,
        series: SeriesKey,
        after: Option<(u64, Seq)>,
        limit: u32,
    ) -> Result<Vec<SeriesChunkRow>, StoreError> {
        call(&self.reader, move |conn| {
            let (seq, change) = after.map_or((-1, 0), |(n, c)| (sql_u64(n), c.0 as i64));
            let mut stmt = conn
                .prepare_cached(
                    "SELECT seq, change_seq, bytes FROM series
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4 AND (seq, change_seq) > (?5, ?6)
                     ORDER BY seq, change_seq LIMIT ?7",
                )
                .db()?;
            let rows = stmt
                .query_map(
                    params![t.as_bytes(), s.as_bytes(), series.coll.0, series.parent.as_bytes(), seq, change, limit],
                    |r| {
                        Ok(SeriesChunkRow {
                            seq: r.get::<_, i64>(0)? as u64,
                            change: Seq(r.get::<_, i64>(1)? as u64),
                            bytes: r.get::<_, i64>(2)? as u64,
                        })
                    },
                )
                .db()?;
            rows.collect::<rusqlite::Result<_>>().db()
        })
        .await
    }

    async fn first_seq_since(&self, t: TenantId, s: SpaceId, stamp: Hlc) -> Result<Seq, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let seq: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM changes WHERE tenant_id = ?1 AND space_id = ?2 AND seq >= ?3 AND hlc >= ?4 \
                     ORDER BY seq LIMIT 1",
                    params![t.as_bytes(), s.as_bytes(), info.floor.0 as i64, stamp.as_u64() as i64],
                    |r| r.get(0),
                )
                .optional()
                .db()?;
            Ok(seq.map_or(info.seq.next(), |v| Seq(v as u64)))
        })
        .await
    }

    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let before = before.min(info.seq.next());
            if before <= info.floor {
                return Ok(0);
            }
            let key = params![t.as_bytes(), s.as_bytes(), before.0 as i64];
            // The change each latest kv key keeps stays below the floor: snapshots send it.
            let freed: i64 = tx
                .query_row(
                    &format!("SELECT COALESCE(SUM(LENGTH(body)), 0) FROM changes WHERE {PRUNED_CHANGES}"),
                    key,
                    |r| r.get(0),
                )
                .db()?;
            let n = tx.execute(&format!("DELETE FROM changes WHERE {PRUNED_CHANGES}"), key).db()?;
            tx.execute("DELETE FROM dedupe WHERE tenant_id = ?1 AND space_id = ?2 AND seq < ?3", key).db()?;
            tx.execute("DELETE FROM series WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq < ?3", key).db()?;
            tx.execute("DELETE FROM change_months WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq < ?3", key)
                .db()?;
            tx.execute("DELETE FROM kv_stale WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq < ?3", key).db()?;
            tx.execute(
                "DELETE FROM bucket_rows WHERE tenant_id = ?1 AND space_id = ?2 AND present = 0 AND seq < ?3",
                key,
            )
            .db()?;
            tx.execute(
                "UPDATE spaces SET floor = ?3, bytes = MAX(bytes - ?4, 0) WHERE tenant_id = ?1 AND space_id = ?2",
                params![t.as_bytes(), s.as_bytes(), before.0 as i64, freed],
            )
            .db()?;
            follow_account(&tx, t, &info, &BTreeMap::new())?;
            tx.commit().db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn trash_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<RecordId>,
        limit: u32,
    ) -> Result<Vec<RecordRow>, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let after: &[u8] = after.as_ref().map_or(&[], |r| r.as_bytes());
            let mut stmt = tx
                .prepare_cached(
                    "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec > ?4 AND deleted
                     ORDER BY rec LIMIT ?5",
                )
                .db()?;
            let p = params![t.as_bytes(), s.as_bytes(), coll.0, after, limit.max(1)];
            Ok(fitting(&mut stmt, p, PAGE_BYTES, |r| row::record_at(r, 0), |r| r.body.len())?.0)
        })
        .await
    }

    async fn trash_expire(&self, t: TenantId, s: SpaceId, records: &[(RecordKey, Seq)]) -> Result<u64, StoreError> {
        let records = records.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let mut n = 0;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "DELETE FROM records
                         WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4 AND deleted AND seq = ?5",
                    )
                    .db()?;
                let mut mark = tx
                    .prepare_cached(
                        "INSERT INTO records_expired (tenant_id, space_id, coll, rec) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT DO NOTHING",
                    )
                    .db()?;
                for (key, seq) in &records {
                    let k = (t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes());
                    if stmt.execute(params![k.0, k.1, k.2, k.3, sql_u64(seq.0)]).db()? > 0 {
                        mark.execute(params![k.0, k.1, k.2, k.3]).db()?;
                        n += 1;
                    }
                }
            }
            tx.commit().db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn kv_expire(&self, t: TenantId, s: SpaceId, now_ms: u64, limit: u32) -> Result<u64, StoreError> {
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let (tb, sb) = (t.as_bytes(), s.as_bytes());
            let lapsed = {
                let mut stmt = tx
                    .prepare_cached(&format!(
                        "SELECT {KV_LATEST_COLUMNS} FROM kv_latest
                         WHERE tenant_id = ?1 AND space_id = ?2 AND lapses_ms > 0 AND lapses_ms <= ?3
                           AND change_seq < ?5
                         ORDER BY lapses_ms LIMIT ?4"
                    ))
                    .db()?;
                let p = params![tb, sb, sql_u64(now_ms), i64::from(limit), head.0 as i64];
                all(&mut stmt, p, |r| kv_latest(r))?
            };
            let stale = read_stale(&tx, t, s, head)?;
            let gone = expired_plan(&lapsed, &stale);
            for (k, _) in &lapsed {
                tx.prepare_cached(
                    "DELETE FROM kv_latest WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND kv_key = ?4",
                )
                .db()?
                .execute(params![tb, sb, k.coll.0, k.key])
                .db()?;
            }
            let freed = write_kv(&tx, t, s, &gone)?;
            tx.execute(
                "UPDATE spaces SET bytes = MAX(bytes - ?3, 0) WHERE tenant_id = ?1 AND space_id = ?2",
                params![tb, sb, freed],
            )
            .db()?;
            follow_account(&tx, t, &info, &BTreeMap::new())?;
            tx.commit().db()?;
            Ok(gone.dropped.len() as u64)
        })
        .await
    }

    async fn kv_page(
        &self,
        t: TenantId,
        s: SpaceId,
        coll: CollectionId,
        after: Option<[u8; 16]>,
        limit: Limit,
    ) -> Result<KvPage, StoreError> {
        call(&self.reader, move |conn| {
            let tx = conn.transaction().db()?;
            let info = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let after: &[u8] = after.as_ref().map_or(&[], |k| k.as_slice());
            let max = limit.rows.max(1) as usize;
            let mut stmt = tx
                .prepare_cached(
                    "SELECT k.kv_key, c.seq, c.change_id, c.device_id, c.device_seq, c.hlc, c.body
                     FROM kv_latest k JOIN changes c
                       ON c.tenant_id = k.tenant_id AND c.space_id = k.space_id AND c.seq = k.change_seq
                     WHERE k.tenant_id = ?1 AND k.space_id = ?2 AND k.coll = ?3 AND k.kv_key > ?4
                     ORDER BY k.kv_key LIMIT ?5",
                )
                .db()?;
            let p = params![t.as_bytes(), s.as_bytes(), coll.0, after, max as i64 + 1];
            let kept = |r: &rusqlite::Row<'_>| {
                let key = <[u8; 16]>::try_from(r.bytes(0)?).map_err(|_| corrupt("kv key"))?;
                Ok((key, row::change_at(r, 1)?))
            };
            let (mut kept, cut) = fitting(&mut stmt, p, limit.bytes, kept, |(_, c)| c.size())?;
            let more = cut || kept.len() > max;
            kept.truncate(max);
            let next = kept.last().filter(|_| more).map(|(key, _)| *key);
            Ok(KvPage { as_of: info.seq, changes: kept.into_iter().map(|(_, c)| c).collect(), next })
        })
        .await
    }

    async fn kv_reindex(&self, t: TenantId, s: SpaceId, found: &[(KvKey, KvLatestRow)]) -> Result<u64, StoreError> {
        let found = found.to_vec();
        call(&self.writer, move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
            read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
            let present = {
                let mut stmt = tx
                    .prepare_cached("SELECT 1 FROM changes WHERE tenant_id = ?1 AND space_id = ?2 AND seq = ?3")
                    .db()?;
                let mut out = Vec::with_capacity(found.len());
                for f in &found {
                    if one(&mut stmt, params![t.as_bytes(), s.as_bytes(), f.1.change.0 as i64], |_| Ok(()))?.is_some() {
                        out.push(*f);
                    }
                }
                out
            };
            let keys: Vec<KvKey> = present.iter().map(|(k, _)| *k).collect();
            let plan = reindex_plan(&read_kv(&tx, t, s, &keys)?, &present, &read_stale(&tx, t, s, Seq(u64::MAX))?);
            write_kv(&tx, t, s, &plan)?;
            tx.commit().db()?;
            Ok(plan.rows.len() as u64)
        })
        .await
    }
}

/// The changes a prune below `?3` drops: all of them but the ones latest kv keys keep.
const PRUNED_CHANGES: &str = "tenant_id = ?1 AND space_id = ?2 AND seq < ?3 AND NOT EXISTS (SELECT 1 FROM kv_latest k \
     WHERE k.tenant_id = changes.tenant_id AND k.space_id = changes.space_id AND k.change_seq = changes.seq)";

/// An open SQLite write: holds the writer connection, which is the lock.
#[derive(Debug)]
pub struct SqliteWrite {
    guard: Option<Guard>,
    tenant: TenantId,
    info: SpaceInfo,
    caps: StoreCaps,
}

impl SqliteWrite {
    async fn run<T, F>(&mut self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
    {
        let guard = self
            .guard
            .take()
            .ok_or_else(|| StoreError::backend(ErrorKind::Internal, "the write lost its connection"))?;
        let (guard, r) = blocking(guard, f).await;
        self.guard = guard;
        r
    }
}

/// The stored outcomes of `ids`, unknown ones left out.
fn known_all(conn: &Connection, t: TenantId, s: SpaceId, ids: Vec<ChangeId>) -> Result<Vec<KnownChange>, StoreError> {
    let mut out = Vec::new();
    for c in ids {
        out.extend(known(conn, t, s, c)?);
    }
    Ok(out)
}

fn known(conn: &Connection, t: TenantId, s: SpaceId, c: ChangeId) -> Result<Option<KnownChange>, StoreError> {
    let mut st = conn
        .prepare_cached(
            "SELECT device_id, device_seq, seq, rejected, message FROM dedupe
             WHERE tenant_id = ?1 AND space_id = ?2 AND change_id = ?3",
        )
        .db()?;
    one(&mut st, params![t.as_bytes(), s.as_bytes(), c.as_bytes()], |r| {
        Ok(KnownChange {
            change_id: c,
            device_id: Columns::id(r, 0, DeviceId::from_slice, "device id")?,
            device_seq: DeviceSeq(r.int(1)? as u64),
            outcome: match r.opt_text(3)? {
                Some(code) => KnownOutcome::Rejected { code, message: r.opt_text(4)? },
                None => KnownOutcome::Accepted(r.seq(2)?),
            },
        })
    })
}

/// A [`SpaceAuthor`] from its columns.
fn space_author(device: &[u8], account: &[u8]) -> Result<SpaceAuthor, StoreError> {
    let device = DeviceId::from_bytes(<[u8; 16]>::try_from(device).map_err(|_| corrupt("device id"))?);
    let account = AccountId::from_bytes(<[u8; 16]>::try_from(account).map_err(|_| corrupt("account id"))?);
    Ok(SpaceAuthor { device, account })
}

/// The accounts of `devices` in a space; devices that never wrote there are left out.
fn authors_of(
    conn: &Connection,
    t: TenantId,
    s: SpaceId,
    devices: &[DeviceId],
) -> Result<Vec<SpaceAuthor>, StoreError> {
    let mut st = conn
        .prepare_cached(
            "SELECT account_id FROM space_authors WHERE tenant_id = ?1 AND space_id = ?2 AND device_id = ?3",
        )
        .db()?;
    let mut out = Vec::new();
    for d in devices {
        let a: Option<Vec<u8>> =
            st.query_row(params![t.as_bytes(), s.as_bytes(), d.as_bytes()], |r| r.get(0)).optional().db()?;
        if let Some(a) = a {
            out.push(space_author(d.as_bytes(), &a)?);
        }
    }
    Ok(out)
}

/// The account `device` writes for in any space of the tenant.
fn device_account(conn: &Connection, t: TenantId, d: DeviceId) -> Result<Option<AccountId>, StoreError> {
    let a: Option<Vec<u8>> = conn
        .prepare_cached("SELECT account_id FROM space_authors WHERE tenant_id = ?1 AND device_id = ?2 LIMIT 1")
        .db()?
        .query_row(params![t.as_bytes(), d.as_bytes()], |r| r.get(0))
        .optional()
        .db()?;
    a.map(|a| AccountId::from_slice(&a).ok_or_else(|| corrupt("account id"))).transpose()
}

/// Raises the windows that readers of deleted ones are sent next above them, so their devices take them (design §6.4):
/// everyone's window of the stream, and the accounts' too when a deleted one had a key of the app's. `gone` holds the
/// deleted windows' highest version for each stream, and whether they were accounts'.
fn raise_windows(tx: &Connection, t: TenantId, gone: &[(String, bool, i64)]) -> Result<(), StoreError> {
    for (stream, accounts, version) in gone {
        tx.execute(
            "UPDATE windows SET version = ?3 + 1 WHERE tenant_id = ?1 AND stream = ?2 AND version <= ?3
               AND (key = '' OR (NOT ?4 AND key GLOB 'account:*'))",
            params![t.as_bytes(), stream, version, accounts],
        )
        .db()?;
    }
    Ok(())
}

/// Marks every stored device sequence as restored, raises every window's version to the time of the restore, above
/// what the lost publishes gave (design §6.4), and notes when (design §6.5).
fn mark_restored(tx: &Connection, now_ms: i64) -> Result<(), StoreError> {
    tx.execute("UPDATE device_seqs SET restored = 1", []).db()?;
    tx.execute("UPDATE windows SET version = ?1 WHERE version < ?1", [now_ms]).db()?;
    // The epoch it replaced belongs to this restore only (`new_epoch` notes it again).
    tx.execute("DELETE FROM meta WHERE key = 'restored_from'", []).db()?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('restored_ms', ?1) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![now_ms.to_be_bytes()],
    )
    .db()?;
    Ok(())
}

/// Whether the stored `restored_ms` (8 bytes, big-endian) is at or after `since_ms`.
fn restored_since(at: Option<&[u8]>, since_ms: i64) -> bool {
    at.and_then(|v| <[u8; 8]>::try_from(v).ok()).is_some_and(|v| i64::from_be_bytes(v) >= since_ms)
}

/// The wall clock, for a restore `migrate` finds.
fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn last_device_seq(conn: &Connection, t: TenantId, s: SpaceId, d: DeviceId) -> Result<Option<DeviceSeq>, StoreError> {
    let v: Option<i64> = conn
        .prepare_cached("SELECT last_seq FROM device_seqs WHERE tenant_id = ?1 AND space_id = ?2 AND device_id = ?3")
        .db()?
        .query_row(params![t.as_bytes(), s.as_bytes(), d.as_bytes()], |r| r.get(0))
        .optional()
        .db()?;
    Ok(v.map(|v| DeviceSeq(v as u64)))
}

/// Writes one bucket row at `seq`; with `if_newer`, only over a row from an earlier commit.
/// Writes one record's search row at `seq`; `guarded`: only over a row no later than it (a build).
fn write_search(
    tx: &Connection,
    t: TenantId,
    s: SpaceId,
    u: &SearchUpsert,
    seq: Seq,
    guarded: bool,
) -> Result<(), StoreError> {
    let (tb, sb, rec) = (t.as_bytes(), s.as_bytes(), u.key.rec.as_bytes());
    if let Some(terms) = &u.terms {
        let only = if guarded { " WHERE record_search.seq <= excluded.seq" } else { "" };
        tx.prepare_cached(&format!(
            "INSERT INTO record_search (tenant_id, space_id, coll, rec, seq, terms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (tenant_id, space_id, coll, rec) DO UPDATE SET seq = excluded.seq, terms = excluded.terms{only}"
        ))
        .db()?
        .execute(params![tb, sb, u.key.coll.0, rec, seq.0 as i64, terms])
        .db()?;
    } else {
        let guard = if guarded { " AND seq <= ?5" } else { " AND ?5 = ?5" };
        tx.prepare_cached(&format!(
            "DELETE FROM record_search WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4{guard}"
        ))
        .db()?
        .execute(params![tb, sb, u.key.coll.0, rec, seq.0 as i64])
        .db()?;
    }
    Ok(())
}

/// The FTS5 query for `terms`: each word's terms OR-ed (as prefixes when it says so), the words AND-ed. `None`
/// when there is nothing to look for, or a term isn't clean.
fn search_match(terms: &[SearchTerm]) -> Option<String> {
    if terms.is_empty() || !terms.iter().all(SearchTerm::is_clean) {
        return None;
    }
    let word = |t: &SearchTerm| {
        let star = if t.prefix { "*" } else { "" };
        let any: Vec<String> = t.any.iter().map(|a| format!("\"{a}\"{star}")).collect();
        format!("({})", any.join(" OR "))
    };
    Some(terms.iter().map(word).collect::<Vec<_>>().join(" AND "))
}

fn upsert_bucket_row(
    conn: &Connection,
    t: TenantId,
    s: SpaceId,
    b: &BucketUpsert,
    seq: Seq,
    if_newer: bool,
) -> Result<(), StoreError> {
    let sql = if if_newer {
        "INSERT INTO bucket_rows (tenant_id, space_id, bucket, coll, rec, seq, present, sort, rule)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (tenant_id, space_id, bucket, coll, rec) DO UPDATE SET seq = excluded.seq,
           present = excluded.present, sort = excluded.sort, rule = excluded.rule
         WHERE excluded.seq > bucket_rows.seq"
    } else {
        "INSERT INTO bucket_rows (tenant_id, space_id, bucket, coll, rec, seq, present, sort, rule)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (tenant_id, space_id, bucket, coll, rec) DO UPDATE SET seq = excluded.seq,
           present = excluded.present, sort = excluded.sort, rule = excluded.rule"
    };
    conn.prepare_cached(sql)
        .db()?
        .execute(params![
            t.as_bytes(),
            s.as_bytes(),
            b.bucket.0,
            b.key.coll.0,
            b.key.rec.as_bytes(),
            seq.0 as i64,
            b.present,
            b.sort,
            b.rule
        ])
        .db()?;
    Ok(())
}

#[allow(clippy::too_many_lines)] // one transaction, one statement per table, in order
fn commit_batch(
    conn: &mut Connection,
    t: TenantId,
    s: SpaceId,
    batch: &CommitBatch,
    caps: &StoreCaps,
) -> Result<CommitOutcome, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db()?;
    let before = read_space(&tx, t, s)?.ok_or(StoreError::SpaceNotFound)?;
    let head = before.seq;
    let mut last = HashMap::new();
    for d in batch.devices() {
        if let Some(v) = last_device_seq(&tx, t, s, d)? {
            last.insert(d, v);
        }
    }
    let plan = plan_commit(head, batch, &last, caps)?;
    for e in &batch.entries {
        if known(&tx, t, s, e.change_id())?.is_some() {
            return Err(StoreError::DuplicateChange(e.change_id()));
        }
    }
    let kv = plan_latest(&tx, t, s, batch, &plan.seqs)?;

    let (tb, sb) = (t.as_bytes(), s.as_bytes());
    let mut at = head;
    for (e, seq) in batch.entries.iter().zip(&plan.seqs) {
        let (rejected, message) = match (e, seq) {
            (BatchEntry::Accept(c), Some(seq)) => {
                at = *seq;
                tx.prepare_cached(
                    "INSERT INTO changes (tenant_id, space_id, seq, change_id, device_id, device_seq, hlc, body)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .db()?
                .execute(params![
                    tb,
                    sb,
                    seq.0 as i64,
                    c.change_id.as_bytes(),
                    c.device_id.as_bytes(),
                    c.device_seq.0 as i64,
                    c.hlc.as_u64() as i64,
                    c.body
                ])
                .db()?;
                if let Some((key, first)) = c.series {
                    index_series(&tx, t, s, key, first, *seq, c.body.len())?;
                }
                for month in &c.months {
                    tx.prepare_cached(
                        "INSERT OR IGNORE INTO change_months (tenant_id, space_id, month, change_seq)
                         VALUES (?1, ?2, ?3, ?4)",
                    )
                    .db()?
                    .execute(params![tb, sb, month.as_slice(), seq.0 as i64])
                    .db()?;
                }
                (None, None)
            }
            (BatchEntry::Reject(r), _) => (Some(r.code.as_str()), r.message.as_deref()),
            (BatchEntry::Accept(_), None) => return Err(StoreError::backend(ErrorKind::Internal, "unplanned entry")),
        };
        tx.prepare_cached(
            "INSERT INTO dedupe (tenant_id, space_id, change_id, device_id, device_seq, seq, rejected, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .db()?
        .execute(params![
            tb,
            sb,
            e.change_id().as_bytes(),
            e.device_id().as_bytes(),
            e.device_seq().0 as i64,
            at.0 as i64,
            rejected,
            message
        ])
        .db()?;
    }
    for (d, n) in &plan.device_seqs {
        tx.prepare_cached(
            "INSERT INTO device_seqs (tenant_id, space_id, device_id, last_seq) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (tenant_id, space_id, device_id) DO UPDATE SET last_seq = excluded.last_seq, restored = 0",
        )
        .db()?
        .execute(params![tb, sb, d.as_bytes(), n.0 as i64])
        .db()?;
    }
    for a in &batch.authors {
        tx.prepare_cached(
            "INSERT INTO space_authors (tenant_id, space_id, device_id, account_id) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (tenant_id, space_id, device_id) DO NOTHING",
        )
        .db()?
        .execute(params![tb, sb, a.device.as_bytes(), a.account.as_bytes()])
        .db()?;
    }
    let live = if before.account.is_some() && !batch.records.is_empty() {
        live_delta(&tx, t, s, &batch.records)?
    } else {
        BTreeMap::new()
    };
    for r in &batch.records {
        tx.prepare_cached(
            "INSERT INTO records (tenant_id, space_id, coll, rec, seq, deleted, body, redirect_to)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (tenant_id, space_id, coll, rec)
             DO UPDATE SET seq = excluded.seq, deleted = excluded.deleted, body = excluded.body,
               redirect_to = excluded.redirect_to",
        )
        .db()?
        .execute(params![
            tb,
            sb,
            r.key.coll.0,
            r.key.rec.as_bytes(),
            plan.head.0 as i64,
            r.deleted,
            r.body,
            r.redirect_to.map(|id| id.as_bytes().to_vec())
        ])
        .db()?;
    }
    for u in &batch.search {
        write_search(&tx, t, s, u, plan.head, false)?;
    }
    for b in &batch.buckets {
        upsert_bucket_row(&tx, t, s, b, plan.head, false)?;
    }
    for m in &batch.members {
        upsert_member(&tx, t, s, m)?;
    }
    insert_events(&tx, t, s, &batch.outbox, |ev| plan.event_seq(ev))?;
    let mut freed = 0i64;
    for key in &batch.series_deleted {
        freed += delete_series(&tx, t, s, *key, plan.head)?;
    }
    freed += write_kv(&tx, t, s, &kv)?;
    tx.execute(
        concat!(
            "UPDATE spaces SET seq = ?3, bytes = MAX(bytes + ?4 - ?5, 0), changed_ms = ",
            now_ms!(),
            " WHERE tenant_id = ?1 AND space_id = ?2"
        ),
        params![tb, sb, plan.head.0 as i64, batch.change_bytes() as i64, freed],
    )
    .db()?;
    follow_account(&tx, t, &before, &live)?;
    tx.commit().db()?;
    Ok(CommitOutcome { head: plan.head, seqs: plan.seqs })
}

/// The changes kept for `keys` of kv collections that keep only their latest entries.
fn read_kv(
    tx: &Connection,
    t: TenantId,
    s: SpaceId,
    keys: &[KvKey],
) -> Result<BTreeMap<KvKey, KvLatestRow>, StoreError> {
    let mut stmt = tx
        .prepare_cached(&format!(
            "SELECT {KV_LATEST_COLUMNS} FROM kv_latest WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND kv_key = ?4"
        ))
        .db()?;
    let mut out = BTreeMap::new();
    for k in keys {
        if let Some((key, row)) =
            one(&mut stmt, params![t.as_bytes(), s.as_bytes(), k.coll.0, k.key], |r| kv_latest(r))?
        {
            out.insert(key, row);
        }
    }
    Ok(out)
}

/// What the commit of `batch` (at `seqs`) does to the keys of kv collections that keep only their latest entries.
fn plan_latest(
    tx: &Connection,
    t: TenantId,
    s: SpaceId,
    batch: &CommitBatch,
    seqs: &[Option<Seq>],
) -> Result<KvPlan, StoreError> {
    let keys = batch.kv_keys();
    if keys.is_empty() {
        return Ok(KvPlan::default());
    }
    Ok(plan_kv(batch, seqs, read_kv(tx, t, s, &keys)?, &read_stale(tx, t, s, Seq(u64::MAX))?))
}

/// The changes kept as heads that lost (`kv_stale`), below `below`: `(seq, bytes)`.
fn read_stale(tx: &Connection, t: TenantId, s: SpaceId, below: Seq) -> Result<Vec<(Seq, u64)>, StoreError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT change_seq, bytes FROM kv_stale WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq < ?3",
        )
        .db()?;
    all(&mut stmt, params![t.as_bytes(), s.as_bytes(), sql_u64(below.0)], |r| Ok((r.seq(0)?, r.int_as(1, "bytes")?)))
}

/// Drops the changes `kv` supersedes from the log and keeps the winners. Returns the bytes freed.
fn write_kv(tx: &Connection, t: TenantId, s: SpaceId, kv: &KvPlan) -> Result<i64, StoreError> {
    let mut drop = tx.prepare_cached("DELETE FROM changes WHERE tenant_id = ?1 AND space_id = ?2 AND seq = ?3").db()?;
    let mut unstale =
        tx.prepare_cached("DELETE FROM kv_stale WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq = ?3").db()?;
    for seq in &kv.dropped {
        drop.execute(params![t.as_bytes(), s.as_bytes(), seq.0 as i64]).db()?;
        unstale.execute(params![t.as_bytes(), s.as_bytes(), seq.0 as i64]).db()?;
    }
    let mut stale = tx
        .prepare_cached("INSERT INTO kv_stale (tenant_id, space_id, change_seq, bytes) VALUES (?1, ?2, ?3, ?4)")
        .db()?;
    for (seq, bytes) in &kv.stale {
        stale.execute(params![t.as_bytes(), s.as_bytes(), seq.0 as i64, sql_u64(*bytes)]).db()?;
    }
    let mut keep = tx
        .prepare_cached(
            "INSERT INTO kv_latest (tenant_id, space_id, coll, kv_key, change_seq, hlc, device_id, bytes, lapses_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (tenant_id, space_id, coll, kv_key) DO UPDATE SET change_seq = excluded.change_seq,
               hlc = excluded.hlc, device_id = excluded.device_id, bytes = excluded.bytes, lapses_ms = excluded.lapses_ms",
        )
        .db()?;
    for (k, r) in &kv.rows {
        keep.execute(params![
            t.as_bytes(),
            s.as_bytes(),
            k.coll.0,
            k.key,
            r.change.0 as i64,
            r.stamp.hlc.as_u64() as i64,
            r.stamp.device.as_bytes(),
            sql_u64(r.bytes),
            r.lapses_ms.map_or(0, sql_u64)
        ])
        .db()?;
    }
    Ok(i64::try_from(kv.freed).unwrap_or(i64::MAX))
}

/// Indexes a change that holds only chunks of series `key`, from chunk number `first`.
fn index_series(
    tx: &Connection,
    t: TenantId,
    s: SpaceId,
    key: SeriesKey,
    first: u64,
    change: Seq,
    bytes: usize,
) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT INTO series (tenant_id, space_id, coll, parent, seq, change_seq, bytes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .db()?
    .execute(params![
        t.as_bytes(),
        s.as_bytes(),
        key.coll.0,
        key.parent.as_bytes(),
        sql_u64(first),
        change.0 as i64,
        bytes as i64
    ])
    .db()?;
    Ok(())
}

/// Drops a series' indexed changes from the log and remembers the series as deleted (at `head`). Returns the
/// bytes freed.
fn delete_series(tx: &Connection, t: TenantId, s: SpaceId, key: SeriesKey, head: Seq) -> Result<i64, StoreError> {
    let k = params![t.as_bytes(), s.as_bytes(), key.coll.0, key.parent.as_bytes()];
    let freed: i64 = tx
        .prepare_cached(
            "SELECT COALESCE(SUM(bytes), 0) FROM series
             WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4",
        )
        .db()?
        .query_row(k, |r| r.get(0))
        .db()?;
    tx.prepare_cached(
        "DELETE FROM changes WHERE tenant_id = ?1 AND space_id = ?2 AND seq IN
           (SELECT change_seq FROM series WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4)",
    )
    .db()?
    .execute(k)
    .db()?;
    tx.prepare_cached(
        "DELETE FROM change_months WHERE tenant_id = ?1 AND space_id = ?2 AND change_seq IN
           (SELECT change_seq FROM series WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4)",
    )
    .db()?
    .execute(k)
    .db()?;
    tx.prepare_cached("DELETE FROM series WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4")
        .db()?
        .execute(k)
        .db()?;
    tx.prepare_cached(
        "INSERT INTO series_deleted (tenant_id, space_id, coll, parent, seq) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (tenant_id, space_id, coll, parent) DO NOTHING",
    )
    .db()?
    .execute(params![t.as_bytes(), s.as_bytes(), key.coll.0, key.parent.as_bytes(), head.0 as i64])
    .db()?;
    Ok(freed)
}

/// A space's limits (empty when none are set).
fn read_limits(conn: &Connection, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
    let rows: Vec<(i64, i64)> = conn
        .prepare_cached("SELECT item, cap FROM space_limits WHERE tenant_id = ?1 AND space_id = ?2")
        .db()?
        .query_map(params![t.as_bytes(), s.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .db()?
        .collect::<rusqlite::Result<_>>()
        .db()?;
    SpaceLimits::from_rows(rows)
}

/// An account's limits (empty when none are set).
fn read_account_limits(conn: &Connection, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
    let rows: Vec<(i64, i64)> = conn
        .prepare_cached("SELECT item, cap FROM account_limits WHERE tenant_id = ?1 AND account_id = ?2")
        .db()?
        .query_map(params![t.as_bytes(), a.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .db()?
        .collect::<rusqlite::Result<_>>()
        .db()?;
    AccountLimits::from_rows(rows)
}

/// An account's running totals.
fn read_usage(conn: &Connection, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
    let rows: Vec<(i64, i64)> = conn
        .prepare_cached("SELECT item, used FROM account_usage WHERE tenant_id = ?1 AND account_id = ?2")
        .db()?
        .query_map(params![t.as_bytes(), a.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .db()?
        .collect::<rusqlite::Result<_>>()
        .db()?;
    AccountUsage::from_rows(rows)
}

/// Adds `deltas` (item, amount) to an account's totals; none goes below 0. The writer's lock is the account's.
fn add_usage(conn: &Connection, t: TenantId, a: AccountId, deltas: &[(i64, i64)]) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES (?1, ?2, ?3, MAX(?4, 0))
             ON CONFLICT (tenant_id, account_id, item) DO UPDATE SET used = MAX(used + ?4, 0)",
        )
        .db()?;
    for (item, d) in deltas.iter().filter(|(_, d)| *d != 0) {
        stmt.execute(params![t.as_bytes(), a.as_bytes(), item, d]).db()?;
    }
    Ok(())
}

/// What space `s` (storing `bytes`) adds to its account's totals: its bytes, itself, and its live records per
/// collection.
fn space_usage(conn: &Connection, t: TenantId, s: SpaceId, bytes: u64) -> Result<Vec<(i64, i64)>, StoreError> {
    let mut out = vec![(AccountLimits::BYTES_ITEM, sql_u64(bytes)), (AccountLimits::SPACES_ITEM, 1)];
    let mut stmt = conn
        .prepare_cached(
            "SELECT coll, COUNT(*) FROM records WHERE tenant_id = ?1 AND space_id = ?2 AND NOT deleted GROUP BY coll",
        )
        .db()?;
    out.extend(all(&mut stmt, params![t.as_bytes(), s.as_bytes()], |r| Ok((r.int(0)?, r.int(1)?)))?);
    Ok(out)
}

/// Counts an account's totals again from its spaces.
fn rebuild_usage(conn: &Connection, t: TenantId, a: AccountId) -> Result<(), StoreError> {
    let key = params![t.as_bytes(), a.as_bytes()];
    conn.execute("DELETE FROM account_usage WHERE tenant_id = ?1 AND account_id = ?2", key).db()?;
    conn.execute(
        "INSERT INTO account_usage (tenant_id, account_id, item, used)
         SELECT ?1, ?2, -1, COALESCE(SUM(bytes), 0) FROM spaces WHERE tenant_id = ?1 AND account_id = ?2
         UNION ALL SELECT ?1, ?2, -2, COUNT(*) FROM spaces WHERE tenant_id = ?1 AND account_id = ?2
         UNION ALL SELECT ?1, ?2, r.coll, COUNT(*) FROM spaces s
           JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
           WHERE s.tenant_id = ?1 AND s.account_id = ?2 GROUP BY r.coll",
        key,
    )
    .db()?;
    Ok(())
}

/// Moves what a write changed in space `before` to its account's totals: the bytes it stores now against
/// `before.bytes`, and `live` (collection, change in live records).
fn follow_account(
    conn: &Connection,
    t: TenantId,
    before: &SpaceInfo,
    live: &BTreeMap<i64, i64>,
) -> Result<(), StoreError> {
    let Some(a) = before.account else { return Ok(()) };
    let bytes: i64 = conn
        .prepare_cached("SELECT bytes FROM spaces WHERE tenant_id = ?1 AND space_id = ?2")
        .db()?
        .query_row(params![t.as_bytes(), before.id.as_bytes()], |r| r.get(0))
        .db()?;
    let mut deltas = vec![(AccountLimits::BYTES_ITEM, bytes.saturating_sub(sql_u64(before.bytes)))];
    deltas.extend(live.iter().map(|(c, d)| (*c, *d)));
    add_usage(conn, t, a, &deltas)
}

/// How each collection's live records change when `records` are written over what space `s` holds.
fn live_delta(
    conn: &Connection,
    t: TenantId,
    s: SpaceId,
    records: &[RecordUpsert],
) -> Result<BTreeMap<i64, i64>, StoreError> {
    // The last upsert per key wins.
    let last: BTreeMap<RecordKey, bool> = records.iter().map(|r| (r.key, r.deleted)).collect();
    let mut stmt = conn
        .prepare_cached("SELECT deleted FROM records WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4")
        .db()?;
    let mut out: BTreeMap<i64, i64> = BTreeMap::new();
    for (key, deleted) in last {
        let was: Option<bool> = stmt
            .query_row(params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()], |r| r.get(0))
            .optional()
            .db()?;
        let d = i64::from(!deleted) - i64::from(was == Some(false));
        *out.entry(i64::from(key.coll.0)).or_default() += d;
    }
    out.retain(|_, d| *d != 0);
    Ok(out)
}

impl SpaceWrite for SqliteWrite {
    fn head(&self) -> Seq {
        self.info.seq
    }

    fn space(&self) -> &SpaceInfo {
        &self.info
    }

    async fn known_changes(&mut self, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        let (t, s, ids) = (self.tenant, self.info.id, ids.to_vec());
        self.run(move |conn| known_all(conn, t, s, ids)).await
    }

    async fn device_seqs(&mut self, devices: &[DeviceId]) -> Result<Vec<(DeviceId, DeviceSeq)>, StoreError> {
        let (t, s, devices) = (self.tenant, self.info.id, devices.to_vec());
        self.run(move |conn| {
            let mut out = Vec::new();
            for d in devices {
                out.extend(last_device_seq(conn, t, s, d)?.map(|n| (d, n)));
            }
            Ok(out)
        })
        .await
    }

    async fn restored(&mut self, device: DeviceId, since_ms: i64) -> Result<bool, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        self.run(move |conn| {
            let mark: Option<bool> = conn
                .prepare_cached(
                    "SELECT restored <> 0 FROM device_seqs WHERE tenant_id = ?1 AND space_id = ?2 AND device_id = ?3",
                )
                .db()?
                .query_row(params![t.as_bytes(), s.as_bytes(), device.as_bytes()], |r| r.get(0))
                .optional()
                .db()?;
            if let Some(mark) = mark {
                return Ok(mark);
            }
            let at: Option<Vec<u8>> =
                conn.query_row("SELECT value FROM meta WHERE key = 'restored_ms'", [], |r| r.get(0)).optional().db()?;
            Ok(restored_since(at.as_deref(), since_ms))
        })
        .await
    }

    async fn authors(&mut self, devices: &[DeviceId]) -> Result<Vec<SpaceAuthor>, StoreError> {
        let (t, s, devices) = (self.tenant, self.info.id, devices.to_vec());
        self.run(move |conn| authors_of(conn, t, s, &devices)).await
    }

    async fn device_account(&mut self, device: DeviceId) -> Result<Option<AccountId>, StoreError> {
        let t = self.tenant;
        self.run(move |conn| device_account(conn, t, device)).await
    }

    async fn series_deleted(&mut self, series: &[SeriesKey]) -> Result<Vec<SeriesKey>, StoreError> {
        let (t, s, series) = (self.tenant, self.info.id, series.to_vec());
        self.run(move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT 1 FROM series_deleted WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND parent = ?4",
                )
                .db()?;
            let mut out = Vec::new();
            for key in series {
                let k = params![t.as_bytes(), s.as_bytes(), key.coll.0, key.parent.as_bytes()];
                if stmt.query_row(k, |_| Ok(())).optional().db()?.is_some() {
                    out.push(key);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn expired(&mut self, records: &[RecordKey]) -> Result<Vec<RecordKey>, StoreError> {
        let (t, s, records) = (self.tenant, self.info.id, records.to_vec());
        self.run(move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT 1 FROM records_expired WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4",
                )
                .db()?;
            let mut out = Vec::new();
            for key in records {
                let k = params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()];
                if stmt.query_row(k, |_| Ok(())).optional().db()?.is_some() {
                    out.push(key);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn limits(&mut self) -> Result<SpaceLimits, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        self.run(move |conn| read_limits(conn, t, s)).await
    }

    async fn account_limits(&mut self) -> Result<Option<AccountHold>, StoreError> {
        let Some(account) = self.info.account else { return Ok(None) };
        let t = self.tenant;
        // The writer's lock is every account's: nothing else writes until this commits.
        self.run(move |conn| {
            let limits = read_account_limits(conn, t, account)?;
            if limits.is_empty() {
                return Ok(None);
            }
            Ok(Some(AccountHold { account, limits, usage: read_usage(conn, t, account)? }))
        })
        .await
    }

    async fn live_records(&mut self, coll: CollectionId) -> Result<u64, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        self.run(move |conn| {
            let n: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM records WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND NOT deleted",
                )
                .db()?
                .query_row(params![t.as_bytes(), s.as_bytes(), coll.0], |r| r.get(0))
                .db()?;
            Ok(n as u64)
        })
        .await
    }

    async fn record_heads(&mut self, keys: &[RecordKey], most: u64) -> Result<Vec<Option<RecordHead>>, StoreError> {
        let (t, s, keys) = (self.tenant, self.info.id, keys.to_vec());
        self.run(move |conn| {
            // The rows are in the primary key's b-tree, body included, and SQLite reads all of a row to compare its
            // key: this takes as long as reading the bodies, though it keeps none. So it stops past `most`.
            let mut stmt = conn
                .prepare_cached(
                    "SELECT LENGTH(body), deleted, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4",
                )
                .db()?;
            let (mut out, mut bytes) = (Vec::with_capacity(keys.len()), 0_u64);
            for key in keys {
                if bytes > most {
                    break;
                }
                let p = params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()];
                let row: Option<(i64, bool, Option<Vec<u8>>)> =
                    stmt.query_row(p, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().db()?;
                let head = row.map(|(n, deleted, to)| {
                    let n = u64::try_from(n).map_err(|_| corrupt("record size"))?;
                    let redirect_to = to.and_then(|b| RecordId::from_slice(&b));
                    Ok::<_, StoreError>(RecordHead { bytes: n, deleted, redirect_to })
                });
                let head = head.transpose()?;
                bytes = bytes.saturating_add(head.map_or(0, |h| h.bytes));
                out.push(head);
            }
            Ok(out)
        })
        .await
    }

    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        let (t, s, keys) = (self.tenant, self.info.id, keys.to_vec());
        self.run(move |conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT seq, deleted, body, redirect_to FROM records
                     WHERE tenant_id = ?1 AND space_id = ?2 AND coll = ?3 AND rec = ?4",
                )
                .db()?;
            keys.into_iter()
                .map(|key| {
                    stmt.query_row(params![t.as_bytes(), s.as_bytes(), key.coll.0, key.rec.as_bytes()], |r| {
                        Ok(record_row(key, r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .optional()
                    .db()
                })
                .collect()
        })
        .await
    }

    async fn commit(mut self, batch: CommitBatch) -> Result<CommitOutcome, StoreError> {
        let (t, s, caps) = (self.tenant, self.info.id, self.caps.clone());
        self.run(move |conn| commit_batch(conn, t, s, &batch, &caps)).await
    }
}
