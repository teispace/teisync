//! teisync server storage on Postgres (design §8.2), the first-class backend.
//!
//! `tokio-postgres` with a `deadpool-postgres` pool and hand-written SQL. A space write is one transaction:
//! [`SyncStore::begin_write`] takes the space row's lock (`SELECT … FOR UPDATE`), so the next writer of that space
//! waits, and [`SpaceWrite::commit`] moves the head with `UPDATE spaces SET seq = seq + n … RETURNING seq` and
//! writes every row before `COMMIT`. Seqs are therefore gap-free and become visible in order. Different spaces never
//! wait on each other. Bulk rows go in with `UNNEST`, one statement per table.
//!
//! [`PgStore::connect`] makes a plain-TCP pool; for TLS, build a pool with your connector and use
//! [`PgStore::from_pool`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use deadpool_postgres::{GenericClient, ManagerConfig, Object, Pool, RecyclingMethod};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldKeyName, FieldKeyScope, Hlc, RecordId, Seq,
    SpaceId, TenantId,
};
use teisync_storage::row::{
    self, API_KEY_COLUMNS, ASK_COLUMNS, Columns, INVITE_COLUMNS, KV_LATEST_COLUMNS, LINK_COLUMNS, NOTIFY_COLUMNS,
    OUTBOX_COLUMNS, PUSH_COLUMNS, SCHEDULED_COLUMNS, SHARE_COLUMNS, SUPPORT_COLUMNS, corrupt, kv_latest,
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
    StoreError, StoredDevice, StoredFeed, StoredFieldKey, StoredIdentityChange, StoredKeyEvent, StoredWindow,
    SupportChange, SupportRequest, SyncStore, expired_plan, feed_stats, outbox_error, plan_commit, plan_kv,
    reindex_plan, storage_size,
};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{FromSql, ToSql};
use tokio_postgres::{IsolationLevel, Row};

/// Schema migrations, applied in order and recorded in `teisync_migrations`.
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_init.sql"),
    include_str!("migrations/0002_blobs.sql"),
    include_str!("migrations/0003_devices.sql"),
    include_str!("migrations/0004_windows.sql"),
    include_str!("migrations/0005_keys.sql"),
    include_str!("migrations/0006_recovery.sql"),
    include_str!("migrations/0007_audit.sql"),
    include_str!("migrations/0008_sessions.sql"),
    include_str!("migrations/0009_sessions_device.sql"),
    include_str!("migrations/0010_space_bytes.sql"),
    include_str!("migrations/0011_buckets.sql"),
    include_str!("migrations/0012_events.sql"),
    include_str!("migrations/0013_device_links.sql"),
    include_str!("migrations/0014_file_lifecycle.sql"),
    include_str!("migrations/0015_series.sql"),
    include_str!("migrations/0016_space_invites.sql"),
    include_str!("migrations/0017_space_limits.sql"),
    include_str!("migrations/0018_identity_changes.sql"),
    include_str!("migrations/0019_push_targets.sql"),
    include_str!("migrations/0020_notify_jobs.sql"),
    include_str!("migrations/0021_identity_changes_by_old.sql"),
    include_str!("migrations/0022_records_expired.sql"),
    include_str!("migrations/0023_share_links.sql"),
    include_str!("migrations/0024_contact_asks.sql"),
    include_str!("migrations/0025_scheduled_notify.sql"),
    include_str!("migrations/0026_space_parents.sql"),
    include_str!("migrations/0027_field_keys.sql"),
    include_str!("migrations/0028_member_expiry.sql"),
    include_str!("migrations/0029_membership_feeds.sql"),
    include_str!("migrations/0030_kv_latest.sql"),
    include_str!("migrations/0031_kv_latest_by_change.sql"),
    include_str!("migrations/0032_scheduled_channel.sql"),
    include_str!("migrations/0033_account_limits.sql"),
    include_str!("migrations/0034_share_live.sql"),
    include_str!("migrations/0035_api_keys.sql"),
    include_str!("migrations/0036_support_requests.sql"),
    include_str!("migrations/0037_space_authors.sql"),
    include_str!("migrations/0038_blob_retention.sql"),
    include_str!("migrations/0039_record_search.sql"),
    include_str!("migrations/0040_blob_uploaders.sql"),
    include_str!("migrations/0041_account_feed.sql"),
    include_str!("migrations/0043_restore_marks.sql"),
    include_str!("migrations/0044_mutation_switches.sql"),
    include_str!("migrations/0047_link_pq_keys.sql"),
    include_str!("migrations/0050_mls_trees.sql"),
    include_str!("migrations/0051_record_redirects.sql"),
    include_str!("migrations/0052_change_months.sql"),
    include_str!("migrations/0053_refusal_messages.sql"),
    include_str!("migrations/0054_window_versions.sql"),
];

/// The database's clock in Unix milliseconds, as SQL: when a space or membership changed, for the account feed
/// (design §6.3). `clock_timestamp()`, not the transaction's start, so a long transaction's rows aren't older than
/// they look.
macro_rules! now_ms {
    () => {
        "(extract(epoch from clock_timestamp()) * 1000)::bigint"
    };
}

/// Advisory lock key that serialises `migrate` across nodes ("teisync" in ASCII).
const MIGRATE_LOCK: i64 = 0x0074_6569_7379_6e63;

/// The first half of the two-key advisory lock that serialises an account's scheduled-notification puts ("sn").
const SCHEDULED_LOCK: i32 = 0x736e;

/// The second half: from the account id. Two accounts that share it only wait for each other.
fn account_lock_key(a: AccountId) -> i32 {
    let b = a.as_bytes();
    i32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// A Postgres server store.
pub struct PgStore {
    pool: Pool,
    caps: StoreCaps,
    epoch: OnceLock<BackendEpoch>,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore").field("pool", &self.pool.status()).field("caps", &self.caps).finish_non_exhaustive()
    }
}

impl PgStore {
    /// A store on a new pool of at most `max_connections` plain-TCP connections to `url`
    /// (`postgres://user:pass@host:port/db`). Call [`SyncStore::migrate`] before using it.
    pub fn connect(url: &str, max_connections: usize) -> Result<Self, StoreError> {
        let cfg: tokio_postgres::Config =
            url.parse().map_err(|e| StoreError::Invalid(format!("bad Postgres URL: {e}")))?;
        let mgr = deadpool_postgres::Manager::from_config(
            cfg,
            tokio_postgres::NoTls,
            ManagerConfig { recycling_method: RecyclingMethod::Fast },
        );
        let pool = Pool::builder(mgr)
            .max_size(max_connections.max(1))
            .build()
            .map_err(|e| StoreError::backend(ErrorKind::Internal, e))?;
        Ok(Self::from_pool(pool))
    }

    /// A store on an existing pool (for TLS or custom settings).
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool, caps: StoreCaps { native_notify: true, ..StoreCaps::default() }, epoch: OnceLock::new() }
    }

    async fn client(&self) -> Result<Object, StoreError> {
        self.pool.get().await.map_err(|e| StoreError::backend(ErrorKind::Io, e))
    }
}

/// Maps Postgres errors to store errors.
trait Pg<T> {
    fn pg(self) -> Result<T, StoreError>;
}

impl<T> Pg<T> for Result<T, tokio_postgres::Error> {
    fn pg(self) -> Result<T, StoreError> {
        self.map_err(|e| {
            let kind = match e.code() {
                Some(c) if *c == SqlState::T_R_SERIALIZATION_FAILURE || *c == SqlState::T_R_DEADLOCK_DETECTED => {
                    ErrorKind::Retry
                }
                Some(c) if *c == SqlState::UNIQUE_VIOLATION => ErrorKind::Conflict,
                Some(_) => ErrorKind::Internal,
                None => ErrorKind::Io,
            };
            StoreError::backend(kind, e)
        })
    }
}

/// Whether `e` is a lost lock conflict: a serialisation failure (`40001`) or a deadlock (`40P01`). Postgres
/// aborted the transaction, so nothing was written and it can run again.
fn lock_conflict(e: &StoreError) -> bool {
    matches!(e, StoreError::Backend { source, .. }
    if source.downcast_ref::<tokio_postgres::Error>().and_then(tokio_postgres::Error::code).is_some_and(|c| {
        *c == SqlState::T_R_SERIALIZATION_FAILURE || *c == SqlState::T_R_DEADLOCK_DETECTED
    }))
}

/// Runs `run`, one whole transaction or one statement, again when it loses a lock conflict
/// ([`teisync_storage::retry`]).
async fn retried<T, Fut>(op: &'static str, run: impl FnMut() -> Fut) -> Result<T, StoreError>
where
    Fut: Future<Output = Result<T, StoreError>>,
{
    teisync_storage::retry_conflicts(op, lock_conflict, run).await
}

/// A stored refresh token: family, account, device, expiry, used.
type SessionRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64, bool);

fn get<'a, T: FromSql<'a>>(row: &'a Row, i: usize) -> Result<T, StoreError> {
    row.try_get(i).pg()
}

/// `page`, one page's read in `order` (each row's bytes in its column `body`), kept to its first rows whose bodies hold
/// parameter `bytes` in all, and always its first. The database adds up the lengths, so the other bodies never leave it.
/// Each row says in `found` how many rows the page has without that limit ([`cut`]).
fn fitting(page: &str, order: &str, bytes: usize) -> String {
    format!(
        "SELECT * FROM (
             SELECT p.*, count(*) OVER () AS found, row_number() OVER w AS n,
                    coalesce(sum(octet_length(p.body)) OVER w, 0) AS total
             FROM ({page}) p WINDOW w AS (ORDER BY {order} ROWS UNBOUNDED PRECEDING)
         ) q WHERE n = 1 OR total <= ${bytes} ORDER BY n"
    )
}

/// Whether the byte limit left rows out of a [`fitting`] page.
fn cut(rows: &[Row]) -> Result<bool, StoreError> {
    let Some(r) = rows.first() else { return Ok(false) };
    Ok(r.try_get::<_, i64>("found").pg()? > rows.len() as i64)
}

/// This backend's marker for [`Columns`].
#[derive(Debug)]
enum Postgres {}

/// Integers are read at the column's own width (`SMALLINT`, `INTEGER` or `BIGINT`).
impl Columns<Postgres> for Row {
    fn bytes(&self, i: usize) -> Result<Vec<u8>, StoreError> {
        get(self, i)
    }
    fn opt_bytes(&self, i: usize) -> Result<Option<Vec<u8>>, StoreError> {
        get(self, i)
    }
    fn int(&self, i: usize) -> Result<i64, StoreError> {
        use tokio_postgres::types::Type;
        match self.columns().get(i).map(tokio_postgres::Column::type_) {
            Some(t) if *t == Type::INT2 => get::<i16>(self, i).map(i64::from),
            Some(t) if *t == Type::INT4 => get::<i32>(self, i).map(i64::from),
            _ => get(self, i),
        }
    }
    fn bool(&self, i: usize) -> Result<bool, StoreError> {
        get(self, i)
    }
    fn text(&self, i: usize) -> Result<String, StoreError> {
        get(self, i)
    }
    fn opt_text(&self, i: usize) -> Result<Option<String>, StoreError> {
        get(self, i)
    }
    fn opt_int(&self, i: usize) -> Result<Option<i64>, StoreError> {
        get(self, i)
    }
}

/// The pending events of feed `$1` due at `$2` with no earlier pending event of their space that isn't due, at most
/// `$3`.
const LEASE_DUE: &str =
    "SELECT o.id, o.payload AS body FROM outbox o WHERE o.feed = $1 AND o.state = 0 AND o.next_ms <= $2
     AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.tenant_id = o.tenant_id AND p.space_id = o.space_id
       AND p.feed = o.feed AND p.state = 0 AND p.id < o.id AND p.next_ms > $2)
     ORDER BY o.id LIMIT $3";

/// Stores an API key.
async fn insert_api_key<C: GenericClient>(c: &C, k: &ApiKeyRow) -> Result<(), StoreError> {
    c.execute(
        &format!("INSERT INTO api_keys ({API_KEY_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"),
        &[
            &&k.id[..],
            &&k.tenant.as_bytes()[..],
            &&k.account.as_bytes()[..],
            &&k.device.as_bytes()[..],
            &k.name,
            &&k.hash[..],
            &k.read_only,
            &k.created_ms,
            &k.expires_ms,
            &k.ended_ms,
        ],
    )
    .await
    .pg()?;
    Ok(())
}

/// Writes outbox events about space `s` (nil: none); `seq` gives the seq each carries.
async fn insert_events<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    events: &[NewOutboxEvent],
    seq: impl Fn(&NewOutboxEvent) -> Seq,
) -> Result<(), StoreError> {
    if events.is_empty() {
        return Ok(());
    }
    let feeds: Vec<&str> = events.iter().map(|e| e.feed.0.as_str()).collect();
    let seqs: Vec<i64> = events.iter().map(|e| seq(e).0 as i64).collect();
    let at: Vec<i64> = events.iter().map(|e| e.at_ms).collect();
    let payloads: Vec<&[u8]> = events.iter().map(|e| e.payload.as_slice()).collect();
    let stmt = c
        .prepare_cached(
            "INSERT INTO outbox (feed, tenant_id, space_id, seq, created_ms, next_ms, payload)
             SELECT u.feed, $1, $2, u.seq, u.at, u.at, u.payload
             FROM UNNEST($3::text[], $4::bigint[], $5::bigint[], $6::bytea[]) WITH ORDINALITY AS u(feed, seq, at, payload, ord)
             ORDER BY u.ord",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &feeds, &seqs, &at, &payloads]).await.pg()?;
    Ok(())
}

/// Schedules a garbage-collection look at `blob` at `due_ms`; a later time already set wins.
async fn gc_schedule<C: GenericClient>(c: &C, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
    let stmt = c
        .prepare_cached(
            "INSERT INTO blob_gc (tenant_id, blob_id, due_ms) VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, blob_id) DO UPDATE SET due_ms = greatest(blob_gc.due_ms, excluded.due_ms)",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&blob[..], &due_ms]).await.pg()?;
    Ok(())
}

/// Binds `blob` to `a` unless an account is bound to it already, locking the binding to the end of the transaction
/// (a binding another transaction is making or dropping is waited for); returns the account bound to it.
async fn blob_bind<C: GenericClient>(
    c: &C,
    t: TenantId,
    blob: [u8; 16],
    a: AccountId,
) -> Result<AccountId, StoreError> {
    let stmt = c
        .prepare_cached(
            "INSERT INTO blob_uploaders (tenant_id, blob_id, account_id) VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, blob_id) DO UPDATE SET account_id = blob_uploaders.account_id
             RETURNING account_id",
        )
        .await
        .pg()?;
    let row = c.query_one(&stmt, &[&&t.as_bytes()[..], &&blob[..], &&a.as_bytes()[..]]).await.pg()?;
    row.id(0, AccountId::from_slice, "account id")
}

/// Whether some space holds `blob` (a hold, released or not), as committed when the statement starts.
async fn blob_held<C: GenericClient>(c: &C, t: TenantId, blob: [u8; 16]) -> Result<bool, StoreError> {
    let stmt =
        c.prepare_cached("SELECT EXISTS (SELECT 1 FROM blobs WHERE tenant_id = $1 AND blob_id = $2)").await.pg()?;
    get(&c.query_one(&stmt, &[&&t.as_bytes()[..], &&blob[..]]).await.pg()?, 0)
}

/// Forgets the account `blob` is bound to.
async fn blob_unbind<C: GenericClient>(c: &C, t: TenantId, blob: [u8; 16]) -> Result<(), StoreError> {
    let stmt = c.prepare_cached("DELETE FROM blob_uploaders WHERE tenant_id = $1 AND blob_id = $2").await.pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&blob[..]]).await.pg()?;
    Ok(())
}

/// The stored outcomes of `ids`, unknown ones left out.
async fn known_changes<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    ids: &[ChangeId],
) -> Result<Vec<KnownChange>, StoreError> {
    let ids: Vec<&[u8]> = ids.iter().map(|i| &i.as_bytes()[..]).collect();
    let stmt = c
        .prepare_cached(
            "SELECT change_id, device_id, device_seq, seq, rejected, message FROM dedupe
             WHERE tenant_id = $1 AND space_id = $2 AND change_id = ANY($3)",
        )
        .await
        .pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &ids]).await.pg()?;
    rows.iter()
        .map(|r| {
            Ok(KnownChange {
                change_id: r.id(0, ChangeId::from_slice, "change id")?,
                device_id: r.id(1, DeviceId::from_slice, "device id")?,
                device_seq: DeviceSeq(get::<i64>(r, 2)? as u64),
                outcome: match get::<Option<String>>(r, 4)? {
                    Some(code) => KnownOutcome::Rejected { code, message: get(r, 5)? },
                    None => KnownOutcome::Accepted(r.seq(3)?),
                },
            })
        })
        .collect()
}

async fn read_space<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    for_update: bool,
) -> Result<Option<SpaceInfo>, StoreError> {
    let sql = if for_update {
        "SELECT kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces
         WHERE tenant_id = $1 AND space_id = $2 FOR UPDATE"
    } else {
        "SELECT kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces WHERE tenant_id = $1 AND space_id = $2"
    };
    let stmt = c.prepare_cached(sql).await.pg()?;
    let Some(r) = c.query_opt(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()? else {
        return Ok(None);
    };
    row::space_at(&r, s, 0).map(Some)
}

/// Whether `s` may have `parent` ([`row::check_parent`]). Locks the parent's row, so two spaces can't become each
/// other's parent.
async fn check_parent<C: GenericClient>(c: &C, t: TenantId, s: SpaceId, parent: SpaceId) -> Result<(), StoreError> {
    let parent = read_space(c, t, parent, true).await?;
    row::check_parent(s, parent.as_ref(), !children(c, t, s).await?.is_empty())
}

async fn children<C: GenericClient>(c: &C, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
    let stmt = c
        .prepare_cached("SELECT space_id FROM spaces WHERE tenant_id = $1 AND parent = $2 ORDER BY space_id")
        .await
        .pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
    rows.iter().map(|r| Columns::id(r, 0, SpaceId::from_slice, "space id")).collect()
}

async fn set_parent<C: GenericClient>(c: &C, t: TenantId, s: SpaceId, update: ParentUpdate) -> Result<(), StoreError> {
    let parent = match update {
        ParentUpdate::Keep => return Ok(()),
        ParentUpdate::Attach(p) => {
            check_parent(c, t, s, p).await?;
            Some(p)
        }
        ParentUpdate::Detach => None,
    };
    // The members of the parent it leaves lose it (the account feed lists it for them).
    let depart = concat!(
        "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
         SELECT DISTINCT m.tenant_id, m.account_id, c.space_id, ",
        now_ms!(),
        " FROM spaces c JOIN members m ON m.tenant_id = c.tenant_id AND m.space_id = c.parent
         WHERE c.tenant_id = $1 AND c.space_id = $2
         ON CONFLICT (tenant_id, account_id, space_id) DO UPDATE SET at_ms = excluded.at_ms"
    );
    c.execute(depart, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
    let parent = parent.as_ref().map(|p| &p.as_bytes()[..]);
    let sql =
        concat!("UPDATE spaces SET parent = $3, changed_ms = ", now_ms!(), " WHERE tenant_id = $1 AND space_id = $2");
    c.execute(sql, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &parent]).await.pg()?;
    Ok(())
}

/// The active members of `s`'s parent (none without one): all of them, or only `account`.
async fn parent_members<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    account: Option<AccountId>,
) -> Result<Vec<Member>, StoreError> {
    let stmt = c
        .prepare_cached(
            "SELECT p.account_id, p.role, p.state FROM spaces c
             JOIN members p ON p.tenant_id = c.tenant_id AND p.space_id = c.parent
             WHERE c.tenant_id = $1 AND c.space_id = $2 AND p.state = $3
               AND ($4::bytea IS NULL OR p.account_id = $4)",
        )
        .await
        .pg()?;
    let account = account.as_ref().map(|a| &a.as_bytes()[..]);
    let rows =
        c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &MemberState::Active.code(), &account]).await.pg()?;
    rows.iter().map(|r| row::member_at(r, 0)).collect()
}

/// Upserts members; the last entry per account wins (one statement can't touch a row twice).
/// A space's limits (empty when none are set).
async fn read_limits<C: GenericClient>(c: &C, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
    let stmt =
        c.prepare_cached("SELECT item, cap FROM space_limits WHERE tenant_id = $1 AND space_id = $2").await.pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
    SpaceLimits::from_rows(
        rows.iter().map(|r| Ok((get::<i64>(r, 0)?, get::<i64>(r, 1)?))).collect::<Result<Vec<_>, StoreError>>()?,
    )
}

/// An account's limits (empty when none are set).
async fn read_account_limits<C: GenericClient>(c: &C, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
    let stmt =
        c.prepare_cached("SELECT item, cap FROM account_limits WHERE tenant_id = $1 AND account_id = $2").await.pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..]]).await.pg()?;
    AccountLimits::from_rows(
        rows.iter().map(|r| Ok((get::<i64>(r, 0)?, get::<i64>(r, 1)?))).collect::<Result<Vec<_>, StoreError>>()?,
    )
}

/// An account's running totals.
async fn read_usage<C: GenericClient>(c: &C, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
    let stmt =
        c.prepare_cached("SELECT item, used FROM account_usage WHERE tenant_id = $1 AND account_id = $2").await.pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..]]).await.pg()?;
    AccountUsage::from_rows(
        rows.iter().map(|r| Ok((get::<i64>(r, 0)?, get::<i64>(r, 1)?))).collect::<Result<Vec<_>, StoreError>>()?,
    )
}

/// Takes an account's lock until the transaction ends: the row of its bytes total, made when missing. Everything
/// that writes an account's totals takes it first, after the lock of the space it writes (if any), so totals are
/// read and written one transaction at a time and never deadlock.
async fn lock_account<C: GenericClient>(c: &C, t: TenantId, a: AccountId) -> Result<(), StoreError> {
    let stmt = c
        .prepare_cached(
            "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES ($1, $2, -1, 0)
             ON CONFLICT (tenant_id, account_id, item) DO UPDATE SET used = account_usage.used",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..]]).await.pg()?;
    Ok(())
}

/// Adds `deltas` (item, amount) to an account's totals under its lock; none goes below 0.
async fn add_usage<C: GenericClient>(
    c: &C,
    t: TenantId,
    a: AccountId,
    deltas: &[(i64, i64)],
) -> Result<(), StoreError> {
    let (items, ds): (Vec<i64>, Vec<i64>) = deltas.iter().filter(|(_, d)| *d != 0).copied().unzip();
    if items.is_empty() {
        return Ok(());
    }
    lock_account(c, t, a).await?;
    let key: [&(dyn ToSql + Sync); 4] = [&&t.as_bytes()[..], &&a.as_bytes()[..], &items, &ds];
    let update = c
        .prepare_cached(
            "UPDATE account_usage u SET used = GREATEST(u.used + d.n, 0)
             FROM UNNEST($3::bigint[], $4::bigint[]) AS d(item, n)
             WHERE u.tenant_id = $1 AND u.account_id = $2 AND u.item = d.item",
        )
        .await
        .pg()?;
    c.execute(&update, &key).await.pg()?;
    let insert = c
        .prepare_cached(
            "INSERT INTO account_usage (tenant_id, account_id, item, used)
             SELECT $1, $2, d.item, d.n FROM UNNEST($3::bigint[], $4::bigint[]) AS d(item, n) WHERE d.n > 0
             ON CONFLICT (tenant_id, account_id, item) DO NOTHING",
        )
        .await
        .pg()?;
    c.execute(&insert, &key).await.pg()?;
    Ok(())
}

/// What space `s` (storing `bytes`) adds to its account's totals: its bytes, itself, and its live records per
/// collection.
async fn space_usage<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    bytes: u64,
) -> Result<Vec<(i64, i64)>, StoreError> {
    let mut out = vec![(AccountLimits::BYTES_ITEM, sql_u64(bytes)), (AccountLimits::SPACES_ITEM, 1)];
    let stmt = c
        .prepare_cached(
            "SELECT coll, COUNT(*) FROM records WHERE tenant_id = $1 AND space_id = $2 AND NOT deleted GROUP BY coll",
        )
        .await
        .pg()?;
    for r in c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()? {
        out.push((get::<i64>(&r, 0)?, get::<i64>(&r, 1)?));
    }
    Ok(out)
}

/// Moves what a write changed in space `before` to its account's totals: the bytes it stores now against
/// `before.bytes`, and `live` (collection, change in live records).
async fn follow_account<C: GenericClient>(
    c: &C,
    t: TenantId,
    before: &SpaceInfo,
    live: &BTreeMap<i64, i64>,
) -> Result<(), StoreError> {
    let Some(a) = before.account else { return Ok(()) };
    let stmt = c.prepare_cached("SELECT bytes FROM spaces WHERE tenant_id = $1 AND space_id = $2").await.pg()?;
    let bytes: i64 = get(&c.query_one(&stmt, &[&&t.as_bytes()[..], &&before.id.as_bytes()[..]]).await.pg()?, 0)?;
    let mut deltas = vec![(AccountLimits::BYTES_ITEM, bytes.saturating_sub(sql_u64(before.bytes)))];
    deltas.extend(live.iter().map(|(c, d)| (*c, *d)));
    add_usage(c, t, a, &deltas).await
}

/// How each collection's live records change when `records` are written over what space `s` holds.
async fn live_delta<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    records: &[RecordUpsert],
) -> Result<BTreeMap<i64, i64>, StoreError> {
    // The last upsert per key wins.
    let last: BTreeMap<RecordKey, bool> = records.iter().map(|r| (r.key, r.deleted)).collect();
    let colls: Vec<i64> = last.keys().map(|k| i64::from(k.coll.0)).collect();
    let ids: Vec<&[u8]> = last.keys().map(|k| &k.rec.as_bytes()[..]).collect();
    let stmt = c
        .prepare_cached(
            "SELECT r.coll, r.rec FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
             JOIN records r ON r.tenant_id = $1 AND r.space_id = $2 AND r.coll = k.coll AND r.rec = k.rec
             WHERE NOT r.deleted",
        )
        .await
        .pg()?;
    let mut live = std::collections::BTreeSet::new();
    for r in c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &ids]).await.pg()? {
        let coll = u32::try_from(get::<i64>(&r, 0)?).map_err(|_| corrupt("collection id"))?;
        live.insert(RecordKey { coll: CollectionId(coll), rec: r.id(1, RecordId::from_slice, "record id")? });
    }
    let mut out: BTreeMap<i64, i64> = BTreeMap::new();
    for (key, deleted) in last {
        *out.entry(i64::from(key.coll.0)).or_default() += i64::from(!deleted) - i64::from(live.contains(&key));
    }
    out.retain(|_, d| *d != 0);
    Ok(out)
}

/// Counts an account's totals again from its spaces, under its lock.
async fn rebuild_usage<C: GenericClient>(c: &C, t: TenantId, a: AccountId) -> Result<(), StoreError> {
    lock_account(c, t, a).await?;
    let key: [&(dyn ToSql + Sync); 2] = [&&t.as_bytes()[..], &&a.as_bytes()[..]];
    c.execute("DELETE FROM account_usage WHERE tenant_id = $1 AND account_id = $2 AND item <> -1", &key).await.pg()?;
    c.execute(
        "UPDATE account_usage SET used = (SELECT COALESCE(SUM(bytes), 0)::bigint FROM spaces
           WHERE tenant_id = $1 AND account_id = $2)
         WHERE tenant_id = $1 AND account_id = $2 AND item = -1",
        &key,
    )
    .await
    .pg()?;
    c.execute(
        "INSERT INTO account_usage (tenant_id, account_id, item, used)
         SELECT $1::bytea, $2::bytea, -2, COUNT(*) FROM spaces WHERE tenant_id = $1 AND account_id = $2",
        &key,
    )
    .await
    .pg()?;
    c.execute(
        "INSERT INTO account_usage (tenant_id, account_id, item, used)
         SELECT $1::bytea, $2::bytea, r.coll, COUNT(*) FROM spaces s
         JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
         WHERE s.tenant_id = $1 AND s.account_id = $2 GROUP BY r.coll",
        &key,
    )
    .await
    .pg()?;
    Ok(())
}

async fn upsert_members<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    members: &[Member],
) -> Result<(), StoreError> {
    if members.is_empty() {
        return Ok(());
    }
    let last: BTreeMap<AccountId, &Member> = members.iter().map(|m| (m.account, m)).collect();
    let accounts: Vec<&[u8]> = last.keys().map(|a| &a.as_bytes()[..]).collect();
    let roles: Vec<i32> = last.values().map(|m| i32::from(m.role)).collect();
    let states: Vec<i16> = last.values().map(|m| m.state.code()).collect();
    let stmt = c
        .prepare_cached(
            concat!(
                "INSERT INTO members (tenant_id, space_id, account_id, role, state, changed_ms)
                 SELECT $1, $2, a, r, st, ",
                now_ms!(),
                " FROM UNNEST($3::bytea[], $4::integer[], $5::smallint[]) AS u (a, r, st)
                 ON CONFLICT (tenant_id, space_id, account_id) DO UPDATE SET role = excluded.role, state = excluded.state,
                   expires_ms = CASE WHEN members.state = excluded.state THEN members.expires_ms END,
                   changed_ms = excluded.changed_ms"
            ),
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &accounts, &roles, &states]).await.pg()?;
    Ok(())
}

/// Upserts bucket rows; with `if_newer`, a row only replaces one from an earlier commit. The newest entry per
/// (bucket, record) wins (one statement can't touch a row twice).
/// Writes search rows, each at its seq and only over a row no later than it (a commit's head is always later; a
/// build's seq may not be).
async fn write_search<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    rows: &[(SearchUpsert, Seq)],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    // The last row per record wins (one statement can't touch a row twice).
    let mut last: BTreeMap<RecordKey, (&Option<String>, Seq)> = BTreeMap::new();
    for (u, seq) in rows {
        last.insert(u.key, (&u.terms, *seq));
    }
    let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
    let (put, gone): (Vec<_>, Vec<_>) = last.iter().partition(|(_, (terms, _))| terms.is_some());
    if !put.is_empty() {
        let colls: Vec<i64> = put.iter().map(|(k, _)| i64::from(k.coll.0)).collect();
        let recs: Vec<&[u8]> = put.iter().map(|(k, _)| &k.rec.as_bytes()[..]).collect();
        let seqs: Vec<i64> = put.iter().map(|(_, (_, q))| q.0 as i64).collect();
        let terms: Vec<&str> = put.iter().map(|(_, (t, _))| t.as_deref().unwrap_or_default()).collect();
        let stmt = c
            .prepare_cached(
                "INSERT INTO record_search (tenant_id, space_id, coll, rec, seq, terms)
                 SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bytea[], $5::bigint[], $6::text[])
                 ON CONFLICT (tenant_id, space_id, coll, rec) DO UPDATE SET seq = excluded.seq, terms = excluded.terms
                 WHERE record_search.seq <= excluded.seq",
            )
            .await
            .pg()?;
        c.execute(&stmt, &[&tb, &sb, &colls, &recs, &seqs, &terms]).await.pg()?;
    }
    if !gone.is_empty() {
        let colls: Vec<i64> = gone.iter().map(|(k, _)| i64::from(k.coll.0)).collect();
        let recs: Vec<&[u8]> = gone.iter().map(|(k, _)| &k.rec.as_bytes()[..]).collect();
        let seqs: Vec<i64> = gone.iter().map(|(_, (_, q))| q.0 as i64).collect();
        let stmt = c
            .prepare_cached(
                "DELETE FROM record_search r USING UNNEST($3::bigint[], $4::bytea[], $5::bigint[]) AS u (coll, rec, seq)
                 WHERE r.tenant_id = $1 AND r.space_id = $2 AND r.coll = u.coll AND r.rec = u.rec AND r.seq <= u.seq",
            )
            .await
            .pg()?;
        c.execute(&stmt, &[&tb, &sb, &colls, &recs, &seqs]).await.pg()?;
    }
    Ok(())
}

/// The `tsquery` for `terms`: each word's terms OR-ed (as prefixes when it says so), the words AND-ed. `None` when
/// there is nothing to look for, or a term isn't clean (ASCII letters and digits are never `tsquery` syntax).
fn search_tsquery(terms: &[SearchTerm]) -> Option<String> {
    if terms.is_empty() || !terms.iter().all(SearchTerm::is_clean) {
        return None;
    }
    let word = |t: &SearchTerm| {
        let star = if t.prefix { ":*" } else { "" };
        let any: Vec<String> = t.any.iter().map(|a| format!("{a}{star}")).collect();
        format!("({})", any.join(" | "))
    };
    Some(terms.iter().map(word).collect::<Vec<_>>().join(" & "))
}

async fn upsert_bucket_rows<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    rows: &[(BucketUpsert, Seq)],
    if_newer: bool,
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut last: BTreeMap<(BucketId, RecordKey), (&BucketUpsert, Seq)> = BTreeMap::new();
    for (b, seq) in rows {
        let e = last.entry((b.bucket, b.key)).or_insert((b, *seq));
        if *seq >= e.1 {
            *e = (b, *seq);
        }
    }
    let buckets: Vec<&[u8]> = last.keys().map(|(b, _)| &b.0[..]).collect();
    let colls: Vec<i64> = last.keys().map(|(_, k)| i64::from(k.coll.0)).collect();
    let recs: Vec<&[u8]> = last.keys().map(|(_, k)| &k.rec.as_bytes()[..]).collect();
    let seqs: Vec<i64> = last.values().map(|(_, q)| q.0 as i64).collect();
    let present: Vec<bool> = last.values().map(|(b, _)| b.present).collect();
    let sorts: Vec<Option<i64>> = last.values().map(|(b, _)| b.sort).collect();
    let rules: Vec<&[u8]> = last.values().map(|(b, _)| &b.rule[..]).collect();
    let sql = if if_newer {
        "INSERT INTO bucket_rows (tenant_id, space_id, bucket, coll, rec, seq, present, sort, rule)
         SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bigint[], $5::bytea[], $6::bigint[], $7::boolean[],
           $8::bigint[], $9::bytea[])
         ON CONFLICT (tenant_id, space_id, bucket, coll, rec) DO UPDATE SET seq = excluded.seq,
           present = excluded.present, sort = excluded.sort, rule = excluded.rule
         WHERE excluded.seq > bucket_rows.seq"
    } else {
        "INSERT INTO bucket_rows (tenant_id, space_id, bucket, coll, rec, seq, present, sort, rule)
         SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bigint[], $5::bytea[], $6::bigint[], $7::boolean[],
           $8::bigint[], $9::bytea[])
         ON CONFLICT (tenant_id, space_id, bucket, coll, rec) DO UPDATE SET seq = excluded.seq,
           present = excluded.present, sort = excluded.sort, rule = excluded.rule"
    };
    let stmt = c.prepare_cached(sql).await.pg()?;
    c.execute(
        &stmt,
        &[&&t.as_bytes()[..], &&s.as_bytes()[..], &buckets, &colls, &recs, &seqs, &present, &sorts, &rules],
    )
    .await
    .pg()?;
    Ok(())
}

/// Raises the windows that readers of deleted ones are sent next above them, so their devices take them (design §6.4):
/// everyone's window of the stream, and the accounts' too when a deleted one had a key of the app's. `gone` holds the
/// deleted windows' highest version for each stream, and whether they were accounts'.
async fn raise_windows(
    tx: &deadpool_postgres::Transaction<'_>,
    t: TenantId,
    gone: &[tokio_postgres::Row],
) -> Result<(), StoreError> {
    for r in gone {
        let (stream, accounts, version): (&str, bool, i64) = (get(r, 0)?, get(r, 1)?, get(r, 2)?);
        tx.execute(
            "UPDATE windows SET version = $3::bigint + 1 WHERE tenant_id = $1 AND stream = $2 AND version <= $3
               AND (key = '' OR (NOT $4 AND key LIKE 'account:%'))",
            &[&&t.as_bytes()[..], &stream, &version, &accounts],
        )
        .await
        .pg()?;
    }
    Ok(())
}

/// Marks every stored device sequence as restored, raises every window's version to the time of the restore, above
/// what the lost publishes gave (design §6.4), and notes when (design §6.5).
async fn mark_restored(tx: &deadpool_postgres::Transaction<'_>, now_ms: i64) -> Result<(), StoreError> {
    tx.execute("UPDATE device_seqs SET restored = true", &[]).await.pg()?;
    tx.execute("UPDATE windows SET version = $1 WHERE version < $1", &[&now_ms]).await.pg()?;
    // The epoch it replaced belongs to this restore only (`new_epoch` notes it again).
    tx.execute("DELETE FROM meta WHERE key = 'restored_from'", &[]).await.pg()?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('restored_ms', $1) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        &[&&now_ms.to_be_bytes()[..]],
    )
    .await
    .pg()?;
    Ok(())
}

/// The wall clock, for a restore `migrate` finds.
fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl SyncStore for PgStore {
    type Write<'a> = PgWrite;

    fn caps(&self) -> &StoreCaps {
        &self.caps
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.pg()?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATE_LOCK]).await.pg()?;
        tx.batch_execute("CREATE TABLE IF NOT EXISTS teisync_migrations (version integer PRIMARY KEY)").await.pg()?;
        let done: i32 =
            get(&tx.query_one("SELECT coalesce(max(version), 0) FROM teisync_migrations", &[]).await.pg()?, 0)?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(usize::try_from(done).unwrap_or(usize::MAX)) {
            tx.batch_execute(sql).await.pg()?;
            tx.execute("INSERT INTO teisync_migrations (version) VALUES ($1)", &[&(i as i32 + 1)]).await.pg()?;
        }
        // No epoch in a database that holds device sequences: its `backend_epoch` row was deleted after a restore
        // (design §6.5).
        let restored: bool = get(
            &tx.query_one(
                "SELECT NOT EXISTS (SELECT 1 FROM meta WHERE key = 'backend_epoch') \
                 AND EXISTS (SELECT 1 FROM device_seqs)",
                &[],
            )
            .await
            .pg()?,
            0,
        )?;
        if restored {
            mark_restored(&tx, wall_ms()).await?;
        }
        let fresh = uuid::Uuid::new_v4();
        let fresh = &fresh.as_bytes()[..];
        tx.execute("INSERT INTO meta (key, value) VALUES ('backend_epoch', $1) ON CONFLICT DO NOTHING", &[&fresh])
            .await
            .pg()?;
        let row = tx.query_one("SELECT value FROM meta WHERE key = 'backend_epoch'", &[]).await.pg()?;
        let epoch = <[u8; 16]>::try_from(get::<&[u8]>(&row, 0)?).map_err(|_| corrupt("backend epoch"))?;
        tx.commit().await.pg()?;
        let _ = self.epoch.set(BackendEpoch(epoch));
        Ok(())
    }

    async fn ping(&self) -> Result<(), StoreError> {
        self.client().await?.simple_query("SELECT 1").await.pg().map(drop)
    }

    async fn backend_epoch(&self) -> Result<BackendEpoch, StoreError> {
        if let Some(e) = self.epoch.get() {
            return Ok(*e);
        }
        let client = self.client().await?;
        let row = client
            .query_opt("SELECT value FROM meta WHERE key = 'backend_epoch'", &[])
            .await
            .map_err(|_| StoreError::Invalid("the store isn't migrated yet".into()))?
            .ok_or_else(|| StoreError::Invalid("the store isn't migrated yet".into()))?;
        let epoch = BackendEpoch(<[u8; 16]>::try_from(get::<&[u8]>(&row, 0)?).map_err(|_| corrupt("backend epoch"))?);
        let _ = self.epoch.set(epoch);
        Ok(epoch)
    }

    async fn new_epoch(&self, now_ms: i64) -> Result<BackendEpoch, StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.pg()?;
        let fresh = *uuid::Uuid::new_v4().as_bytes();
        mark_restored(&tx, now_ms).await?;
        // The epoch the restored database had: the deletion ledger's lines of it compare with its log.
        tx.execute(
            "INSERT INTO meta (key, value) SELECT 'restored_from', value FROM meta WHERE key = 'backend_epoch' \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            &[],
        )
        .await
        .pg()?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('backend_epoch', $1) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            &[&&fresh[..]],
        )
        .await
        .pg()?;
        tx.commit().await.pg()?;
        Ok(BackendEpoch(fresh))
    }

    async fn restore_state(&self) -> Result<RestoreState, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT key, value FROM meta WHERE key IN ('restored_ms', 'ledger_replayed_ms', 'restored_from')",
                &[],
            )
            .await
            .pg()?;
        let mut out = RestoreState::default();
        for r in &rows {
            let raw = get::<&[u8]>(r, 1)?;
            let v = <[u8; 8]>::try_from(raw).ok().map(i64::from_be_bytes);
            match get::<&str>(r, 0)? {
                "restored_ms" => out.restored_ms = v,
                "restored_from" => out.restored_from = <[u8; 16]>::try_from(raw).ok(),
                _ => out.replayed_ms = v,
            }
        }
        Ok(out)
    }

    async fn set_ledger_replayed(&self, restored_ms: i64) -> Result<(), StoreError> {
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO meta (key, value) VALUES ('ledger_replayed_ms', $1) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                &[&&restored_ms.to_be_bytes()[..]],
            )
            .await
            .pg()
            .map(drop)
    }

    async fn create_space_with(
        &self,
        t: TenantId,
        space: NewSpace,
        events: Vec<NewOutboxEvent>,
    ) -> Result<(), StoreError> {
        retried("create_space_with", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let parent = space.parent.as_ref().map(|p| &p.as_bytes()[..]);
            let account = match (space.account, space.parent) {
                (Some(a), _) => Some(a),
                (None, Some(p)) => read_space(&tx, t, p, false).await?.and_then(|i| i.account),
                (None, None) => None,
            };
            let stmt = tx
                .prepare_cached(
                    concat!(
                        "INSERT INTO spaces (tenant_id, space_id, kind, mode, status, parent, seq, floor, created, account_id,
                           changed_ms)
                         VALUES ($1, $2, $3, $4, $5, $6, 0, 1, $7, $8, ",
                        now_ms!(),
                        ") ON CONFLICT DO NOTHING"
                    ),
                )
                .await
                .pg()?;
            let n = tx
                .execute(
                    &stmt,
                    &[
                        &&t.as_bytes()[..],
                        &&space.id.as_bytes()[..],
                        &space.kind,
                        &space.mode.code(),
                        &SpaceStatus::Active.code(),
                        &parent,
                        &space.created_ms,
                        &account.as_ref().map(|a| &a.as_bytes()[..]),
                    ],
                )
                .await
                .pg()?;
            if n == 0 {
                return Err(StoreError::SpaceExists);
            }
            if let Some(p) = space.parent {
                check_parent(&tx, t, space.id, p).await?;
            }
            if let Some(a) = account {
                // After the space's lock (and its parent's), as every write to an account's totals.
                lock_account(&tx, t, a).await?;
                if space.capped
                    && let Some(cap) = read_account_limits(&tx, t, a).await?.spaces
                {
                    let held = read_usage(&tx, t, a).await?.spaces;
                    if held >= cap {
                        return Err(StoreError::LimitReached(format!(
                            "limit_reached: the account holds {held} of {cap} spaces"
                        )));
                    }
                }
                add_usage(&tx, t, a, &[(AccountLimits::SPACES_ITEM, 1)]).await?;
            }
            upsert_members(&tx, t, space.id, &space.members).await?;
            insert_events(&tx, t, space.id, &events, |_| Seq::ZERO).await?;
            tx.commit().await.pg()
        })
        .await
    }

    async fn space(&self, t: TenantId, s: SpaceId) -> Result<Option<SpaceInfo>, StoreError> {
        read_space(&self.client().await?, t, s, false).await
    }

    async fn update_space(&self, t: TenantId, s: SpaceId, u: SpaceUpdate) -> Result<SpaceInfo, StoreError> {
        retried("update_space", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let info = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            if let Some(f) = &u.feed {
                let key: [&(dyn ToSql + Sync); 3] = [&&t.as_bytes()[..], &&s.as_bytes()[..], &f.source];
                let last = tx
                    .query_opt(
                        "SELECT seq FROM membership_feeds WHERE tenant_id = $1 AND space_id = $2 AND source = $3 FOR UPDATE",
                        &key,
                    )
                    .await
                    .pg()?
                    .map(|r| get::<i64>(&r, 0))
                    .transpose()?;
                let expected = last.map_or(1, |n| n as u64 + 1);
                if f.seq != expected {
                    return Err(StoreError::FeedOrder { expected });
                }
                tx.execute(
                    "INSERT INTO membership_feeds (tenant_id, space_id, source, seq) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (tenant_id, space_id, source) DO UPDATE SET seq = excluded.seq",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..], &f.source, &row::sql_u64(f.seq)],
                )
                .await
                .pg()?;
            }
            for e in &u.expect {
                let found = tx
                    .query_opt(
                        "SELECT account_id, role, state, expires_ms FROM members
                         WHERE tenant_id = $1 AND space_id = $2 AND account_id = $3 FOR UPDATE",
                        &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&e.account.as_bytes()[..]],
                    )
                    .await
                    .pg()?;
                let (member, at) = match &found {
                    Some(f) => (Some(row::member_at(f, 0)?), get::<Option<i64>>(f, 3)?),
                    None => (None, None),
                };
                if !e.holds(member, at) {
                    return Err(StoreError::MemberChanged);
                }
            }
            if let Some(status) = u.status {
                tx.execute(
                    concat!("UPDATE spaces SET status = $3, changed_ms = ", now_ms!(), " WHERE tenant_id = $1 AND space_id = $2"),
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..], &status.code()],
                )
                .await
                .pg()?;
            }
            set_parent(&tx, t, s, u.parent).await?;
            upsert_members(&tx, t, s, &u.members).await?;
            for (a, at) in &u.expiries {
                let sql = "UPDATE members SET expires_ms = $4 WHERE tenant_id = $1 AND space_id = $2 AND account_id = $3";
                tx.execute(sql, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&a.as_bytes()[..], at]).await.pg()?;
            }
            insert_events(&tx, t, s, &u.events, |_| info.seq).await?;
            tx.commit().await.pg()?;
            Ok(info)
        })
        .await
    }

    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<PgWrite, StoreError> {
        let mut tx = Tx(Some(self.client().await?));
        tx.conn()?.batch_execute("BEGIN").await.pg()?;
        // From here on, an error drops `tx`, which closes the connection and so rolls back.
        let info = read_space(tx.conn()?, t, s, true).await?;
        let refusal = match info {
            None => StoreError::SpaceNotFound,
            Some(i) if i.status != SpaceStatus::Active => StoreError::NotWritable(i.status),
            Some(info) => return Ok(PgWrite { tx, tenant: t, info, caps: self.caps.clone() }),
        };
        tx.rollback().await;
        Err(refusal)
    }

    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: Limit) -> Result<ChangePage, StoreError> {
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        if after.0.saturating_add(1) < info.floor.0 {
            return Err(StoreError::Pruned { floor: info.floor });
        }
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT seq, change_id, device_id, device_seq, hlc, body FROM changes
                 WHERE tenant_id = $1 AND space_id = $2 AND seq > $3 ORDER BY seq LIMIT $4",
                "seq",
                5,
            ))
            .await
            .pg()?;
        let (rows, bytes) = (i64::from(limit.rows.max(1)), i64::from(limit.bytes));
        let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
        let rows = tx.query(&stmt, &[&tb, &sb, &(after.0 as i64), &rows, &bytes]).await.pg()?;
        tx.commit().await.pg()?;
        let changes = rows.iter().map(|r| row::change_at(r, 0)).collect::<Result<Vec<_>, _>>()?;
        let last = changes.last().map_or(after, |c| c.seq);
        Ok(ChangePage { has_more: last < info.seq, head: info.seq, changes })
    }

    async fn months_behind(
        &self,
        t: TenantId,
        after: Option<SpaceId>,
        limit: u32,
    ) -> Result<Vec<MonthsBehind>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT space_id, kind, mode, status, parent, seq, floor, created, bytes, account_id, months_seq
                 FROM spaces WHERE tenant_id = $1 AND space_id > $2 AND mode = $3 AND seq > months_seq
                 ORDER BY space_id LIMIT $4",
            )
            .await
            .pg()?;
        let after: &[u8] = after.as_ref().map_or(&[], |a| &a.as_bytes()[..]);
        let mode = SpaceMode::Private.code();
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &after, &mode, &i64::from(limit)]).await.pg()?;
        rows.iter().map(row::behind_at).collect()
    }

    async fn index_months(
        &self,
        t: TenantId,
        behind: &MonthsBehind,
        through: Seq,
        rows: &[(Seq, [u8; 16])],
    ) -> Result<Option<u64>, StoreError> {
        let s = behind.space.id;
        let rows: Vec<(&[u8], i64)> = rows.iter().map(|(seq, m)| (m.as_slice(), seq.0 as i64)).collect();
        let rows = &rows;
        retried("index_months", || async move {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // The space's row first, as every other write takes it, so no two wait for each other.
            let stmt = tx
                .prepare_cached(
                    "UPDATE spaces SET months_seq = $3 WHERE tenant_id = $1 AND space_id = $2 AND months_seq = $4
                       AND created = $5 AND seq >= $3",
                )
                .await
                .pg()?;
            let (through, from) = (through.0 as i64, behind.indexed.0 as i64);
            let key = [&t.as_bytes()[..], &s.as_bytes()[..]];
            let moved = tx.execute(&stmt, &[&key[0], &key[1], &through, &from, &behind.space.created_ms]).await.pg()?;
            if moved == 0 {
                tx.rollback().await.pg()?;
                return Ok(None);
            }
            let added = index_months(&tx, t, s, rows).await?;
            tx.commit().await.pg()?;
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
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let months: Vec<&[u8]> = months.iter().map(<[u8; 16]>::as_slice).collect();
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT c.seq, c.change_id, c.device_id, c.device_seq, c.hlc, c.body FROM changes c
                 WHERE c.tenant_id = $1 AND c.space_id = $2 AND c.seq IN (SELECT m.change_seq FROM change_months m
                 WHERE m.tenant_id = $1 AND m.space_id = $2 AND m.change_seq > $3 AND m.month = ANY($4::bytea[]))
                 ORDER BY c.seq LIMIT $5",
                "seq",
                6,
            ))
            .await
            .pg()?;
        // One row more than asked for says whether any follow.
        let (tb, sb, max) = (&t.as_bytes()[..], &s.as_bytes()[..], limit.rows.max(1) as usize);
        let args: [&(dyn ToSql + Sync); 6] =
            [&tb, &sb, &(after.0 as i64), &months, &(max as i64 + 1), &i64::from(limit.bytes)];
        let rows = tx.query(&stmt, &args).await.pg()?;
        tx.commit().await.pg()?;
        let changes = rows.iter().take(max).map(|r| row::change_at(r, 0)).collect::<Result<_, _>>()?;
        let has_more = rows.len() > max || cut(&rows)?;
        Ok(ChangePage { changes, head: info.seq, has_more })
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
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |r| &r.as_bytes()[..]);
        let most = limit.rows.max(1);
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
                 WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND rec > $4 ORDER BY rec LIMIT $5",
                "rec",
                6,
            ))
            .await
            .pg()?;
        let args: [&(dyn ToSql + Sync); 6] = [
            &&t.as_bytes()[..],
            &&s.as_bytes()[..],
            &i64::from(coll.0),
            &after,
            &(i64::from(most) + 1),
            &i64::from(limit.bytes),
        ];
        let rows = tx.query(&stmt, &args).await.pg()?;
        tx.commit().await.pg()?;
        let records = rows.iter().map(|r| row::record_at(r, 0)).collect::<Result<_, _>>()?;
        Ok(row::snapshot(info.seq, records, most, cut(&rows)?))
    }

    async fn expired_members(&self, now_ms: i64, limit: u32) -> Result<Vec<(TenantId, SpaceId, Member)>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT tenant_id, space_id, account_id, role, state FROM members
                 WHERE state = $1 AND expires_ms IS NOT NULL AND expires_ms <= $2 ORDER BY expires_ms LIMIT $3",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&MemberState::Active.code(), &now_ms, &i64::from(limit)]).await.pg()?;
        rows.iter()
            .map(|r| {
                Ok((
                    Columns::id(r, 0, TenantId::from_slice, "tenant id")?,
                    Columns::id(r, 1, SpaceId::from_slice, "space id")?,
                    row::member_at(r, 2)?,
                ))
            })
            .collect()
    }

    async fn member_expiries(&self, t: TenantId, s: SpaceId) -> Result<Vec<(AccountId, i64)>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT account_id, expires_ms FROM members
                 WHERE tenant_id = $1 AND space_id = $2 AND expires_ms IS NOT NULL ORDER BY account_id",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
        rows.iter()
            .map(|r| Ok((Columns::id(r, 0, AccountId::from_slice, "account id")?, Columns::int(r, 1)?)))
            .collect()
    }

    async fn own_membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT account_id, role, state FROM members
                 WHERE tenant_id = $1 AND space_id = $2 AND account_id = $3",
            )
            .await
            .pg()?;
        client
            .query_opt(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&a.as_bytes()[..]])
            .await
            .pg()?
            .as_ref()
            .map(|r| row::member_at(r, 0))
            .transpose()
    }

    async fn membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        let own = self.own_membership(t, s, a).await?;
        if own.is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Banned)) {
            return Ok(own);
        }
        Ok(parent_members(&self.client().await?, t, s, Some(a)).await?.pop().or(own))
    }

    async fn account_space_count(
        &self,
        t: TenantId,
        a: AccountId,
        mode: SpaceMode,
        role: u16,
    ) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT COUNT(*) FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                 WHERE m.tenant_id = $1 AND m.account_id = $2 AND m.state = $3 AND m.role = $4 AND s.mode = $5",
            )
            .await
            .pg()?;
        let row = client
            .query_one(
                &stmt,
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &MemberState::Active.code(), &i32::from(role), &mode.code()],
            )
            .await
            .pg()?;
        Ok(get::<i64>(&row, 0)? as u64)
    }

    async fn account_spaces_since(
        &self,
        t: TenantId,
        a: AccountId,
        since_ms: Option<i64>,
    ) -> Result<AccountFeed, StoreError> {
        let client = self.client().await?;
        let now: i64 = client.query_one(concat!("SELECT ", now_ms!()), &[]).await.pg()?.get(0);
        let Some(since) = since_ms else { return Ok(AccountFeed { changed: Vec::new(), now_ms: Some(now) }) };
        let stmt = client
            .prepare_cached(
                "SELECT m.space_id FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                 WHERE m.tenant_id = $1 AND m.account_id = $2 AND (m.changed_ms >= $3 OR s.changed_ms >= $3)
                 UNION
                 SELECT c.space_id FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
                 WHERE m.tenant_id = $1 AND m.account_id = $2 AND (m.changed_ms >= $3 OR c.changed_ms >= $3)
                 UNION
                 SELECT space_id FROM space_departures WHERE tenant_id = $1 AND account_id = $2 AND at_ms >= $3
                 ORDER BY 1",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..], &since]).await.pg()?;
        let changed = rows
            .iter()
            .map(|r| Columns::id(r, 0, SpaceId::from_slice, "space id"))
            .collect::<Result<_, StoreError>>()?;
        Ok(AccountFeed { changed, now_ms: Some(now) })
    }

    async fn account_space_infos(&self, t: TenantId, a: AccountId) -> Result<Vec<(SpaceInfo, Member)>, StoreError> {
        const OWN: &str =
            "SELECT s.space_id, s.kind, s.mode, s.status, s.parent, s.seq, s.floor, s.created, s.bytes, s.account_id,
             m.account_id, m.role, m.state
             FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
             WHERE m.tenant_id = $1 AND m.account_id = $2 AND m.state = $3";
        const CHILDREN: &str =
            "SELECT c.space_id, c.kind, c.mode, c.status, c.parent, c.seq, c.floor, c.created, c.bytes, c.account_id,
             m.account_id, m.role, m.state
             FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
             WHERE m.tenant_id = $1 AND m.account_id = $2 AND m.state = $3
               AND NOT EXISTS (SELECT 1 FROM members b WHERE b.tenant_id = c.tenant_id AND b.space_id = c.space_id
                 AND b.account_id = m.account_id AND b.state = 5)";
        let client = self.client().await?;
        let mut read = Vec::with_capacity(2);
        for sql in [OWN, CHILDREN] {
            let stmt = client.prepare_cached(sql).await.pg()?;
            let active = MemberState::Active.code();
            let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..], &active]).await.pg()?;
            let spaces = rows
                .iter()
                .map(|r| {
                    let id = Columns::id(r, 0, SpaceId::from_slice, "space id")?;
                    Ok((row::space_at(r, id, 1)?, row::member_at(r, 10)?))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            read.push(spaces);
        }
        let children = read.pop().unwrap_or_default();
        Ok(row::with_children(read.pop().unwrap_or_default(), children))
    }

    async fn space_children(&self, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
        children(&self.client().await?, t, s).await
    }

    async fn known_changes(&self, t: TenantId, s: SpaceId, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        known_changes(&self.client().await?, t, s, ids).await
    }

    async fn account_spaces_in(
        &self,
        t: TenantId,
        a: AccountId,
        state: MemberState,
    ) -> Result<Vec<(SpaceId, Member)>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT space_id, account_id, role, state FROM members
                 WHERE tenant_id = $1 AND account_id = $2 AND state = $3 ORDER BY space_id",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..], &state.code()]).await.pg()?;
        rows.iter()
            .map(|r| {
                let s: Vec<u8> = r.get(0);
                let space = SpaceId::from_slice(&s).ok_or_else(|| corrupt("space id"))?;
                // Columns 1.. are what row::member_at reads from a members row.
                Ok((space, row::member_at(r, 1)?))
            })
            .collect()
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
        retried("blob_attach", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // A file no space holds goes only to the account its upload is bound to (`blob_claim`). Binding first
            // waits for a racing attach or claim; the holds are then read as it left them.
            let owner = blob_bind(&tx, t, blob, a).await?;
            if owner != a && !blob_held(&tx, t, blob).await? {
                return Err(StoreError::BlobTaken);
            }
            // Inserted, or a released hold taken again: one row back. Already held: none.
            let stmt = tx
                .prepare_cached(
                    "INSERT INTO blobs (tenant_id, blob_id, space_id, size, created_ms, account_id, expires_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (tenant_id, blob_id, space_id) DO UPDATE
                       SET released_ms = NULL, account_id = excluded.account_id, expires_ms = excluded.expires_ms
                       WHERE blobs.released_ms IS NOT NULL OR blobs.expires_ms <= excluded.created_ms
                     RETURNING 1",
                )
                .await
                .pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let added = !tx
                .query(&stmt, &[&tb, &&blob[..], &sb, &(size as i64), &now_ms, &&a.as_bytes()[..], &expires_ms])
                .await
                .pg()?
                .is_empty();
            if added && let Some(at) = expires_ms {
                gc_schedule(&tx, t, blob, at).await?;
            }
            if added {
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            // A space holds it now: the upload's binding has done its work.
            blob_unbind(&tx, t, blob).await?;
            tx.commit().await.pg()?;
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
        retried("blob_claim", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // Binding first waits for a racing attach; the holds are then read as it left them.
            let owner = blob_bind(&tx, t, blob, a).await?;
            let owner = if blob_held(&tx, t, blob).await? {
                blob_unbind(&tx, t, blob).await?;
                None
            } else {
                Some(owner)
            };
            gc_schedule(&tx, t, blob, gc_due_ms).await?;
            tx.commit().await.pg()?;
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
        retried("blob_release", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let stmt = tx
                .prepare_cached(
                    "UPDATE blobs SET released_ms = $4
                     WHERE tenant_id = $1 AND blob_id = $2 AND space_id = $3 AND released_ms IS NULL",
                )
                .await
                .pg()?;
            let released = tx.execute(&stmt, &[&tb, &&blob[..], &sb, &now_ms]).await.pg()? > 0;
            if released {
                gc_schedule(&tx, t, blob, gc_due_ms).await?;
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.pg()?;
            Ok(released)
        })
        .await
    }

    async fn blob_holders(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<BlobHolder>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT space_id, size, account_id, released_ms, expires_ms FROM blobs
                 WHERE tenant_id = $1 AND blob_id = $2 ORDER BY space_id",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&blob[..]]).await.pg()?;
        rows.iter()
            .map(|r| {
                Ok(BlobHolder {
                    space: r.id(0, SpaceId::from_slice, "space id")?,
                    size: get::<i64>(r, 1)? as u64,
                    account: get::<Option<&[u8]>>(r, 2)?
                        .map(|a| AccountId::from_slice(a).ok_or_else(|| corrupt("account id")))
                        .transpose()?,
                    released_ms: get(r, 3)?,
                    expires_ms: get(r, 4)?,
                })
            })
            .collect()
    }

    async fn blob_purge(
        &self,
        t: TenantId,
        s: SpaceId,
        blob: [u8; 16],
        released_before: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        retried("blob_purge", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let stmt = tx
                .prepare_cached(
                    "DELETE FROM blobs WHERE tenant_id = $1 AND blob_id = $2 AND space_id = $3
                     AND released_ms IS NOT NULL AND released_ms <= $4",
                )
                .await
                .pg()?;
            let purged = tx.execute(&stmt, &[&tb, &&blob[..], &sb, &released_before]).await.pg()? > 0;
            if purged {
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.pg()?;
            Ok(purged)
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
        retried("blob_expire", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let stmt = tx
                .prepare_cached(
                    "DELETE FROM blobs WHERE tenant_id = $1 AND blob_id = $2 AND space_id = $3
                     AND expires_ms IS NOT NULL AND expires_ms <= $4",
                )
                .await
                .pg()?;
            let expired = tx.execute(&stmt, &[&tb, &&blob[..], &sb, &now_ms]).await.pg()? > 0;
            if expired {
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.pg()?;
            Ok(expired)
        })
        .await
    }

    async fn blob_gc_schedule(&self, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
        retried("blob_gc_schedule", || async { gc_schedule(&self.client().await?, t, blob, due_ms).await }).await
    }

    async fn blob_gc_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<BlobGcDue>, StoreError> {
        retried("blob_gc_lease", || async {
            let until = now_ms.saturating_add(lease_ms);
            let client = self.client().await?;
            // SKIP LOCKED: nodes sweeping at once take different files. MATERIALIZED, here and below: a subquery that
            // locks runs again for each row in some plans, skips the rows already updated and so goes past its limit.
            let stmt = client
                .prepare_cached(
                    "WITH d AS MATERIALIZED (
                       SELECT tenant_id, blob_id FROM blob_gc WHERE due_ms <= $1 ORDER BY due_ms LIMIT $3
                       FOR UPDATE SKIP LOCKED)
                     UPDATE blob_gc g SET due_ms = $2 FROM d
                     WHERE g.tenant_id = d.tenant_id AND g.blob_id = d.blob_id
                     RETURNING g.tenant_id, g.blob_id",
                )
                .await
                .pg()?;
            let rows = client.query(&stmt, &[&now_ms, &until, &i64::from(limit)]).await.pg()?;
            rows.iter()
                .map(|r| {
                    Ok(BlobGcDue {
                        tenant: r.id(0, TenantId::from_slice, "tenant id")?,
                        blob: get::<&[u8]>(r, 1)?.try_into().map_err(|_| corrupt("blob id"))?,
                        leased_until_ms: until,
                    })
                })
                .collect()
        })
        .await
    }

    async fn blob_gc_done(&self, t: TenantId, blob: [u8; 16], leased_until_ms: i64) -> Result<(), StoreError> {
        retried("blob_gc_done", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let stmt = tx
                .prepare_cached("DELETE FROM blob_gc WHERE tenant_id = $1 AND blob_id = $2 AND due_ms <= $3")
                .await
                .pg()?;
            tx.execute(&stmt, &[&&t.as_bytes()[..], &&blob[..], &leased_until_ms]).await.pg()?;
            // Unless a new upload moved the schedule, the upload's binding goes with it.
            let stmt = tx
                .prepare_cached(
                    "DELETE FROM blob_uploaders WHERE tenant_id = $1 AND blob_id = $2
                     AND NOT EXISTS (SELECT 1 FROM blob_gc WHERE tenant_id = $1 AND blob_id = $2)",
                )
                .await
                .pg()?;
            tx.execute(&stmt, &[&&t.as_bytes()[..], &&blob[..]]).await.pg()?;
            tx.commit().await.pg()?;
            Ok(())
        })
        .await
    }

    async fn account_blob_bytes(&self, t: TenantId, a: AccountId) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT coalesce(sum(size), 0)::bigint FROM (SELECT max(size) AS size FROM blobs
                   WHERE tenant_id = $1 AND account_id = $2 AND released_ms IS NULL GROUP BY blob_id) f",
            )
            .await
            .pg()?;
        let row = client.query_one(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..]]).await.pg()?;
        Ok(get::<i64>(&row, 0)? as u64)
    }

    async fn account_file_quota(&self, t: TenantId, a: AccountId) -> Result<Option<u64>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached("SELECT file_bytes FROM account_quotas WHERE tenant_id = $1 AND account_id = $2")
            .await
            .pg()?;
        let row = client.query_opt(&stmt, &[&&t.as_bytes()[..], &&a.as_bytes()[..]]).await.pg()?;
        row.map(|r| get::<i64>(&r, 0).map(|n| n as u64)).transpose()
    }

    async fn set_account_file_quota(&self, t: TenantId, a: AccountId, bytes: Option<u64>) -> Result<(), StoreError> {
        retried("set_account_file_quota", || async {
            let client = self.client().await?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            let sql = if bytes.is_some() {
                "INSERT INTO account_quotas (tenant_id, account_id, file_bytes) VALUES ($1, $2, $3)
                 ON CONFLICT (tenant_id, account_id) DO UPDATE SET file_bytes = excluded.file_bytes"
            } else {
                "DELETE FROM account_quotas WHERE tenant_id = $1 AND account_id = $2"
            };
            let stmt = client.prepare_cached(sql).await.pg()?;
            if let Some(n) = bytes {
                client.execute(&stmt, &[&tb, &ab, &i64::try_from(n).unwrap_or(i64::MAX)]).await.pg()?;
            } else {
                client.execute(&stmt, &[&tb, &ab]).await.pg()?;
            }
            Ok(())
        })
        .await
    }

    async fn space_limits(&self, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
        read_limits(&self.client().await?, t, s).await
    }

    async fn set_space_limits(&self, t: TenantId, s: SpaceId, limits: &SpaceLimits) -> Result<(), StoreError> {
        retried("set_space_limits", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let key: [&(dyn ToSql + Sync); 2] = [&&t.as_bytes()[..], &&s.as_bytes()[..]];
            tx.execute("DELETE FROM space_limits WHERE tenant_id = $1 AND space_id = $2", &key).await.pg()?;
            let (items, caps): (Vec<i64>, Vec<i64>) = limits.to_rows().into_iter().unzip();
            tx.execute(
                "INSERT INTO space_limits (tenant_id, space_id, item, cap)
                 SELECT $1, $2, i, c FROM UNNEST($3::bigint[], $4::bigint[]) AS l(i, c)",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &items, &caps],
            )
            .await
            .pg()?;
            tx.commit().await.pg()
        })
        .await
    }

    async fn account_limits(&self, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
        read_account_limits(&self.client().await?, t, a).await
    }

    async fn set_account_limits(&self, t: TenantId, a: AccountId, limits: &AccountLimits) -> Result<(), StoreError> {
        retried("set_account_limits", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let key: [&(dyn ToSql + Sync); 2] = [&&t.as_bytes()[..], &&a.as_bytes()[..]];
            tx.execute("DELETE FROM account_limits WHERE tenant_id = $1 AND account_id = $2", &key).await.pg()?;
            let (items, caps): (Vec<i64>, Vec<i64>) = limits.to_rows().into_iter().unzip();
            tx.execute(
                "INSERT INTO account_limits (tenant_id, account_id, item, cap)
                 SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bigint[])",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &items, &caps],
            )
            .await
            .pg()?;
            tx.commit().await.pg()
        })
        .await
    }

    async fn account_usage(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        read_usage(&self.client().await?, t, a).await
    }

    async fn account_usage_rebuild(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        retried("account_usage_rebuild", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            rebuild_usage(&tx, t, a).await?;
            let usage = read_usage(&tx, t, a).await?;
            tx.commit().await.pg()?;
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
        retried("set_space_account", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let info = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            if info.account == account {
                return Ok(account);
            }
            let held = space_usage(&tx, t, s, info.bytes).await?;
            // Both accounts' locks in id order, so two moves the other way round can't deadlock.
            let mut both: Vec<AccountId> = info.account.into_iter().chain(account).collect();
            both.sort_unstable();
            for a in both {
                lock_account(&tx, t, a).await?;
            }
            if let Some(a) = info.account {
                let gone: Vec<(i64, i64)> = held.iter().map(|(item, n)| (*item, -n)).collect();
                add_usage(&tx, t, a, &gone).await?;
            }
            if let Some(a) = account {
                add_usage(&tx, t, a, &held).await?;
            }
            tx.execute(
                "UPDATE spaces SET account_id = $3 WHERE tenant_id = $1 AND space_id = $2",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &account.as_ref().map(|a| &a.as_bytes()[..])],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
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
        retried("device_register", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab, db) = (&t.as_bytes()[..], &a.as_bytes()[..], &d.as_bytes()[..]);
            tx.execute(
                "INSERT INTO account_identities (tenant_id, account_id, identity, created_ms) VALUES ($1, $2, $3, $4)
                 ON CONFLICT DO NOTHING",
                &[&tb, &ab, &&identity[..], &now_ms],
            )
            .await
            .pg()?;
            let pinned: Vec<u8> = tx
                .query_one("SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2", &[&tb, &ab])
                .await
                .pg()?
                .get(0);
            if pinned != identity {
                return Ok(DeviceRegistration::OtherIdentity);
            }
            let known = tx
                .query_opt(
                    "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3
                     FOR UPDATE",
                    &[&tb, &ab, &db],
                )
                .await
                .pg()?
                .map(|r| (r.get::<_, Vec<u8>>(0), r.get::<_, Option<i64>>(1)));
            let out = match known {
                Some((_, Some(_))) => DeviceRegistration::Revoked,
                Some((key, None)) if key != sign_key => DeviceRegistration::KeyChanged,
                Some(_) => {
                    // The same device re-certified itself (with an ML-KEM key, say): keep the newest certificate.
                    tx.execute(
                        "UPDATE devices SET cert = $4 WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                        &[&tb, &ab, &db, &cert],
                    )
                    .await
                    .pg()?;
                    DeviceRegistration::Registered
                }
                None => {
                    let n = tx
                        .execute(
                            "INSERT INTO devices (tenant_id, account_id, device_id, sign_key, cert, created_ms)
                             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
                            &[&tb, &ab, &db, &&sign_key[..], &cert, &now_ms],
                        )
                        .await
                        .pg()?;
                    // A concurrent registration of the same device won: compare against its row (read committed sees
                    // it now), so two keys can't both be told "registered".
                    let won = n == 1
                        || tx
                            .query_one(
                                "SELECT sign_key FROM devices WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                                &[&tb, &ab, &db],
                            )
                            .await
                            .pg()?
                            .get::<_, Vec<u8>>(0)
                            == sign_key;
                    if n == 1 {
                        insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
                    }
                    if won { DeviceRegistration::Registered } else { DeviceRegistration::KeyChanged }
                }
            };
            tx.commit().await.pg()?;
            Ok(out)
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
        retried("recovery_set", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            let pinned: Option<Vec<u8>> = tx
                .query_opt(
                    "SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2 FOR SHARE",
                    &[&tb, &ab],
                )
                .await
                .pg()?
                .map(|r| r.get(0));
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, account_id, method) DO UPDATE SET envelope = excluded.envelope",
                &[&tb, &ab, &method, &envelope],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(true)
        })
        .await
    }

    async fn session_create(&self, t: TenantId, s: NewSession, now_ms: u64) -> Result<(), StoreError> {
        retried("session_create", || async {
            let client = self.client().await?;
            let tb = &t.as_bytes()[..];
            client
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = $1 AND expires_ms <= $2",
                    &[&tb, &i64::try_from(now_ms).unwrap_or(i64::MAX)],
                )
                .await
                .pg()?;
            let device = s.device.map(|d| d.as_bytes().to_vec());
            client
                .execute(
                    "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    &[
                        &tb,
                        &&s.hash[..],
                        &&s.family[..],
                        &&s.account.as_bytes()[..],
                        &device,
                        &i64::try_from(s.expires_at_ms).unwrap_or(i64::MAX),
                    ],
                )
                .await
                .pg()?;
            Ok(())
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
        retried("session_rotate", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let tb = &t.as_bytes()[..];
            let Some(row) = tx
                .query_opt(
                    "SELECT family, account_id, device_id, expires_ms, used FROM sessions
                     WHERE tenant_id = $1 AND hash = $2 FOR UPDATE",
                    &[&tb, &&old[..]],
                )
                .await
                .pg()?
            else {
                return Ok(SessionRotation::Unknown);
            };
            let (family, account, device, expires, used): SessionRow =
                (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4));
            if u64::try_from(expires).unwrap_or(0) <= now_ms {
                return Ok(SessionRotation::Unknown);
            }
            if used {
                // A retry within the grace window finds its successor unused and young enough.
                let successor = tx
                    .query_opt(
                        "SELECT expires_ms FROM sessions
                         WHERE tenant_id = $1 AND hash = $2 AND family = $3 AND NOT used AND expires_ms >= $4
                           AND expires_ms > $5",
                        &[
                            &tb,
                            &&next[..],
                            &family,
                            &i64::try_from(next_expires_at_ms.saturating_sub(grace_ms)).unwrap_or(i64::MAX),
                            &i64::try_from(now_ms).unwrap_or(i64::MAX),
                        ],
                    )
                    .await
                    .pg()?;
                if let Some(row) = successor {
                    let expires: i64 = row.get(0);
                    let (account, device) = session_owner(&account, device.as_deref())?;
                    return Ok(SessionRotation::Repeated {
                        family: session_family(&family)?,
                        account,
                        device,
                        expires_at_ms: u64::try_from(expires).unwrap_or(0),
                    });
                }
                tx.execute("DELETE FROM sessions WHERE tenant_id = $1 AND family = $2", &[&tb, &family]).await.pg()?;
                tx.commit().await.pg()?;
                return Ok(SessionRotation::Reused);
            }
            tx.execute("UPDATE sessions SET used = true WHERE tenant_id = $1 AND hash = $2", &[&tb, &&old[..]])
                .await
                .pg()?;
            tx.execute(
                "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[&tb, &&next[..], &family, &account, &device, &i64::try_from(next_expires_at_ms).unwrap_or(i64::MAX)],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            let (account, device) = session_owner(&account, device.as_deref())?;
            Ok(SessionRotation::Rotated { account, device, family: session_family(&family)? })
        })
        .await
    }

    async fn session_end_account(&self, t: TenantId, a: AccountId, unbound_only: bool) -> Result<u64, StoreError> {
        retried("session_end_account", || async {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = $1 AND account_id = $2 AND (NOT $3 OR device_id IS NULL)",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &unbound_only],
                )
                .await
                .pg()
        })
        .await
    }

    async fn session_end_device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<u64, StoreError> {
        retried("session_end_device", || async {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..]],
                )
                .await
                .pg()
        })
        .await
    }

    async fn api_key_create(&self, k: ApiKeyRow) -> Result<(), StoreError> {
        retried("api_key_create", || async { insert_api_key(&self.client().await?, &k).await }).await
    }

    async fn api_key_rotate(
        &self,
        t: TenantId,
        old: [u8; 16],
        new: ApiKeyRow,
        old_ends_ms: i64,
        now_ms: i64,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        retried("api_key_rotate", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let key: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&&t.as_bytes()[..], &&old[..]];
            let row = tx
                .query_opt(
                    &format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = $1 AND id = $2 FOR UPDATE"),
                    &key,
                )
                .await
                .pg()?;
            if !row.as_ref().map(row::api_key).transpose()?.is_some_and(|k| k.live_at(now_ms)) {
                return Ok(None);
            }
            insert_api_key(&tx, &new).await?;
            let row = tx
                .query_one(
                    &format!(
                        "UPDATE api_keys SET ended_ms = LEAST(COALESCE(ended_ms, $3), $3) WHERE tenant_id = $1 AND id = $2
                         RETURNING {API_KEY_COLUMNS}"
                    ),
                    &[&&t.as_bytes()[..], &&old[..], &old_ends_ms],
                )
                .await
                .pg()?;
            let ended = row::api_key(&row)?;
            tx.commit().await.pg()?;
            Ok(Some(ended))
        })
        .await
    }

    async fn api_key(&self, id: [u8; 16]) -> Result<Option<ApiKeyRow>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE id = $1"), &[&&id[..]])
            .await
            .pg()?;
        row.as_ref().map(row::api_key).transpose()
    }

    async fn api_keys(&self, t: TenantId, a: Option<AccountId>, limit: u32) -> Result<Vec<ApiKeyRow>, StoreError> {
        let client = self.client().await?;
        let limit = i64::from(limit);
        let rows = match a {
            Some(a) => {
                client
                    .query(
                        &format!(
                            "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = $1 AND account_id = $2
                             ORDER BY created_ms DESC, id LIMIT $3"
                        ),
                        &[&&t.as_bytes()[..], &&a.as_bytes()[..], &limit],
                    )
                    .await
            }
            None => {
                client
                    .query(
                        &format!(
                            "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = $1
                             ORDER BY created_ms DESC, id LIMIT $2"
                        ),
                        &[&&t.as_bytes()[..], &limit],
                    )
                    .await
            }
        }
        .pg()?;
        rows.iter().map(row::api_key).collect()
    }

    async fn api_key_end(&self, t: TenantId, id: [u8; 16], at_ms: i64) -> Result<Option<ApiKeyRow>, StoreError> {
        retried("api_key_end", || async {
            let client = self.client().await?;
            let row = client
                .query_opt(
                    &format!(
                        "UPDATE api_keys SET ended_ms = LEAST(COALESCE(ended_ms, $3), $3) WHERE tenant_id = $1 AND id = $2
                         RETURNING {API_KEY_COLUMNS}"
                    ),
                    &[&&t.as_bytes()[..], &&id[..], &at_ms],
                )
                .await
                .pg()?;
            row.as_ref().map(row::api_key).transpose()
        })
        .await
    }

    async fn support_create(&self, r: SupportRequest) -> Result<(), StoreError> {
        retried("support_create", || async {
            let client = self.client().await?;
            client
                .execute(
                    &format!(
                        "INSERT INTO support_requests ({SUPPORT_COLUMNS})
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)"
                    ),
                    &[
                        &&r.id[..],
                        &&r.tenant.as_bytes()[..],
                        &&r.account.as_bytes()[..],
                        &&r.device.as_bytes()[..],
                        &r.operator,
                        &r.reason,
                        &r.read_only,
                        &r.ttl_ms,
                        &r.created_ms,
                        &r.expires_ms,
                        &r.state.code(),
                        &r.decided_ms,
                        &r.ends_ms,
                        &&r.request_hash[..],
                        &r.token_hash.as_ref().map(|h| &h[..]),
                        &r.used_ms,
                    ],
                )
                .await
                .pg()?;
            Ok(())
        })
        .await
    }

    async fn support_request(&self, id: [u8; 16]) -> Result<Option<SupportRequest>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE id = $1"), &[&&id[..]])
            .await
            .pg()?;
        row.as_ref().map(row::support_request).transpose()
    }

    async fn support_requests(
        &self,
        t: TenantId,
        a: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<SupportRequest>, StoreError> {
        let client = self.client().await?;
        let account = a.map(|a| a.as_bytes().to_vec());
        let rows = client
            .query(
                &format!(
                    "SELECT {SUPPORT_COLUMNS} FROM support_requests
                     WHERE tenant_id = $1 AND ($2::bytea IS NULL OR account_id = $2)
                     ORDER BY created_ms DESC, id LIMIT $3"
                ),
                &[&&t.as_bytes()[..], &account, &i64::from(limit)],
            )
            .await
            .pg()?;
        rows.iter().map(row::support_request).collect()
    }

    async fn support_update(
        &self,
        t: TenantId,
        id: [u8; 16],
        change: SupportChange,
        now_ms: i64,
    ) -> Result<Option<SupportRequest>, StoreError> {
        retried("support_update", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let row = tx
                .query_opt(
                    &format!(
                        "SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
                    ),
                    &[&&t.as_bytes()[..], &&id[..]],
                )
                .await
                .pg()?;
            let Some(next) = row.as_ref().map(row::support_request).transpose()?.and_then(|r| r.apply(&change, now_ms))
            else {
                return Ok(None);
            };
            tx.execute(
                "UPDATE support_requests SET state = $3, decided_ms = $4, ends_ms = $5, token_hash = $6, used_ms = $7
             WHERE tenant_id = $1 AND id = $2",
                &[
                    &&t.as_bytes()[..],
                    &&id[..],
                    &next.state.code(),
                    &next.decided_ms,
                    &next.ends_ms,
                    &next.token_hash.as_ref().map(|h| &h[..]),
                    &next.used_ms,
                ],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(Some(next))
        })
        .await
    }

    async fn session_revoke(&self, t: TenantId, token: [u8; 32]) -> Result<bool, StoreError> {
        retried("session_revoke", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM sessions WHERE tenant_id = $1 AND family =
                       (SELECT family FROM sessions WHERE tenant_id = $1 AND hash = $2)",
                    &[&&t.as_bytes()[..], &&token[..]],
                )
                .await
                .pg()?;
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
        retried("link_create", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            tx.execute(
                "DELETE FROM device_links WHERE tenant_id = $1 AND account_id = $2 AND expires_ms <= $3",
                &[&tb, &ab, &now_ms],
            )
            .await
            .pg()?;
            let open: i64 = tx
                .query_one("SELECT COUNT(*) FROM device_links WHERE tenant_id = $1 AND account_id = $2", &[&tb, &ab])
                .await
                .pg()?
                .get(0);
            if open >= i64::from(max_open) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO device_links (tenant_id, account_id, link_id, public, commitment, created_ms, expires_ms, pq)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &tb,
                    &ab,
                    &&link.id[..],
                    &&link.public[..],
                    &&link.commitment[..],
                    &link.created_ms,
                    &link.expires_ms,
                    &link.pq.as_deref(),
                ],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(true)
        })
        .await
    }

    async fn links(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<DeviceLink>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {LINK_COLUMNS} FROM device_links WHERE tenant_id = $1 AND account_id = $2 AND expires_ms > $3
                     ORDER BY created_ms, link_id"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &now_ms],
            )
            .await
            .pg()?;
        rows.iter().map(row::link).collect()
    }

    async fn link(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        now_ms: i64,
    ) -> Result<Option<DeviceLink>, StoreError> {
        let client = self.client().await?;
        client
            .query_opt(
                &format!(
                    "SELECT {LINK_COLUMNS} FROM device_links
                     WHERE tenant_id = $1 AND account_id = $2 AND link_id = $3 AND expires_ms > $4"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&id[..], &now_ms],
            )
            .await
            .pg()?
            .as_ref()
            .map(row::link)
            .transpose()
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
        retried("link_step", || async {
            let (col, after) = step.columns();
            let after = after.map_or_else(String::new, |c| format!(" AND {c} IS NOT NULL"));
            let client = self.client().await?;
            let n = client
                .execute(
                    &format!(
                        "UPDATE device_links SET {col} = $5
                         WHERE tenant_id = $1 AND account_id = $2 AND link_id = $3 AND expires_ms > $4 AND {col} IS NULL{after}"
                    ),
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&id[..], &now_ms, &value],
                )
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn link_delete(&self, t: TenantId, a: AccountId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("link_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM device_links WHERE tenant_id = $1 AND account_id = $2 AND link_id = $3",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&id[..]],
                )
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn ask_create(&self, t: TenantId, ask: ContactAsk, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        retried("ask_create", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ob) = (&t.as_bytes()[..], &ask.owner.as_bytes()[..]);
            // The owner's row in account_identities orders concurrent asks of one account.
            tx.execute(
                "SELECT 1 FROM account_identities WHERE tenant_id = $1 AND account_id = $2 FOR UPDATE",
                &[&tb, &ob],
            )
            .await
            .pg()?;
            tx.execute(
                "DELETE FROM contact_asks WHERE tenant_id = $1 AND account_id = $2 AND expires_ms <= $3",
                &[&tb, &ob, &now_ms],
            )
            .await
            .pg()?;
            let open: i64 = tx
                .query_one("SELECT COUNT(*) FROM contact_asks WHERE tenant_id = $1 AND account_id = $2", &[&tb, &ob])
                .await
                .pg()?
                .get(0);
            if open >= i64::from(max_open) {
                return Ok(false);
            }
            let l = &ask.link;
            let n = tx
                .execute(
                    "INSERT INTO contact_asks
                     (tenant_id, link_id, account_id, contact_id, public, commitment, created_ms, expires_ms, pq)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
                    &[
                        &tb,
                        &&l.id[..],
                        &ob,
                        &&ask.contact.as_bytes()[..],
                        &&l.public[..],
                        &&l.commitment[..],
                        &l.created_ms,
                        &l.expires_ms,
                        &l.pq.as_deref(),
                    ],
                )
                .await
                .pg()?;
            tx.commit().await.pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn asks(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<ContactAsk>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks
                     WHERE tenant_id = $1 AND (account_id = $2 OR contact_id = $2) AND expires_ms > $3
                     ORDER BY created_ms, link_id"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &now_ms],
            )
            .await
            .pg()?;
        rows.iter().map(row::contact_ask).collect()
    }

    async fn ask(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ContactAsk>, StoreError> {
        let client = self.client().await?;
        client
            .query_opt(
                &format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks WHERE tenant_id = $1 AND link_id = $2 AND expires_ms > $3"
                ),
                &[&&t.as_bytes()[..], &&id[..], &now_ms],
            )
            .await
            .pg()?
            .as_ref()
            .map(row::contact_ask)
            .transpose()
    }

    async fn ask_step(
        &self,
        t: TenantId,
        id: [u8; 16],
        step: LinkStep,
        value: Vec<u8>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        retried("ask_step", || async {
            let (col, after) = step.columns();
            let after = after.map_or_else(String::new, |c| format!(" AND {c} IS NOT NULL"));
            let client = self.client().await?;
            let n = client
                .execute(
                    &format!(
                        "UPDATE contact_asks SET {col} = $4
                         WHERE tenant_id = $1 AND link_id = $2 AND expires_ms > $3 AND {col} IS NULL{after}"
                    ),
                    &[&&t.as_bytes()[..], &&id[..], &now_ms, &value],
                )
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn ask_delete(&self, t: TenantId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("ask_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM contact_asks WHERE tenant_id = $1 AND link_id = $2",
                    &[&&t.as_bytes()[..], &&id[..]],
                )
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invite_create(&self, t: TenantId, i: SpaceInvite, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        retried("invite_create", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &i.space.as_bytes()[..]);
            // One creator at a time per space, so the count holds.
            tx.execute("SELECT 1 FROM spaces WHERE tenant_id = $1 AND space_id = $2 FOR UPDATE", &[&tb, &sb])
                .await
                .pg()?;
            tx.execute(
                "DELETE FROM space_invites WHERE tenant_id = $1 AND space_id = $2 AND expires_ms <= $3",
                &[&tb, &sb, &now_ms],
            )
            .await
            .pg()?;
            let open: i64 = tx
                .query_one("SELECT COUNT(*) FROM space_invites WHERE tenant_id = $1 AND space_id = $2", &[&tb, &sb])
                .await
                .pg()?
                .get(0);
            if open >= i64::from(max_open) {
                return Ok(false);
            }
            let n = tx
                .execute(
                    "INSERT INTO space_invites
                       (tenant_id, invite_id, space_id, account_id, created_ms, expires_ms, epoch, offer, escrow)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
                    &[
                        &tb,
                        &&i.id[..],
                        &sb,
                        &&i.created_by.as_bytes()[..],
                        &i.created_ms,
                        &i.expires_ms,
                        &i64::from(i.epoch),
                        &i.offer,
                        &i.escrow,
                    ],
                )
                .await
                .pg()?;
            tx.commit().await.pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invite(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<SpaceInvite>, StoreError> {
        let client = self.client().await?;
        client
            .query_opt(
                &format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = $1 AND invite_id = $2 AND expires_ms > $3"
                ),
                &[&&t.as_bytes()[..], &&id[..], &now_ms],
            )
            .await
            .pg()?
            .as_ref()
            .map(row::invite)
            .transpose()
    }

    async fn invite_claim(&self, t: TenantId, id: [u8; 16], a: AccountId, now_ms: i64) -> Result<bool, StoreError> {
        retried("invite_claim", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "UPDATE space_invites SET claimed_by = $3
                     WHERE tenant_id = $1 AND invite_id = $2 AND expires_ms > $4 AND (claimed_by IS NULL OR claimed_by = $3)",
                    &[&&t.as_bytes()[..], &&id[..], &&a.as_bytes()[..], &now_ms],
                )
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invites(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<SpaceInvite>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = $1 AND space_id = $2 AND expires_ms > $3
                     ORDER BY created_ms, invite_id"
                ),
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &now_ms],
            )
            .await
            .pg()?;
        rows.iter().map(row::invite).collect()
    }

    async fn invite_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("invite_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM space_invites WHERE tenant_id = $1 AND space_id = $2 AND invite_id = $3",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&id[..]],
                )
                .await
                .pg()?;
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
        retried("share_create", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb) = (&t.as_bytes()[..], &l.space.as_bytes()[..]);
            // One creator at a time per space, so the count holds.
            tx.execute("SELECT 1 FROM spaces WHERE tenant_id = $1 AND space_id = $2 FOR UPDATE", &[&tb, &sb])
                .await
                .pg()?;
            tx.execute(
                "DELETE FROM share_links WHERE tenant_id = $1 AND space_id = $2 AND expires_ms <= $3",
                &[&tb, &sb, &now_ms],
            )
            .await
            .pg()?;
            let live: i64 = tx
                .query_one("SELECT COUNT(*) FROM share_links WHERE tenant_id = $1 AND space_id = $2", &[&tb, &sb])
                .await
                .pg()?
                .get(0);
            if live >= i64::from(max_live) {
                return Ok(false);
            }
            let pin = l.pin_check.as_ref().map(|p| &p[..]);
            let n = tx
                .execute(
                    "INSERT INTO share_links
                       (tenant_id, link_id, space_id, account_id, created_ms, expires_ms, max_opens, opens, pin_check,
                        pin_failures, body, live_channel, live_proof)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT DO NOTHING",
                    &[
                        &tb,
                        &&l.id[..],
                        &sb,
                        &&l.created_by.as_bytes()[..],
                        &l.created_ms,
                        &l.expires_ms,
                        &l.max_opens_column(),
                        &i64::from(l.opens),
                        &pin,
                        &i64::from(l.pin_failures),
                        &body,
                        &l.live_channel_column(),
                        &l.live_proof_column(),
                    ],
                )
                .await
                .pg()?;
            tx.commit().await.pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn share(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ShareLink>, StoreError> {
        let client = self.client().await?;
        client
            .query_opt(
                &format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = $1 AND link_id = $2 AND expires_ms > $3"
                ),
                &[&&t.as_bytes()[..], &&id[..], &now_ms],
            )
            .await
            .pg()?
            .as_ref()
            .map(row::share_link)
            .transpose()
    }

    async fn shares(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<ShareLink>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = $1 AND space_id = $2 AND expires_ms > $3
                     ORDER BY created_ms, link_id"
                ),
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &now_ms],
            )
            .await
            .pg()?;
        rows.iter().map(row::share_link).collect()
    }

    async fn share_open(
        &self,
        t: TenantId,
        id: [u8; 16],
        pin: Option<[u8; 32]>,
        max_pin_failures: u32,
        now_ms: i64,
    ) -> Result<ShareOpen, StoreError> {
        retried("share_open", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ib) = (&t.as_bytes()[..], &id[..]);
            // The row stays locked until commit, so concurrent opens decide one after another.
            let link = tx
                .query_opt(
                    &format!(
                        "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = $1 AND link_id = $2 FOR UPDATE"
                    ),
                    &[&tb, &ib],
                )
                .await
                .pg()?
                .as_ref()
                .map(row::share_link)
                .transpose()?;
            let Some(link) = link else { return Ok(ShareOpen::Gone) };
            let out = match link.gate(pin.as_ref(), max_pin_failures, now_ms) {
                ShareGate::Gone => return Ok(ShareOpen::Gone),
                ShareGate::NeedsPin => return Ok(ShareOpen::NeedsPin),
                ShareGate::WrongPin => {
                    tx.execute(
                        "UPDATE share_links SET pin_failures = pin_failures + 1 WHERE tenant_id = $1 AND link_id = $2",
                        &[&tb, &ib],
                    )
                    .await
                    .pg()?;
                    ShareOpen::WrongPin { left: max_pin_failures.saturating_sub(link.pin_failures.saturating_add(1)) }
                }
                ShareGate::Open => {
                    let body: Vec<u8> = tx
                        .query_one("SELECT body FROM share_links WHERE tenant_id = $1 AND link_id = $2", &[&tb, &ib])
                        .await
                        .pg()?
                        .get(0);
                    let spent = link.max_opens.is_some_and(|max| link.opens.saturating_add(1) >= max);
                    let empty: &[u8] = &[];
                    tx.execute(
                        "UPDATE share_links SET opens = opens + 1, body = CASE WHEN $3 THEN $4 ELSE body END
                         WHERE tenant_id = $1 AND link_id = $2",
                        &[&tb, &ib, &spent, &empty],
                    )
                    .await
                    .pg()?;
                    ShareOpen::Opened(body)
                }
            };
            tx.commit().await.pg()?;
            Ok(out)
        })
        .await
    }

    async fn share_purge(&self, t: TenantId, now_ms: i64, limit: u32) -> Result<u64, StoreError> {
        retried("share_purge", || async {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM share_links WHERE tenant_id = $1 AND link_id IN
                       (SELECT link_id FROM share_links WHERE tenant_id = $1 AND expires_ms <= $2 LIMIT $3)",
                    &[&&t.as_bytes()[..], &now_ms, &i64::from(limit)],
                )
                .await
                .pg()
        })
        .await
    }

    async fn share_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("share_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM share_links WHERE tenant_id = $1 AND space_id = $2 AND link_id = $3",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&id[..]],
                )
                .await
                .pg()?;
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
        retried("recovery_put_capped", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            // FOR UPDATE: one capped write per account at a time, so the count below holds until the insert.
            let pinned: Option<Vec<u8>> = tx
                .query_opt(
                    "SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2 FOR UPDATE",
                    &[&tb, &ab],
                )
                .await
                .pg()?
                .map(|r| r.get(0));
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(RecoveryPut::NotPinned);
            }
            let like = format!("{prefix}%");
            let row = tx
                .query_one(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE method = $3) FROM account_recovery
                     WHERE tenant_id = $1 AND account_id = $2 AND method LIKE $4",
                    &[&tb, &ab, &method, &like],
                )
                .await
                .pg()?;
            let (held, this): (i64, i64) = (row.get(0), row.get(1));
            if this == 0 && held >= i64::from(max) {
                return Ok(RecoveryPut::Full);
            }
            tx.execute(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, account_id, method) DO UPDATE SET envelope = excluded.envelope",
                &[&tb, &ab, &method, &envelope],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(RecoveryPut::Stored)
        })
        .await
    }

    async fn identity_repin(&self, t: TenantId, a: AccountId, repin: NewIdentity) -> Result<IdentityRepin, StoreError> {
        retried("identity_repin", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            // FOR UPDATE: one re-pin (or capped recovery write) per account at a time.
            let pinned: Option<Vec<u8>> = tx
                .query_opt(
                    "SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2 FOR UPDATE",
                    &[&tb, &ab],
                )
                .await
                .pg()?
                .map(|r| r.get(0));
            if pinned.as_deref() != Some(repin.old.as_slice()) {
                return Ok(IdentityRepin::NotPinned);
            }
            let new = &repin.new[..];
            tx.execute(
                "UPDATE account_identities SET identity = $3 WHERE tenant_id = $1 AND account_id = $2",
                &[&tb, &ab, &new],
            )
            .await
            .pg()?;
            tx.execute(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES ($1, $2, $3)
                 ON CONFLICT (tenant_id, account_id) DO UPDATE SET card = excluded.card",
                &[&tb, &ab, &repin.card],
            )
            .await
            .pg()?;
            tx.execute("DELETE FROM account_recovery WHERE tenant_id = $1 AND account_id = $2", &[&tb, &ab])
                .await
                .pg()?;
            let rows = tx
                .query(
                    "SELECT device_id FROM devices
                     WHERE tenant_id = $1 AND account_id = $2 AND revoked_ms IS NULL ORDER BY device_id",
                    &[&tb, &ab],
                )
                .await
                .pg()?;
            let mut revoked = Vec::new();
            for r in &rows {
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(get::<&[u8]>(r, 0)?).map_err(|_| corrupt("device id"))?);
                if repin.keep.contains(&device) {
                    continue;
                }
                let db = &device.as_bytes()[..];
                tx.execute(
                    "UPDATE devices SET revoked_ms = $4 WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                    &[&tb, &ab, &db, &repin.now_ms],
                )
                .await
                .pg()?;
                tx.execute(
                    "DELETE FROM sessions WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                    &[&tb, &ab, &db],
                )
                .await
                .pg()?;
                if let Some((_, events)) = repin.events.iter().find(|(d, _)| *d == device) {
                    insert_events(&tx, t, SpaceId::nil(), events, |_| Seq::ZERO).await?;
                }
                revoked.push(device);
            }
            let seq: i64 = tx
                .query_one(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM identity_changes WHERE tenant_id = $1 AND account_id = $2",
                    &[&tb, &ab],
                )
                .await
                .pg()?
                .get(0);
            let old = &repin.old[..];
            tx.execute(
                "INSERT INTO identity_changes
                     (tenant_id, account_id, seq, old_identity, new_identity, statement, signed, created_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[&tb, &ab, &seq, &old, &new, &repin.statement, &repin.signed, &repin.now_ms],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(IdentityRepin::Repinned { revoked })
        })
        .await
    }

    async fn identity_changes(&self, t: TenantId, a: AccountId) -> Result<Vec<StoredIdentityChange>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT old_identity, new_identity, statement, signed, created_ms FROM identity_changes
                 WHERE tenant_id = $1 AND account_id = $2 ORDER BY seq",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?;
        let key = |b: &[u8]| <[u8; 32]>::try_from(b).map_err(|_| corrupt("identity key"));
        rows.iter()
            .map(|r| {
                Ok(StoredIdentityChange {
                    old: key(get::<&[u8]>(r, 0)?)?,
                    new: key(get::<&[u8]>(r, 1)?)?,
                    statement: get(r, 2)?,
                    signed: get(r, 3)?,
                    created_ms: get(r, 4)?,
                })
            })
            .collect()
    }

    async fn recovery_list(
        &self,
        t: TenantId,
        a: AccountId,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let client = self.client().await?;
        let like = format!("{prefix}%");
        let rows = client
            .query(
                "SELECT method, envelope FROM account_recovery
                 WHERE tenant_id = $1 AND account_id = $2 AND method LIKE $3 ORDER BY method",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &like],
            )
            .await
            .pg()?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    async fn recovery_delete(&self, t: TenantId, a: AccountId, method: &str) -> Result<bool, StoreError> {
        retried("recovery_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM account_recovery WHERE tenant_id = $1 AND account_id = $2 AND method = $3",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &method],
                )
                .await
                .pg()?;
            Ok(n > 0)
        })
        .await
    }

    async fn recovery(&self, t: TenantId, a: AccountId, method: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT envelope FROM account_recovery WHERE tenant_id = $1 AND account_id = $2 AND method = $3",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &method],
            )
            .await
            .pg()?
            .map(|r| r.get(0)))
    }

    async fn account_card_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        card: Vec<u8>,
    ) -> Result<bool, StoreError> {
        retried("account_card_set", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab) = (&t.as_bytes()[..], &a.as_bytes()[..]);
            let pinned: Option<Vec<u8>> = tx
                .query_opt(
                    "SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2",
                    &[&tb, &ab],
                )
                .await
                .pg()?
                .map(|r| r.get(0));
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES ($1, $2, $3)
                 ON CONFLICT (tenant_id, account_id) DO UPDATE SET card = excluded.card",
                &[&tb, &ab, &card],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(true)
        })
        .await
    }

    async fn account_identity(&self, t: TenantId, a: AccountId) -> Result<Option<[u8; 32]>, StoreError> {
        let client = self.client().await?;
        let k: Option<Vec<u8>> = client
            .query_opt(
                "SELECT identity FROM account_identities WHERE tenant_id = $1 AND account_id = $2",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?
            .map(|r| r.get(0));
        k.map(|k| <[u8; 32]>::try_from(k.as_slice()).map_err(|_| corrupt("identity key"))).transpose()
    }

    async fn account_card(&self, t: TenantId, a: AccountId) -> Result<Option<Vec<u8>>, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT card FROM account_cards WHERE tenant_id = $1 AND account_id = $2",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?
            .map(|r| r.get(0)))
    }

    async fn identities_page(
        &self,
        t: TenantId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<AccountId>, StoreError> {
        let client = self.client().await?;
        let after: &[u8] = after.as_ref().map_or(&[], |a| &a.as_bytes()[..]);
        let rows = client
            .query(
                "SELECT account_id FROM account_identities
                 WHERE tenant_id = $1 AND account_id > $2 ORDER BY account_id LIMIT $3",
                &[&&t.as_bytes()[..], &after, &i64::from(limit)],
            )
            .await
            .pg()?;
        rows.iter().map(|r| r.id(0, AccountId::from_slice, "account id")).collect()
    }

    async fn account_by_identity(&self, t: TenantId, identity: [u8; 32]) -> Result<Option<AccountId>, StoreError> {
        let client = self.client().await?;
        // An identity the account moved away from still names it.
        client
            .query_opt(
                "SELECT account_id FROM (
                     SELECT account_id, 0 AS earlier, created_ms FROM account_identities
                      WHERE tenant_id = $1 AND identity = $2
                     UNION ALL
                     SELECT account_id, 1 AS earlier, created_ms FROM identity_changes
                      WHERE tenant_id = $1 AND old_identity = $2
                 ) named ORDER BY earlier, created_ms LIMIT 1",
                &[&&t.as_bytes()[..], &&identity[..]],
            )
            .await
            .pg()?
            .map(|r| r.id(0, AccountId::from_slice, "account id"))
            .transpose()
    }

    async fn key_append(&self, t: TenantId, s: SpaceId, batch: KeyBatch) -> Result<KeyAppend, StoreError> {
        retried("key_append", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // The space row's lock orders key appends like change commits.
            let space_head = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?.seq;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let indexes: Vec<i64> = batch.events.iter().filter_map(|e| e.member_index.map(|i| i as i64)).collect();
            if !indexes.is_empty() {
                let taken = tx
                    .query_opt(
                        "SELECT 1 FROM key_events WHERE tenant_id = $1 AND space_id = $2 AND member_index = ANY($3)",
                        &[&tb, &sb, &indexes],
                    )
                    .await
                    .pg()?;
                if taken.is_some() {
                    return Ok(KeyAppend::IndexTaken);
                }
            }
            if let Some(after) = batch.policy_after {
                let newest: i64 = get(
                    &tx.query_one(
                        "SELECT coalesce(max(seq), 0)::bigint FROM key_events
                         WHERE tenant_id = $1 AND space_id = $2 AND kind = $3",
                        &[&tb, &sb, &KeyEventKind::Policy.code()],
                    )
                    .await
                    .pg()?,
                    0,
                )?;
                if newest as u64 != after.0 {
                    return Ok(KeyAppend::IndexTaken);
                }
            }
            let head: i64 = get(
                &tx.query_one(
                    "SELECT coalesce(max(seq), 0)::bigint FROM key_events WHERE tenant_id = $1 AND space_id = $2",
                    &[&tb, &sb],
                )
                .await
                .pg()?,
                0,
            )?;
            let stmt = tx
                .prepare_cached(
                    "INSERT INTO key_events
                     (tenant_id, space_id, seq, kind, member_index, recipient, sender, epoch, payload, created_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                )
                .await
                .pg()?;
            let mut seqs = Vec::with_capacity(batch.events.len());
            for (n, e) in batch.events.iter().enumerate() {
                let seq = head + 1 + n as i64;
                let index = e.member_index.map(|i| i as i64);
                let recipient = e.recipient.as_ref().map(|a| &a.as_bytes()[..]);
                tx.execute(
                    &stmt,
                    &[
                        &tb,
                        &sb,
                        &seq,
                        &e.kind.code(),
                        &index,
                        &recipient,
                        &&e.sender.as_bytes()[..],
                        &i64::from(e.epoch),
                        &e.payload,
                        &e.created_ms,
                    ],
                )
                .await
                .pg()?;
                seqs.push(Seq(seq as u64));
            }
            set_parent(&tx, t, s, batch.parent).await?;
            upsert_members(&tx, t, s, &batch.members).await?;
            insert_events(&tx, t, s, &batch.outbox, |_| space_head).await?;
            // The account feed lists the space again, so a member offline meanwhile learns of the new key events.
            let moved =
                concat!("UPDATE spaces SET changed_ms = ", now_ms!(), " WHERE tenant_id = $1 AND space_id = $2");
            tx.execute(moved, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
            tx.commit().await.pg()?;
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
        let mut client = self.client().await?;
        let tx = client.build_transaction().isolation_level(IsolationLevel::RepeatableRead).start().await.pg()?;
        let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
        let head: i64 = get(
            &tx.query_one(
                "SELECT coalesce(max(seq), 0)::bigint FROM key_events WHERE tenant_id = $1 AND space_id = $2",
                &[&tb, &sb],
            )
            .await
            .pg()?,
            0,
        )?;
        let rows = tx
            .query(
                &fitting(
                    "SELECT seq, kind, epoch, payload AS body FROM key_events
                 WHERE tenant_id = $1 AND space_id = $2 AND seq > $3 AND seq <= $4
                   AND (recipient IS NULL OR recipient = $5)
                 ORDER BY seq LIMIT $6",
                    "seq",
                    7,
                ),
                &[
                    &tb,
                    &sb,
                    &(after.0 as i64),
                    &head,
                    &&a.as_bytes()[..],
                    &(i64::from(limit.rows) + 1),
                    &i64::from(limit.bytes),
                ],
            )
            .await
            .pg()?;
        tx.commit().await.pg()?;
        Ok(row::key_page(
            rows.iter().map(row::key_event).collect::<Result<_, _>>()?,
            limit.rows,
            cut(&rows)?,
            Seq((head as u64).max(after.0)),
        ))
    }

    async fn membership_log(&self, t: TenantId, s: SpaceId) -> Result<Vec<Vec<u8>>, StoreError> {
        let client = self.client().await?;
        client
            .query(
                "SELECT payload FROM key_events WHERE tenant_id = $1 AND space_id = $2 AND member_index IS NOT NULL
                 ORDER BY member_index",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..]],
            )
            .await
            .pg()?
            .iter()
            .map(|r| get(r, 0))
            .collect()
    }

    async fn key_event_last(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        epoch: Option<u32>,
    ) -> Result<Option<StoredKeyEvent>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT seq, kind, epoch, payload FROM key_events
                 WHERE tenant_id = $1 AND space_id = $2 AND kind = $3 AND ($4::bigint IS NULL OR epoch = $4)
                 ORDER BY seq DESC LIMIT 1",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &kind.code(), &epoch.map(i64::from)],
            )
            .await
            .pg()?;
        row.as_ref().map(row::key_event).transpose()
    }

    async fn key_event_count(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        sender: AccountId,
        since_ms: i64,
    ) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_one(
                "SELECT count(*)::bigint FROM key_events
                 WHERE tenant_id = $1 AND space_id = $2 AND kind = $3 AND sender = $4 AND created_ms >= $5",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &kind.code(), &&sender.as_bytes()[..], &since_ms],
            )
            .await
            .pg()?;
        let n: i64 = row.get(0);
        Ok(n.max(0) as u64)
    }

    async fn key_head(&self, t: TenantId, s: SpaceId) -> Result<Seq, StoreError> {
        let client = self.client().await?;
        Columns::seq(
            &client
                .query_one(
                    "SELECT coalesce(max(seq), 0)::bigint FROM key_events WHERE tenant_id = $1 AND space_id = $2",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..]],
                )
                .await
                .pg()?,
            0,
        )
    }

    async fn put_mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32, tree: &[u8]) -> Result<(), StoreError> {
        retried("put_mls_tree", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, sb, e) = (&t.as_bytes()[..], &s.as_bytes()[..], i64::from(epoch));
            tx.execute(
                "INSERT INTO mls_trees (tenant_id, space_id, epoch, tree) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, space_id, epoch) DO UPDATE SET tree = excluded.tree",
                &[&tb, &sb, &e, &tree],
            )
            .await
            .pg()?;
            tx.execute(
                "DELETE FROM mls_trees WHERE tenant_id = $1 AND space_id = $2 AND epoch <= $3",
                &[&tb, &sb, &(e - i64::from(MLS_TREES_KEPT))],
            )
            .await
            .pg()?;
            tx.commit().await.pg()
        })
        .await
    }

    async fn mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT tree FROM mls_trees WHERE tenant_id = $1 AND space_id = $2 AND epoch = $3",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &i64::from(epoch)],
            )
            .await
            .pg()?
            .map(|r| r.get(0)))
    }

    async fn device_revoke(
        &self,
        t: TenantId,
        a: AccountId,
        d: DeviceId,
        now_ms: i64,
        events: Vec<NewOutboxEvent>,
    ) -> Result<bool, StoreError> {
        retried("device_revoke", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let n = tx
                .execute(
                    "UPDATE devices SET revoked_ms = $4
                     WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3 AND revoked_ms IS NULL",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..], &now_ms],
                )
                .await
                .pg()?;
            tx.execute(
                "DELETE FROM push_targets WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..]],
            )
            .await
            .pg()?;
            if n > 0 {
                insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
            }
            tx.commit().await.pg()?;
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
        retried("account_erase", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let key: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&&t.as_bytes()[..], &&a.as_bytes()[..]];
            let mut n = u64::from(existed);
            // Spaces first, then the account's totals: the order every write takes their locks in.
            n += tx
                .execute("UPDATE spaces SET account_id = NULL WHERE tenant_id = $1 AND account_id = $2", &key)
                .await
                .pg()?;
            for table in ACCOUNT_TABLES {
                n += tx
                    .execute(&format!("DELETE FROM {table} WHERE tenant_id = $1 AND account_id = $2"), &key)
                    .await
                    .pg()?;
            }
            let gone = tx
                .query(
                    "SELECT stream, true, version FROM windows WHERE tenant_id = $1 AND key = $2 ORDER BY stream",
                    &[&&t.as_bytes()[..], &window_key],
                )
                .await
                .pg()?;
            raise_windows(&tx, t, &gone).await?;
            n += tx
                .execute("DELETE FROM windows WHERE tenant_id = $1 AND key = $2", &[&&t.as_bytes()[..], &window_key])
                .await
                .pg()?;
            n += tx
                .execute("UPDATE blobs SET account_id = NULL WHERE tenant_id = $1 AND account_id = $2", &key)
                .await
                .pg()?;
            n += tx.execute("DELETE FROM space_invites WHERE tenant_id = $1 AND claimed_by = $2", &key).await.pg()?;
            // Its devices stay bound, to no account, so no other account takes their ids.
            n += tx
                .execute(
                    "UPDATE space_authors SET account_id = $3 WHERE tenant_id = $1 AND account_id = $2",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&AccountId::nil().as_bytes()[..]],
                )
                .await
                .pg()?;
            // Its uploads no space holds yet stay bound, to no account, so nobody takes their bytes before collection.
            n += tx
                .execute(
                    "UPDATE blob_uploaders SET account_id = $3 WHERE tenant_id = $1 AND account_id = $2",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&AccountId::nil().as_bytes()[..]],
                )
                .await
                .pg()?;
            if n > 0 {
                insert_events(&tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
            }
            tx.commit().await.pg()?;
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
        retried("push_target_put", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab, db) = (&t.as_bytes()[..], &a.as_bytes()[..], &p.device.as_bytes()[..]);
            // The device's row serialises puts to its targets, so two can't both pass the cap.
            tx.execute(
                "SELECT 1 FROM devices WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3 FOR UPDATE",
                &[&tb, &ab, &db],
            )
            .await
            .pg()?;
            let others: i64 = tx
                .query_one(
                    "SELECT count(*) FROM push_targets
                     WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3 AND target_id <> $4",
                    &[&tb, &ab, &db, &p.id],
                )
                .await
                .pg()?
                .get(0);
            if others >= i64::from(max_per_device) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO push_targets (tenant_id, account_id, device_id, target_id, platform, token, topic, kind,
                                           updated_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (tenant_id, account_id, device_id, target_id) DO UPDATE SET platform = EXCLUDED.platform,
                     token = EXCLUDED.token, topic = EXCLUDED.topic, kind = EXCLUDED.kind, updated_ms = EXCLUDED.updated_ms",
                &[&tb, &ab, &db, &p.id, &p.platform, &p.token, &p.topic, &p.kind, &p.updated_ms],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
            Ok(true)
        })
        .await
    }

    async fn push_target_delete(&self, t: TenantId, a: AccountId, d: DeviceId, id: &str) -> Result<bool, StoreError> {
        retried("push_target_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM push_targets WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3 AND target_id = $4",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..], &id],
                )
                .await
                .pg()?;
            Ok(n > 0)
        })
        .await
    }

    async fn push_targets(&self, t: TenantId, a: AccountId) -> Result<Vec<PushTarget>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {PUSH_COLUMNS} FROM push_targets WHERE tenant_id = $1 AND account_id = $2
                     ORDER BY device_id, target_id"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?;
        rows.iter().map(row::push_target).collect()
    }

    async fn notify_enqueue(&self, t: TenantId, payload: Vec<u8>, now_ms: i64) -> Result<u64, StoreError> {
        retried("notify_enqueue", || async {
            let client = self.client().await?;
            let row = client
                .query_one(
                    "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES ($1, $2, $2, $3)
                     RETURNING job_id",
                    &[&&t.as_bytes()[..], &now_ms, &payload],
                )
                .await
                .pg()?;
            Ok(get::<i64>(&row, 0)? as u64)
        })
        .await
    }

    async fn notify_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<NotifyJob>, StoreError> {
        retried("notify_lease", || async {
            let client = self.client().await?;
            let rows = client
                .query(
                    &format!(
                        "WITH due AS MATERIALIZED (
                             SELECT job_id FROM notify_jobs WHERE due_ms <= $1 ORDER BY due_ms, job_id
                             LIMIT $3 FOR UPDATE SKIP LOCKED)
                         UPDATE notify_jobs SET due_ms = $2, attempts = attempts + 1
                         WHERE job_id IN (SELECT job_id FROM due)
                         RETURNING {NOTIFY_COLUMNS}"
                    ),
                    &[&now_ms, &now_ms.saturating_add(lease_ms), &i64::from(limit)],
                )
                .await
                .pg()?;
            let mut jobs = rows.iter().map(row::notify_job).collect::<Result<Vec<_>, _>>()?;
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
        retried("notify_finish", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let n = tx.execute("DELETE FROM notify_jobs WHERE job_id = $1", &[&sql_u64(id)]).await.pg()?;
            if n > 0 && !events.is_empty() {
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.pg()?;
            Ok(n > 0)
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
        retried("notify_retry", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let n = tx
                .execute(
                    "UPDATE notify_jobs SET due_ms = $2, payload = $3 WHERE job_id = $1",
                    &[&sql_u64(id), &due_ms, &payload],
                )
                .await
                .pg()?;
            if n > 0 && !events.is_empty() {
                let head = read_space(&tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.pg()?;
            Ok(n > 0)
        })
        .await
    }

    async fn scheduled_put(&self, s: &ScheduledNotify, max_per_account: u32) -> Result<bool, StoreError> {
        retried("scheduled_put", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let (tb, ab, sb) = (&s.tenant.as_bytes()[..], &s.account.as_bytes()[..], &s.space.as_bytes()[..]);
            // One put per account at a time (a lock for the transaction), so two can't both pass the cap.
            tx.execute("SELECT pg_advisory_xact_lock($1, $2)", &[&SCHEDULED_LOCK, &account_lock_key(s.account)])
                .await
                .pg()?;
            let others: i64 = tx
                .query_one(
                    "SELECT count(*) FROM scheduled_notify WHERE tenant_id = $1 AND account_id = $2 AND name <> $3",
                    &[&tb, &ab, &s.name],
                )
                .await
                .pg()?
                .get(0);
            if others >= i64::from(max_per_account) {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO scheduled_notify (tenant_id, account_id, name, space_id, due_ms, silence_ms, generation,
                                               created_ms, payload, channel, heard_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $8, $9, $10)
                 ON CONFLICT (tenant_id, account_id, name) DO UPDATE SET space_id = EXCLUDED.space_id,
                     due_ms = EXCLUDED.due_ms, silence_ms = EXCLUDED.silence_ms,
                     generation = scheduled_notify.generation + 1, payload = EXCLUDED.payload,
                     channel = EXCLUDED.channel, heard_ms = EXCLUDED.heard_ms",
                &[&tb, &ab, &s.name, &sb, &s.due_ms, &s.silence_ms, &s.created_ms, &s.payload, &s.channel, &s.heard_ms],
            )
            .await
            .pg()?;
            tx.commit().await.pg()?;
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
        let client = self.client().await?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify
                     WHERE tenant_id = $1 AND account_id = $2 AND name = $3"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &name],
            )
            .await
            .pg()?;
        row.as_ref().map(row::scheduled).transpose()
    }

    async fn scheduled_list(&self, t: TenantId, a: AccountId) -> Result<Vec<ScheduledNotify>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE tenant_id = $1 AND account_id = $2
                     ORDER BY name"
                ),
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?;
        rows.iter().map(row::scheduled).collect()
    }

    async fn scheduled_extend(
        &self,
        t: TenantId,
        a: AccountId,
        name: &str,
        generation: i64,
        due_ms: i64,
    ) -> Result<bool, StoreError> {
        retried("scheduled_extend", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "UPDATE scheduled_notify SET due_ms = $4, generation = generation + 1
                     WHERE tenant_id = $1 AND account_id = $2 AND name = $3 AND generation = $5",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &name, &due_ms, &generation],
                )
                .await
                .pg()?;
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
        retried("scheduled_heard", || async {
            let client = self.client().await?;
            // The select sees the rows as they were before the update, which changes nothing it reads.
            let row = client
                .query_one(
                    "WITH heard AS (
                         UPDATE scheduled_notify SET heard_ms = $5
                         WHERE tenant_id = $1 AND account_id = $2 AND space_id = $3 AND channel = $4 AND silence_ms > 0
                           AND heard_ms < $5)
                     SELECT min(silence_ms) FROM scheduled_notify
                     WHERE tenant_id = $1 AND account_id = $2 AND space_id = $3 AND channel = $4 AND silence_ms > 0",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&space.as_bytes()[..], &channel, &heard_ms],
                )
                .await
                .pg()?;
            Ok(row.get(0))
        })
        .await
    }

    async fn scheduled_cancel(&self, t: TenantId, a: AccountId, name: &str) -> Result<bool, StoreError> {
        retried("scheduled_cancel", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM scheduled_notify WHERE tenant_id = $1 AND account_id = $2 AND name = $3",
                    &[&&t.as_bytes()[..], &&a.as_bytes()[..], &name],
                )
                .await
                .pg()?;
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
        retried("scheduled_lease", || async {
            let client = self.client().await?;
            let rows = client
                .query(
                    &format!(
                        "WITH due AS MATERIALIZED (
                             SELECT tenant_id, account_id, name FROM scheduled_notify WHERE due_ms <= $1 ORDER BY due_ms
                             LIMIT $3 FOR UPDATE SKIP LOCKED)
                         UPDATE scheduled_notify SET due_ms = $2
                         WHERE (tenant_id, account_id, name) IN (SELECT tenant_id, account_id, name FROM due)
                         RETURNING {SCHEDULED_COLUMNS}"
                    ),
                    &[&now_ms, &now_ms.saturating_add(lease_ms), &i64::from(limit)],
                )
                .await
                .pg()?;
            rows.iter().map(row::scheduled).collect()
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
        retried("scheduled_fire", || async {
            let notify = notify.clone();
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let tb = &t.as_bytes()[..];
            let n = tx
                .execute(
                    "DELETE FROM scheduled_notify WHERE tenant_id = $1 AND account_id = $2 AND name = $3 AND generation = $4
                       AND heard_ms + silence_ms <= $5",
                    &[&tb, &&a.as_bytes()[..], &name, &generation, &now_ms],
                )
                .await
                .pg()?;
            if n == 0 {
                return Ok(false);
            }
            if let Some(payload) = notify {
                tx.execute(
                    "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES ($1, $2, $2, $3)",
                    &[&tb, &now_ms, &payload],
                )
                .await
                .pg()?;
            }
            tx.commit().await.pg()?;
            Ok(true)
        })
        .await
    }

    async fn device_key(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT sign_key FROM devices
                 WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3 AND revoked_ms IS NULL",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..]],
            )
            .await
            .pg()?;
        row.map(|r| {
            let k: Vec<u8> = r.get(0);
            <[u8; 32]>::try_from(k.as_slice()).map_err(|_| StoreError::Corrupt("device key".into()))
        })
        .transpose()
    }

    async fn space_authors(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        let client = self.client().await?;
        let after = after.map_or_else(Vec::new, |d| d.as_bytes().to_vec());
        let rows = client
            .query(
                "SELECT device_id, account_id FROM space_authors
                 WHERE tenant_id = $1 AND space_id = $2 AND device_id > $3 AND account_id <> $5
                 ORDER BY device_id LIMIT $4",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &after, &i64::from(limit), &&AccountId::nil().as_bytes()[..]],
            )
            .await
            .pg()?;
        rows.iter().map(space_author).collect()
    }

    async fn space_authors_of(
        &self,
        t: TenantId,
        s: SpaceId,
        devices: &[DeviceId],
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        let client = self.client().await?;
        let ids: Vec<&[u8]> = devices.iter().map(|d| &d.as_bytes()[..]).collect();
        let rows = client
            .query(
                "SELECT device_id, account_id FROM space_authors
                 WHERE tenant_id = $1 AND space_id = $2 AND device_id = ANY($3) AND account_id <> $4",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &ids, &&AccountId::nil().as_bytes()[..]],
            )
            .await
            .pg()?;
        rows.iter().map(space_author).collect()
    }

    async fn account_devices(&self, t: TenantId, a: AccountId) -> Result<Vec<AccountDevice>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT device_id, cert, created_ms, revoked_ms FROM devices
                 WHERE tenant_id = $1 AND account_id = $2 ORDER BY created_ms, device_id",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .pg()?;
        rows.iter()
            .map(|r| {
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(get::<&[u8]>(r, 0)?).map_err(|_| corrupt("device id"))?);
                Ok(AccountDevice { device, cert: get(r, 1)?, created_ms: get(r, 2)?, revoked_ms: get(r, 3)? })
            })
            .collect()
    }

    async fn device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<StoredDevice>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = $1 AND account_id = $2 AND device_id = $3",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..], &&d.as_bytes()[..]],
            )
            .await
            .pg()?;
        row.map(|r| {
            let sign_key = <[u8; 32]>::try_from(get::<&[u8]>(&r, 0)?).map_err(|_| corrupt("device key"))?;
            Ok(StoredDevice { sign_key, revoked_ms: get(&r, 1)? })
        })
        .transpose()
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
        retried("window_put", || async {
            let client = self.client().await?;
            let list = teisync_storage::window_ids(ids);
            let row = client
                .query_one(
                    "INSERT INTO windows (tenant_id, stream, key, space_id, version, ids, updated_ms)
                     VALUES ($1, $2, $3, $4,
                             greatest($6::bigint, 1 + coalesce((SELECT version FROM windows WHERE tenant_id = $1
                                                                AND stream = $2 AND key = '' AND $3 <> ''), 0)),
                             $5, $6)
                     ON CONFLICT (tenant_id, stream, key) DO UPDATE
                     SET space_id = excluded.space_id, ids = excluded.ids, updated_ms = excluded.updated_ms,
                         version = greatest(windows.version + 1, excluded.version)
                     RETURNING version",
                    &[&&t.as_bytes()[..], &stream, &key, &&s.as_bytes()[..], &list, &now_ms],
                )
                .await
                .pg()?;
            Ok(row.get::<_, i64>(0) as u64)
        })
        .await
    }

    async fn window_get(&self, t: TenantId, stream: &str, key: &str) -> Result<Option<StoredWindow>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT space_id, version, ids FROM windows WHERE tenant_id = $1 AND stream = $2 AND key = $3",
                &[&&t.as_bytes()[..], &stream, &key],
            )
            .await
            .pg()?;
        row.map(|r| {
            Ok(StoredWindow {
                space: r.id(0, SpaceId::from_slice, "space id")?,
                version: r.get::<_, i64>(1) as u64,
                ids: teisync_storage::window_ids_from(&r.get::<_, Vec<u8>>(2))?,
            })
        })
        .transpose()
    }

    async fn records(&self, t: TenantId, s: SpaceId, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        let client = self.client().await?;
        let colls: Vec<i64> = keys.iter().map(|k| i64::from(k.coll.0)).collect();
        let ids: Vec<&[u8]> = keys.iter().map(|k| &k.rec.as_bytes()[..]).collect();
        let rows = client
            .query(
                "SELECT r.coll, r.rec, r.seq, r.deleted, r.body, r.redirect_to
                 FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
                 JOIN records r ON r.tenant_id = $1 AND r.space_id = $2 AND r.coll = k.coll AND r.rec = k.rec",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &ids],
            )
            .await
            .pg()?;
        let mut found: HashMap<RecordKey, RecordRow> = HashMap::with_capacity(rows.len());
        for r in &rows {
            let row = row::record_at(r, 0)?;
            found.insert(row.key, row);
        }
        Ok(keys.iter().map(|k| found.get(k).cloned()).collect())
    }

    async fn records_within(
        &self,
        t: TenantId,
        s: SpaceId,
        keys: &[RecordKey],
        bytes: u32,
    ) -> Result<Vec<RecordSlot>, StoreError> {
        let client = self.client().await?;
        let colls: Vec<i64> = keys.iter().map(|k| i64::from(k.coll.0)).collect();
        let ids: Vec<&[u8]> = keys.iter().map(|k| &k.rec.as_bytes()[..]).collect();
        let stmt = client
            .prepare_cached(&fitting(
                "SELECT r.coll, r.rec, r.seq, r.deleted, r.body, r.redirect_to
                 FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
                 JOIN records r ON r.tenant_id = $1 AND r.space_id = $2 AND r.coll = k.coll AND r.rec = k.rec",
                "coll, rec",
                5,
            ))
            .await
            .pg()?;
        let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
        let rows = client.query(&stmt, &[&tb, &sb, &colls, &ids, &i64::from(bytes)]).await.pg()?;
        let found = rows.iter().map(|r| row::record_at(r, 0)).collect::<Result<Vec<_>, _>>()?;
        let upto = if cut(&rows)? { found.last().map(|r| r.key) } else { None };
        Ok(row::record_slots(keys, found, upto))
    }

    async fn blob_spaces(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<SpaceId>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached("SELECT space_id FROM blobs WHERE tenant_id = $1 AND blob_id = $2 ORDER BY space_id")
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&blob[..]]).await.pg()?;
        rows.iter().map(|r| r.id(0, SpaceId::from_slice, "space id")).collect()
    }

    async fn space_blob_bytes(&self, t: TenantId, s: SpaceId) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT coalesce(sum(size), 0)::bigint FROM blobs
                 WHERE tenant_id = $1 AND space_id = $2 AND released_ms IS NULL",
            )
            .await
            .pg()?;
        let row = client.query_one(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
        Ok(get::<i64>(&row, 0)? as u64)
    }

    async fn tenant_blob_bytes(&self, t: TenantId) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT coalesce(sum(size), 0)::bigint FROM
                   (SELECT max(size) AS size FROM blobs WHERE tenant_id = $1 AND released_ms IS NULL GROUP BY blob_id) f",
            )
            .await
            .pg()?;
        let row = client.query_one(&stmt, &[&&t.as_bytes()[..]]).await.pg()?;
        Ok(get::<i64>(&row, 0)? as u64)
    }

    async fn spaces_page(&self, t: TenantId, after: Option<SpaceId>, limit: u32) -> Result<Vec<SpaceInfo>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT space_id, kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces
                 WHERE tenant_id = $1 AND space_id > $2 ORDER BY space_id LIMIT $3",
            )
            .await
            .pg()?;
        let after: &[u8] = after.as_ref().map_or(&[], |a| &a.as_bytes()[..]);
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &after, &i64::from(limit)]).await.pg()?;
        rows.iter().map(|r| row::space_at(r, r.id(0, SpaceId::from_slice, "space id")?, 1)).collect()
    }

    async fn members_page(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<Member>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT account_id, role, state FROM members
                 WHERE tenant_id = $1 AND space_id = $2 AND account_id > $3 ORDER BY account_id LIMIT $4",
            )
            .await
            .pg()?;
        let after: &[u8] = after.as_ref().map_or(&[], |a| &a.as_bytes()[..]);
        let rows =
            client.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &after, &i64::from(limit)]).await.pg()?;
        rows.iter().map(|r| row::member_at(r, 0)).collect()
    }

    async fn space_delete(
        &self,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<Vec<[u8; 16]>, StoreError> {
        retried("space_delete", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // The row lock waits for a commit in flight; writers that come after find no space.
            let info = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let billed = match info.account {
                Some(a) => Some((a, space_usage(&tx, t, s, info.bytes).await?)),
                None => None,
            };
            let key: [&(dyn ToSql + Sync); 2] = [&&t.as_bytes()[..], &&s.as_bytes()[..]];
            let orphans = tx
                .query(
                    "SELECT b.blob_id FROM blobs b WHERE b.tenant_id = $1 AND b.space_id = $2 AND NOT EXISTS
                       (SELECT 1 FROM blobs o WHERE o.tenant_id = $1 AND o.blob_id = b.blob_id AND o.space_id <> $2)",
                    &key,
                )
                .await
                .pg()?
                .iter()
                .map(|r| <[u8; 16]>::try_from(get::<&[u8]>(r, 0)?).map_err(|_| corrupt("blob id")))
                .collect::<Result<Vec<_>, _>>()?;
            // Everyone who could reach the space or its children through it loses them (the account feed lists them).
            let old =
                concat!("DELETE FROM space_departures WHERE tenant_id = $1 AND at_ms < ", now_ms!(), " - 691200000");
            tx.execute(old, &[&&t.as_bytes()[..]]).await.pg()?;
            let depart = concat!(
                "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
                 SELECT DISTINCT m.tenant_id, m.account_id, x.space_id, ",
                now_ms!(),
                " FROM spaces x JOIN members m
                   ON m.tenant_id = x.tenant_id AND (m.space_id = x.space_id OR m.space_id = x.parent)
                 WHERE x.tenant_id = $1 AND (x.space_id = $2 OR x.parent = $2)
                 ON CONFLICT (tenant_id, account_id, space_id) DO UPDATE SET at_ms = excluded.at_ms"
            );
            tx.execute(depart, &key).await.pg()?;
            let mut gone = Vec::new();
            for table in SPACE_TABLES {
                if table == "windows" {
                    gone = tx
                        .query(
                            "SELECT stream, key LIKE 'account:%', max(version) FROM windows
                             WHERE tenant_id = $1 AND space_id = $2 AND key <> '' GROUP BY 1, 2 ORDER BY 1, 2",
                            &key,
                        )
                        .await
                        .pg()?;
                }
                tx.execute(&format!("DELETE FROM {table} WHERE tenant_id = $1 AND space_id = $2"), &key).await.pg()?;
            }
            // After the deletes: `mark_restored` locks device sequences before windows too.
            raise_windows(&tx, t, &gone).await?;
            let detach = concat!(
                "UPDATE spaces SET parent = NULL, changed_ms = ",
                now_ms!(),
                " WHERE tenant_id = $1 AND parent = $2"
            );
            tx.execute(detach, &key).await.pg()?;
            // Last: the children's rows above are locked before the account's.
            if let Some((a, held)) = billed {
                let gone: Vec<(i64, i64)> = held.into_iter().map(|(item, n)| (item, -n)).collect();
                add_usage(&tx, t, a, &gone).await?;
            }
            insert_events(&tx, t, s, &events, |_| head).await?;
            tx.commit().await.pg()?;
            Ok(orphans)
        })
        .await
    }

    async fn purge_trash(&self, t: TenantId, before: Hlc) -> Result<u64, StoreError> {
        retried("purge_trash", || async {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM records r WHERE r.tenant_id = $1 AND r.deleted AND EXISTS
                       (SELECT 1 FROM changes c WHERE c.tenant_id = r.tenant_id AND c.space_id = r.space_id
                          AND c.seq = r.seq AND c.hlc < $2)",
                    &[&&t.as_bytes()[..], &(before.as_u64() as i64)],
                )
                .await
                .pg()
        })
        .await
    }

    async fn audit_append(&self, e: AuditEntry) -> Result<u64, StoreError> {
        retried("audit_append", || async {
            let client = self.client().await?;
            let tenant: Option<&[u8]> = e.tenant.as_ref().map(|t| &t.as_bytes()[..]);
            let row = client
                .query_one(
                    "INSERT INTO admin_audit (at_ms, tenant_id, action, target, request_id, detail)
                     VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
                    &[&e.at_ms, &tenant, &e.action, &e.target, &e.request_id, &e.detail],
                )
                .await
                .pg()?;
            Ok(get::<i64>(&row, 0)? as u64)
        })
        .await
    }

    async fn audit_page(&self, t: Option<TenantId>, after: u64, limit: u32) -> Result<Vec<AuditRecord>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT id, at_ms, tenant_id, action, target, request_id, detail FROM admin_audit
                 WHERE id > $1 AND ($2::bytea IS NULL OR tenant_id = $2) ORDER BY id LIMIT $3",
            )
            .await
            .pg()?;
        let tenant: Option<&[u8]> = t.as_ref().map(|t| &t.as_bytes()[..]);
        let rows = client.query(&stmt, &[&(after as i64), &tenant, &i64::from(limit)]).await.pg()?;
        rows.iter()
            .map(|r| {
                let tenant = get::<Option<&[u8]>>(r, 2)?
                    .map(|b| TenantId::from_slice(b).ok_or_else(|| corrupt("tenant id")))
                    .transpose()?;
                let entry = AuditEntry {
                    at_ms: get(r, 1)?,
                    tenant,
                    action: get(r, 3)?,
                    target: get(r, 4)?,
                    request_id: get(r, 5)?,
                    detail: get(r, 6)?,
                };
                Ok(AuditRecord { id: get::<i64>(r, 0)? as u64, entry })
            })
            .collect()
    }

    async fn field_key_put(&self, name: FieldKeyName, wrapped: Vec<u8>, now_ms: i64) -> Result<bool, StoreError> {
        retried("field_key_put", || async {
            let (kind, scope) = name.scope.to_parts();
            let client = self.client().await?;
            let stmt = client
                .prepare_cached(
                    "INSERT INTO field_keys (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms)
                     VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
                )
                .await
                .pg()?;
            let (kind, generation) = (i16::from(kind), i64::from(name.generation));
            let n = client
                .execute(&stmt, &[&&name.tenant.as_bytes()[..], &kind, &&scope[..], &generation, &wrapped, &now_ms])
                .await
                .pg()?;
            Ok(n == 1)
        })
        .await
    }

    async fn field_keys(&self, t: TenantId, scope: FieldKeyScope) -> Result<Vec<StoredFieldKey>, StoreError> {
        let (kind, scope) = scope.to_parts();
        let client = self.client().await?;
        let sql = format!(
            "SELECT {} FROM field_keys WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3
             ORDER BY generation",
            row::FIELD_KEY_COLUMNS
        );
        let stmt = client.prepare_cached(&sql).await.pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &i16::from(kind), &&scope[..]]).await.pg()?;
        rows.iter().map(row::field_key).collect()
    }

    async fn field_keys_shred(&self, t: TenantId, scope: FieldKeyScope, now_ms: i64) -> Result<Vec<u32>, StoreError> {
        retried("field_keys_shred", || async {
            let (kind, scope) = scope.to_parts();
            let (tb, kind, scope) = (&t.as_bytes()[..], i16::from(kind), &scope[..]);
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // Waits for a server making the first key right now, so the update below sees it.
            tx.execute(
                "INSERT INTO field_keys (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms, shredded_ms)
                 VALUES ($1, $2, $3, 1, ''::bytea, $4, $4) ON CONFLICT DO NOTHING",
                &[&tb, &kind, &scope, &now_ms],
            )
            .await
            .pg()?;
            tx.execute(
                "UPDATE field_keys SET wrapped = ''::bytea, shredded_ms = $4
                 WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 AND shredded_ms = 0",
                &[&tb, &kind, &scope, &now_ms],
            )
            .await
            .pg()?;
            let rows = tx
                .query(
                    "SELECT generation FROM field_keys
                     WHERE tenant_id = $1 AND scope_kind = $2 AND scope_id = $3 ORDER BY generation",
                    &[&tb, &kind, &scope],
                )
                .await
                .pg()?;
            tx.commit().await.pg()?;
            rows.iter().map(|r| Columns::int_as(r, 0, "field key generation")).collect()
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
        let client = self.client().await?;
        let sql = format!(
            "SELECT {} FROM field_keys
             WHERE shredded_ms <> 0 AND (tenant_id, scope_kind, scope_id, generation) > ($1, $2, $3, $4)
             ORDER BY tenant_id, scope_kind, scope_id, generation LIMIT $5",
            row::FIELD_KEY_NAME_COLUMNS
        );
        let stmt = client.prepare_cached(&sql).await.pg()?;
        let (kind, generation) = (i16::from(kind), i64::from(after.generation));
        let rows = client
            .query(&stmt, &[&&after.tenant.as_bytes()[..], &kind, &&scope[..], &generation, &i64::from(limit)])
            .await
            .pg()?;
        rows.iter().map(row::field_key_name).collect()
    }

    async fn switch_put(&self, sw: MutationSwitch) -> Result<(), StoreError> {
        let (tenant, version) = row::switch_key(sw.tenant, sw.version);
        retried("switch_put", || async {
            let client = self.client().await?;
            client
                .execute(
                    "INSERT INTO mutation_switches (tenant_id, name, version, retryable, message, updated_ms)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (tenant_id, name, version) DO UPDATE SET
                        retryable = excluded.retryable, message = excluded.message, updated_ms = excluded.updated_ms",
                    &[&&tenant[..], &sw.name, &version, &sw.retryable, &sw.message, &sw.updated_ms],
                )
                .await
                .pg()
                .map(drop)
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
        retried("switch_delete", || async {
            let client = self.client().await?;
            let n = client
                .execute(
                    "DELETE FROM mutation_switches WHERE tenant_id = $1 AND name = $2 AND version = $3",
                    &[&&tenant[..], &name, &version],
                )
                .await
                .pg()?;
            Ok(n > 0)
        })
        .await
    }

    async fn switches(&self) -> Result<Vec<MutationSwitch>, StoreError> {
        let client = self.client().await?;
        let sql = format!("SELECT {} FROM mutation_switches ORDER BY tenant_id, name, version", row::SWITCH_COLUMNS);
        let stmt = client.prepare_cached(&sql).await.pg()?;
        let rows = client.query(&stmt, &[]).await.pg()?;
        rows.iter().map(row::mutation_switch).collect()
    }

    async fn members(&self, t: TenantId, s: SpaceId) -> Result<Vec<Member>, StoreError> {
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT account_id, role, state FROM members WHERE tenant_id = $1 AND space_id = $2
                 ORDER BY account_id",
            )
            .await
            .pg()?;
        let rows = client.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..]]).await.pg()?;
        let own = rows.iter().map(|r| row::member_at(r, 0)).collect::<Result<_, _>>()?;
        Ok(row::with_inherited(own, parent_members(&client, t, s, None).await?))
    }

    async fn feed_put(&self, feed: &FeedId, spec: &str, now_ms: i64) -> Result<(), StoreError> {
        retried("feed_put", || async {
            let client = self.client().await?;
            client
                .execute(
                    "INSERT INTO event_feeds (feed, spec, updated_ms) VALUES ($1, $2, $3)
                     ON CONFLICT (feed) DO UPDATE SET spec = excluded.spec, updated_ms = excluded.updated_ms",
                    &[&feed.0, &spec, &now_ms],
                )
                .await
                .pg()
                .map(drop)
        })
        .await
    }

    async fn feed_delete(&self, feed: &FeedId) -> Result<bool, StoreError> {
        retried("feed_delete", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let n = tx.execute("DELETE FROM event_feeds WHERE feed = $1", &[&feed.0]).await.pg()?;
            tx.execute("DELETE FROM outbox WHERE feed = $1", &[&feed.0]).await.pg()?;
            tx.commit().await.pg()?;
            Ok(n > 0)
        })
        .await
    }

    async fn feeds(&self) -> Result<Vec<StoredFeed>, StoreError> {
        let client = self.client().await?;
        let rows = client.query("SELECT feed, spec, updated_ms FROM event_feeds ORDER BY feed", &[]).await.pg()?;
        rows.iter()
            .map(|r| Ok(StoredFeed { feed: FeedId(get(r, 0)?), spec: get(r, 1)?, updated_ms: get(r, 2)? }))
            .collect()
    }

    async fn outbox_read(
        &self,
        feed: &FeedId,
        state: OutboxState,
        after: OutboxPos,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        let client = self.client().await?;
        // The payload is the last of the columns.
        let page = format!(
            "SELECT {OUTBOX_COLUMNS} AS body FROM outbox
             WHERE feed = $1 AND state = $2 AND id > $3 ORDER BY id LIMIT $4"
        );
        let stmt = client.prepare_cached(&fitting(&page, "id", 5)).await.pg()?;
        let (limit, bytes) = (i64::from(limit), i64::from(PAGE_BYTES));
        let rows = client.query(&stmt, &[&feed.0, &state.code(), &(after.0 as i64), &limit, &bytes]).await.pg()?;
        rows.iter().map(row::outbox_event).collect()
    }

    async fn outbox_lease(
        &self,
        feed: &FeedId,
        now_ms: i64,
        lease_ms: i64,
        limit: u32,
    ) -> Result<Vec<OutboxEvent>, StoreError> {
        retried("outbox_lease", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // The feed's row serialises leases: each one sees the leases before it.
            if tx.query_opt("SELECT 1 FROM event_feeds WHERE feed = $1 FOR UPDATE", &[&feed.0]).await.pg()?.is_none() {
                return Ok(Vec::new());
            }
            let sql = format!(
                "UPDATE outbox SET next_ms = $4, attempts = attempts + 1
                 WHERE id IN (SELECT due.id FROM ({}) due) RETURNING {OUTBOX_COLUMNS}",
                fitting(LEASE_DUE, "id", 5)
            );
            let stmt = tx.prepare_cached(&sql).await.pg()?;
            let until = now_ms.saturating_add(lease_ms);
            let (limit, bytes) = (i64::from(limit), i64::from(PAGE_BYTES));
            let rows = tx.query(&stmt, &[&feed.0, &now_ms, &limit, &until, &bytes]).await.pg()?;
            tx.commit().await.pg()?;
            let mut out = rows.iter().map(row::outbox_event).collect::<Result<Vec<_>, _>>()?;
            out.sort_unstable_by_key(|e| e.pos);
            Ok(out)
        })
        .await
    }

    async fn outbox_ack(&self, feed: &FeedId, events: &[OutboxPos], now_ms: i64) -> Result<u64, StoreError> {
        let ids: Vec<i64> = events.iter().map(|p| p.0 as i64).collect();
        let client = self.client().await?;
        client
            .execute(
                "UPDATE outbox SET state = 1, done_ms = $3 WHERE feed = $1 AND id = ANY($2) AND state = 0",
                &[&feed.0, &ids, &now_ms],
            )
            .await
            .pg()
    }

    async fn outbox_fail(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        retry_at_ms: Option<i64>,
        error: &str,
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        let ids: Vec<i64> = events.iter().map(|p| p.0 as i64).collect();
        let error = outbox_error(error);
        let client = self.client().await?;
        let (sql, at) = match retry_at_ms {
            Some(at) => {
                ("UPDATE outbox SET next_ms = $3, last_error = $4 WHERE feed = $1 AND id = ANY($2) AND state = 0", at)
            }
            None => (
                "UPDATE outbox SET state = 2, done_ms = $3, last_error = $4 WHERE feed = $1 AND id = ANY($2) AND state = 0",
                now_ms,
            ),
        };
        client.execute(sql, &[&feed.0, &ids, &at, &error]).await.pg()
    }

    async fn outbox_requeue(&self, feed: &FeedId, now_ms: i64) -> Result<u64, StoreError> {
        retried("outbox_requeue", || async {
            let client = self.client().await?;
            client
                .execute(
                    "UPDATE outbox SET state = 0, attempts = 0, next_ms = $2, done_ms = NULL WHERE feed = $1 AND state = 2",
                    &[&feed.0, &now_ms],
                )
                .await
                .pg()
        })
        .await
    }

    async fn outbox_redo(&self, feed: &FeedId, pick: &OutboxPick, now_ms: i64) -> Result<Vec<OutboxPos>, StoreError> {
        if pick.limit == 0 || pick.events.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        let ids: Option<Vec<i64>> = pick.events.as_ref().map(|e| e.iter().map(|p| p.0 as i64).collect());
        let (after, until) = (pick.after.0 as i64, pick.until.map(|u| u.0 as i64));
        retried("outbox_redo", || async {
            let client = self.client().await?;
            let rows = client
                .query(
                    // Not due while a later event of its space is out (leased, or waiting for a retry): one space's
                    // events never go to two consumers at once.
                    "WITH picked AS MATERIALIZED (
                       SELECT id FROM outbox WHERE feed = $1 AND (state = 2 OR ($3 AND state = 1)) AND id > $4
                         AND ($5::bigint IS NULL OR id <= $5) AND ($6::bigint IS NULL OR created_ms >= $6)
                         AND ($7::bigint[] IS NULL OR id = ANY($7)) ORDER BY id LIMIT $8 FOR UPDATE)
                     UPDATE outbox o SET state = 0, attempts = 0, done_ms = NULL, next_ms = GREATEST($2, (
                       SELECT max(p.next_ms) FROM outbox p WHERE p.feed = o.feed AND p.tenant_id = o.tenant_id
                         AND p.space_id = o.space_id AND p.state = 0)) WHERE id IN (SELECT id FROM picked)
                     RETURNING id",
                    &[&feed.0, &now_ms, &pick.delivered, &after, &until, &pick.since_ms, &ids, &i64::from(pick.limit)],
                )
                .await
                .pg()?;
            let mut out =
                rows.iter().map(|r| get::<i64>(r, 0).map(|i| OutboxPos(i as u64))).collect::<Result<Vec<_>, _>>()?;
            out.sort_unstable();
            Ok(out)
        })
        .await
    }

    async fn outbox_discard(&self, feed: &FeedId, events: Option<&[OutboxPos]>) -> Result<u64, StoreError> {
        let ids: Option<Vec<i64>> = events.map(|e| e.iter().map(|p| p.0 as i64).collect());
        retried("outbox_discard", || async {
            let client = self.client().await?;
            client
                .execute(
                    "DELETE FROM outbox WHERE feed = $1 AND state = 2 AND ($2::bigint[] IS NULL OR id = ANY($2))",
                    &[&feed.0, &ids],
                )
                .await
                .pg()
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
        retried("outbox_purge", || async {
            let client = self.client().await?;
            client
                .execute(
                    // The condition again on the row itself: one queued again since the subquery read it stays.
                    "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE feed = $1
                       AND ((state = 1 AND done_ms < $2) OR (state = 2 AND done_ms < $3)) ORDER BY id LIMIT $4)
                     AND ((state = 1 AND done_ms < $2) OR (state = 2 AND done_ms < $3))",
                    &[&feed.0, &delivered_before_ms, &dead_before_ms, &i64::from(limit)],
                )
                .await
                .pg()
        })
        .await
    }

    async fn notify_stats(&self) -> Result<NotifyStats, StoreError> {
        let client = self.client().await?;
        let r = client
            .query_one(
                "SELECT (SELECT count(*) FROM notify_jobs), (SELECT min(created_ms) FROM notify_jobs), \
                 (SELECT min(due_ms) FROM notify_jobs), (SELECT count(*) FROM scheduled_notify), \
                 (SELECT min(due_ms) FROM scheduled_notify)",
                &[],
            )
            .await
            .pg()?;
        Ok(NotifyStats {
            jobs: get::<i64>(&r, 0)?.max(0) as u64,
            oldest_job_ms: get(&r, 1)?,
            next_job_ms: get(&r, 2)?,
            timers: get::<i64>(&r, 3)?.max(0) as u64,
            next_timer_ms: get(&r, 4)?,
        })
    }

    async fn outbox_stats(&self) -> Result<Vec<FeedStats>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query("SELECT feed, state, count(*), min(created_ms) FROM outbox GROUP BY feed, state", &[])
            .await
            .pg()?;
        let rows = rows
            .iter()
            .map(|r| Ok((get::<String>(r, 0)?, get::<i16>(r, 1)?, get::<i64>(r, 2)? as u64, get(r, 3)?)))
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(feed_stats(rows))
    }

    async fn storage_size(&self) -> Result<StorageSize, StoreError> {
        let client = self.client().await?;
        // From the statistics and the files' sizes: nothing here reads a table.
        let db: i64 = get(&client.query_one("SELECT pg_database_size(current_database())", &[]).await.pg()?, 0)?;
        let rows = client
            .query(
                "SELECT relname::text, n_live_tup, pg_total_relation_size(relid) FROM pg_stat_user_tables \
                 WHERE schemaname = current_schema() AND relname::text = ANY($1)",
                &[&SIZED_TABLES.as_slice()],
            )
            .await
            .pg()?;
        let rows = rows
            .iter()
            .map(|r| Ok((get::<String>(r, 0)?, get::<i64>(r, 1)?.max(0) as u64, get::<i64>(r, 2)?.max(0) as u64)))
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(storage_size(db.max(0) as u64, rows))
    }

    async fn bucket_page(
        &self,
        t: TenantId,
        s: SpaceId,
        b: BucketId,
        read: BucketRead,
    ) -> Result<BucketPage, StoreError> {
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        // Without a record, nothing more of the position's commit: a collection past every real one.
        let (coll, rec): (i64, &[u8]) = read
            .after
            .key
            .as_ref()
            .map_or((i64::from(u32::MAX) + 1, &[]), |(c, r)| (i64::from(c.0), &r.as_bytes()[..]));
        let rows_max = read.limit.rows.max(1) as usize;
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT b.coll, b.rec, b.seq, b.present, b.sort,
                        CASE WHEN b.present THEN r.body END AS body
                 FROM bucket_rows b
                 LEFT JOIN records r ON r.tenant_id = b.tenant_id AND r.space_id = b.space_id
                   AND r.coll = b.coll AND r.rec = b.rec
                 WHERE b.tenant_id = $1 AND b.space_id = $2 AND b.bucket = $3 AND (b.seq, b.coll, b.rec) > ($4, $5, $6)
                   AND (NOT $7 OR (b.present AND ($8::bigint IS NULL OR b.sort >= $8)))
                 ORDER BY b.seq, b.coll, b.rec LIMIT $9",
                "seq, coll, rec",
                10,
            ))
            .await
            .pg()?;
        let found = tx
            .query(
                &stmt,
                &[
                    &&t.as_bytes()[..],
                    &&s.as_bytes()[..],
                    &&b.0[..],
                    &(read.after.seq.0 as i64),
                    &coll,
                    &rec,
                    &read.present_only,
                    &read.min_sort,
                    &(rows_max as i64 + 1),
                    &i64::from(read.limit.bytes),
                ],
            )
            .await
            .pg()?;
        tx.commit().await.pg()?;
        let more = found.len() > rows_max || cut(&found)?;
        let mut rows = Vec::with_capacity(found.len());
        for r in found.iter().take(rows_max) {
            let present: bool = get(r, 3)?;
            let body: Option<Vec<u8>> = get(r, 5)?;
            let coll = u32::try_from(get::<i64>(r, 0)?).map_err(|_| corrupt("collection id"))?;
            rows.push(BucketRow {
                key: RecordKey { coll: CollectionId(coll), rec: r.id(1, RecordId::from_slice, "record id")? },
                seq: r.seq(2)?,
                present: present && body.is_some(),
                sort: get(r, 4)?,
                body,
            });
        }
        Ok(BucketPage { rows, head: info.seq, floor: info.floor, more })
    }

    async fn bucket_index(&self, t: TenantId, s: SpaceId, rows: &[(BucketUpsert, Seq)]) -> Result<(), StoreError> {
        retried("bucket_index", || async { upsert_bucket_rows(&self.client().await?, t, s, rows, true).await }).await
    }

    async fn records_scan(
        &self,
        coll: CollectionId,
        after: Option<(TenantId, SpaceId, RecordId)>,
        limit: u32,
    ) -> Result<Vec<ScannedRecord>, StoreError> {
        let client = self.client().await?;
        let (at, asp, ar): (&[u8], &[u8], &[u8]) = after
            .as_ref()
            .map_or((&[], &[], &[]), |(t, s, r)| (&t.as_bytes()[..], &s.as_bytes()[..], &r.as_bytes()[..]));
        let stmt = client
            .prepare_cached(&fitting(
                "SELECT coll, rec, seq, deleted, body, redirect_to, tenant_id, space_id FROM records
                 WHERE coll = $1 AND (tenant_id, space_id, rec) > ($2, $3, $4)
                 ORDER BY tenant_id, space_id, rec LIMIT $5",
                "tenant_id, space_id, rec",
                6,
            ))
            .await
            .pg()?;
        let (coll, limit, bytes) = (i64::from(coll.0), i64::from(limit.max(1)), i64::from(PAGE_BYTES));
        let rows = client.query(&stmt, &[&coll, &at, &asp, &ar, &limit, &bytes]).await.pg()?;
        rows.iter()
            .map(|r| {
                Ok(ScannedRecord {
                    tenant: r.id(6, TenantId::from_slice, "tenant id")?,
                    space: r.id(7, SpaceId::from_slice, "space id")?,
                    row: row::record_at(r, 0)?,
                })
            })
            .collect()
    }

    async fn search_index(&self, t: TenantId, s: SpaceId, rows: &[(SearchUpsert, Seq)]) -> Result<(), StoreError> {
        retried("search_index", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            // A space deleted since the scan keeps no rows (its lock row is taken first, as a commit takes it).
            let there = tx
                .query_opt(
                    "SELECT 1 FROM spaces WHERE tenant_id = $1 AND space_id = $2 FOR SHARE",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..]],
                )
                .await
                .pg()?
                .is_some();
            if there {
                write_search(&tx, t, s, rows).await?;
            }
            tx.commit().await.pg()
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
        let Some(query) = search_tsquery(terms) else { return Ok(Vec::new()) };
        let client = self.client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT rec FROM record_search
                 WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND terms_tsv @@ to_tsquery('simple', $4)
                 ORDER BY rec LIMIT $5",
            )
            .await
            .pg()?;
        let args: [&(dyn ToSql + Sync); 5] =
            [&&t.as_bytes()[..], &&s.as_bytes()[..], &i64::from(coll.0), &query, &i64::from(limit.clamp(1, 1000))];
        client
            .query(&stmt, &args)
            .await
            .pg()?
            .iter()
            .map(|r| RecordId::from_slice(get::<&[u8]>(r, 0)?).ok_or_else(|| corrupt("record id")))
            .collect()
    }

    async fn search_built(&self) -> Result<Vec<(CollectionId, [u8; 16])>, StoreError> {
        let client = self.client().await?;
        client
            .query("SELECT coll, spec FROM search_builds ORDER BY coll", &[])
            .await
            .pg()?
            .iter()
            .map(|r| {
                let coll = u32::try_from(get::<i64>(r, 0)?).map_err(|_| corrupt("collection id"))?;
                let spec = <[u8; 16]>::try_from(get::<&[u8]>(r, 1)?).map_err(|_| corrupt("search spec"))?;
                Ok((CollectionId(coll), spec))
            })
            .collect()
    }

    async fn search_mark(&self, coll: CollectionId, spec: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        retried("search_mark", || async {
            let client = self.client().await?;
            client
                .execute(
                    "INSERT INTO search_builds (coll, spec, built_ms) VALUES ($1, $2, $3)
                     ON CONFLICT (coll) DO UPDATE SET spec = excluded.spec, built_ms = excluded.built_ms",
                    &[&i64::from(coll.0), &&spec[..], &now_ms],
                )
                .await
                .pg()?;
            Ok(())
        })
        .await
    }

    async fn search_forget(&self, coll: CollectionId) -> Result<u64, StoreError> {
        retried("search_forget", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let n = tx.execute("DELETE FROM record_search WHERE coll = $1", &[&i64::from(coll.0)]).await.pg()?;
            tx.execute("DELETE FROM search_builds WHERE coll = $1", &[&i64::from(coll.0)]).await.pg()?;
            tx.commit().await.pg()?;
            Ok(n)
        })
        .await
    }

    async fn rules_built(&self) -> Result<Vec<[u8; 16]>, StoreError> {
        let client = self.client().await?;
        client
            .query("SELECT rule FROM rules_built", &[])
            .await
            .pg()?
            .iter()
            .map(|r| <[u8; 16]>::try_from(get::<&[u8]>(r, 0)?).map_err(|_| corrupt("rule id")))
            .collect()
    }

    async fn rule_built(&self, rule: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        retried("rule_built", || async {
            let client = self.client().await?;
            client
                .execute(
                    "INSERT INTO rules_built (rule, built_ms) VALUES ($1, $2)
                     ON CONFLICT (rule) DO UPDATE SET built_ms = excluded.built_ms",
                    &[&&rule[..], &now_ms],
                )
                .await
                .pg()?;
            Ok(())
        })
        .await
    }

    async fn rules_retire(&self, keep: &[[u8; 16]]) -> Result<u64, StoreError> {
        retried("rules_retire", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let keep: Vec<&[u8]> = keep.iter().map(|k| &k[..]).collect();
            tx.execute("DELETE FROM rules_built WHERE NOT (rule = ANY($1))", &[&keep]).await.pg()?;
            let n = tx.execute("DELETE FROM bucket_rows WHERE NOT (rule = ANY($1))", &[&keep]).await.pg()?;
            tx.commit().await.pg()?;
            Ok(n)
        })
        .await
    }

    async fn series_chunks(
        &self,
        t: TenantId,
        s: SpaceId,
        series: SeriesKey,
        after: Option<(u64, Seq)>,
        limit: u32,
    ) -> Result<Vec<SeriesChunkRow>, StoreError> {
        let client = self.client().await?;
        let (seq, change) = after.map_or((-1, 0), |(n, c)| (sql_u64(n), c.0 as i64));
        let stmt = client
            .prepare_cached(
                "SELECT seq, change_seq, bytes FROM series
                 WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND parent = $4 AND (seq, change_seq) > ($5, $6)
                 ORDER BY seq, change_seq LIMIT $7",
            )
            .await
            .pg()?;
        let (tb, sb, pb) = (&t.as_bytes()[..], &s.as_bytes()[..], &series.parent.as_bytes()[..]);
        let rows = client
            .query(&stmt, &[&tb, &sb, &i64::from(series.coll.0), &pb, &seq, &change, &i64::from(limit)])
            .await
            .pg()?;
        rows.iter()
            .map(|r| {
                Ok(SeriesChunkRow { seq: get::<i64>(r, 0)? as u64, change: r.seq(1)?, bytes: get::<i64>(r, 2)? as u64 })
            })
            .collect()
    }

    async fn first_seq_since(&self, t: TenantId, s: SpaceId, stamp: Hlc) -> Result<Seq, StoreError> {
        let mut client = self.client().await?;
        let tx = client.build_transaction().read_only(true).start().await.pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let row = tx
            .query_opt(
                "SELECT seq FROM changes WHERE tenant_id = $1 AND space_id = $2 AND seq >= $3 AND hlc >= $4
                 ORDER BY seq LIMIT 1",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &(info.floor.0 as i64), &(stamp.as_u64() as i64)],
            )
            .await
            .pg()?;
        tx.commit().await.pg()?;
        Ok(match row {
            Some(r) => Seq(get::<i64>(&r, 0)? as u64),
            None => info.seq.next(),
        })
    }

    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError> {
        retried("prune", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let info = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let before = before.min(info.seq.next());
            if before <= info.floor {
                return Ok(0);
            }
            let key: [&(dyn ToSql + Sync); 3] = [&&t.as_bytes()[..], &&s.as_bytes()[..], &(before.0 as i64)];
            // The change each latest kv key keeps stays below the floor: snapshots send it.
            let freed: i64 = tx
                .query_one(
                    &format!("SELECT COALESCE(SUM(octet_length(body)), 0)::bigint FROM changes WHERE {PRUNED_CHANGES}"),
                    &key,
                )
                .await
                .pg()?
                .get(0);
            let n = tx.execute(&format!("DELETE FROM changes WHERE {PRUNED_CHANGES}"), &key).await.pg()?;
            tx.execute("DELETE FROM dedupe WHERE tenant_id = $1 AND space_id = $2 AND seq < $3", &key).await.pg()?;
            tx.execute(
                "DELETE FROM bucket_rows WHERE tenant_id = $1 AND space_id = $2 AND NOT present AND seq < $3",
                &key,
            )
            .await
            .pg()?;
            tx.execute("DELETE FROM series WHERE tenant_id = $1 AND space_id = $2 AND change_seq < $3", &key)
                .await
                .pg()?;
            tx.execute("DELETE FROM change_months WHERE tenant_id = $1 AND space_id = $2 AND change_seq < $3", &key)
                .await
                .pg()?;
            tx.execute("DELETE FROM kv_stale WHERE tenant_id = $1 AND space_id = $2 AND change_seq < $3", &key)
                .await
                .pg()?;
            tx.execute(
                "UPDATE spaces SET floor = $3, bytes = GREATEST(bytes - $4, 0) WHERE tenant_id = $1 AND space_id = $2",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..], &(before.0 as i64), &freed],
            )
            .await
            .pg()?;
            follow_account(&tx, t, &info, &BTreeMap::new()).await?;
            tx.commit().await.pg()?;
            Ok(n)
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
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |r| &r.as_bytes()[..]);
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
                 WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND rec > $4 AND deleted ORDER BY rec LIMIT $5",
                "rec",
                6,
            ))
            .await
            .pg()?;
        let args: [&(dyn ToSql + Sync); 6] = [
            &&t.as_bytes()[..],
            &&s.as_bytes()[..],
            &i64::from(coll.0),
            &after,
            &i64::from(limit.max(1)),
            &i64::from(PAGE_BYTES),
        ];
        let rows = tx.query(&stmt, &args).await.pg()?;
        tx.commit().await.pg()?;
        rows.iter().map(|r| row::record_at(r, 0)).collect()
    }

    async fn trash_expire(&self, t: TenantId, s: SpaceId, records: &[(RecordKey, Seq)]) -> Result<u64, StoreError> {
        retried("trash_expire", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let stmt = tx
                .prepare_cached(
                    "DELETE FROM records
                     WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND rec = $4 AND deleted AND seq = $5",
                )
                .await
                .pg()?;
            let mark = tx
                .prepare_cached(
                    "INSERT INTO records_expired (tenant_id, space_id, coll, rec) VALUES ($1, $2, $3, $4)
                     ON CONFLICT DO NOTHING",
                )
                .await
                .pg()?;
            let mut n = 0;
            for (key, seq) in records {
                let (tb, sb, coll, rec) =
                    (&t.as_bytes()[..], &s.as_bytes()[..], i64::from(key.coll.0), &key.rec.as_bytes()[..]);
                if tx.execute(&stmt, &[&tb, &sb, &coll, &rec, &sql_u64(seq.0)]).await.pg()? > 0 {
                    tx.execute(&mark, &[&tb, &sb, &coll, &rec]).await.pg()?;
                    n += 1;
                }
            }
            tx.commit().await.pg()?;
            Ok(n)
        })
        .await
    }

    async fn kv_expire(&self, t: TenantId, s: SpaceId, now_ms: u64, limit: u32) -> Result<u64, StoreError> {
        retried("kv_expire", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            let info = read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
            let rows = tx
                .query(
                    &format!(
                        "SELECT {KV_LATEST_COLUMNS} FROM kv_latest
                         WHERE tenant_id = $1 AND space_id = $2 AND lapses_ms > 0 AND lapses_ms <= $3 AND change_seq < $5
                         ORDER BY lapses_ms LIMIT $4"
                    ),
                    &[&tb, &sb, &sql_u64(now_ms), &i64::from(limit), &(head.0 as i64)],
                )
                .await
                .pg()?;
            let lapsed: Vec<(KvKey, KvLatestRow)> = rows.iter().map(kv_latest).collect::<Result<_, _>>()?;
            let gone = expired_plan(&lapsed, &read_stale(&tx, t, s, head).await?);
            if gone.dropped.is_empty() {
                return Ok(0);
            }
            let colls: Vec<i64> = lapsed.iter().map(|(k, _)| i64::from(k.coll.0)).collect();
            let digests: Vec<&[u8]> = lapsed.iter().map(|(k, _)| &k.key[..]).collect();
            tx.execute(
                "DELETE FROM kv_latest WHERE tenant_id = $1 AND space_id = $2
                   AND (coll, kv_key) IN (SELECT * FROM UNNEST($3::bigint[], $4::bytea[]))",
                &[&tb, &sb, &colls, &digests],
            )
            .await
            .pg()?;
            write_kv(&tx, t, s, &gone).await?;
            tx.execute(
                "UPDATE spaces SET bytes = GREATEST(bytes - $3, 0) WHERE tenant_id = $1 AND space_id = $2",
                &[&tb, &sb, &i64::try_from(gone.freed).unwrap_or(i64::MAX)],
            )
            .await
            .pg()?;
            follow_account(&tx, t, &info, &BTreeMap::new()).await?;
            tx.commit().await.pg()?;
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
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .pg()?;
        let info = read_space(&tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |k| &k[..]);
        let max = limit.rows.max(1) as usize;
        let stmt = tx
            .prepare_cached(&fitting(
                "SELECT k.kv_key, c.seq, c.change_id, c.device_id, c.device_seq, c.hlc, c.body
                 FROM kv_latest k JOIN changes c
                   ON c.tenant_id = k.tenant_id AND c.space_id = k.space_id AND c.seq = k.change_seq
                 WHERE k.tenant_id = $1 AND k.space_id = $2 AND k.coll = $3 AND k.kv_key > $4
                 ORDER BY k.kv_key LIMIT $5",
                "kv_key",
                6,
            ))
            .await
            .pg()?;
        let args: [&(dyn ToSql + Sync); 6] = [
            &&t.as_bytes()[..],
            &&s.as_bytes()[..],
            &i64::from(coll.0),
            &after,
            &(max as i64 + 1),
            &i64::from(limit.bytes),
        ];
        let rows = tx.query(&stmt, &args).await.pg()?;
        tx.commit().await.pg()?;
        let changes = rows.iter().take(max).map(|r| row::change_at(r, 1)).collect::<Result<_, _>>()?;
        let next = match rows.iter().take(max).next_back() {
            Some(last) if rows.len() > max || cut(&rows)? => {
                Some(get::<&[u8]>(last, 0)?.try_into().map_err(|_| corrupt("kv key"))?)
            }
            _ => None,
        };
        Ok(KvPage { as_of: info.seq, changes, next })
    }

    async fn kv_reindex(&self, t: TenantId, s: SpaceId, found: &[(KvKey, KvLatestRow)]) -> Result<u64, StoreError> {
        retried("kv_reindex", || async {
            let mut client = self.client().await?;
            let tx = client.transaction().await.pg()?;
            read_space(&tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let seqs: Vec<i64> = found.iter().map(|(_, r)| r.change.0 as i64).collect();
            let rows = tx
                .query(
                    "SELECT seq FROM changes WHERE tenant_id = $1 AND space_id = $2 AND seq = ANY($3)",
                    &[&&t.as_bytes()[..], &&s.as_bytes()[..], &seqs],
                )
                .await
                .pg()?;
            let mut there = BTreeSet::new();
            for r in &rows {
                there.insert(r.seq(0)?);
            }
            let present: Vec<(KvKey, KvLatestRow)> =
                found.iter().filter(|(_, r)| there.contains(&r.change)).copied().collect();
            let keys: Vec<KvKey> = present.iter().map(|(k, _)| *k).collect();
            let plan =
                reindex_plan(&read_kv(&tx, t, s, &keys).await?, &present, &read_stale(&tx, t, s, Seq(u64::MAX)).await?);
            write_kv(&tx, t, s, &plan).await?;
            tx.commit().await.pg()?;
            Ok(plan.rows.len() as u64)
        })
        .await
    }
}

/// The changes a prune below `$3` drops: all of them but the ones latest kv keys keep.
const PRUNED_CHANGES: &str = "tenant_id = $1 AND space_id = $2 AND seq < $3 AND NOT EXISTS (SELECT 1 FROM kv_latest k \
     WHERE k.tenant_id = changes.tenant_id AND k.space_id = changes.space_id AND k.change_seq = changes.seq)";

/// A connection inside an open transaction. Dropped without [`Tx::finish`] or [`Tx::rollback`], it detaches the
/// connection from the pool and closes it, which rolls the transaction back on the server, so an open transaction
/// never goes back to the pool.
struct Tx(Option<Object>);

impl Drop for Tx {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            drop(Object::take(client));
        }
    }
}

impl Tx {
    fn conn(&self) -> Result<&Object, StoreError> {
        self.0.as_ref().ok_or_else(|| StoreError::backend(ErrorKind::Internal, "the write lost its connection"))
    }

    /// The transaction ended: the connection goes back to the pool.
    fn finish(&mut self) {
        drop(self.0.take());
    }

    /// Rolls back and returns the connection to the pool (or, if that fails, closes it).
    async fn rollback(&mut self) {
        if let Some(client) = self.0.take() {
            if client.batch_execute("ROLLBACK").await.is_ok() {
                drop(client);
            } else {
                drop(Object::take(client));
            }
        }
    }
}

/// An open Postgres write: one connection inside a transaction that holds the space row's lock. Dropping it
/// without [`SpaceWrite::commit`] rolls back.
pub struct PgWrite {
    tx: Tx,
    tenant: TenantId,
    info: SpaceInfo,
    caps: StoreCaps,
}

impl std::fmt::Debug for PgWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgWrite").field("tenant", &self.tenant).field("space", &self.info).finish_non_exhaustive()
    }
}

impl PgWrite {
    fn key(&self) -> (TenantId, SpaceId) {
        (self.tenant, self.info.id)
    }

    #[allow(clippy::too_many_lines)] // one transaction, one statement per table, in order
    async fn commit_batch(&self, batch: &CommitBatch) -> Result<CommitOutcome, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
        let head = self.head();
        let live = if self.info.account.is_some() && !batch.records.is_empty() {
            live_delta(c, t, s, &batch.records).await?
        } else {
            BTreeMap::new()
        };

        let devices = batch.devices();
        let device_bytes: Vec<&[u8]> = devices.iter().map(|d| &d.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT device_id, last_seq FROM device_seqs
                 WHERE tenant_id = $1 AND space_id = $2 AND device_id = ANY($3)",
            )
            .await
            .pg()?;
        let mut last = HashMap::new();
        for r in c.query(&stmt, &[&tb, &sb, &device_bytes]).await.pg()? {
            last.insert(r.id(0, DeviceId::from_slice, "device id")?, DeviceSeq(get::<i64>(&r, 1)? as u64));
        }
        let plan = plan_commit(head, batch, &last, &self.caps)?;

        let change_ids: Vec<ChangeId> = batch.entries.iter().map(BatchEntry::change_id).collect();
        let ids: Vec<&[u8]> = change_ids.iter().map(|i| &i.as_bytes()[..]).collect();
        if !ids.is_empty() {
            let stmt = c
                .prepare_cached(
                    "SELECT change_id FROM dedupe WHERE tenant_id = $1 AND space_id = $2 AND change_id = ANY($3)
                     LIMIT 1",
                )
                .await
                .pg()?;
            if let Some(r) = c.query_opt(&stmt, &[&tb, &sb, &ids]).await.pg()? {
                return Err(StoreError::DuplicateChange(r.id(0, ChangeId::from_slice, "change id")?));
            }
        }

        let keys = batch.kv_keys();
        let stale = if keys.is_empty() { Vec::new() } else { read_stale(c, t, s, Seq(u64::MAX)).await? };
        let kv = plan_kv(batch, &plan.seqs, read_kv(c, t, s, &keys).await?, &stale);
        // The head moves first, under the row lock this write already holds.
        let stmt = c
            .prepare_cached(concat!(
                "UPDATE spaces SET seq = seq + $3, bytes = GREATEST(bytes + $4, 0), changed_ms = ",
                now_ms!(),
                " WHERE tenant_id = $1 AND space_id = $2 RETURNING seq"
            ))
            .await
            .pg()?;
        let added = (batch.change_bytes() as i64).saturating_sub(i64::try_from(kv.freed).unwrap_or(i64::MAX));
        let new_head = Columns::seq(&c.query_one(&stmt, &[&tb, &sb, &(plan.accepted as i64), &added]).await.pg()?, 0)?;
        if new_head != plan.head {
            return Err(StoreError::backend(ErrorKind::Internal, "space head moved under the write lock"));
        }

        let mut at = head;
        let mut dedupe_seq = Vec::with_capacity(batch.entries.len());
        let mut rejected: Vec<Option<&str>> = Vec::with_capacity(batch.entries.len());
        let mut messages: Vec<Option<&str>> = Vec::with_capacity(batch.entries.len());
        let (mut col_seq, mut col_device, mut col_device_seq, mut col_hlc, mut col_body, mut col_change) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut indexed = Vec::new();
        let mut month_rows: Vec<(&[u8], i64)> = Vec::new();
        for (e, seq) in batch.entries.iter().zip(&plan.seqs) {
            match (e, seq) {
                (BatchEntry::Accept(ch), Some(seq)) => {
                    at = *seq;
                    col_seq.push(seq.0 as i64);
                    col_change.push(&ch.change_id.as_bytes()[..]);
                    col_device.push(&ch.device_id.as_bytes()[..]);
                    col_device_seq.push(ch.device_seq.0 as i64);
                    col_hlc.push(ch.hlc.as_u64() as i64);
                    col_body.push(ch.body.as_slice());
                    rejected.push(None);
                    messages.push(None);
                    if let Some((key, first)) = ch.series {
                        indexed.push((key, first, *seq, ch.body.len()));
                    }
                    month_rows.extend(ch.months.iter().map(|m| (m.as_slice(), seq.0 as i64)));
                }
                (BatchEntry::Reject(r), _) => {
                    rejected.push(Some(r.code.as_str()));
                    messages.push(r.message.as_deref());
                }
                (BatchEntry::Accept(_), None) => {
                    return Err(StoreError::backend(ErrorKind::Internal, "unplanned entry"));
                }
            }
            dedupe_seq.push(at.0 as i64);
        }
        if !col_seq.is_empty() {
            let stmt = c
                .prepare_cached(
                    "INSERT INTO changes (tenant_id, space_id, seq, change_id, device_id, device_seq, hlc, body)
                     SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bytea[], $5::bytea[], $6::bigint[],
                                                  $7::bigint[], $8::bytea[])",
                )
                .await
                .pg()?;
            c.execute(&stmt, &[&tb, &sb, &col_seq, &col_change, &col_device, &col_device_seq, &col_hlc, &col_body])
                .await
                .pg()?;
        }
        if !ids.is_empty() {
            let e_devices: Vec<DeviceId> = batch.entries.iter().map(BatchEntry::device_id).collect();
            let e_dev: Vec<&[u8]> = e_devices.iter().map(|d| &d.as_bytes()[..]).collect();
            let e_dseq: Vec<i64> = batch.entries.iter().map(|e| e.device_seq().0 as i64).collect();
            let stmt = c
                .prepare_cached(
                    "INSERT INTO dedupe (tenant_id, space_id, change_id, device_id, device_seq, seq, rejected,
                                         message)
                     SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bytea[], $5::bigint[], $6::bigint[], $7::text[],
                                                  $8::text[])",
                )
                .await
                .pg()?;
            c.execute(&stmt, &[&tb, &sb, &ids, &e_dev, &e_dseq, &dedupe_seq, &rejected, &messages]).await.pg()?;

            let d_id: Vec<&[u8]> = plan.device_seqs.iter().map(|(d, _)| &d.as_bytes()[..]).collect();
            let d_seq: Vec<i64> = plan.device_seqs.iter().map(|(_, n)| n.0 as i64).collect();
            let stmt = c
                .prepare_cached(
                    "INSERT INTO device_seqs (tenant_id, space_id, device_id, last_seq)
                     SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bigint[])
                     ON CONFLICT (tenant_id, space_id, device_id)
                     DO UPDATE SET last_seq = excluded.last_seq, restored = false",
                )
                .await
                .pg()?;
            c.execute(&stmt, &[&tb, &sb, &d_id, &d_seq]).await.pg()?;
        }
        if !batch.authors.is_empty() {
            let a_dev: Vec<&[u8]> = batch.authors.iter().map(|a| &a.device.as_bytes()[..]).collect();
            let a_acc: Vec<&[u8]> = batch.authors.iter().map(|a| &a.account.as_bytes()[..]).collect();
            let stmt = c
                .prepare_cached(
                    "INSERT INTO space_authors (tenant_id, space_id, device_id, account_id)
                     SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bytea[])
                     ON CONFLICT (tenant_id, space_id, device_id) DO NOTHING",
                )
                .await
                .pg()?;
            c.execute(&stmt, &[&tb, &sb, &a_dev, &a_acc]).await.pg()?;
        }
        if !batch.records.is_empty() {
            // The last upsert per key wins (one statement can't touch a row twice).
            let recs: BTreeMap<RecordKey, _> = batch.records.iter().map(|r| (r.key, r)).collect();
            let colls: Vec<i64> = recs.keys().map(|k| i64::from(k.coll.0)).collect();
            let ids: Vec<&[u8]> = recs.keys().map(|k| &k.rec.as_bytes()[..]).collect();
            let deleted: Vec<bool> = recs.values().map(|r| r.deleted).collect();
            let bodies: Vec<&[u8]> = recs.values().map(|r| r.body.as_slice()).collect();
            let redirects: Vec<Option<&[u8]>> =
                recs.values().map(|r| r.redirect_to.as_ref().map(|id| &id.as_bytes()[..])).collect();
            let stmt = c
                .prepare_cached(
                    "INSERT INTO records (tenant_id, space_id, coll, rec, deleted, body, redirect_to, seq)
                     SELECT $1, $2, u.*, $7
                     FROM UNNEST($3::bigint[], $4::bytea[], $5::boolean[], $6::bytea[], $8::bytea[]) AS u
                     ON CONFLICT (tenant_id, space_id, coll, rec)
                     DO UPDATE SET seq = excluded.seq, deleted = excluded.deleted, body = excluded.body,
                       redirect_to = excluded.redirect_to",
                )
                .await
                .pg()?;
            c.execute(&stmt, &[&tb, &sb, &colls, &ids, &deleted, &bodies, &(plan.head.0 as i64), &redirects])
                .await
                .pg()?;
        }
        let search: Vec<(SearchUpsert, Seq)> = batch.search.iter().map(|u| (u.clone(), plan.head)).collect();
        write_search(c, t, s, &search).await?;
        let buckets: Vec<(BucketUpsert, Seq)> = batch.buckets.iter().map(|b| (*b, plan.head)).collect();
        upsert_bucket_rows(c, t, s, &buckets, false).await?;
        upsert_members(c, t, s, &batch.members).await?;
        insert_events(c, t, s, &batch.outbox, |ev| plan.event_seq(ev)).await?;
        index_series(c, t, s, &indexed).await?;
        index_months(c, t, s, &month_rows).await?;
        delete_series(c, t, s, &batch.series_deleted, plan.head).await?;
        write_kv(c, t, s, &kv).await?;
        follow_account(c, t, &self.info, &live).await?;
        c.batch_execute("COMMIT").await.pg()?;
        Ok(CommitOutcome { head: plan.head, seqs: plan.seqs })
    }
}

/// The changes kept for `keys` of kv collections that keep only their latest entries.
async fn read_kv<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    keys: &[KvKey],
) -> Result<BTreeMap<KvKey, KvLatestRow>, StoreError> {
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let colls: Vec<i64> = keys.iter().map(|k| i64::from(k.coll.0)).collect();
    let digests: Vec<&[u8]> = keys.iter().map(|k| &k.key[..]).collect();
    let stmt = c
        .prepare_cached(&format!(
            "SELECT {KV_LATEST_COLUMNS} FROM kv_latest WHERE tenant_id = $1 AND space_id = $2
               AND (coll, kv_key) IN (SELECT * FROM UNNEST($3::bigint[], $4::bytea[]))"
        ))
        .await
        .pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &digests]).await.pg()?;
    rows.iter().map(kv_latest).collect()
}

/// The changes kept as heads that lost (`kv_stale`), below `below`: `(seq, bytes)`.
async fn read_stale<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    below: Seq,
) -> Result<Vec<(Seq, u64)>, StoreError> {
    let stmt = c
        .prepare_cached(
            "SELECT change_seq, bytes FROM kv_stale WHERE tenant_id = $1 AND space_id = $2 AND change_seq < $3",
        )
        .await
        .pg()?;
    let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &sql_u64(below.0)]).await.pg()?;
    rows.iter().map(|r| Ok((r.seq(0)?, r.int_as(1, "bytes")?))).collect()
}

/// Drops the changes `kv` supersedes from the log (and from `kv_stale`), remembers the new stale heads, and keeps the
/// winners (the space's bytes were counted with the head).
async fn write_kv<C: GenericClient>(c: &C, t: TenantId, s: SpaceId, kv: &KvPlan) -> Result<(), StoreError> {
    let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
    if !kv.dropped.is_empty() {
        let seqs: Vec<i64> = kv.dropped.iter().map(|q| q.0 as i64).collect();
        let stmt = c
            .prepare_cached(
                "WITH gone AS (DELETE FROM kv_stale WHERE tenant_id = $1 AND space_id = $2 AND change_seq = ANY($3))
                 DELETE FROM changes WHERE tenant_id = $1 AND space_id = $2 AND seq = ANY($3)",
            )
            .await
            .pg()?;
        c.execute(&stmt, &[&tb, &sb, &seqs]).await.pg()?;
    }
    if !kv.stale.is_empty() {
        let seqs: Vec<i64> = kv.stale.iter().map(|(q, _)| q.0 as i64).collect();
        let bytes: Vec<i64> = kv.stale.iter().map(|(_, n)| sql_u64(*n)).collect();
        let stmt = c
            .prepare_cached(
                "INSERT INTO kv_stale (tenant_id, space_id, change_seq, bytes)
                 SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bigint[])",
            )
            .await
            .pg()?;
        c.execute(&stmt, &[&tb, &sb, &seqs, &bytes]).await.pg()?;
    }
    if kv.rows.is_empty() {
        return Ok(());
    }
    let colls: Vec<i64> = kv.rows.iter().map(|(k, _)| i64::from(k.coll.0)).collect();
    let digests: Vec<&[u8]> = kv.rows.iter().map(|(k, _)| &k.key[..]).collect();
    let changes: Vec<i64> = kv.rows.iter().map(|(_, r)| r.change.0 as i64).collect();
    let hlcs: Vec<i64> = kv.rows.iter().map(|(_, r)| r.stamp.hlc.as_u64() as i64).collect();
    let devices: Vec<&[u8]> = kv.rows.iter().map(|(_, r)| &r.stamp.device.as_bytes()[..]).collect();
    let bytes: Vec<i64> = kv.rows.iter().map(|(_, r)| sql_u64(r.bytes)).collect();
    let lapses: Vec<i64> = kv.rows.iter().map(|(_, r)| r.lapses_ms.map_or(0, sql_u64)).collect();
    let stmt = c
        .prepare_cached(
            "INSERT INTO kv_latest (tenant_id, space_id, coll, kv_key, change_seq, hlc, device_id, bytes, lapses_ms)
             SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bytea[], $5::bigint[], $6::bigint[], $7::bytea[],
                                          $8::bigint[], $9::bigint[])
             ON CONFLICT (tenant_id, space_id, coll, kv_key) DO UPDATE SET change_seq = excluded.change_seq,
               hlc = excluded.hlc, device_id = excluded.device_id, bytes = excluded.bytes, lapses_ms = excluded.lapses_ms",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&tb, &sb, &colls, &digests, &changes, &hlcs, &devices, &bytes, &lapses]).await.pg()?;
    Ok(())
}

/// Indexes sealed changes by the months of their months index: `(month, change seq)`. Returns how many rows are new.
async fn index_months<C: GenericClient>(
    c: &C,
    t: TenantId,
    s: SpaceId,
    rows: &[(&[u8], i64)],
) -> Result<u64, StoreError> {
    if rows.is_empty() {
        return Ok(0);
    }
    let months: Vec<&[u8]> = rows.iter().map(|r| r.0).collect();
    let changes: Vec<i64> = rows.iter().map(|r| r.1).collect();
    let stmt = c
        .prepare_cached(
            "INSERT INTO change_months (tenant_id, space_id, month, change_seq)
             SELECT $1, $2, * FROM UNNEST($3::bytea[], $4::bigint[]) ON CONFLICT DO NOTHING",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &months, &changes]).await.pg()
}

/// Indexes the changes that hold only chunks of one series: `(series, first chunk number, change seq, bytes)`.
async fn index_series(
    c: &Object,
    t: TenantId,
    s: SpaceId,
    rows: &[(SeriesKey, u64, Seq, usize)],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return Ok(());
    }
    let colls: Vec<i64> = rows.iter().map(|r| i64::from(r.0.coll.0)).collect();
    let parents: Vec<&[u8]> = rows.iter().map(|r| &r.0.parent.as_bytes()[..]).collect();
    let seqs: Vec<i64> = rows.iter().map(|r| sql_u64(r.1)).collect();
    let changes: Vec<i64> = rows.iter().map(|r| r.2.0 as i64).collect();
    let bytes: Vec<i64> = rows.iter().map(|r| r.3 as i64).collect();
    let stmt = c
        .prepare_cached(
            "INSERT INTO series (tenant_id, space_id, coll, parent, seq, change_seq, bytes)
             SELECT $1, $2, * FROM UNNEST($3::bigint[], $4::bytea[], $5::bigint[], $6::bigint[], $7::bigint[])",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &parents, &seqs, &changes, &bytes])
        .await
        .pg()?;
    Ok(())
}

/// Drops the indexed changes of `series` from the log and the space's byte count, and remembers the series as
/// deleted (at `head`).
async fn delete_series(c: &Object, t: TenantId, s: SpaceId, series: &[SeriesKey], head: Seq) -> Result<(), StoreError> {
    if series.is_empty() {
        return Ok(());
    }
    let colls: Vec<i64> = series.iter().map(|k| i64::from(k.coll.0)).collect();
    let parents: Vec<&[u8]> = series.iter().map(|k| &k.parent.as_bytes()[..]).collect();
    let (tb, sb) = (&t.as_bytes()[..], &s.as_bytes()[..]);
    let stmt = c
        .prepare_cached(
            "WITH gone AS (
                DELETE FROM series WHERE tenant_id = $1 AND space_id = $2
                  AND (coll, parent) IN (SELECT * FROM UNNEST($3::bigint[], $4::bytea[]))
                RETURNING change_seq, bytes
             ), dropped AS (
                DELETE FROM changes WHERE tenant_id = $1 AND space_id = $2 AND seq IN (SELECT change_seq FROM gone)
             ), unindexed AS (
                DELETE FROM change_months WHERE tenant_id = $1 AND space_id = $2
                  AND change_seq IN (SELECT change_seq FROM gone)
             ), remembered AS (
                INSERT INTO series_deleted (tenant_id, space_id, coll, parent, seq)
                SELECT $1, $2, u.*, $5 FROM UNNEST($3::bigint[], $4::bytea[]) AS u
                ON CONFLICT (tenant_id, space_id, coll, parent) DO NOTHING
             )
             UPDATE spaces SET bytes = GREATEST(bytes - (SELECT COALESCE(SUM(bytes), 0) FROM gone), 0)
             WHERE tenant_id = $1 AND space_id = $2",
        )
        .await
        .pg()?;
    c.execute(&stmt, &[&tb, &sb, &colls, &parents, &(head.0 as i64)]).await.pg()?;
    Ok(())
}

/// A [`SpaceAuthor`] from a `(device_id, account_id)` row.
fn space_author(r: &Row) -> Result<SpaceAuthor, StoreError> {
    Ok(SpaceAuthor {
        device: r.id(0, DeviceId::from_slice, "device id")?,
        account: r.id(1, AccountId::from_slice, "account id")?,
    })
}

impl SpaceWrite for PgWrite {
    fn head(&self) -> Seq {
        self.info.seq
    }

    fn space(&self) -> &SpaceInfo {
        &self.info
    }

    async fn known_changes(&mut self, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        known_changes(self.tx.conn()?, self.tenant, self.info.id, ids).await
    }

    async fn device_seqs(&mut self, devices: &[DeviceId]) -> Result<Vec<(DeviceId, DeviceSeq)>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let ids: Vec<&[u8]> = devices.iter().map(|d| &d.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT device_id, last_seq FROM device_seqs
                 WHERE tenant_id = $1 AND space_id = $2 AND device_id = ANY($3)",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &ids]).await.pg()?;
        rows.iter()
            .map(|r| Ok((r.id(0, DeviceId::from_slice, "device id")?, DeviceSeq(get::<i64>(r, 1)? as u64))))
            .collect()
    }

    async fn restored(&mut self, device: DeviceId, since_ms: i64) -> Result<bool, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let stmt = c
            .prepare_cached(
                "SELECT (SELECT restored FROM device_seqs WHERE tenant_id = $1 AND space_id = $2 AND device_id = $3),
                        (SELECT value FROM meta WHERE key = 'restored_ms')",
            )
            .await
            .pg()?;
        let row = c.query_one(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &&device.as_bytes()[..]]).await.pg()?;
        Ok(match get::<Option<bool>>(&row, 0)? {
            Some(mark) => mark,
            None => get::<Option<&[u8]>>(&row, 1)?
                .and_then(|v| <[u8; 8]>::try_from(v).ok())
                .is_some_and(|v| i64::from_be_bytes(v) >= since_ms),
        })
    }

    async fn authors(&mut self, devices: &[DeviceId]) -> Result<Vec<SpaceAuthor>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let ids: Vec<&[u8]> = devices.iter().map(|d| &d.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT device_id, account_id FROM space_authors
                 WHERE tenant_id = $1 AND space_id = $2 AND device_id = ANY($3)",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &ids]).await.pg()?;
        rows.iter().map(space_author).collect()
    }

    async fn device_account(&mut self, device: DeviceId) -> Result<Option<AccountId>, StoreError> {
        let c = self.tx.conn()?;
        let (t, _) = self.key();
        let stmt = c
            .prepare_cached("SELECT account_id FROM space_authors WHERE tenant_id = $1 AND device_id = $2 LIMIT 1")
            .await
            .pg()?;
        let row = c.query_opt(&stmt, &[&&t.as_bytes()[..], &&device.as_bytes()[..]]).await.pg()?;
        row.map(|r| r.id(0, AccountId::from_slice, "account id")).transpose()
    }

    async fn series_deleted(&mut self, series: &[SeriesKey]) -> Result<Vec<SeriesKey>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let colls: Vec<i64> = series.iter().map(|k| i64::from(k.coll.0)).collect();
        let parents: Vec<&[u8]> = series.iter().map(|k| &k.parent.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT d.coll, d.parent FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, parent)
                 JOIN series_deleted d ON d.tenant_id = $1 AND d.space_id = $2 AND d.coll = k.coll
                   AND d.parent = k.parent",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &parents]).await.pg()?;
        rows.iter()
            .map(|r| {
                let coll = u32::try_from(get::<i64>(r, 0)?).map_err(|_| corrupt("collection id"))?;
                Ok(SeriesKey { coll: CollectionId(coll), parent: r.id(1, RecordId::from_slice, "parent id")? })
            })
            .collect()
    }

    async fn expired(&mut self, records: &[RecordKey]) -> Result<Vec<RecordKey>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let colls: Vec<i64> = records.iter().map(|k| i64::from(k.coll.0)).collect();
        let recs: Vec<&[u8]> = records.iter().map(|k| &k.rec.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT x.coll, x.rec FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
                 JOIN records_expired x ON x.tenant_id = $1 AND x.space_id = $2 AND x.coll = k.coll AND x.rec = k.rec",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &recs]).await.pg()?;
        rows.iter()
            .map(|r| {
                let coll = u32::try_from(get::<i64>(r, 0)?).map_err(|_| corrupt("collection id"))?;
                Ok(RecordKey { coll: CollectionId(coll), rec: r.id(1, RecordId::from_slice, "record id")? })
            })
            .collect()
    }

    async fn limits(&mut self) -> Result<SpaceLimits, StoreError> {
        let (t, s) = self.key();
        read_limits(self.tx.conn()?, t, s).await
    }

    async fn account_limits(&mut self) -> Result<Option<AccountHold>, StoreError> {
        let Some(account) = self.info.account else { return Ok(None) };
        let c = self.tx.conn()?;
        let limits = read_account_limits(c, self.tenant, account).await?;
        if limits.is_empty() {
            return Ok(None);
        }
        lock_account(c, self.tenant, account).await?;
        // A statement after the lock: it sees what the write that held it last committed.
        let usage = read_usage(c, self.tenant, account).await?;
        Ok(Some(AccountHold { account, limits, usage }))
    }

    async fn live_records(&mut self, coll: CollectionId) -> Result<u64, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let stmt = c
            .prepare_cached(
                "SELECT COUNT(*) FROM records WHERE tenant_id = $1 AND space_id = $2 AND coll = $3 AND NOT deleted",
            )
            .await
            .pg()?;
        let row = c.query_one(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &i64::from(coll.0)]).await.pg()?;
        u64::try_from(get::<i64>(&row, 0)?).map_err(|_| corrupt("record count"))
    }

    async fn record_heads(&mut self, keys: &[RecordKey], _most: u64) -> Result<Vec<Option<RecordHead>>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let colls: Vec<i64> = keys.iter().map(|k| i64::from(k.coll.0)).collect();
        let ids: Vec<&[u8]> = keys.iter().map(|k| &k.rec.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT r.coll, r.rec, octet_length(r.body)::bigint, r.deleted, r.redirect_to
                 FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
                 JOIN records r ON r.tenant_id = $1 AND r.space_id = $2 AND r.coll = k.coll AND r.rec = k.rec",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &ids]).await.pg()?;
        let found: HashMap<RecordKey, RecordHead> =
            rows.iter().map(|r| row::head_at(r, 0)).collect::<Result<_, StoreError>>()?;
        Ok(keys.iter().map(|k| found.get(k).copied()).collect())
    }

    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        let c = self.tx.conn()?;
        let (t, s) = self.key();
        let colls: Vec<i64> = keys.iter().map(|k| i64::from(k.coll.0)).collect();
        let ids: Vec<&[u8]> = keys.iter().map(|k| &k.rec.as_bytes()[..]).collect();
        let stmt = c
            .prepare_cached(
                "SELECT r.coll, r.rec, r.seq, r.deleted, r.body, r.redirect_to
                 FROM UNNEST($3::bigint[], $4::bytea[]) AS k(coll, rec)
                 JOIN records r ON r.tenant_id = $1 AND r.space_id = $2 AND r.coll = k.coll AND r.rec = k.rec",
            )
            .await
            .pg()?;
        let rows = c.query(&stmt, &[&&t.as_bytes()[..], &&s.as_bytes()[..], &colls, &ids]).await.pg()?;
        let mut found: HashMap<RecordKey, RecordRow> = HashMap::with_capacity(rows.len());
        for r in &rows {
            let row = row::record_at(r, 0)?;
            found.insert(row.key, row);
        }
        Ok(keys.iter().map(|k| found.get(k).cloned()).collect())
    }

    async fn commit(mut self, batch: CommitBatch) -> Result<CommitOutcome, StoreError> {
        match self.commit_batch(&batch).await {
            Ok(out) => {
                self.tx.finish();
                Ok(out)
            }
            Err(e) => {
                self.tx.rollback().await;
                Err(e)
            }
        }
    }
}
