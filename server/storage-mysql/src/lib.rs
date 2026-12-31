//! teisync server storage on MySQL 8.0.19 or newer (design §8.2), with the same tables and guarantees as Postgres.
//!
//! `mysql_async` with its own pool and hand-written SQL. A space write is one transaction:
//! [`SyncStore::begin_write`] takes the space row's lock (`SELECT … FOR UPDATE`), so the next writer of that space
//! waits, and [`SpaceWrite::commit`] moves the head and writes every row before `COMMIT`. Seqs are therefore
//! gap-free and become visible in order; different spaces never wait on each other. Writes run at `READ COMMITTED`
//! (the row lock already orders them, and it avoids InnoDB gap locks); reads that span statements run on one
//! consistent snapshot. MySQL has no arrays, so bulk rows go in as multi-row `VALUES` in chunks.
//!
//! Upserts use the row alias (`INSERT … AS new ON DUPLICATE KEY UPDATE`), which needs MySQL 8.0.19; MariaDB is not
//! supported. [`MyStore::connect`] takes a `mysql://user:pass@host:port/db` URL; TLS options go in the URL's query.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use mysql_async::prelude::{FromValue, Queryable};
use mysql_async::{
    IsolationLevel, Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, Row, Transaction, TxOpts, Value,
};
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
    SupportChange, SupportRequest, SyncStore, WINDOW_VERSIONS_FROM, expired_plan, feed_stats, outbox_error, outbox_ids,
    plan_commit, plan_kv, reindex_plan, storage_size,
};

/// Schema migrations, applied in order and recorded in `teisync_migrations`.
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_init.sql"),
    include_str!("migrations/0002_recovery.sql"),
    include_str!("migrations/0003_audit.sql"),
    include_str!("migrations/0004_sessions.sql"),
    include_str!("migrations/0005_sessions_device.sql"),
    include_str!("migrations/0006_space_bytes.sql"),
    include_str!("migrations/0007_buckets.sql"),
    include_str!("migrations/0008_events.sql"),
    include_str!("migrations/0009_device_links.sql"),
    include_str!("migrations/0010_file_lifecycle.sql"),
    include_str!("migrations/0011_series.sql"),
    include_str!("migrations/0012_space_invites.sql"),
    include_str!("migrations/0013_space_limits.sql"),
    include_str!("migrations/0014_identity_changes.sql"),
    include_str!("migrations/0015_push_targets.sql"),
    include_str!("migrations/0016_notify_jobs.sql"),
    include_str!("migrations/0017_identity_changes_by_old.sql"),
    include_str!("migrations/0018_records_expired.sql"),
    include_str!("migrations/0019_share_links.sql"),
    include_str!("migrations/0020_contact_asks.sql"),
    include_str!("migrations/0021_scheduled_notify.sql"),
    include_str!("migrations/0022_space_parents.sql"),
    include_str!("migrations/0023_field_keys.sql"),
    include_str!("migrations/0024_member_expiry.sql"),
    include_str!("migrations/0025_membership_feeds.sql"),
    include_str!("migrations/0026_kv_latest.sql"),
    include_str!("migrations/0027_kv_latest_by_change.sql"),
    include_str!("migrations/0028_scheduled_channel.sql"),
    include_str!("migrations/0029_account_limits.sql"),
    include_str!("migrations/0030_share_live.sql"),
    include_str!("migrations/0031_api_keys.sql"),
    include_str!("migrations/0032_support_requests.sql"),
    include_str!("migrations/0033_space_authors.sql"),
    include_str!("migrations/0034_blob_retention.sql"),
    include_str!("migrations/0035_record_search.sql"),
    include_str!("migrations/0036_blob_uploaders.sql"),
    include_str!("migrations/0037_account_feed.sql"),
    include_str!("migrations/0039_restore_marks.sql"),
    include_str!("migrations/0040_mutation_switches.sql"),
    include_str!("migrations/0043_link_pq_keys.sql"),
    include_str!("migrations/0046_mls_trees.sql"),
    include_str!("migrations/0047_record_redirects.sql"),
    include_str!("migrations/0048_change_months.sql"),
    include_str!("migrations/0049_refusal_messages.sql"),
    include_str!("migrations/0050_window_versions.sql"),
];

/// The named lock that serialises `migrate` across nodes.
const MIGRATE_LOCK: &str = "teisync_migrate";

/// Rows per multi-row statement: far below MySQL's 65,535 placeholders and a default `max_allowed_packet`.
const CHUNK: usize = 500;

/// MySQL error codes the store maps to kinds.
const ER_DUP_ENTRY: u16 = 1062;
const ER_LOCK_WAIT_TIMEOUT: u16 = 1205;
const ER_LOCK_DEADLOCK: u16 = 1213;

/// A MySQL server store.
pub struct MyStore {
    pool: Pool,
    caps: StoreCaps,
    epoch: OnceLock<BackendEpoch>,
}

impl std::fmt::Debug for MyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyStore").field("caps", &self.caps).finish_non_exhaustive()
    }
}

impl MyStore {
    /// A store on a new pool of at most `max_connections` connections to `url`
    /// (`mysql://user:pass@host:port/db`). Call [`SyncStore::migrate`] before using it.
    pub fn connect(url: &str, max_connections: usize) -> Result<Self, StoreError> {
        let opts = Opts::from_url(url).map_err(|e| StoreError::Invalid(format!("bad MySQL URL: {e}")))?;
        let constraints = PoolConstraints::new(0, max_connections.max(1))
            .ok_or_else(|| StoreError::Invalid("bad pool size".into()))?;
        let opts = OptsBuilder::from_opts(opts).pool_opts(PoolOpts::default().with_constraints(constraints));
        Ok(Self::from_pool(Pool::new(opts)))
    }

    /// A store on an existing pool (for custom settings).
    pub fn from_pool(pool: Pool) -> Self {
        Self { pool, caps: StoreCaps::default(), epoch: OnceLock::new() }
    }

    /// Closes the pool's connections.
    pub async fn close(self) -> Result<(), StoreError> {
        self.pool.disconnect().await.my()
    }

    async fn tx(&self, opts: TxOpts) -> Result<Transaction<'static>, StoreError> {
        self.pool.start_transaction(opts).await.my()
    }

    async fn write_tx(&self) -> Result<Transaction<'static>, StoreError> {
        let mut o = TxOpts::default();
        o.with_isolation_level(IsolationLevel::ReadCommitted);
        self.tx(o).await
    }

    async fn read_tx(&self) -> Result<Transaction<'static>, StoreError> {
        let mut o = TxOpts::default();
        o.with_isolation_level(IsolationLevel::RepeatableRead).with_consistent_snapshot(true).with_readonly(Some(true));
        self.tx(o).await
    }

    async fn conn(&self) -> Result<mysql_async::Conn, StoreError> {
        self.pool.get_conn().await.my()
    }
}

/// Maps MySQL errors to store errors.
trait My<T> {
    fn my(self) -> Result<T, StoreError>;
}

impl<T> My<T> for Result<T, mysql_async::Error> {
    fn my(self) -> Result<T, StoreError> {
        self.map_err(|e| {
            let kind = match &e {
                mysql_async::Error::Server(s) => match s.code {
                    ER_LOCK_DEADLOCK | ER_LOCK_WAIT_TIMEOUT => ErrorKind::Retry,
                    ER_DUP_ENTRY => ErrorKind::Conflict,
                    _ => ErrorKind::Internal,
                },
                mysql_async::Error::Io(_) => ErrorKind::Io,
                _ => ErrorKind::Internal,
            };
            StoreError::backend(kind, e)
        })
    }
}

/// Whether `e` is a lost deadlock (1213): InnoDB rolled the whole transaction back, so nothing was written and it
/// can run again. A lock wait timeout (1205) is not run again: it already waited `innodb_lock_wait_timeout` (50 s by
/// default) behind a lock held that long, and waiting again would only hold the request up; it still goes up as a
/// retry.
fn lock_conflict(e: &StoreError) -> bool {
    matches!(e, StoreError::Backend { source, .. }
        if matches!(source.downcast_ref::<mysql_async::Error>(),
            Some(mysql_async::Error::Server(s)) if s.code == ER_LOCK_DEADLOCK))
}

/// Runs `run`, one whole transaction or one statement, again when it loses a lock conflict
/// ([`teisync_storage::retry`]).
async fn retried<T, Fut>(op: &'static str, run: impl FnMut() -> Fut) -> Result<T, StoreError>
where
    Fut: Future<Output = Result<T, StoreError>>,
{
    teisync_storage::retry_conflicts(op, lock_conflict, run).await
}

/// A `blobs` row: space, size, account, released, expires.
type HolderRow = (Vec<u8>, i64, Option<Vec<u8>>, Option<i64>, Option<i64>);

/// A stored refresh token: family, account, device, expiry, used.
type SessionRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64, bool);

fn is_dup(e: &mysql_async::Error) -> bool {
    matches!(e, mysql_async::Error::Server(s) if s.code == ER_DUP_ENTRY)
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn int(n: impl Into<i64>) -> Value {
    Value::Int(n.into())
}

#[allow(clippy::cast_possible_wrap)] // seqs and device seqs stay far below i64::MAX
fn u(n: u64) -> Value {
    Value::Int(n as i64)
}

fn opt_b(bytes: Option<&[u8]>) -> Value {
    bytes.map_or(Value::NULL, b)
}

/// `n` groups of `per` placeholders: `(?,?),(?,?)`.
fn marks(n: usize, per: usize) -> String {
    let one = format!("({})", vec!["?"; per].join(","));
    vec![one; n].join(",")
}

/// Like [`marks`], with one more column per row set to `last` (an SQL expression, not a parameter).
fn marks_with(n: usize, per: usize, last: &str) -> String {
    let one = format!("({},{last})", vec!["?"; per].join(","));
    vec![one; n].join(",")
}

/// The database's clock in Unix milliseconds, as SQL: when a space or membership changed, for the account feed
/// (design §6.3). The seconds from `UNIX_TIMESTAMP()`, which no session time zone touches (converting `NOW()` back
/// would be an hour off in a daylight-saving fall-back), and the milliseconds from `NOW(6)`'s fraction.
macro_rules! now_ms {
    () => {
        "CAST(UNIX_TIMESTAMP() * 1000 + FLOOR(MICROSECOND(NOW(6)) / 1000) AS SIGNED)"
    };
}

fn get<T: FromValue>(row: &Row, i: usize) -> Result<T, StoreError> {
    row.get_opt::<T, usize>(i).ok_or_else(|| corrupt("column"))?.map_err(|_| corrupt("column type"))
}

/// `columns` of the rows that `join` finds for the first rows of `page` whose bodies hold a last parameter of bytes in
/// all, and always for its first. `page` reads one page's keys in `order`, each with its body's length in `len`; `join`
/// (from `q`, a row of it) reads the bodies, by primary key. Two steps in one statement: the bodies of the rows left out
/// never leave the database, and none is carried through its temporary tables. Parameters: `page`'s, `join`'s, the
/// bytes. Each row says in `found` how many rows the page has without that limit ([`cut`]).
fn fitting(columns: &str, page: &str, order: &str, join: &str) -> String {
    format!(
        "SELECT STRAIGHT_JOIN {columns}, q.found FROM (
             SELECT p.*, COUNT(*) OVER () AS found, ROW_NUMBER() OVER w AS n, SUM(p.len) OVER w AS total
             FROM ({page}) p WINDOW w AS (ORDER BY {order} ROWS UNBOUNDED PRECEDING)
         ) q {join} WHERE q.n = 1 OR q.total <= ? ORDER BY q.n"
    )
}

/// Whether the byte limit left rows out of a [`fitting`] page.
fn cut(rows: &[Row]) -> Result<bool, StoreError> {
    let Some(r) = rows.first() else { return Ok(false) };
    Ok(get::<i64>(r, r.len() - 1)? > rows.len() as i64)
}

/// The change of each `q.seq`, for [`fitting`] (parameters: tenant, space).
const PAGE_CHANGES: &str = "JOIN changes c ON c.tenant_id = ? AND c.space_id = ? AND c.seq = q.seq";
/// The columns [`row::change_at`] reads, from [`PAGE_CHANGES`].
const CHANGE_COLUMNS: &str = "c.seq, c.change_id, c.device_id, c.device_seq, c.hlc, c.body";

/// The record of each `q.coll`, `q.rec`, for [`fitting`] (parameters: tenant, space).
const PAGE_RECORDS: &str = "JOIN records r ON r.tenant_id = ? AND r.space_id = ? AND r.coll = q.coll AND r.rec = q.rec";
/// The columns [`row::record_at`] reads, from [`PAGE_RECORDS`].
const RECORD_COLUMNS: &str = "r.coll, r.rec, r.seq, r.deleted, r.body, r.redirect_to";

/// This backend's marker for [`Columns`].
#[derive(Debug)]
enum MySql {}

impl Columns<MySql> for Row {
    fn bytes(&self, i: usize) -> Result<Vec<u8>, StoreError> {
        get(self, i)
    }
    fn opt_bytes(&self, i: usize) -> Result<Option<Vec<u8>>, StoreError> {
        get(self, i)
    }
    fn int(&self, i: usize) -> Result<i64, StoreError> {
        get(self, i)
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

/// The pending events of a feed due at a time (given twice) with no earlier pending event of their space that
/// isn't due, at most a limit.
const LEASE_DUE: &str =
    "SELECT o.id, LENGTH(o.payload) AS len FROM outbox o WHERE o.feed = ? AND o.state = 0 AND o.next_ms <= ?
     AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.tenant_id = o.tenant_id AND p.space_id = o.space_id
       AND p.feed = o.feed AND p.state = 0 AND p.id < o.id AND p.next_ms > ?)
     ORDER BY o.id LIMIT ?";

/// Writes outbox events about space `s` (nil: none); `seq` gives the seq each carries.
async fn insert_events(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    events: &[NewOutboxEvent],
    seq: impl Fn(&NewOutboxEvent) -> Seq,
) -> Result<(), StoreError> {
    let rows: Vec<[Value; 7]> = events
        .iter()
        .map(|e| {
            [
                Value::from(e.feed.0.as_str()),
                b(t.as_bytes()),
                b(s.as_bytes()),
                u(seq(e).0),
                int(e.at_ms),
                int(e.at_ms),
                b(&e.payload),
            ]
        })
        .collect();
    insert_rows(
        tx,
        "INSERT INTO outbox (feed, tenant_id, space_id, seq, created_ms, next_ms, payload) VALUES",
        "",
        rows,
    )
    .await
}

/// `UPDATE outbox SET <set> WHERE feed = ? AND id IN (…) AND state = 0` for `events`, with `set`'s values first;
/// returns how many changed.
async fn update_pending(
    c: &mut mysql_async::Conn,
    set: &str,
    values: &[Value],
    feed: &FeedId,
    events: &[OutboxPos],
) -> Result<u64, StoreError> {
    let mut n = 0;
    for chunk in events.chunks(CHUNK) {
        let sql = format!(
            "UPDATE outbox SET {set} WHERE feed = ? AND id IN ({}) AND state = 0",
            vec!["?"; chunk.len()].join(",")
        );
        let mut p = values.to_vec();
        p.push(Value::from(feed.0.as_str()));
        p.extend(chunk.iter().map(|e| u(e.0)));
        c.exec_drop(sql, p).await.my()?;
        n += c.affected_rows();
    }
    Ok(n)
}

/// Schedules a garbage-collection look at `blob` at `due_ms`; a later time already set wins.
async fn gc_schedule<Q: Queryable>(q: &mut Q, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
    q.exec_drop(
        "INSERT INTO blob_gc (tenant_id, blob_id, due_ms) VALUES (?, ?, ?) AS new
         ON DUPLICATE KEY UPDATE due_ms = GREATEST(blob_gc.due_ms, new.due_ms)",
        (b(t.as_bytes()), b(&blob), int(due_ms)),
    )
    .await
    .my()
}

/// Binds `blob` to `a` unless an account is bound to it already, locking the binding to the end of the transaction
/// (a binding another transaction is making or dropping is waited for); returns the account bound to it.
async fn blob_bind<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    blob: [u8; 16],
    a: AccountId,
) -> Result<AccountId, StoreError> {
    q.exec_drop(
        "INSERT INTO blob_uploaders (tenant_id, blob_id, account_id) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE account_id = blob_uploaders.account_id",
        (b(t.as_bytes()), b(&blob), b(a.as_bytes())),
    )
    .await
    .my()?;
    let owner: Option<Vec<u8>> = q
        .exec_first(
            "SELECT account_id FROM blob_uploaders WHERE tenant_id = ? AND blob_id = ?",
            (b(t.as_bytes()), b(&blob)),
        )
        .await
        .my()?;
    owner.and_then(|o| AccountId::from_slice(&o)).ok_or_else(|| corrupt("account id"))
}

/// Whether some space holds `blob` (a hold, released or not), as committed when the statement starts.
async fn blob_held<Q: Queryable>(q: &mut Q, t: TenantId, blob: [u8; 16]) -> Result<bool, StoreError> {
    let held: Option<i64> = q
        .exec_first("SELECT 1 FROM blobs WHERE tenant_id = ? AND blob_id = ? LIMIT 1", (b(t.as_bytes()), b(&blob)))
        .await
        .my()?;
    Ok(held.is_some())
}

/// Forgets the account `blob` is bound to.
async fn blob_unbind<Q: Queryable>(q: &mut Q, t: TenantId, blob: [u8; 16]) -> Result<(), StoreError> {
    q.exec_drop("DELETE FROM blob_uploaders WHERE tenant_id = ? AND blob_id = ?", (b(t.as_bytes()), b(&blob)))
        .await
        .my()
}

/// Stores an API key.
async fn insert_api_key<Q: Queryable>(q: &mut Q, k: ApiKeyRow) -> Result<(), StoreError> {
    let opt = |v: Option<i64>| v.map_or(Value::NULL, int);
    q.exec_drop(
        format!("INSERT INTO api_keys ({API_KEY_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        (
            b(&k.id),
            b(k.tenant.as_bytes()),
            b(k.account.as_bytes()),
            b(k.device.as_bytes()),
            k.name,
            b(&k.hash),
            k.read_only,
            int(k.created_ms),
            opt(k.expires_ms),
            opt(k.ended_ms),
        ),
    )
    .await
    .my()
}

/// The stored outcomes of `ids`, unknown ones left out.
async fn known_changes<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    ids: &[ChangeId],
) -> Result<Vec<KnownChange>, StoreError> {
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(CHUNK) {
        let sql = format!(
            "SELECT change_id, device_id, device_seq, seq, rejected, message FROM dedupe
             WHERE tenant_id = ? AND space_id = ? AND change_id IN ({})",
            vec!["?"; chunk.len()].join(",")
        );
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        p.extend(chunk.iter().map(|c| b(c.as_bytes())));
        for r in q.exec::<Row, _, _>(sql, p).await.my()? {
            #[allow(clippy::cast_sign_loss)]
            out.push(KnownChange {
                change_id: Columns::id(&r, 0, ChangeId::from_slice, "change id")?,
                device_id: Columns::id(&r, 1, DeviceId::from_slice, "device id")?,
                device_seq: DeviceSeq(get::<i64>(&r, 2)? as u64),
                outcome: match get::<Option<String>>(&r, 4)? {
                    Some(code) => KnownOutcome::Rejected { code, message: get(&r, 5)? },
                    None => KnownOutcome::Accepted(Columns::seq(&r, 3)?),
                },
            });
        }
    }
    Ok(out)
}

async fn read_space<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    for_update: bool,
) -> Result<Option<SpaceInfo>, StoreError> {
    let sql = if for_update {
        "SELECT kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces
         WHERE tenant_id = ? AND space_id = ? FOR UPDATE"
    } else {
        "SELECT kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces WHERE tenant_id = ? AND space_id = ?"
    };
    let Some(r) = q.exec_first::<Row, _, _>(sql, (b(t.as_bytes()), b(s.as_bytes()))).await.my()? else {
        return Ok(None);
    };
    row::space_at(&r, s, 0).map(Some)
}

/// Whether `s` may have `parent` ([`row::check_parent`]). Locks the parent's row, so two spaces can't become each
/// other's parent.
async fn check_parent<Q: Queryable>(q: &mut Q, t: TenantId, s: SpaceId, parent: SpaceId) -> Result<(), StoreError> {
    let parent = read_space(q, t, parent, true).await?;
    let is_parent = !children(q, t, s).await?.is_empty();
    row::check_parent(s, parent.as_ref(), is_parent)
}

async fn children<Q: Queryable>(q: &mut Q, t: TenantId, s: SpaceId) -> Result<Vec<SpaceId>, StoreError> {
    let sql = "SELECT space_id FROM spaces WHERE tenant_id = ? AND parent = ? ORDER BY space_id";
    let rows: Vec<Row> = q.exec(sql, (b(t.as_bytes()), b(s.as_bytes()))).await.my()?;
    rows.iter().map(|r| Columns::id(r, 0, SpaceId::from_slice, "space id")).collect()
}

async fn set_parent<Q: Queryable>(q: &mut Q, t: TenantId, s: SpaceId, update: ParentUpdate) -> Result<(), StoreError> {
    let parent = match update {
        ParentUpdate::Keep => return Ok(()),
        ParentUpdate::Attach(p) => {
            check_parent(q, t, s, p).await?;
            Some(p)
        }
        ParentUpdate::Detach => None,
    };
    // The members of the parent it leaves lose it (the account feed lists it for them).
    let depart = concat!(
        "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
         SELECT * FROM (SELECT DISTINCT m.tenant_id, m.account_id, c.space_id, ",
        now_ms!(),
        " AS at_ms FROM spaces c JOIN members m ON m.tenant_id = c.tenant_id AND m.space_id = c.parent
         WHERE c.tenant_id = ? AND c.space_id = ?) AS d
         ON DUPLICATE KEY UPDATE at_ms = d.at_ms"
    );
    q.exec_drop(depart, (b(t.as_bytes()), b(s.as_bytes()))).await.my()?;
    let parent = opt_b(parent.as_ref().map(|p| &p.as_bytes()[..]));
    let sql =
        concat!("UPDATE spaces SET parent = ?, changed_ms = ", now_ms!(), " WHERE tenant_id = ? AND space_id = ?");
    q.exec_drop(sql, (parent, b(t.as_bytes()), b(s.as_bytes()))).await.my()
}

/// The active members of `s`'s parent (none without one): all of them, or only `account`.
async fn parent_members<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    account: Option<AccountId>,
) -> Result<Vec<Member>, StoreError> {
    let mut sql = String::from(
        "SELECT p.account_id, p.role, p.state FROM spaces c
         JOIN members p ON p.tenant_id = c.tenant_id AND p.space_id = c.parent
         WHERE c.tenant_id = ? AND c.space_id = ? AND p.state = ?",
    );
    let mut p = vec![b(t.as_bytes()), b(s.as_bytes()), int(MemberState::Active.code())];
    if let Some(a) = &account {
        sql.push_str(" AND p.account_id = ?");
        p.push(b(a.as_bytes()));
    }
    let rows: Vec<Row> = q.exec(sql, p).await.my()?;
    rows.iter().map(|r| row::member_at(r, 0)).collect()
}

/// Upserts members; the last entry per account wins.
async fn upsert_members<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    members: &[Member],
) -> Result<(), StoreError> {
    let last: BTreeMap<AccountId, &Member> = members.iter().map(|m| (m.account, m)).collect();
    let last: Vec<_> = last.into_values().collect();
    for chunk in last.chunks(CHUNK) {
        let sql = format!(
            "INSERT INTO members (tenant_id, space_id, account_id, role, state, changed_ms) VALUES {} AS new
             ON DUPLICATE KEY UPDATE expires_ms = IF(members.state = new.state, members.expires_ms, NULL),
               role = new.role, state = new.state, changed_ms = new.changed_ms",
            marks_with(chunk.len(), 5, now_ms!())
        );
        let mut p = Vec::with_capacity(chunk.len() * 5);
        for m in chunk {
            p.extend([b(t.as_bytes()), b(s.as_bytes()), b(m.account.as_bytes()), int(m.role), int(m.state.code())]);
        }
        q.exec_drop(sql, p).await.my()?;
    }
    Ok(())
}

/// The records at `keys` (missing ones as `None`), in `keys`' order.
/// A space's limits (empty when none are set).
async fn read_limits<Q: Queryable>(q: &mut Q, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
    let rows: Vec<(i64, i64)> = q
        .exec(
            "SELECT item, cap FROM space_limits WHERE tenant_id = ? AND space_id = ?",
            (b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()?;
    SpaceLimits::from_rows(rows)
}

/// An account's limits (empty when none are set).
async fn read_account_limits<Q: Queryable>(q: &mut Q, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
    let rows: Vec<(i64, i64)> = q
        .exec(
            "SELECT item, cap FROM account_limits WHERE tenant_id = ? AND account_id = ?",
            (b(t.as_bytes()), b(a.as_bytes())),
        )
        .await
        .my()?;
    AccountLimits::from_rows(rows)
}

/// An account's running totals.
async fn read_usage<Q: Queryable>(q: &mut Q, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
    let rows: Vec<(i64, i64)> = q
        .exec(
            "SELECT item, used FROM account_usage WHERE tenant_id = ? AND account_id = ?",
            (b(t.as_bytes()), b(a.as_bytes())),
        )
        .await
        .my()?;
    AccountUsage::from_rows(rows)
}

/// Takes an account's lock until the transaction ends: the row of its bytes total, made when missing. Everything
/// that writes an account's totals takes it first, after the lock of the space it writes (if any), so totals are
/// read and written one transaction at a time and never deadlock.
async fn lock_account<Q: Queryable>(q: &mut Q, t: TenantId, a: AccountId) -> Result<(), StoreError> {
    q.exec_drop(
        "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES (?, ?, -1, 0)
         ON DUPLICATE KEY UPDATE used = used",
        (b(t.as_bytes()), b(a.as_bytes())),
    )
    .await
    .my()
}

/// Adds `deltas` (item, amount) to an account's totals under its lock; none goes below 0.
async fn add_usage<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    a: AccountId,
    deltas: &[(i64, i64)],
) -> Result<(), StoreError> {
    if deltas.iter().all(|(_, d)| *d == 0) {
        return Ok(());
    }
    lock_account(q, t, a).await?;
    for (item, d) in deltas.iter().filter(|(_, d)| *d != 0) {
        q.exec_drop(
            "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES (?, ?, ?, GREATEST(?, 0))
             ON DUPLICATE KEY UPDATE used = GREATEST(used + ?, 0)",
            (b(t.as_bytes()), b(a.as_bytes()), int(*item), int(*d), int(*d)),
        )
        .await
        .my()?;
    }
    Ok(())
}

/// What space `s` (storing `bytes`) adds to its account's totals: its bytes, itself, and its live records per
/// collection.
async fn space_usage<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    bytes: u64,
) -> Result<Vec<(i64, i64)>, StoreError> {
    let mut out = vec![(AccountLimits::BYTES_ITEM, sql_u64(bytes)), (AccountLimits::SPACES_ITEM, 1)];
    let rows: Vec<(i64, i64)> = q
        .exec(
            "SELECT coll, COUNT(*) FROM records WHERE tenant_id = ? AND space_id = ? AND NOT deleted GROUP BY coll",
            (b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()?;
    out.extend(rows);
    Ok(out)
}

/// Moves what a write changed in space `before` to its account's totals: the bytes it stores now against
/// `before.bytes`, and `live` (collection, change in live records).
async fn follow_account<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    before: &SpaceInfo,
    live: &BTreeMap<i64, i64>,
) -> Result<(), StoreError> {
    let Some(a) = before.account else { return Ok(()) };
    let bytes: i64 = q
        .exec_first(
            "SELECT bytes FROM spaces WHERE tenant_id = ? AND space_id = ?",
            (b(t.as_bytes()), b(before.id.as_bytes())),
        )
        .await
        .my()?
        .ok_or(StoreError::SpaceNotFound)?;
    let mut deltas = vec![(AccountLimits::BYTES_ITEM, bytes.saturating_sub(sql_u64(before.bytes)))];
    deltas.extend(live.iter().map(|(c, d)| (*c, *d)));
    add_usage(q, t, a, &deltas).await
}

/// How each collection's live records change when `records` are written over what space `s` holds.
async fn live_delta<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    records: &[RecordUpsert],
) -> Result<BTreeMap<i64, i64>, StoreError> {
    // The last upsert per key wins.
    let last: BTreeMap<RecordKey, bool> = records.iter().map(|r| (r.key, r.deleted)).collect();
    let keys: Vec<RecordKey> = last.keys().copied().collect();
    let mut live = std::collections::BTreeSet::new();
    for chunk in keys.chunks(CHUNK) {
        let sql = format!(
            "SELECT coll, rec FROM records WHERE tenant_id = ? AND space_id = ? AND NOT deleted AND (coll, rec) IN ({})",
            marks(chunk.len(), 2)
        );
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        for k in chunk {
            p.extend([int(k.coll.0), b(k.rec.as_bytes())]);
        }
        for (coll, rec) in q.exec::<(i64, Vec<u8>), _, _>(sql, p).await.my()? {
            let coll = CollectionId(u32::try_from(coll).map_err(|_| corrupt("collection id"))?);
            live.insert(RecordKey { coll, rec: RecordId::from_slice(&rec).ok_or_else(|| corrupt("record id"))? });
        }
    }
    let mut out: BTreeMap<i64, i64> = BTreeMap::new();
    for (key, deleted) in last {
        *out.entry(i64::from(key.coll.0)).or_default() += i64::from(!deleted) - i64::from(live.contains(&key));
    }
    out.retain(|_, d| *d != 0);
    Ok(out)
}

/// Counts an account's totals again from its spaces, under its lock.
async fn rebuild_usage<Q: Queryable>(q: &mut Q, t: TenantId, a: AccountId) -> Result<(), StoreError> {
    lock_account(q, t, a).await?;
    let key = (b(t.as_bytes()), b(a.as_bytes()));
    q.exec_drop("DELETE FROM account_usage WHERE tenant_id = ? AND account_id = ? AND item <> -1", key.clone())
        .await
        .my()?;
    let bytes: Option<i64> = q
        .exec_first(
            "SELECT CAST(COALESCE(SUM(bytes), 0) AS SIGNED) FROM spaces WHERE tenant_id = ? AND account_id = ?",
            key.clone(),
        )
        .await
        .my()?;
    q.exec_drop(
        "UPDATE account_usage SET used = ? WHERE tenant_id = ? AND account_id = ? AND item = -1",
        (int(bytes.unwrap_or(0)), key.0.clone(), key.1.clone()),
    )
    .await
    .my()?;
    q.exec_drop(
        "INSERT INTO account_usage (tenant_id, account_id, item, used)
         SELECT ?, ?, -2, COUNT(*) FROM spaces WHERE tenant_id = ? AND account_id = ?
         UNION ALL SELECT ?, ?, r.coll, COUNT(*) FROM spaces s
           JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
           WHERE s.tenant_id = ? AND s.account_id = ? GROUP BY r.coll",
        vec![key.0.clone(), key.1.clone(), key.0.clone(), key.1.clone(), key.0.clone(), key.1.clone(), key.0, key.1],
    )
    .await
    .my()
}

async fn read_records<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    keys: &[RecordKey],
) -> Result<Vec<Option<RecordRow>>, StoreError> {
    let mut found: HashMap<RecordKey, RecordRow> = HashMap::with_capacity(keys.len());
    for chunk in keys.chunks(CHUNK) {
        let sql = format!(
            "SELECT coll, rec, seq, deleted, body, redirect_to FROM records
             WHERE tenant_id = ? AND space_id = ? AND (coll, rec) IN ({})",
            marks(chunk.len(), 2)
        );
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        for k in chunk {
            p.extend([int(k.coll.0), b(k.rec.as_bytes())]);
        }
        for r in q.exec::<Row, _, _>(sql, p).await.my()? {
            let row = row::record_at(&r, 0)?;
            found.insert(row.key, row);
        }
    }
    Ok(keys.iter().map(|k| found.get(k).cloned()).collect())
}

/// The last seq of each of `devices` in the space.
async fn device_seqs<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    devices: &[DeviceId],
) -> Result<HashMap<DeviceId, DeviceSeq>, StoreError> {
    let mut out = HashMap::with_capacity(devices.len());
    for chunk in devices.chunks(CHUNK) {
        let sql = format!(
            "SELECT device_id, last_seq FROM device_seqs WHERE tenant_id = ? AND space_id = ? AND device_id IN ({})",
            vec!["?"; chunk.len()].join(",")
        );
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        p.extend(chunk.iter().map(|d| b(d.as_bytes())));
        for r in q.exec::<Row, _, _>(sql, p).await.my()? {
            #[allow(clippy::cast_sign_loss)]
            out.insert(Columns::id(&r, 0, DeviceId::from_slice, "device id")?, DeviceSeq(get::<i64>(&r, 1)? as u64));
        }
    }
    Ok(out)
}

/// The accounts of `devices` in a space; devices that never wrote there are left out.
async fn authors_of<Q: Queryable>(
    q: &mut Q,
    t: TenantId,
    s: SpaceId,
    devices: &[DeviceId],
) -> Result<Vec<SpaceAuthor>, StoreError> {
    let mut out = Vec::with_capacity(devices.len());
    for chunk in devices.chunks(CHUNK) {
        let sql = format!(
            "SELECT device_id, account_id FROM space_authors WHERE tenant_id = ? AND space_id = ? AND device_id IN ({})",
            vec!["?"; chunk.len()].join(",")
        );
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        p.extend(chunk.iter().map(|d| b(d.as_bytes())));
        for r in q.exec::<Row, _, _>(sql, p).await.my()? {
            out.push(space_author(&r)?);
        }
    }
    Ok(out)
}

/// A [`SpaceAuthor`] from a `(device_id, account_id)` row.
fn space_author(r: &Row) -> Result<SpaceAuthor, StoreError> {
    Ok(SpaceAuthor {
        device: Columns::id(r, 0, DeviceId::from_slice, "device id")?,
        account: Columns::id(r, 1, AccountId::from_slice, "account id")?,
    })
}

async fn key_head<Q: Queryable>(q: &mut Q, t: TenantId, s: SpaceId) -> Result<i64, StoreError> {
    let row = q
        .exec_first::<Row, _, _>(
            "SELECT CAST(coalesce(max(seq), 0) AS SIGNED) FROM key_events WHERE tenant_id = ? AND space_id = ?",
            (b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()?
        .ok_or_else(|| corrupt("key head"))?;
    get(&row, 0)
}

/// The SQL statements of a migration file: split at `;` line ends, comments dropped.
fn statements(sql: &str) -> impl Iterator<Item = String> + '_ {
    sql.split(";\n")
        .map(|s| s.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n"))
        .filter(|s| !s.trim().is_empty())
}

/// A `devices` row: id, certificate, created, revoked.
/// An identity change as read: old and new identity, statement, signed, when.
type IdentityRow = (Vec<u8>, Vec<u8>, Vec<u8>, bool, i64);
type DeviceRow = (Vec<u8>, Vec<u8>, i64, Option<i64>);

/// Raises the windows that readers of deleted ones are sent next above them, so their devices take them (design §6.4):
/// everyone's window of the stream, and the accounts' too when a deleted one had a key of the app's. `gone` holds the
/// deleted windows' highest version for each stream, and whether they were accounts'.
async fn raise_windows<Q: Queryable>(q: &mut Q, t: TenantId, gone: &[(String, bool, i64)]) -> Result<(), StoreError> {
    for (stream, accounts, version) in gone {
        q.exec_drop(
            "UPDATE windows SET version = ? WHERE tenant_id = ? AND stream = ? AND version <= ?
               AND (`key` = '' OR (NOT ? AND `key` LIKE 'account:%'))",
            (int(*version + 1), b(t.as_bytes()), stream, int(*version), *accounts),
        )
        .await
        .my()?;
    }
    Ok(())
}

/// Marks every stored device sequence as restored, raises every window's version to the time of the restore, above
/// what the lost publishes gave (design §6.4), and notes when (design §6.5).
async fn mark_restored<Q: Queryable>(q: &mut Q, now_ms: i64) -> Result<(), StoreError> {
    q.query_drop("UPDATE device_seqs SET restored = TRUE").await.my()?;
    q.exec_drop("UPDATE windows SET version = ? WHERE version < ?", (int(now_ms), int(now_ms))).await.my()?;
    // The epoch it replaced belongs to this restore only (`new_epoch` notes it again).
    q.query_drop("DELETE FROM meta WHERE `key` = 'restored_from'").await.my()?;
    q.exec_drop(
        "INSERT INTO meta (`key`, value) VALUES ('restored_ms', ?) AS new ON DUPLICATE KEY UPDATE value = new.value",
        (b(&now_ms.to_be_bytes()),),
    )
    .await
    .my()?;
    Ok(())
}

/// The wall clock, for a restore `migrate` finds.
fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl SyncStore for MyStore {
    type Write<'a> = MyWrite;

    fn caps(&self) -> &StoreCaps {
        &self.caps
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        let mut c = self.conn().await?;
        let locked: Option<i64> = c.exec_first("SELECT GET_LOCK(?, 120)", (MIGRATE_LOCK,)).await.my()?.flatten_lock();
        if locked != Some(1) {
            return Err(StoreError::backend(ErrorKind::Retry, "another node is migrating; timed out waiting"));
        }
        let result = async {
            c.query_drop("CREATE TABLE IF NOT EXISTS teisync_migrations (version INT PRIMARY KEY) ENGINE=InnoDB")
                .await
                .my()?;
            let done: i64 = c
                .query_first::<i64, _>("SELECT CAST(coalesce(max(version), 0) AS SIGNED) FROM teisync_migrations")
                .await
                .my()?
                .unwrap_or(0);
            for (i, sql) in MIGRATIONS.iter().enumerate().skip(usize::try_from(done).unwrap_or(usize::MAX)) {
                for stmt in statements(sql) {
                    c.query_drop(stmt).await.my()?;
                }
                c.exec_drop("INSERT INTO teisync_migrations (version) VALUES (?)", (i + 1,)).await.my()?;
            }
            // No epoch in a database that holds device sequences: its `backend_epoch` row was deleted after a
            // restore (design §6.5).
            let restored: Option<i64> = c
                .query_first(
                    "SELECT CAST(NOT EXISTS (SELECT 1 FROM meta WHERE `key` = 'backend_epoch') \
                     AND EXISTS (SELECT 1 FROM device_seqs) AS SIGNED)",
                )
                .await
                .my()?;
            if restored == Some(1) {
                mark_restored(&mut c, wall_ms()).await?;
            }
            let fresh = uuid::Uuid::new_v4();
            c.exec_drop(
                "INSERT INTO meta (`key`, value) VALUES ('backend_epoch', ?) AS new ON DUPLICATE KEY UPDATE value = meta.value",
                (b(fresh.as_bytes()),),
            )
            .await
            .my()?;
            let epoch: Vec<u8> = c
                .query_first("SELECT value FROM meta WHERE `key` = 'backend_epoch'")
                .await
                .my()?
                .ok_or_else(|| corrupt("backend epoch"))?;
            <[u8; 16]>::try_from(epoch.as_slice()).map_err(|_| corrupt("backend epoch"))
        }
        .await;
        let _ = c.exec_drop("SELECT RELEASE_LOCK(?)", (MIGRATE_LOCK,)).await;
        let _ = self.epoch.set(BackendEpoch(result?));
        Ok(())
    }

    async fn ping(&self) -> Result<(), StoreError> {
        self.conn().await?.ping().await.my()
    }

    async fn backend_epoch(&self) -> Result<BackendEpoch, StoreError> {
        if let Some(e) = self.epoch.get() {
            return Ok(*e);
        }
        let mut c = self.conn().await?;
        let not_yet = || StoreError::Invalid("the store isn't migrated yet".into());
        let v: Vec<u8> = c
            .query_first("SELECT value FROM meta WHERE `key` = 'backend_epoch'")
            .await
            .map_err(|_| not_yet())?
            .ok_or_else(not_yet)?;
        let epoch = BackendEpoch(<[u8; 16]>::try_from(v.as_slice()).map_err(|_| corrupt("backend epoch"))?);
        let _ = self.epoch.set(epoch);
        Ok(epoch)
    }

    async fn new_epoch(&self, now_ms: i64) -> Result<BackendEpoch, StoreError> {
        let mut tx = self.write_tx().await?;
        let fresh = *uuid::Uuid::new_v4().as_bytes();
        // The epoch the restored database had: the deletion ledger's lines of it compare with its log.
        let old: Option<Vec<u8>> = tx.query_first("SELECT value FROM meta WHERE `key` = 'backend_epoch'").await.my()?;
        mark_restored(&mut tx, now_ms).await?;
        if let Some(old) = old {
            tx.exec_drop(
                "INSERT INTO meta (`key`, value) VALUES ('restored_from', ?) AS new ON DUPLICATE KEY UPDATE value = new.value",
                (b(&old),),
            )
            .await
            .my()?;
        }
        tx.exec_drop(
            "INSERT INTO meta (`key`, value) VALUES ('backend_epoch', ?) AS new ON DUPLICATE KEY UPDATE value = new.value",
            (b(&fresh),),
        )
        .await
        .my()?;
        tx.commit().await.my()?;
        Ok(BackendEpoch(fresh))
    }

    async fn restore_state(&self) -> Result<RestoreState, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<(String, Vec<u8>)> = c
            .query(
                "SELECT `key`, value FROM meta WHERE `key` IN ('restored_ms', 'ledger_replayed_ms', 'restored_from')",
            )
            .await
            .my()?;
        let mut out = RestoreState::default();
        for (k, raw) in rows {
            let v = <[u8; 8]>::try_from(raw.as_slice()).ok().map(i64::from_be_bytes);
            match k.as_str() {
                "restored_ms" => out.restored_ms = v,
                "restored_from" => out.restored_from = <[u8; 16]>::try_from(raw.as_slice()).ok(),
                _ => out.replayed_ms = v,
            }
        }
        Ok(out)
    }

    async fn set_ledger_replayed(&self, restored_ms: i64) -> Result<(), StoreError> {
        let mut c = self.conn().await?;
        c.exec_drop(
            "INSERT INTO meta (`key`, value) VALUES ('ledger_replayed_ms', ?) AS new ON DUPLICATE KEY UPDATE value = new.value",
            (b(&restored_ms.to_be_bytes()),),
        )
        .await
        .my()
    }

    async fn create_space_with(
        &self,
        t: TenantId,
        space: NewSpace,
        events: Vec<NewOutboxEvent>,
    ) -> Result<(), StoreError> {
        retried("create_space_with", || async {
            let mut tx = self.write_tx().await?;
            let account = match (space.account, space.parent) {
                (Some(a), _) => Some(a),
                (None, Some(p)) => read_space(&mut tx, t, p, false).await?.and_then(|i| i.account),
                (None, None) => None,
            };
            let r = tx
                .exec_drop(
                    concat!(
                        "INSERT INTO spaces (tenant_id, space_id, kind, mode, status, parent, seq, floor, created, account_id,
                           changed_ms)
                         VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, ",
                        now_ms!(),
                        ")"
                    ),
                    vec![
                        b(t.as_bytes()),
                        b(space.id.as_bytes()),
                        Value::from(space.kind.as_str()),
                        int(space.mode.code()),
                        int(SpaceStatus::Active.code()),
                        opt_b(space.parent.as_ref().map(|p| &p.as_bytes()[..])),
                        int(space.created_ms),
                        opt_b(account.as_ref().map(|a| &a.as_bytes()[..])),
                    ],
                )
                .await;
            match r {
                Err(e) if is_dup(&e) => return Err(StoreError::SpaceExists),
                r => r.my()?,
            }
            if let Some(p) = space.parent {
                check_parent(&mut tx, t, space.id, p).await?;
            }
            if let Some(a) = account {
                // After the space's lock (and its parent's), as every write to an account's totals.
                lock_account(&mut tx, t, a).await?;
                if space.capped
                    && let Some(cap) = read_account_limits(&mut tx, t, a).await?.spaces
                {
                    let held = read_usage(&mut tx, t, a).await?.spaces;
                    if held >= cap {
                        return Err(StoreError::LimitReached(format!(
                            "limit_reached: the account holds {held} of {cap} spaces"
                        )));
                    }
                }
                add_usage(&mut tx, t, a, &[(AccountLimits::SPACES_ITEM, 1)]).await?;
            }
            upsert_members(&mut tx, t, space.id, &space.members).await?;
            insert_events(&mut tx, t, space.id, &events, |_| Seq::ZERO).await?;
            tx.commit().await.my()
        })
        .await
    }

    async fn space(&self, t: TenantId, s: SpaceId) -> Result<Option<SpaceInfo>, StoreError> {
        read_space(&mut self.conn().await?, t, s, false).await
    }

    async fn update_space(&self, t: TenantId, s: SpaceId, u: SpaceUpdate) -> Result<SpaceInfo, StoreError> {
        retried("update_space", || async {
            let mut tx = self.write_tx().await?;
            // From here on, an error drops `tx`, which rolls back.
            let info = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            if let Some(f) = &u.feed {
                let last: Option<i64> = tx
                    .exec_first(
                        "SELECT seq FROM membership_feeds WHERE tenant_id = ? AND space_id = ? AND source = ? FOR UPDATE",
                        (b(t.as_bytes()), b(s.as_bytes()), f.source.as_str()),
                    )
                    .await
                    .my()?;
                let expected = last.map_or(1, |n| n as u64 + 1);
                if f.seq != expected {
                    return Err(StoreError::FeedOrder { expected });
                }
                tx.exec_drop(
                    "INSERT INTO membership_feeds (tenant_id, space_id, source, seq) VALUES (?, ?, ?, ?) AS new
                     ON DUPLICATE KEY UPDATE seq = new.seq",
                    (b(t.as_bytes()), b(s.as_bytes()), f.source.as_str(), row::sql_u64(f.seq)),
                )
                .await
                .my()?;
            }
            for e in &u.expect {
                let found: Option<Row> = tx
                    .exec_first(
                        "SELECT account_id, role, state, expires_ms FROM members
                         WHERE tenant_id = ? AND space_id = ? AND account_id = ? FOR UPDATE",
                        (b(t.as_bytes()), b(s.as_bytes()), b(e.account.as_bytes())),
                    )
                    .await
                    .my()?;
                let (member, at) = match &found {
                    Some(f) => (Some(row::member_at(f, 0)?), get::<Option<i64>>(f, 3)?),
                    None => (None, None),
                };
                if !e.holds(member, at) {
                    return Err(StoreError::MemberChanged);
                }
            }
            if let Some(status) = u.status {
                tx.exec_drop(
                    concat!("UPDATE spaces SET status = ?, changed_ms = ", now_ms!(), " WHERE tenant_id = ? AND space_id = ?"),
                    (int(status.code()), b(t.as_bytes()), b(s.as_bytes())),
                )
                .await
                .my()?;
            }
            set_parent(&mut tx, t, s, u.parent).await?;
            upsert_members(&mut tx, t, s, &u.members).await?;
            for (a, at) in &u.expiries {
                let sql = "UPDATE members SET expires_ms = ? WHERE tenant_id = ? AND space_id = ? AND account_id = ?";
                let at = at.map_or(Value::NULL, int);
                tx.exec_drop(sql, (at, b(t.as_bytes()), b(s.as_bytes()), b(a.as_bytes()))).await.my()?;
            }
            insert_events(&mut tx, t, s, &u.events, |_| info.seq).await?;
            tx.commit().await.my()?;
            Ok(info)
        })
        .await
    }

    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<MyWrite, StoreError> {
        let mut tx = self.write_tx().await?;
        // From here on, an error drops `tx`, which rolls back.
        let refusal = match read_space(&mut tx, t, s, true).await? {
            None => StoreError::SpaceNotFound,
            Some(i) if i.status != SpaceStatus::Active => StoreError::NotWritable(i.status),
            Some(info) => return Ok(MyWrite { tx: Some(tx), tenant: t, info, caps: self.caps.clone() }),
        };
        let _ = tx.rollback().await;
        Err(refusal)
    }

    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: Limit) -> Result<ChangePage, StoreError> {
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        if after.0.saturating_add(1) < info.floor.0 {
            return Err(StoreError::Pruned { floor: info.floor });
        }
        let sql = fitting(
            CHANGE_COLUMNS,
            "SELECT seq, LENGTH(body) AS len FROM changes
             WHERE tenant_id = ? AND space_id = ? AND seq > ? ORDER BY seq LIMIT ?",
            "seq",
            PAGE_CHANGES,
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let p = (tb.clone(), sb.clone(), u(after.0), int(limit.rows.max(1)), tb, sb, limit.bytes);
        let rows: Vec<Row> = tx.exec(sql, p).await.my()?;
        tx.commit().await.my()?;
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
        let mut c = self.conn().await?;
        let after = after.as_ref().map_or(&[][..], |a| &a.as_bytes()[..]);
        let rows: Vec<Row> = c
            .exec(
                "SELECT space_id, kind, mode, status, parent, seq, floor, created, bytes, account_id, months_seq
                 FROM spaces WHERE tenant_id = ? AND space_id > ? AND mode = ? AND seq > months_seq
                 ORDER BY space_id LIMIT ?",
                (b(t.as_bytes()), b(after), SpaceMode::Private.code(), int(limit)),
            )
            .await
            .my()?;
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
        retried("index_months", || async move {
            let mut tx = self.write_tx().await?;
            // The space's row first, as every other write takes it: a series delete holds it while it deletes from
            // `change_months`, so the rows first would deadlock with it.
            tx.exec_drop(
                "UPDATE spaces SET months_seq = ? WHERE tenant_id = ? AND space_id = ? AND months_seq = ?
                   AND created = ? AND seq >= ?",
                (
                    u(through.0),
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    u(behind.indexed.0),
                    int(behind.space.created_ms),
                    u(through.0),
                ),
            )
            .await
            .my()?;
            if tx.affected_rows() == 0 {
                tx.rollback().await.my()?;
                return Ok(None);
            }
            let mut added = 0;
            for chunk in rows.chunks(CHUNK) {
                let mut p = Vec::with_capacity(chunk.len() * 4);
                for (seq, month) in chunk {
                    p.extend([b(t.as_bytes()), b(s.as_bytes()), b(month), u(seq.0)]);
                }
                let sql = format!(
                    "INSERT IGNORE INTO change_months (tenant_id, space_id, month, change_seq) VALUES {}",
                    marks(chunk.len(), 4)
                );
                tx.exec_drop(sql, p).await.my()?;
                added += tx.affected_rows();
            }
            tx.commit().await.my()?;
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
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        if months.is_empty() {
            tx.commit().await.my()?;
            return Ok(ChangePage { changes: Vec::new(), head: info.seq, has_more: false });
        }
        // One row more than asked for says whether any follow.
        let max = limit.rows.max(1) as usize;
        let page = format!(
            "SELECT c.seq, LENGTH(c.body) AS len FROM changes c
             WHERE c.tenant_id = ? AND c.space_id = ? AND c.seq IN (SELECT m.change_seq FROM change_months m
             WHERE m.tenant_id = ? AND m.space_id = ? AND m.change_seq > ? AND m.month IN ({}))
             ORDER BY c.seq LIMIT ?",
            vec!["?"; months.len()].join(",")
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let mut p = vec![tb.clone(), sb.clone(), tb.clone(), sb.clone(), u(after.0)];
        p.extend(months.iter().map(|m| b(m)));
        p.extend([u(max as u64 + 1), tb, sb, int(limit.bytes)]);
        let rows: Vec<Row> = tx.exec(fitting(CHANGE_COLUMNS, &page, "seq", PAGE_CHANGES), p).await.my()?;
        tx.commit().await.my()?;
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
        limit: u32,
    ) -> Result<SnapshotPage, StoreError> {
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |r| &r.as_bytes()[..]);
        let limit = limit.max(1);
        let sql = fitting(
            RECORD_COLUMNS,
            "SELECT coll, rec, LENGTH(body) AS len FROM records
             WHERE tenant_id = ? AND space_id = ? AND coll = ? AND rec > ? ORDER BY rec LIMIT ?",
            "rec",
            PAGE_RECORDS,
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let p = (tb.clone(), sb.clone(), int(coll.0), b(after), int(i64::from(limit) + 1), tb, sb, PAGE_BYTES);
        let rows: Vec<Row> = tx.exec(sql, p).await.my()?;
        tx.commit().await.my()?;
        let records = rows.iter().map(|r| row::record_at(r, 0)).collect::<Result<_, _>>()?;
        Ok(row::snapshot(info.seq, records, limit, cut(&rows)?))
    }

    async fn expired_members(&self, now_ms: i64, limit: u32) -> Result<Vec<(TenantId, SpaceId, Member)>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                "SELECT tenant_id, space_id, account_id, role, state FROM members
                 WHERE state = ? AND expires_ms IS NOT NULL AND expires_ms <= ? ORDER BY expires_ms LIMIT ?",
                (int(MemberState::Active.code()), int(now_ms), u64::from(limit)),
            )
            .await
            .my()?;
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
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                "SELECT account_id, expires_ms FROM members
                 WHERE tenant_id = ? AND space_id = ? AND expires_ms IS NOT NULL ORDER BY account_id",
                (b(t.as_bytes()), b(s.as_bytes())),
            )
            .await
            .my()?;
        rows.iter()
            .map(|r| Ok((Columns::id(r, 0, AccountId::from_slice, "account id")?, Columns::int(r, 1)?)))
            .collect()
    }

    async fn own_membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        let mut c = self.conn().await?;
        c.exec_first::<Row, _, _>(
            "SELECT account_id, role, state FROM members WHERE tenant_id = ? AND space_id = ? AND account_id = ?",
            (b(t.as_bytes()), b(s.as_bytes()), b(a.as_bytes())),
        )
        .await
        .my()?
        .as_ref()
        .map(|r| row::member_at(r, 0))
        .transpose()
    }

    async fn membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError> {
        let own = self.own_membership(t, s, a).await?;
        if own.is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Banned)) {
            return Ok(own);
        }
        Ok(parent_members(&mut self.conn().await?, t, s, Some(a)).await?.pop().or(own))
    }

    async fn account_space_count(
        &self,
        t: TenantId,
        a: AccountId,
        mode: SpaceMode,
        role: u16,
    ) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        let n: Option<i64> = c
            .exec_first(
                "SELECT COUNT(*) FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                 WHERE m.tenant_id = ? AND m.account_id = ? AND m.state = ? AND m.role = ? AND s.mode = ?",
                (b(t.as_bytes()), b(a.as_bytes()), int(MemberState::Active.code()), int(role), int(mode.code())),
            )
            .await
            .my()?;
        Ok(n.unwrap_or(0) as u64)
    }

    async fn account_spaces_since(
        &self,
        t: TenantId,
        a: AccountId,
        since_ms: Option<i64>,
    ) -> Result<AccountFeed, StoreError> {
        let mut c = self.conn().await?;
        let now: Option<i64> = c.query_first(concat!("SELECT ", now_ms!())).await.my()?;
        let now = now.ok_or_else(|| corrupt("the database's clock"))?;
        let Some(since) = since_ms else { return Ok(AccountFeed { changed: Vec::new(), now_ms: Some(now) }) };
        let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
        let rows: Vec<Row> = c
            .exec(
                "SELECT m.space_id FROM members m JOIN spaces s ON s.tenant_id = m.tenant_id AND s.space_id = m.space_id
                 WHERE m.tenant_id = ? AND m.account_id = ? AND (m.changed_ms >= ? OR s.changed_ms >= ?)
                 UNION
                 SELECT c.space_id FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
                 WHERE m.tenant_id = ? AND m.account_id = ? AND (m.changed_ms >= ? OR c.changed_ms >= ?)
                 UNION
                 SELECT space_id FROM space_departures WHERE tenant_id = ? AND account_id = ? AND at_ms >= ?
                 ORDER BY 1",
                vec![
                    tb.clone(),
                    ab.clone(),
                    Value::from(since),
                    Value::from(since),
                    tb.clone(),
                    ab.clone(),
                    Value::from(since),
                    Value::from(since),
                    tb,
                    ab,
                    Value::from(since),
                ],
            )
            .await
            .my()?;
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
             WHERE m.tenant_id = ? AND m.account_id = ? AND m.state = ?";
        const CHILDREN: &str =
            "SELECT c.space_id, c.kind, c.mode, c.status, c.parent, c.seq, c.floor, c.created, c.bytes, c.account_id,
             m.account_id, m.role, m.state
             FROM members m JOIN spaces c ON c.tenant_id = m.tenant_id AND c.parent = m.space_id
             WHERE m.tenant_id = ? AND m.account_id = ? AND m.state = ?
               AND NOT EXISTS (SELECT 1 FROM members b WHERE b.tenant_id = c.tenant_id AND b.space_id = c.space_id
                 AND b.account_id = m.account_id AND b.state = 5)";
        let mut c = self.conn().await?;
        let mut read = Vec::with_capacity(2);
        for sql in [OWN, CHILDREN] {
            let p = (b(t.as_bytes()), b(a.as_bytes()), int(MemberState::Active.code()));
            let rows: Vec<Row> = c.exec(sql, p).await.my()?;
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
        children(&mut self.conn().await?, t, s).await
    }

    async fn known_changes(&self, t: TenantId, s: SpaceId, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        known_changes(&mut self.conn().await?, t, s, ids).await
    }

    async fn account_spaces_in(
        &self,
        t: TenantId,
        a: AccountId,
        state: MemberState,
    ) -> Result<Vec<(SpaceId, Member)>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                "SELECT space_id, account_id, role, state FROM members
                 WHERE tenant_id = ? AND account_id = ? AND state = ? ORDER BY space_id",
                (b(t.as_bytes()), b(a.as_bytes()), int(state.code())),
            )
            .await
            .my()?;
        rows.iter().map(|r| Ok((Columns::id(r, 0, SpaceId::from_slice, "space id")?, row::member_at(r, 1)?))).collect()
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
            let mut tx = self.write_tx().await?;
            // A file no space holds goes only to the account its upload is bound to (`blob_claim`). Binding first
            // waits for a racing attach or claim; the holds are then read as it left them.
            let owner = blob_bind(&mut tx, t, blob, a).await?;
            if owner != a && !blob_held(&mut tx, t, blob).await? {
                return Err(StoreError::BlobTaken);
            }
            let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
            let prior: Option<(Option<i64>, Option<i64>)> = tx
                .exec_first(
                    "SELECT released_ms, expires_ms FROM blobs
                     WHERE tenant_id = ? AND blob_id = ? AND space_id = ? FOR UPDATE",
                    (tb.clone(), b(&blob), sb.clone()),
                )
                .await
                .my()?;
            // A hold whose retention ended is gone for reads: committing again takes it back, as a released one.
            let still_held = |(released, expires): (Option<i64>, Option<i64>)| {
                released.is_none() && expires.is_none_or(|at| at > now_ms)
            };
            let added = match prior {
                Some(p) if still_held(p) => false,
                Some(_) => {
                    tx.exec_drop(
                        "UPDATE blobs SET released_ms = NULL, account_id = ?, expires_ms = ?
                         WHERE tenant_id = ? AND blob_id = ? AND space_id = ?",
                        (b(a.as_bytes()), expires_ms.map_or(Value::NULL, int), tb.clone(), b(&blob), sb.clone()),
                    )
                    .await
                    .my()?;
                    true
                }
                None => {
                    // A racing attach inserts the same row; then this one adds nothing.
                    tx.exec_drop(
                        "INSERT INTO blobs (tenant_id, blob_id, space_id, size, created_ms, account_id, expires_ms)
                         VALUES (?, ?, ?, ?, ?, ?, ?) AS new ON DUPLICATE KEY UPDATE size = blobs.size",
                        (
                            tb.clone(),
                            b(&blob),
                            sb.clone(),
                            u(size),
                            int(now_ms),
                            b(a.as_bytes()),
                            expires_ms.map_or(Value::NULL, int),
                        ),
                    )
                    .await
                    .my()?;
                    tx.affected_rows() == 1
                }
            };
            if added && let Some(at) = expires_ms {
                gc_schedule(&mut tx, t, blob, at).await?;
            }
            if added {
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            // A space holds it now: the upload's binding has done its work.
            blob_unbind(&mut tx, t, blob).await?;
            tx.commit().await.my()?;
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
            let mut tx = self.write_tx().await?;
            // Binding first waits for a racing attach; the holds are then read as it left them.
            let owner = blob_bind(&mut tx, t, blob, a).await?;
            let owner = if blob_held(&mut tx, t, blob).await? {
                blob_unbind(&mut tx, t, blob).await?;
                None
            } else {
                Some(owner)
            };
            gc_schedule(&mut tx, t, blob, gc_due_ms).await?;
            tx.commit().await.my()?;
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
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "UPDATE blobs SET released_ms = ?
                 WHERE tenant_id = ? AND blob_id = ? AND space_id = ? AND released_ms IS NULL",
                (int(now_ms), b(t.as_bytes()), b(&blob), b(s.as_bytes())),
            )
            .await
            .my()?;
            let released = tx.affected_rows() > 0;
            if released {
                gc_schedule(&mut tx, t, blob, gc_due_ms).await?;
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.my()?;
            Ok(released)
        })
        .await
    }

    async fn blob_holders(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<BlobHolder>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<HolderRow> = c
            .exec(
                "SELECT space_id, size, account_id, released_ms, expires_ms FROM blobs
                 WHERE tenant_id = ? AND blob_id = ? ORDER BY space_id",
                (b(t.as_bytes()), b(&blob)),
            )
            .await
            .my()?;
        rows.into_iter()
            .map(|(s, size, a, released_ms, expires_ms)| {
                Ok(BlobHolder {
                    space: SpaceId::from_slice(&s).ok_or_else(|| corrupt("space id"))?,
                    #[allow(clippy::cast_sign_loss)]
                    size: size as u64,
                    account: a.map(|a| AccountId::from_slice(&a).ok_or_else(|| corrupt("account id"))).transpose()?,
                    released_ms,
                    expires_ms,
                })
            })
            .collect()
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
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "DELETE FROM blobs WHERE tenant_id = ? AND blob_id = ? AND space_id = ?
                 AND expires_ms IS NOT NULL AND expires_ms <= ?",
                (b(t.as_bytes()), b(&blob), b(s.as_bytes()), int(now_ms)),
            )
            .await
            .my()?;
            let expired = tx.affected_rows() > 0;
            if expired {
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.my()?;
            Ok(expired)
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
        retried("blob_purge", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "DELETE FROM blobs WHERE tenant_id = ? AND blob_id = ? AND space_id = ?
                 AND released_ms IS NOT NULL AND released_ms <= ?",
                (b(t.as_bytes()), b(&blob), b(s.as_bytes()), int(released_before)),
            )
            .await
            .my()?;
            let purged = tx.affected_rows() > 0;
            if purged {
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.my()?;
            Ok(purged)
        })
        .await
    }

    async fn blob_gc_schedule(&self, t: TenantId, blob: [u8; 16], due_ms: i64) -> Result<(), StoreError> {
        retried("blob_gc_schedule", || async { gc_schedule(&mut self.conn().await?, t, blob, due_ms).await }).await
    }

    async fn blob_gc_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<BlobGcDue>, StoreError> {
        retried("blob_gc_lease", || async {
            let until = now_ms.saturating_add(lease_ms);
            let mut tx = self.write_tx().await?;
            // SKIP LOCKED: nodes sweeping at once take different files.
            let rows: Vec<(Vec<u8>, Vec<u8>)> = tx
                .exec(
                    "SELECT tenant_id, blob_id FROM blob_gc WHERE due_ms <= ? ORDER BY due_ms LIMIT ?
                     FOR UPDATE SKIP LOCKED",
                    (int(now_ms), int(limit)),
                )
                .await
                .my()?;
            let mut out = Vec::with_capacity(rows.len());
            for (tenant, blob) in rows {
                tx.exec_drop(
                    "UPDATE blob_gc SET due_ms = ? WHERE tenant_id = ? AND blob_id = ?",
                    (int(until), b(&tenant), b(&blob)),
                )
                .await
                .my()?;
                out.push(BlobGcDue {
                    tenant: TenantId::from_slice(&tenant).ok_or_else(|| corrupt("tenant id"))?,
                    blob: blob.as_slice().try_into().map_err(|_| corrupt("blob id"))?,
                    leased_until_ms: until,
                });
            }
            tx.commit().await.my()?;
            Ok(out)
        })
        .await
    }

    async fn blob_gc_done(&self, t: TenantId, blob: [u8; 16], leased_until_ms: i64) -> Result<(), StoreError> {
        retried("blob_gc_done", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "DELETE FROM blob_gc WHERE tenant_id = ? AND blob_id = ? AND due_ms <= ?",
                (b(t.as_bytes()), b(&blob), int(leased_until_ms)),
            )
            .await
            .my()?;
            // Unless a new upload moved the schedule, the upload's binding goes with it.
            tx.exec_drop(
                "DELETE FROM blob_uploaders WHERE tenant_id = ? AND blob_id = ?
                 AND NOT EXISTS (SELECT 1 FROM blob_gc WHERE tenant_id = ? AND blob_id = ?)",
                (b(t.as_bytes()), b(&blob), b(t.as_bytes()), b(&blob)),
            )
            .await
            .my()?;
            tx.commit().await.my()
        })
        .await
    }

    async fn account_blob_bytes(&self, t: TenantId, a: AccountId) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        let n: Option<i64> = c
            .exec_first(
                "SELECT CAST(coalesce(sum(size), 0) AS SIGNED) FROM (SELECT max(size) AS size FROM blobs
                   WHERE tenant_id = ? AND account_id = ? AND released_ms IS NULL GROUP BY blob_id) f",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(n.unwrap_or(0) as u64)
    }

    async fn account_file_quota(&self, t: TenantId, a: AccountId) -> Result<Option<u64>, StoreError> {
        let mut c = self.conn().await?;
        let n: Option<i64> = c
            .exec_first(
                "SELECT file_bytes FROM account_quotas WHERE tenant_id = ? AND account_id = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(n.map(|n| n as u64))
    }

    async fn set_account_file_quota(&self, t: TenantId, a: AccountId, bytes: Option<u64>) -> Result<(), StoreError> {
        retried("set_account_file_quota", || async {
            let mut c = self.conn().await?;
            match bytes {
                Some(n) => {
                    c.exec_drop(
                        "INSERT INTO account_quotas (tenant_id, account_id, file_bytes) VALUES (?, ?, ?) AS new
                         ON DUPLICATE KEY UPDATE file_bytes = new.file_bytes",
                        (b(t.as_bytes()), b(a.as_bytes()), int(i64::try_from(n).unwrap_or(i64::MAX))),
                    )
                    .await
                }
                None => {
                    c.exec_drop(
                        "DELETE FROM account_quotas WHERE tenant_id = ? AND account_id = ?",
                        (b(t.as_bytes()), b(a.as_bytes())),
                    )
                    .await
                }
            }
            .my()
        })
        .await
    }

    async fn space_limits(&self, t: TenantId, s: SpaceId) -> Result<SpaceLimits, StoreError> {
        read_limits(&mut self.conn().await?, t, s).await
    }

    async fn set_space_limits(&self, t: TenantId, s: SpaceId, limits: &SpaceLimits) -> Result<(), StoreError> {
        retried("set_space_limits", || async {
            let mut tx = self.write_tx().await?;
            read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            tx.exec_drop(
                "DELETE FROM space_limits WHERE tenant_id = ? AND space_id = ?",
                (b(t.as_bytes()), b(s.as_bytes())),
            )
            .await
            .my()?;
            let rows = limits.to_rows();
            if !rows.is_empty() {
                let sql = format!(
                    "INSERT INTO space_limits (tenant_id, space_id, item, cap) VALUES {}",
                    marks(rows.len(), 4)
                );
                let mut p = Vec::with_capacity(rows.len() * 4);
                for (item, cap) in rows {
                    p.extend([b(t.as_bytes()), b(s.as_bytes()), int(item), int(cap)]);
                }
                tx.exec_drop(sql, p).await.my()?;
            }
            tx.commit().await.my()
        })
        .await
    }

    async fn account_limits(&self, t: TenantId, a: AccountId) -> Result<AccountLimits, StoreError> {
        read_account_limits(&mut self.conn().await?, t, a).await
    }

    async fn set_account_limits(&self, t: TenantId, a: AccountId, limits: &AccountLimits) -> Result<(), StoreError> {
        retried("set_account_limits", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "DELETE FROM account_limits WHERE tenant_id = ? AND account_id = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            let rows = limits.to_rows();
            if !rows.is_empty() {
                let sql = format!(
                    "INSERT INTO account_limits (tenant_id, account_id, item, cap) VALUES {}",
                    marks(rows.len(), 4)
                );
                let mut p = Vec::with_capacity(rows.len() * 4);
                for (item, cap) in rows {
                    p.extend([b(t.as_bytes()), b(a.as_bytes()), int(item), int(cap)]);
                }
                tx.exec_drop(sql, p).await.my()?;
            }
            tx.commit().await.my()
        })
        .await
    }

    async fn account_usage(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        read_usage(&mut self.conn().await?, t, a).await
    }

    async fn account_usage_rebuild(&self, t: TenantId, a: AccountId) -> Result<AccountUsage, StoreError> {
        retried("account_usage_rebuild", || async {
            let mut tx = self.write_tx().await?;
            rebuild_usage(&mut tx, t, a).await?;
            let usage = read_usage(&mut tx, t, a).await?;
            tx.commit().await.my()?;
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
            let mut tx = self.write_tx().await?;
            let info = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            if info.account == account {
                return Ok(account);
            }
            let held = space_usage(&mut tx, t, s, info.bytes).await?;
            // Both accounts' locks in id order, so two moves the other way round can't deadlock.
            let mut both: Vec<AccountId> = info.account.into_iter().chain(account).collect();
            both.sort_unstable();
            for a in both {
                lock_account(&mut tx, t, a).await?;
            }
            if let Some(a) = info.account {
                let gone: Vec<(i64, i64)> = held.iter().map(|(item, n)| (*item, -n)).collect();
                add_usage(&mut tx, t, a, &gone).await?;
            }
            if let Some(a) = account {
                add_usage(&mut tx, t, a, &held).await?;
            }
            tx.exec_drop(
                "UPDATE spaces SET account_id = ? WHERE tenant_id = ? AND space_id = ?",
                (opt_b(account.as_ref().map(|a| &a.as_bytes()[..])), b(t.as_bytes()), b(s.as_bytes())),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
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
            let cert = cert.clone();
            let mut tx = self.write_tx().await?;
            let (tb, ab, db) = (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes()));
            tx.exec_drop(
                "INSERT INTO account_identities (tenant_id, account_id, identity, created_ms) VALUES (?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE identity = account_identities.identity",
                (tb.clone(), ab.clone(), b(&identity), int(now_ms)),
            )
            .await
            .my()?;
            let pinned: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ?",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(DeviceRegistration::OtherIdentity);
            }
            let known: Option<(Vec<u8>, Option<i64>)> = tx
                .exec_first(
                    "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = ? AND account_id = ? AND device_id = ?
                     FOR UPDATE",
                    (tb.clone(), ab.clone(), db.clone()),
                )
                .await
                .my()?;
            let out = match known {
                Some((_, Some(_))) => DeviceRegistration::Revoked,
                Some((key, None)) if key != sign_key => DeviceRegistration::KeyChanged,
                Some(_) => {
                    // The same device re-certified itself (with an ML-KEM key, say): keep the newest certificate.
                    tx.exec_drop(
                        "UPDATE devices SET cert = ? WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                        (Value::Bytes(cert), tb, ab, db),
                    )
                    .await
                    .my()?;
                    DeviceRegistration::Registered
                }
                None => {
                    tx.exec_drop(
                        "INSERT INTO devices (tenant_id, account_id, device_id, sign_key, cert, created_ms)
                         VALUES (?, ?, ?, ?, ?, ?) AS new ON DUPLICATE KEY UPDATE sign_key = devices.sign_key",
                        (tb, ab, db, b(&sign_key), Value::Bytes(cert), int(now_ms)),
                    )
                    .await
                    .my()?;
                    if tx.affected_rows() == 1 {
                        insert_events(&mut tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
                    }
                    DeviceRegistration::Registered
                }
            };
            tx.commit().await.my()?;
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
            let envelope = envelope.clone();
            let mut tx = self.write_tx().await?;
            let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
            let pinned: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ? LOCK IN SHARE MODE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES (?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE envelope = new.envelope",
                (tb, ab, method, Value::Bytes(envelope)),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn session_create(&self, t: TenantId, s: NewSession, now_ms: u64) -> Result<(), StoreError> {
        retried("session_create", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM sessions WHERE tenant_id = ? AND expires_ms <= ?",
                (b(t.as_bytes()), i64::try_from(now_ms).unwrap_or(i64::MAX)),
            )
            .await
            .my()?;
            c.exec_drop(
                "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    b(t.as_bytes()),
                    b(&s.hash),
                    b(&s.family),
                    b(s.account.as_bytes()),
                    s.device.map(|d| b(d.as_bytes())),
                    i64::try_from(s.expires_at_ms).unwrap_or(i64::MAX),
                ),
            )
            .await
            .my()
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
            let mut tx = self.write_tx().await?;
            let tb = b(t.as_bytes());
            let row: Option<SessionRow> = tx
                .exec_first(
                    "SELECT family, account_id, device_id, expires_ms, used FROM sessions
                     WHERE tenant_id = ? AND hash = ? FOR UPDATE",
                    (tb.clone(), b(&old)),
                )
                .await
                .my()?;
            let Some((family, account, device, expires, used)) = row else { return Ok(SessionRotation::Unknown) };
            if u64::try_from(expires).unwrap_or(0) <= now_ms {
                return Ok(SessionRotation::Unknown);
            }
            if used {
                // A retry within the grace window finds its successor unused and young enough.
                let successor: Option<i64> = tx
                    .exec_first(
                        "SELECT expires_ms FROM sessions
                         WHERE tenant_id = ? AND hash = ? AND family = ? AND NOT used AND expires_ms >= ? AND expires_ms > ?",
                        (
                            tb.clone(),
                            b(&next),
                            Value::Bytes(family.clone()),
                            i64::try_from(next_expires_at_ms.saturating_sub(grace_ms)).unwrap_or(i64::MAX),
                            i64::try_from(now_ms).unwrap_or(i64::MAX),
                        ),
                    )
                    .await
                    .my()?;
                if let Some(expires) = successor {
                    tx.commit().await.my()?;
                    let (account, device) = session_owner(&account, device.as_deref())?;
                    return Ok(SessionRotation::Repeated {
                        family: session_family(&family)?,
                        account,
                        device,
                        expires_at_ms: u64::try_from(expires).unwrap_or(0),
                    });
                }
                tx.exec_drop("DELETE FROM sessions WHERE tenant_id = ? AND family = ?", (tb, Value::Bytes(family)))
                    .await
                    .my()?;
                tx.commit().await.my()?;
                return Ok(SessionRotation::Reused);
            }
            tx.exec_drop("UPDATE sessions SET used = TRUE WHERE tenant_id = ? AND hash = ?", (tb.clone(), b(&old)))
                .await
                .my()?;
            let stored_family = session_family(&family)?;
            tx.exec_drop(
                "INSERT INTO sessions (tenant_id, hash, family, account_id, device_id, expires_ms) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    tb,
                    b(&next),
                    Value::Bytes(family),
                    Value::Bytes(account.clone()),
                    device.clone().map(Value::Bytes),
                    i64::try_from(next_expires_at_ms).unwrap_or(i64::MAX),
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            let (account, device) = session_owner(&account, device.as_deref())?;
            Ok(SessionRotation::Rotated { account, device, family: stored_family })
        })
        .await
    }

    async fn session_end_account(&self, t: TenantId, a: AccountId, unbound_only: bool) -> Result<u64, StoreError> {
        retried("session_end_account", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM sessions WHERE tenant_id = ? AND account_id = ? AND (NOT ? OR device_id IS NULL)",
                (b(t.as_bytes()), b(a.as_bytes()), unbound_only),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn session_end_device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<u64, StoreError> {
        retried("session_end_device", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM sessions WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes())),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn api_key_create(&self, k: ApiKeyRow) -> Result<(), StoreError> {
        retried("api_key_create", || async {
            let k = k.clone();
            insert_api_key(&mut self.conn().await?, k).await
        })
        .await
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
            let new = new.clone();
            let mut tx = self.write_tx().await?;
            let select = format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ? AND id = ?");
            let row: Option<Row> =
                tx.exec_first(format!("{select} FOR UPDATE"), (b(t.as_bytes()), b(&old))).await.my()?;
            if !row.as_ref().map(row::api_key).transpose()?.is_some_and(|k| k.live_at(now_ms)) {
                return Ok(None);
            }
            insert_api_key(&mut tx, new).await?;
            tx.exec_drop(
                "UPDATE api_keys SET ended_ms = LEAST(COALESCE(ended_ms, ?), ?) WHERE tenant_id = ? AND id = ?",
                (int(old_ends_ms), int(old_ends_ms), b(t.as_bytes()), b(&old)),
            )
            .await
            .my()?;
            let row: Option<Row> = tx.exec_first(select, (b(t.as_bytes()), b(&old))).await.my()?;
            let ended = row.as_ref().map(row::api_key).transpose()?.ok_or_else(|| corrupt("API key"))?;
            tx.commit().await.my()?;
            Ok(Some(ended))
        })
        .await
    }

    async fn api_key(&self, id: [u8; 16]) -> Result<Option<ApiKeyRow>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> =
            c.exec_first(format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE id = ?"), (b(&id),)).await.my()?;
        row.as_ref().map(row::api_key).transpose()
    }

    async fn api_keys(&self, t: TenantId, a: Option<AccountId>, limit: u32) -> Result<Vec<ApiKeyRow>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = match a {
            Some(a) => {
                c.exec(
                    format!(
                        "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ? AND account_id = ?
                         ORDER BY created_ms DESC, id LIMIT ?"
                    ),
                    (b(t.as_bytes()), b(a.as_bytes()), int(limit)),
                )
                .await
            }
            None => {
                c.exec(
                    format!(
                        "SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ? ORDER BY created_ms DESC, id LIMIT ?"
                    ),
                    (b(t.as_bytes()), int(limit)),
                )
                .await
            }
        }
        .my()?;
        rows.iter().map(row::api_key).collect()
    }

    async fn api_key_end(&self, t: TenantId, id: [u8; 16], at_ms: i64) -> Result<Option<ApiKeyRow>, StoreError> {
        retried("api_key_end", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "UPDATE api_keys SET ended_ms = LEAST(COALESCE(ended_ms, ?), ?) WHERE tenant_id = ? AND id = ?",
                (int(at_ms), int(at_ms), b(t.as_bytes()), b(&id)),
            )
            .await
            .my()?;
            let row: Option<Row> = tx
                .exec_first(
                    format!("SELECT {API_KEY_COLUMNS} FROM api_keys WHERE tenant_id = ? AND id = ?"),
                    (b(t.as_bytes()), b(&id)),
                )
                .await
                .my()?;
            tx.commit().await.my()?;
            row.as_ref().map(row::api_key).transpose()
        })
        .await
    }

    async fn support_create(&self, r: SupportRequest) -> Result<(), StoreError> {
        let opt = |v: Option<i64>| v.map_or(Value::NULL, int);
        let params: Vec<Value> = vec![
            b(&r.id),
            b(r.tenant.as_bytes()),
            b(r.account.as_bytes()),
            b(r.device.as_bytes()),
            r.operator.into(),
            r.reason.into(),
            r.read_only.into(),
            int(r.ttl_ms),
            int(r.created_ms),
            int(r.expires_ms),
            int(r.state.code()),
            opt(r.decided_ms),
            opt(r.ends_ms),
            b(&r.request_hash),
            r.token_hash.as_ref().map_or(Value::NULL, |h| b(h)),
            opt(r.used_ms),
        ];
        retried("support_create", || async {
        self.conn().await?.exec_drop(
            format!(
                "INSERT INTO support_requests ({SUPPORT_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            params.clone(),
        )
        .await
        .my()
        })
        .await
    }

    async fn support_request(&self, id: [u8; 16]) -> Result<Option<SupportRequest>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(format!("SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE id = ?"), (b(&id),))
            .await
            .my()?;
        row.as_ref().map(row::support_request).transpose()
    }

    async fn support_requests(
        &self,
        t: TenantId,
        a: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<SupportRequest>, StoreError> {
        let mut c = self.conn().await?;
        let account = a.map_or(Value::NULL, |a| b(a.as_bytes()));
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE tenant_id = ? AND (? IS NULL OR account_id = ?)
                     ORDER BY created_ms DESC, id LIMIT ?"
                ),
                (b(t.as_bytes()), account.clone(), account, int(limit)),
            )
            .await
            .my()?;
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
            let mut tx = self.write_tx().await?;
            let row: Option<Row> = tx
                .exec_first(
                    format!("SELECT {SUPPORT_COLUMNS} FROM support_requests WHERE tenant_id = ? AND id = ? FOR UPDATE"),
                    (b(t.as_bytes()), b(&id)),
                )
                .await
                .my()?;
            let Some(next) = row.as_ref().map(row::support_request).transpose()?.and_then(|r| r.apply(&change, now_ms))
            else {
                return Ok(None);
            };
            let opt = |v: Option<i64>| v.map_or(Value::NULL, int);
            tx.exec_drop(
                "UPDATE support_requests SET state = ?, decided_ms = ?, ends_ms = ?, token_hash = ?, used_ms = ?
             WHERE tenant_id = ? AND id = ?",
                (
                    int(next.state.code()),
                    opt(next.decided_ms),
                    opt(next.ends_ms),
                    next.token_hash.as_ref().map_or(Value::NULL, |h| b(h)),
                    opt(next.used_ms),
                    b(t.as_bytes()),
                    b(&id),
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(Some(next))
        })
        .await
    }

    async fn session_revoke(&self, t: TenantId, token: [u8; 32]) -> Result<bool, StoreError> {
        retried("session_revoke", || async {
            let mut tx = self.write_tx().await?;
            let tb = b(t.as_bytes());
            let family: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT family FROM sessions WHERE tenant_id = ? AND hash = ? FOR UPDATE",
                    (tb.clone(), b(&token)),
                )
                .await
                .my()?;
            let Some(family) = family else { return Ok(false) };
            tx.exec_drop("DELETE FROM sessions WHERE tenant_id = ? AND family = ?", (tb, Value::Bytes(family)))
                .await
                .my()?;
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn invite_create(&self, t: TenantId, i: SpaceInvite, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        retried("invite_create", || async {
            let i = i.clone();
            let mut tx = self.write_tx().await?;
            let (tb, sb) = (b(t.as_bytes()), b(i.space.as_bytes()));
            // One creator at a time per space, so the count holds.
            tx.exec_drop(
                "SELECT 1 FROM spaces WHERE tenant_id = ? AND space_id = ? FOR UPDATE",
                (tb.clone(), sb.clone()),
            )
            .await
            .my()?;
            tx.exec_drop(
                "DELETE FROM space_invites WHERE tenant_id = ? AND space_id = ? AND expires_ms <= ?",
                (tb.clone(), sb.clone(), int(now_ms)),
            )
            .await
            .my()?;
            let open: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM space_invites WHERE tenant_id = ? AND space_id = ?",
                    (tb.clone(), sb.clone()),
                )
                .await
                .my()?;
            if open.unwrap_or(0) >= i64::from(max_open) {
                tx.rollback().await.my()?;
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT IGNORE INTO space_invites
                   (tenant_id, invite_id, space_id, account_id, created_ms, expires_ms, epoch, offer, escrow)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tb,
                    b(&i.id),
                    sb,
                    b(i.created_by.as_bytes()),
                    int(i.created_ms),
                    int(i.expires_ms),
                    i64::from(i.epoch),
                    i.offer,
                    i.escrow,
                ),
            )
            .await
            .my()?;
            let n = tx.affected_rows();
            tx.commit().await.my()?;
            Ok(n == 1)
        })
        .await
    }

    async fn invite(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<SpaceInvite>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = ? AND invite_id = ? AND expires_ms > ?"
                ),
                (b(t.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
        row.as_ref().map(row::invite).transpose()
    }

    async fn invite_claim(&self, t: TenantId, id: [u8; 16], a: AccountId, now_ms: i64) -> Result<bool, StoreError> {
        retried("invite_claim", || async {
            let mut c = self.conn().await?;
            // MySQL counts only rows it changed: the same claimant again matches but changes nothing, so it is read back.
            c.exec_drop(
                "UPDATE space_invites SET claimed_by = ?
                 WHERE tenant_id = ? AND invite_id = ? AND expires_ms > ? AND claimed_by IS NULL",
                (b(a.as_bytes()), b(t.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
            let owner: Option<Option<Vec<u8>>> = c
                .exec_first(
                    "SELECT claimed_by FROM space_invites WHERE tenant_id = ? AND invite_id = ? AND expires_ms > ?",
                    (b(t.as_bytes()), b(&id), int(now_ms)),
                )
                .await
                .my()?;
            Ok(owner.flatten().is_some_and(|o| o == a.as_bytes()))
        })
        .await
    }

    async fn invites(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<SpaceInvite>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {INVITE_COLUMNS} FROM space_invites WHERE tenant_id = ? AND space_id = ? AND expires_ms > ?
                     ORDER BY created_ms, invite_id"
                ),
                (b(t.as_bytes()), b(s.as_bytes()), int(now_ms)),
            )
            .await
            .my()?;
        rows.iter().map(row::invite).collect()
    }

    async fn invite_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("invite_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM space_invites WHERE tenant_id = ? AND space_id = ? AND invite_id = ?",
                (b(t.as_bytes()), b(s.as_bytes()), b(&id)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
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
            let body = body.clone();
            let mut tx = self.write_tx().await?;
            let (tb, sb) = (b(t.as_bytes()), b(l.space.as_bytes()));
            // One creator at a time per space, so the count holds.
            tx.exec_drop(
                "SELECT 1 FROM spaces WHERE tenant_id = ? AND space_id = ? FOR UPDATE",
                (tb.clone(), sb.clone()),
            )
            .await
            .my()?;
            tx.exec_drop(
                "DELETE FROM share_links WHERE tenant_id = ? AND space_id = ? AND expires_ms <= ?",
                (tb.clone(), sb.clone(), int(now_ms)),
            )
            .await
            .my()?;
            let live: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM share_links WHERE tenant_id = ? AND space_id = ?",
                    (tb.clone(), sb.clone()),
                )
                .await
                .my()?;
            if live.unwrap_or(0) >= i64::from(max_live) {
                tx.rollback().await.my()?;
                return Ok(false);
            }
            let pin = l.pin_check.as_ref().map_or(Value::NULL, |p| b(p));
            tx.exec_drop(
                "INSERT IGNORE INTO share_links
                   (tenant_id, link_id, space_id, account_id, created_ms, expires_ms, max_opens, opens, pin_check,
                    pin_failures, body, live_channel, live_proof)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                vec![
                    tb,
                    b(&l.id),
                    sb,
                    b(l.created_by.as_bytes()),
                    int(l.created_ms),
                    int(l.expires_ms),
                    int(l.max_opens_column()),
                    int(l.opens),
                    pin,
                    int(l.pin_failures),
                    Value::Bytes(body),
                    l.live_channel_column().map_or(Value::NULL, Value::from),
                    opt_b(l.live_proof_column()),
                ],
            )
            .await
            .my()?;
            let n = tx.affected_rows();
            tx.commit().await.my()?;
            Ok(n == 1)
        })
        .await
    }

    async fn share(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ShareLink>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ? AND link_id = ? AND expires_ms > ?"
                ),
                (b(t.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
        row.as_ref().map(row::share_link).transpose()
    }

    async fn shares(&self, t: TenantId, s: SpaceId, now_ms: i64) -> Result<Vec<ShareLink>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ? AND space_id = ? AND expires_ms > ?
                     ORDER BY created_ms, link_id"
                ),
                (b(t.as_bytes()), b(s.as_bytes()), int(now_ms)),
            )
            .await
            .my()?;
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
            let mut tx = self.write_tx().await?;
            let (tb, ib) = (b(t.as_bytes()), b(&id));
            // The row stays locked until commit, so concurrent opens decide one after another.
            let row: Option<Row> = tx
                .exec_first(
                    format!("SELECT {SHARE_COLUMNS} FROM share_links WHERE tenant_id = ? AND link_id = ? FOR UPDATE"),
                    (tb.clone(), ib.clone()),
                )
                .await
                .my()?;
            let Some(link) = row.as_ref().map(row::share_link).transpose()? else {
                tx.rollback().await.my()?;
                return Ok(ShareOpen::Gone);
            };
            let out = match link.gate(pin.as_ref(), max_pin_failures, now_ms) {
                gate @ (ShareGate::Gone | ShareGate::NeedsPin) => {
                    tx.rollback().await.my()?;
                    return Ok(if gate == ShareGate::Gone { ShareOpen::Gone } else { ShareOpen::NeedsPin });
                }
                ShareGate::WrongPin => {
                    tx.exec_drop(
                        "UPDATE share_links SET pin_failures = pin_failures + 1 WHERE tenant_id = ? AND link_id = ?",
                        (tb, ib),
                    )
                    .await
                    .my()?;
                    ShareOpen::WrongPin { left: max_pin_failures.saturating_sub(link.pin_failures.saturating_add(1)) }
                }
                ShareGate::Open => {
                    let body: Option<Vec<u8>> = tx
                        .exec_first(
                            "SELECT body FROM share_links WHERE tenant_id = ? AND link_id = ?",
                            (tb.clone(), ib.clone()),
                        )
                        .await
                        .my()?;
                    let spent = link.max_opens.is_some_and(|max| link.opens.saturating_add(1) >= max);
                    tx.exec_drop(
                        "UPDATE share_links SET opens = opens + 1, body = IF(?, ?, body) WHERE tenant_id = ? AND link_id = ?",
                        (spent, Value::Bytes(Vec::new()), tb, ib),
                    )
                    .await
                    .my()?;
                    ShareOpen::Opened(body.unwrap_or_default())
                }
            };
            tx.commit().await.my()?;
            Ok(out)
        })
        .await
    }

    async fn share_purge(&self, t: TenantId, now_ms: i64, limit: u32) -> Result<u64, StoreError> {
        retried("share_purge", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM share_links WHERE tenant_id = ? AND expires_ms <= ? LIMIT ?",
                (b(t.as_bytes()), int(now_ms), int(limit)),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn share_delete(&self, t: TenantId, s: SpaceId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("share_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM share_links WHERE tenant_id = ? AND space_id = ? AND link_id = ?",
                (b(t.as_bytes()), b(s.as_bytes()), b(&id)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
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
            let mut tx = self.write_tx().await?;
            let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
            tx.exec_drop(
                "DELETE FROM device_links WHERE tenant_id = ? AND account_id = ? AND expires_ms <= ?",
                (tb.clone(), ab.clone(), int(now_ms)),
            )
            .await
            .my()?;
            let open: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM device_links WHERE tenant_id = ? AND account_id = ? FOR UPDATE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if open.unwrap_or(0) >= i64::from(max_open) {
                tx.rollback().await.my()?;
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT INTO device_links (tenant_id, account_id, link_id, public, commitment, created_ms, expires_ms, pq)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tb,
                    ab,
                    b(&link.id),
                    b(&link.public),
                    b(&link.commitment),
                    int(link.created_ms),
                    int(link.expires_ms),
                    link.pq.as_deref().map(b),
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn links(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<DeviceLink>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {LINK_COLUMNS} FROM device_links WHERE tenant_id = ? AND account_id = ? AND expires_ms > ?
                     ORDER BY created_ms, link_id"
                ),
                (b(t.as_bytes()), b(a.as_bytes()), int(now_ms)),
            )
            .await
            .my()?;
        rows.iter().map(row::link).collect()
    }

    async fn link(
        &self,
        t: TenantId,
        a: AccountId,
        id: [u8; 16],
        now_ms: i64,
    ) -> Result<Option<DeviceLink>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                format!(
                    "SELECT {LINK_COLUMNS} FROM device_links
                     WHERE tenant_id = ? AND account_id = ? AND link_id = ? AND expires_ms > ?"
                ),
                (b(t.as_bytes()), b(a.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
        row.as_ref().map(row::link).transpose()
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
            let mut c = self.conn().await?;
            c.exec_drop(
                format!(
                    "UPDATE device_links SET {col} = ?
                     WHERE tenant_id = ? AND account_id = ? AND link_id = ? AND expires_ms > ? AND {col} IS NULL{after}"
                ),
                (b(&value), b(t.as_bytes()), b(a.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
        })
        .await
    }

    async fn link_delete(&self, t: TenantId, a: AccountId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("link_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM device_links WHERE tenant_id = ? AND account_id = ? AND link_id = ?",
                (b(t.as_bytes()), b(a.as_bytes()), b(&id)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
        })
        .await
    }

    async fn ask_create(&self, t: TenantId, ask: ContactAsk, max_open: u32, now_ms: i64) -> Result<bool, StoreError> {
        retried("ask_create", || async {
            let mut tx = self.write_tx().await?;
            let (tb, ob) = (b(t.as_bytes()), b(ask.owner.as_bytes()));
            // The owner's row in account_identities orders concurrent asks of one account.
            tx.exec_drop(
                "SELECT 1 FROM account_identities WHERE tenant_id = ? AND account_id = ? FOR UPDATE",
                (tb.clone(), ob.clone()),
            )
            .await
            .my()?;
            tx.exec_drop(
                "DELETE FROM contact_asks WHERE tenant_id = ? AND account_id = ? AND expires_ms <= ?",
                (tb.clone(), ob.clone(), int(now_ms)),
            )
            .await
            .my()?;
            let open: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM contact_asks WHERE tenant_id = ? AND account_id = ?",
                    (tb.clone(), ob.clone()),
                )
                .await
                .my()?;
            if open.unwrap_or(0) >= i64::from(max_open) {
                tx.rollback().await.my()?;
                return Ok(false);
            }
            let l = &ask.link;
            tx.exec_drop(
                "INSERT IGNORE INTO contact_asks
                 (tenant_id, link_id, account_id, contact_id, public, commitment, created_ms, expires_ms, pq)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tb,
                    b(&l.id),
                    ob,
                    b(ask.contact.as_bytes()),
                    b(&l.public),
                    b(&l.commitment),
                    int(l.created_ms),
                    int(l.expires_ms),
                    l.pq.as_deref().map(b),
                ),
            )
            .await
            .my()?;
            let n = tx.affected_rows();
            tx.commit().await.my()?;
            Ok(n == 1)
        })
        .await
    }

    async fn asks(&self, t: TenantId, a: AccountId, now_ms: i64) -> Result<Vec<ContactAsk>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks
                     WHERE tenant_id = ? AND (account_id = ? OR contact_id = ?) AND expires_ms > ?
                     ORDER BY created_ms, link_id"
                ),
                (b(t.as_bytes()), b(a.as_bytes()), b(a.as_bytes()), int(now_ms)),
            )
            .await
            .my()?;
        rows.iter().map(row::contact_ask).collect()
    }

    async fn ask(&self, t: TenantId, id: [u8; 16], now_ms: i64) -> Result<Option<ContactAsk>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                format!(
                    "SELECT {ASK_COLUMNS} FROM contact_asks WHERE tenant_id = ? AND link_id = ? AND expires_ms > ?"
                ),
                (b(t.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
        row.as_ref().map(row::contact_ask).transpose()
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
            let mut c = self.conn().await?;
            c.exec_drop(
                format!(
                    "UPDATE contact_asks SET {col} = ?
                     WHERE tenant_id = ? AND link_id = ? AND expires_ms > ? AND {col} IS NULL{after}"
                ),
                (b(&value), b(t.as_bytes()), b(&id), int(now_ms)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
        })
        .await
    }

    async fn ask_delete(&self, t: TenantId, id: [u8; 16]) -> Result<bool, StoreError> {
        retried("ask_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop("DELETE FROM contact_asks WHERE tenant_id = ? AND link_id = ?", (b(t.as_bytes()), b(&id)))
                .await
                .my()?;
            Ok(c.affected_rows() == 1)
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
            let envelope = envelope.clone();
            let mut tx = self.write_tx().await?;
            let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
            // FOR UPDATE: one capped write per account at a time, so the count below holds until the insert.
            let pinned: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ? FOR UPDATE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(RecoveryPut::NotPinned);
            }
            let counts: Option<(i64, i64)> = tx
                .exec_first(
                    "SELECT COUNT(*), COALESCE(SUM(method = ?), 0) FROM account_recovery
                     WHERE tenant_id = ? AND account_id = ? AND method LIKE ?",
                    (method, tb.clone(), ab.clone(), format!("{prefix}%")),
                )
                .await
                .my()?;
            let (held, this) = counts.unwrap_or((0, 0));
            if this == 0 && held >= i64::from(max) {
                return Ok(RecoveryPut::Full);
            }
            tx.exec_drop(
                "INSERT INTO account_recovery (tenant_id, account_id, method, envelope) VALUES (?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE envelope = new.envelope",
                (tb, ab, method, Value::Bytes(envelope)),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(RecoveryPut::Stored)
        })
        .await
    }

    async fn identity_repin(&self, t: TenantId, a: AccountId, repin: NewIdentity) -> Result<IdentityRepin, StoreError> {
        retried("identity_repin", || async {
            let repin = repin.clone();
            let mut tx = self.write_tx().await?;
            let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
            // FOR UPDATE: one re-pin (or capped recovery write) per account at a time.
            let pinned: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ? FOR UPDATE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if pinned.as_deref() != Some(repin.old.as_slice()) {
                return Ok(IdentityRepin::NotPinned);
            }
            tx.exec_drop(
                "UPDATE account_identities SET identity = ? WHERE tenant_id = ? AND account_id = ?",
                (b(&repin.new), tb.clone(), ab.clone()),
            )
            .await
            .my()?;
            tx.exec_drop(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES (?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE card = new.card",
                (tb.clone(), ab.clone(), Value::Bytes(repin.card)),
            )
            .await
            .my()?;
            tx.exec_drop(
                "DELETE FROM account_recovery WHERE tenant_id = ? AND account_id = ?",
                (tb.clone(), ab.clone()),
            )
            .await
            .my()?;
            let active: Vec<Vec<u8>> = tx
                .exec(
                    "SELECT device_id FROM devices
                     WHERE tenant_id = ? AND account_id = ? AND revoked_ms IS NULL ORDER BY device_id FOR UPDATE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            let mut revoked = Vec::new();
            for d in active {
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(d.as_slice()).map_err(|_| corrupt("device id"))?);
                if repin.keep.contains(&device) {
                    continue;
                }
                tx.exec_drop(
                    "UPDATE devices SET revoked_ms = ? WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                    (repin.now_ms, tb.clone(), ab.clone(), b(device.as_bytes())),
                )
                .await
                .my()?;
                tx.exec_drop(
                    "DELETE FROM sessions WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                    (tb.clone(), ab.clone(), b(device.as_bytes())),
                )
                .await
                .my()?;
                if let Some((_, events)) = repin.events.iter().find(|(d, _)| *d == device) {
                    insert_events(&mut tx, t, SpaceId::nil(), events, |_| Seq::ZERO).await?;
                }
                revoked.push(device);
            }
            let seq: Option<i64> = tx
                .exec_first(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM identity_changes WHERE tenant_id = ? AND account_id = ?",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            tx.exec_drop(
                "INSERT INTO identity_changes
                     (tenant_id, account_id, seq, old_identity, new_identity, statement, signed, created_ms)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tb,
                    ab,
                    seq.unwrap_or(1),
                    b(&repin.old),
                    b(&repin.new),
                    Value::Bytes(repin.statement),
                    repin.signed,
                    repin.now_ms,
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(IdentityRepin::Repinned { revoked })
        })
        .await
    }

    async fn identity_changes(&self, t: TenantId, a: AccountId) -> Result<Vec<StoredIdentityChange>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<IdentityRow> = c
            .exec(
                "SELECT old_identity, new_identity, statement, signed, created_ms FROM identity_changes
                 WHERE tenant_id = ? AND account_id = ? ORDER BY seq",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        let key = |v: Vec<u8>| <[u8; 32]>::try_from(v.as_slice()).map_err(|_| corrupt("identity key"));
        rows.into_iter()
            .map(|(old, new, statement, signed, created_ms)| {
                Ok(StoredIdentityChange { old: key(old)?, new: key(new)?, statement, signed, created_ms })
            })
            .collect()
    }

    async fn recovery_list(
        &self,
        t: TenantId,
        a: AccountId,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let mut c = self.conn().await?;
        c.exec(
            "SELECT method, envelope FROM account_recovery
             WHERE tenant_id = ? AND account_id = ? AND method LIKE ? ORDER BY method",
            (b(t.as_bytes()), b(a.as_bytes()), format!("{prefix}%")),
        )
        .await
        .my()
    }

    async fn recovery_delete(&self, t: TenantId, a: AccountId, method: &str) -> Result<bool, StoreError> {
        retried("recovery_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM account_recovery WHERE tenant_id = ? AND account_id = ? AND method = ?",
                (b(t.as_bytes()), b(a.as_bytes()), method),
            )
            .await
            .my()?;
            Ok(c.affected_rows() > 0)
        })
        .await
    }

    async fn recovery(&self, t: TenantId, a: AccountId, method: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let mut c = self.conn().await?;
        c.exec_first(
            "SELECT envelope FROM account_recovery WHERE tenant_id = ? AND account_id = ? AND method = ?",
            (b(t.as_bytes()), b(a.as_bytes()), method),
        )
        .await
        .my()
    }

    async fn account_card_set(
        &self,
        t: TenantId,
        a: AccountId,
        identity: [u8; 32],
        card: Vec<u8>,
    ) -> Result<bool, StoreError> {
        retried("account_card_set", || async {
            let card = card.clone();
            let mut tx = self.write_tx().await?;
            let (tb, ab) = (b(t.as_bytes()), b(a.as_bytes()));
            let pinned: Option<Vec<u8>> = tx
                .exec_first(
                    "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ?",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            if pinned.as_deref() != Some(identity.as_slice()) {
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT INTO account_cards (tenant_id, account_id, card) VALUES (?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE card = new.card",
                (tb, ab, Value::Bytes(card)),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn account_identity(&self, t: TenantId, a: AccountId) -> Result<Option<[u8; 32]>, StoreError> {
        let mut c = self.conn().await?;
        let k: Option<Vec<u8>> = c
            .exec_first(
                "SELECT identity FROM account_identities WHERE tenant_id = ? AND account_id = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        k.map(|k| <[u8; 32]>::try_from(k.as_slice()).map_err(|_| corrupt("identity key"))).transpose()
    }

    async fn account_card(&self, t: TenantId, a: AccountId) -> Result<Option<Vec<u8>>, StoreError> {
        let mut c = self.conn().await?;
        c.exec_first(
            "SELECT card FROM account_cards WHERE tenant_id = ? AND account_id = ?",
            (b(t.as_bytes()), b(a.as_bytes())),
        )
        .await
        .my()
    }

    async fn identities_page(
        &self,
        t: TenantId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<AccountId>, StoreError> {
        let mut c = self.conn().await?;
        let after = after.as_ref().map_or(&[][..], |a| &a.as_bytes()[..]);
        let rows: Vec<Row> = c
            .exec(
                "SELECT account_id FROM account_identities
                 WHERE tenant_id = ? AND account_id > ? ORDER BY account_id LIMIT ?",
                (b(t.as_bytes()), b(after), int(limit)),
            )
            .await
            .my()?;
        rows.iter().map(|r| Columns::id(r, 0, AccountId::from_slice, "account id")).collect()
    }

    async fn account_by_identity(&self, t: TenantId, identity: [u8; 32]) -> Result<Option<AccountId>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                // An identity the account moved away from still names it.
                "SELECT account_id FROM (
                     SELECT account_id, 0 AS earlier, created_ms FROM account_identities
                      WHERE tenant_id = ? AND identity = ?
                     UNION ALL
                     SELECT account_id, 1 AS earlier, created_ms FROM identity_changes
                      WHERE tenant_id = ? AND old_identity = ?
                 ) named ORDER BY earlier, created_ms LIMIT 1",
                (b(t.as_bytes()), b(&identity), b(t.as_bytes()), b(&identity)),
            )
            .await
            .my()?;
        row.map(|r| Columns::id(&r, 0, AccountId::from_slice, "account id")).transpose()
    }

    async fn key_append(&self, t: TenantId, s: SpaceId, batch: KeyBatch) -> Result<KeyAppend, StoreError> {
        retried("key_append", || async {
            let mut tx = self.write_tx().await?;
            // The space row's lock orders key appends like change commits.
            let space_head = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?.seq;
            let indexes: Vec<Value> = batch.events.iter().filter_map(|e| e.member_index.map(u)).collect();
            if !indexes.is_empty() {
                let sql = format!(
                    "SELECT 1 FROM key_events WHERE tenant_id = ? AND space_id = ? AND member_index IN ({}) LIMIT 1",
                    vec!["?"; indexes.len()].join(",")
                );
                let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
                p.extend(indexes);
                if tx.exec_first::<i64, _, _>(sql, p).await.my()?.is_some() {
                    return Ok(KeyAppend::IndexTaken);
                }
            }
            if let Some(after) = batch.policy_after {
                let newest: Option<i64> = tx
                    .exec_first(
                        "SELECT coalesce(max(seq), 0) FROM key_events WHERE tenant_id = ? AND space_id = ? AND kind = ?",
                        (b(t.as_bytes()), b(s.as_bytes()), int(KeyEventKind::Policy.code())),
                    )
                    .await
                    .my()?;
                if u64::try_from(newest.unwrap_or(0)).ok() != Some(after.0) {
                    return Ok(KeyAppend::IndexTaken);
                }
            }
            let head = key_head(&mut tx, t, s).await?;
            let mut seqs = Vec::with_capacity(batch.events.len());
            for (n, e) in batch.events.iter().enumerate() {
                let seq = head + 1 + i64::try_from(n).unwrap_or(i64::MAX);
                tx.exec_drop(
                    "INSERT INTO key_events
                     (tenant_id, space_id, seq, kind, member_index, recipient, sender, epoch, payload, created_ms)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        b(t.as_bytes()),
                        b(s.as_bytes()),
                        int(seq),
                        int(e.kind.code()),
                        e.member_index.map_or(Value::NULL, u),
                        opt_b(e.recipient.as_ref().map(|a| &a.as_bytes()[..])),
                        b(e.sender.as_bytes()),
                        int(e.epoch),
                        b(&e.payload),
                        int(e.created_ms),
                    ],
                )
                .await
                .my()?;
                #[allow(clippy::cast_sign_loss)]
                seqs.push(Seq(seq as u64));
            }
            set_parent(&mut tx, t, s, batch.parent).await?;
            upsert_members(&mut tx, t, s, &batch.members).await?;
            insert_events(&mut tx, t, s, &batch.outbox, |_| space_head).await?;
            // The account feed lists the space again, so a member offline meanwhile learns of the new key events.
            let moved = concat!("UPDATE spaces SET changed_ms = ", now_ms!(), " WHERE tenant_id = ? AND space_id = ?");
            tx.exec_drop(moved, (b(t.as_bytes()), b(s.as_bytes()))).await.my()?;
            tx.commit().await.my()?;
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
        limit: u32,
    ) -> Result<KeyPage, StoreError> {
        let mut tx = self.read_tx().await?;
        let head = key_head(&mut tx, t, s).await?;
        let rows: Vec<Row> = tx
            .exec(
                fitting(
                    "e.seq, e.kind, e.epoch, e.payload",
                    "SELECT seq, LENGTH(payload) AS len FROM key_events
                     WHERE tenant_id = ? AND space_id = ? AND seq > ? AND seq <= ?
                       AND (recipient IS NULL OR recipient = ?)
                     ORDER BY seq LIMIT ?",
                    "seq",
                    "JOIN key_events e ON e.tenant_id = ? AND e.space_id = ? AND e.seq = q.seq",
                ),
                vec![
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    u(after.0),
                    int(head),
                    b(a.as_bytes()),
                    int(i64::from(limit) + 1),
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    int(PAGE_BYTES),
                ],
            )
            .await
            .my()?;
        tx.commit().await.my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(row::key_page(
            rows.iter().map(row::key_event).collect::<Result<_, _>>()?,
            limit,
            cut(&rows)?,
            Seq((head as u64).max(after.0)),
        ))
    }

    async fn membership_log(&self, t: TenantId, s: SpaceId) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut c = self.conn().await?;
        c.exec(
            "SELECT payload FROM key_events WHERE tenant_id = ? AND space_id = ? AND member_index IS NOT NULL
             ORDER BY member_index",
            (b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()
    }

    async fn key_event_last(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        epoch: Option<u32>,
    ) -> Result<Option<StoredKeyEvent>, StoreError> {
        let mut c = self.conn().await?;
        let (sql, mut args) = (
            "SELECT seq, kind, epoch, payload FROM key_events WHERE tenant_id = ? AND space_id = ? AND kind = ?",
            vec![b(t.as_bytes()), b(s.as_bytes()), int(kind.code())],
        );
        let sql = match epoch {
            Some(e) => {
                args.push(int(e));
                format!("{sql} AND epoch = ? ORDER BY seq DESC LIMIT 1")
            }
            None => format!("{sql} ORDER BY seq DESC LIMIT 1"),
        };
        let rows: Vec<Row> = c.exec(sql, args).await.my()?;
        rows.first().map(row::key_event).transpose()
    }

    async fn key_event_count(
        &self,
        t: TenantId,
        s: SpaceId,
        kind: KeyEventKind,
        sender: AccountId,
        since_ms: i64,
    ) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        let n: Option<i64> = c
            .exec_first(
                "SELECT count(*) FROM key_events
                 WHERE tenant_id = ? AND space_id = ? AND kind = ? AND sender = ? AND created_ms >= ?",
                vec![b(t.as_bytes()), b(s.as_bytes()), int(kind.code()), b(sender.as_bytes()), int(since_ms)],
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(n.unwrap_or(0).max(0) as u64)
    }

    async fn key_head(&self, t: TenantId, s: SpaceId) -> Result<Seq, StoreError> {
        #[allow(clippy::cast_sign_loss)]
        Ok(Seq(key_head(&mut self.conn().await?, t, s).await? as u64))
    }

    async fn put_mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32, tree: &[u8]) -> Result<(), StoreError> {
        retried("put_mls_tree", || async {
            let mut tx = self.write_tx().await?;
            let (tb, sb, e) = (b(t.as_bytes()), b(s.as_bytes()), i64::from(epoch));
            tx.exec_drop(
                "INSERT INTO mls_trees (tenant_id, space_id, epoch, tree) VALUES (?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE tree = new.tree",
                (tb.clone(), sb.clone(), e, Value::Bytes(tree.to_vec())),
            )
            .await
            .my()?;
            tx.exec_drop(
                "DELETE FROM mls_trees WHERE tenant_id = ? AND space_id = ? AND epoch <= ?",
                (tb, sb, e - i64::from(MLS_TREES_KEPT)),
            )
            .await
            .my()?;
            tx.commit().await.my()
        })
        .await
    }

    async fn mls_tree(&self, t: TenantId, s: SpaceId, epoch: u32) -> Result<Option<Vec<u8>>, StoreError> {
        let mut c = self.conn().await?;
        c.exec_first(
            "SELECT tree FROM mls_trees WHERE tenant_id = ? AND space_id = ? AND epoch = ?",
            (b(t.as_bytes()), b(s.as_bytes()), i64::from(epoch)),
        )
        .await
        .my()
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
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "UPDATE devices SET revoked_ms = ?
                 WHERE tenant_id = ? AND account_id = ? AND device_id = ? AND revoked_ms IS NULL",
                (int(now_ms), b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes())),
            )
            .await
            .my()?;
            let revoked = tx.affected_rows() > 0;
            tx.exec_drop(
                "DELETE FROM push_targets WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes())),
            )
            .await
            .my()?;
            if revoked {
                insert_events(&mut tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
            }
            tx.commit().await.my()?;
            Ok(revoked)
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
            let window_key = window_key.clone();
            let mut tx = self.write_tx().await?;
            let mut n = u64::from(existed);
            // Spaces first, then the account's totals: the order every write takes their locks in.
            tx.exec_drop(
                "UPDATE spaces SET account_id = NULL WHERE tenant_id = ? AND account_id = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            n += tx.affected_rows();
            for table in ACCOUNT_TABLES {
                tx.exec_drop(
                    format!("DELETE FROM {table} WHERE tenant_id = ? AND account_id = ?"),
                    (b(t.as_bytes()), b(a.as_bytes())),
                )
                .await
                .my()?;
                n += tx.affected_rows();
            }
            let gone: Vec<(String, bool, i64)> = tx
                .exec(
                    "SELECT stream, TRUE, version FROM windows WHERE tenant_id = ? AND `key` = ? ORDER BY stream",
                    (b(t.as_bytes()), window_key.as_str()),
                )
                .await
                .my()?;
            raise_windows(&mut tx, t, &gone).await?;
            tx.exec_drop("DELETE FROM windows WHERE tenant_id = ? AND `key` = ?", (b(t.as_bytes()), window_key))
                .await
                .my()?;
            n += tx.affected_rows();
            tx.exec_drop(
                "UPDATE blobs SET account_id = NULL WHERE tenant_id = ? AND account_id = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            n += tx.affected_rows();
            tx.exec_drop(
                "DELETE FROM space_invites WHERE tenant_id = ? AND claimed_by = ?",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            n += tx.affected_rows();
            // Its devices stay bound, to no account, so no other account takes their ids.
            tx.exec_drop(
                "UPDATE space_authors SET account_id = ? WHERE tenant_id = ? AND account_id = ?",
                (b(AccountId::nil().as_bytes()), b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            n += tx.affected_rows();
            // Its uploads no space holds yet stay bound, to no account, so nobody takes their bytes before collection.
            tx.exec_drop(
                "UPDATE blob_uploaders SET account_id = ? WHERE tenant_id = ? AND account_id = ?",
                (b(AccountId::nil().as_bytes()), b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
            n += tx.affected_rows();
            if n > 0 {
                insert_events(&mut tx, t, SpaceId::nil(), &events, |_| Seq::ZERO).await?;
            }
            tx.commit().await.my()?;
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
            let mut tx = self.write_tx().await?;
            let key = (b(t.as_bytes()), b(a.as_bytes()), b(p.device.as_bytes()));
            // The device's row serialises puts to its targets, so two can't both pass the cap.
            let _: Option<i64> = tx
                .exec_first(
                    "SELECT 1 FROM devices WHERE tenant_id = ? AND account_id = ? AND device_id = ? FOR UPDATE",
                    key.clone(),
                )
                .await
                .my()?;
            let others: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM push_targets
                     WHERE tenant_id = ? AND account_id = ? AND device_id = ? AND target_id <> ?",
                    (key.0.clone(), key.1.clone(), key.2.clone(), Value::from(p.id.as_str())),
                )
                .await
                .my()?;
            if others.unwrap_or(0) >= i64::from(max_per_device) {
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT INTO push_targets (tenant_id, account_id, device_id, target_id, platform, token, topic, kind,
                                           updated_ms)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE platform = new.platform, token = new.token, topic = new.topic, kind = new.kind,
                     updated_ms = new.updated_ms",
                (
                    key.0,
                    key.1,
                    key.2,
                    Value::from(p.id.as_str()),
                    Value::from(p.platform.as_str()),
                    Value::from(p.token.as_str()),
                    Value::from(p.topic.as_deref()),
                    Value::from(p.kind.as_str()),
                    int(p.updated_ms),
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn push_target_delete(&self, t: TenantId, a: AccountId, d: DeviceId, id: &str) -> Result<bool, StoreError> {
        retried("push_target_delete", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM push_targets WHERE tenant_id = ? AND account_id = ? AND device_id = ? AND target_id = ?",
                (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes()), Value::from(id)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() > 0)
        })
        .await
    }

    async fn push_targets(&self, t: TenantId, a: AccountId) -> Result<Vec<PushTarget>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {PUSH_COLUMNS} FROM push_targets WHERE tenant_id = ? AND account_id = ?
                     ORDER BY device_id, target_id"
                ),
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        rows.iter().map(row::push_target).collect()
    }

    async fn notify_enqueue(&self, t: TenantId, payload: Vec<u8>, now_ms: i64) -> Result<u64, StoreError> {
        retried("notify_enqueue", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES (?, ?, ?, ?)",
                (b(t.as_bytes()), int(now_ms), int(now_ms), b(&payload)),
            )
            .await
            .my()?;
            c.last_insert_id().ok_or_else(|| corrupt("notify job id"))
        })
        .await
    }

    async fn notify_lease(&self, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<NotifyJob>, StoreError> {
        retried("notify_lease", || async {
            let mut tx = self.write_tx().await?;
            let ids: Vec<i64> = tx
                .exec(
                    "SELECT job_id FROM notify_jobs WHERE due_ms <= ? ORDER BY due_ms, job_id LIMIT ?
                     FOR UPDATE SKIP LOCKED",
                    (int(now_ms), int(limit)),
                )
                .await
                .my()?;
            if ids.is_empty() {
                tx.commit().await.my()?;
                return Ok(Vec::new());
            }
            let list = ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
            tx.exec_drop(
                format!("UPDATE notify_jobs SET due_ms = ?, attempts = attempts + 1 WHERE job_id IN ({list})"),
                (int(now_ms.saturating_add(lease_ms)),),
            )
            .await
            .my()?;
            let rows: Vec<Row> = tx
                .query(format!("SELECT {NOTIFY_COLUMNS} FROM notify_jobs WHERE job_id IN ({list}) ORDER BY job_id"))
                .await
                .my()?;
            tx.commit().await.my()?;
            rows.iter().map(row::notify_job).collect()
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
            let mut tx = self.tx(TxOpts::default()).await?;
            tx.exec_drop("DELETE FROM notify_jobs WHERE job_id = ?", (int(sql_u64(id)),)).await.my()?;
            let gone = tx.affected_rows() > 0;
            if gone && !events.is_empty() {
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.my()?;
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
        retried("notify_retry", || async {
            let mut tx = self.tx(TxOpts::default()).await?;
            tx.exec_drop(
                "UPDATE notify_jobs SET due_ms = ?, payload = ? WHERE job_id = ?",
                (int(due_ms), b(&payload), int(sql_u64(id))),
            )
            .await
            .my()?;
            let found = tx.affected_rows() > 0;
            if found && !events.is_empty() {
                let head = read_space(&mut tx, t, s, false).await?.map_or(Seq::ZERO, |i| i.seq);
                insert_events(&mut tx, t, s, &events, |_| head).await?;
            }
            tx.commit().await.my()?;
            Ok(found)
        })
        .await
    }

    async fn scheduled_put(&self, s: &ScheduledNotify, max_per_account: u32) -> Result<bool, StoreError> {
        retried("scheduled_put", || async {
            // Repeatable read, not the usual read committed: only then does the locking read below take the gap where
            // the account's rows go too (next-key locks), so two puts, even to an account with none yet, can't both
            // pass the cap. Two at once may deadlock instead; the loser runs again (`retried`).
            let mut o = TxOpts::default();
            o.with_isolation_level(IsolationLevel::RepeatableRead);
            let mut tx = self.tx(o).await?;
            let (tb, ab) = (b(s.tenant.as_bytes()), b(s.account.as_bytes()));
            let _: Vec<String> = tx
                .exec(
                    "SELECT name FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? FOR UPDATE",
                    (tb.clone(), ab.clone()),
                )
                .await
                .my()?;
            let others: Option<i64> = tx
                .exec_first(
                    "SELECT COUNT(*) FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? AND name <> ?",
                    (tb.clone(), ab.clone(), Value::from(s.name.as_str())),
                )
                .await
                .my()?;
            if others.unwrap_or(0) >= i64::from(max_per_account) {
                return Ok(false);
            }
            tx.exec_drop(
                "INSERT INTO scheduled_notify (tenant_id, account_id, name, space_id, due_ms, silence_ms, generation,
                                               created_ms, payload, channel, heard_ms)
                 VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE space_id = new.space_id, due_ms = new.due_ms, silence_ms = new.silence_ms,
                     generation = scheduled_notify.generation + 1, payload = new.payload, channel = new.channel,
                     heard_ms = new.heard_ms",
                (
                    tb,
                    ab,
                    Value::from(s.name.as_str()),
                    b(s.space.as_bytes()),
                    int(s.due_ms),
                    int(s.silence_ms),
                    int(s.created_ms),
                    b(&s.payload),
                    s.channel.as_deref().map_or(Value::NULL, Value::from),
                    int(s.heard_ms),
                ),
            )
            .await
            .my()?;
            tx.commit().await.my()?;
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
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                format!(
                    "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? AND name = ?"
                ),
                (b(t.as_bytes()), b(a.as_bytes()), Value::from(name)),
            )
            .await
            .my()?;
        row.as_ref().map(row::scheduled).transpose()
    }

    async fn scheduled_list(&self, t: TenantId, a: AccountId) -> Result<Vec<ScheduledNotify>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                format!(
                    "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? ORDER BY name"
                ),
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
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
            let mut c = self.conn().await?;
            c.exec_drop(
                "UPDATE scheduled_notify SET due_ms = ?, generation = generation + 1
                 WHERE tenant_id = ? AND account_id = ? AND name = ? AND generation = ?",
                (int(due_ms), b(t.as_bytes()), b(a.as_bytes()), Value::from(name), int(generation)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() > 0)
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
            let mut c = self.conn().await?;
            let key = (b(t.as_bytes()), b(a.as_bytes()), b(space.as_bytes()), Value::from(channel));
            c.exec_drop(
                "UPDATE scheduled_notify SET heard_ms = ?
                 WHERE tenant_id = ? AND account_id = ? AND space_id = ? AND channel = ? AND silence_ms > 0
                   AND heard_ms < ?",
                (int(heard_ms), key.0.clone(), key.1.clone(), key.2.clone(), key.3.clone(), int(heard_ms)),
            )
            .await
            .my()?;
            let shortest: Option<Option<i64>> = c
                .exec_first(
                    "SELECT CAST(min(silence_ms) AS SIGNED) FROM scheduled_notify
                     WHERE tenant_id = ? AND account_id = ? AND space_id = ? AND channel = ? AND silence_ms > 0",
                    key,
                )
                .await
                .my()?;
            Ok(shortest.flatten())
        })
        .await
    }

    async fn scheduled_cancel(&self, t: TenantId, a: AccountId, name: &str) -> Result<bool, StoreError> {
        retried("scheduled_cancel", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? AND name = ?",
                (b(t.as_bytes()), b(a.as_bytes()), Value::from(name)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() > 0)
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
            let mut tx = self.write_tx().await?;
            let rows: Vec<Row> = tx
                .exec(
                    format!(
                        "SELECT {SCHEDULED_COLUMNS} FROM scheduled_notify WHERE due_ms <= ? ORDER BY due_ms LIMIT ?
                         FOR UPDATE SKIP LOCKED"
                    ),
                    (int(now_ms), int(limit)),
                )
                .await
                .my()?;
            let mut due = rows.iter().map(row::scheduled).collect::<Result<Vec<_>, _>>()?;
            let until = now_ms.saturating_add(lease_ms);
            for s in &mut due {
                tx.exec_drop(
                    "UPDATE scheduled_notify SET due_ms = ? WHERE tenant_id = ? AND account_id = ? AND name = ?",
                    (int(until), b(s.tenant.as_bytes()), b(s.account.as_bytes()), Value::from(s.name.as_str())),
                )
                .await
                .my()?;
                s.due_ms = until;
            }
            tx.commit().await.my()?;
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
        retried("scheduled_fire", || async {
            let notify = notify.clone();
            let mut tx = self.write_tx().await?;
            tx.exec_drop(
                "DELETE FROM scheduled_notify WHERE tenant_id = ? AND account_id = ? AND name = ? AND generation = ?
                   AND heard_ms + silence_ms <= ?",
                (b(t.as_bytes()), b(a.as_bytes()), Value::from(name), int(generation), int(now_ms)),
            )
            .await
            .my()?;
            if tx.affected_rows() == 0 {
                return Ok(false);
            }
            if let Some(payload) = notify {
                tx.exec_drop(
                    "INSERT INTO notify_jobs (tenant_id, created_ms, due_ms, payload) VALUES (?, ?, ?, ?)",
                    (b(t.as_bytes()), int(now_ms), int(now_ms), b(&payload)),
                )
                .await
                .my()?;
            }
            tx.commit().await.my()?;
            Ok(true)
        })
        .await
    }

    async fn device_key(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        let mut c = self.conn().await?;
        let key: Option<Vec<u8>> = c
            .exec_first(
                "SELECT sign_key FROM devices
                 WHERE tenant_id = ? AND account_id = ? AND device_id = ? AND revoked_ms IS NULL",
                (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes())),
            )
            .await
            .my()?;
        key.map(|k| <[u8; 32]>::try_from(k.as_slice()).map_err(|_| corrupt("device key"))).transpose()
    }

    async fn space_authors(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        let mut c = self.conn().await?;
        let after = after.map_or_else(Vec::new, |d| d.as_bytes().to_vec());
        let rows: Vec<Row> = c
            .exec(
                "SELECT device_id, account_id FROM space_authors
                 WHERE tenant_id = ? AND space_id = ? AND device_id > ? AND account_id <> ? ORDER BY device_id LIMIT ?",
                (b(t.as_bytes()), b(s.as_bytes()), after, b(AccountId::nil().as_bytes()), limit),
            )
            .await
            .my()?;
        rows.iter().map(space_author).collect()
    }

    async fn space_authors_of(
        &self,
        t: TenantId,
        s: SpaceId,
        devices: &[DeviceId],
    ) -> Result<Vec<SpaceAuthor>, StoreError> {
        let mut c = self.conn().await?;
        Ok(authors_of(&mut c, t, s, devices).await?.into_iter().filter(|a| a.account != AccountId::nil()).collect())
    }

    async fn account_devices(&self, t: TenantId, a: AccountId) -> Result<Vec<AccountDevice>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<DeviceRow> = c
            .exec(
                "SELECT device_id, cert, created_ms, revoked_ms FROM devices
                 WHERE tenant_id = ? AND account_id = ? ORDER BY created_ms, device_id",
                (b(t.as_bytes()), b(a.as_bytes())),
            )
            .await
            .my()?;
        rows.into_iter()
            .map(|(d, cert, created_ms, revoked_ms)| {
                let device =
                    DeviceId::from_bytes(<[u8; 16]>::try_from(d.as_slice()).map_err(|_| corrupt("device id"))?);
                Ok(AccountDevice { device, cert, created_ms, revoked_ms })
            })
            .collect()
    }

    async fn device(&self, t: TenantId, a: AccountId, d: DeviceId) -> Result<Option<StoredDevice>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<(Vec<u8>, Option<i64>)> = c
            .exec_first(
                "SELECT sign_key, revoked_ms FROM devices WHERE tenant_id = ? AND account_id = ? AND device_id = ?",
                (b(t.as_bytes()), b(a.as_bytes()), b(d.as_bytes())),
            )
            .await
            .my()?;
        row.map(|(k, revoked_ms)| {
            let sign_key = <[u8; 32]>::try_from(k.as_slice()).map_err(|_| corrupt("device key"))?;
            Ok(StoredDevice { sign_key, revoked_ms })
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
            let mut tx = self.write_tx().await?;
            let list = teisync_storage::window_ids(ids);
            // Read first: MySQL refuses a subquery on the table a statement writes.
            let everyones: Option<i64> = if key.is_empty() {
                None
            } else {
                tx.exec_first(
                    "SELECT version FROM windows WHERE tenant_id = ? AND stream = ? AND `key` = ''",
                    (b(t.as_bytes()), stream),
                )
                .await
                .my()?
            };
            let first = now_ms.max(everyones.unwrap_or(0) + 1);
            tx.exec_drop(
                "INSERT INTO windows (tenant_id, stream, `key`, space_id, version, ids, updated_ms)
                 VALUES (?, ?, ?, ?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE space_id = new.space_id, ids = new.ids, updated_ms = new.updated_ms,
                     version = CASE WHEN windows.version < ? THEN greatest(windows.version + 1, new.version)
                                    ELSE windows.version + 1 END",
                (
                    b(t.as_bytes()),
                    stream,
                    key,
                    b(s.as_bytes()),
                    int(first),
                    Value::Bytes(list),
                    int(now_ms),
                    int(WINDOW_VERSIONS_FROM),
                ),
            )
            .await
            .my()?;
            let version: i64 = tx
                .exec_first(
                    "SELECT version FROM windows WHERE tenant_id = ? AND stream = ? AND `key` = ?",
                    (b(t.as_bytes()), stream, key),
                )
                .await
                .my()?
                .ok_or_else(|| corrupt("window"))?;
            tx.commit().await.my()?;
            #[allow(clippy::cast_sign_loss)]
            Ok(version as u64)
        })
        .await
    }

    async fn window_get(&self, t: TenantId, stream: &str, key: &str) -> Result<Option<StoredWindow>, StoreError> {
        let mut c = self.conn().await?;
        let row: Option<Row> = c
            .exec_first(
                "SELECT space_id, version, ids FROM windows WHERE tenant_id = ? AND stream = ? AND `key` = ?",
                (b(t.as_bytes()), stream, key),
            )
            .await
            .my()?;
        row.map(|r| {
            #[allow(clippy::cast_sign_loss)]
            Ok(StoredWindow {
                space: Columns::id(&r, 0, SpaceId::from_slice, "space id")?,
                version: get::<i64>(&r, 1)? as u64,
                ids: teisync_storage::window_ids_from(&get::<Vec<u8>>(&r, 2)?)?,
            })
        })
        .transpose()
    }

    async fn records(&self, t: TenantId, s: SpaceId, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        read_records(&mut self.conn().await?, t, s, keys).await
    }

    async fn records_within(
        &self,
        t: TenantId,
        s: SpaceId,
        keys: &[RecordKey],
        bytes: u32,
    ) -> Result<Vec<RecordSlot>, StoreError> {
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        // One statement's worth; the keys past it are asked for again.
        let now = &sorted[..sorted.len().min(CHUNK)];
        let Some(last) = now.last() else { return Ok(Vec::new()) };
        let page = format!(
            "SELECT coll, rec, LENGTH(body) AS len FROM records
             WHERE tenant_id = ? AND space_id = ? AND (coll, rec) IN ({})",
            marks(now.len(), 2)
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let mut p = vec![tb.clone(), sb.clone()];
        for k in now {
            p.extend([int(k.coll.0), b(k.rec.as_bytes())]);
        }
        p.extend([tb, sb, int(bytes)]);
        let sql = fitting(RECORD_COLUMNS, &page, "coll, rec", PAGE_RECORDS);
        let rows: Vec<Row> = self.conn().await?.exec(sql, p).await.my()?;
        let found = rows.iter().map(|r| row::record_at(r, 0)).collect::<Result<Vec<_>, _>>()?;
        let upto = if cut(&rows)? { found.last().map(|r| r.key) } else { Some(*last) };
        Ok(row::record_slots(keys, found, upto))
    }

    async fn blob_spaces(&self, t: TenantId, blob: [u8; 16]) -> Result<Vec<SpaceId>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Vec<u8>> = c
            .exec(
                "SELECT space_id FROM blobs WHERE tenant_id = ? AND blob_id = ? ORDER BY space_id",
                (b(t.as_bytes()), b(&blob)),
            )
            .await
            .my()?;
        rows.iter().map(|s| SpaceId::from_slice(s).ok_or_else(|| corrupt("space id"))).collect()
    }

    async fn space_blob_bytes(&self, t: TenantId, s: SpaceId) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        let n: Option<i64> = c
            .exec_first(
                "SELECT CAST(coalesce(sum(size), 0) AS SIGNED) FROM blobs
                 WHERE tenant_id = ? AND space_id = ? AND released_ms IS NULL",
                (b(t.as_bytes()), b(s.as_bytes())),
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(n.unwrap_or(0) as u64)
    }

    async fn tenant_blob_bytes(&self, t: TenantId) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        // A file in several spaces counts once.
        let n: Option<i64> = c
            .exec_first(
                "SELECT CAST(coalesce(sum(size), 0) AS SIGNED) FROM
                   (SELECT max(size) AS size FROM blobs WHERE tenant_id = ? AND released_ms IS NULL GROUP BY blob_id) f",
                (b(t.as_bytes()),),
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        Ok(n.unwrap_or(0) as u64)
    }

    async fn field_key_put(&self, name: FieldKeyName, wrapped: Vec<u8>, now_ms: i64) -> Result<bool, StoreError> {
        retried("field_key_put", || async {
            let (kind, scope) = name.scope.to_parts();
            let mut c = self.conn().await?;
            c.exec_drop(
                "INSERT IGNORE INTO field_keys (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms)
                 VALUES (?, ?, ?, ?, ?, ?)",
                (b(name.tenant.as_bytes()), int(kind), b(&scope), int(name.generation), b(&wrapped), int(now_ms)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() == 1)
        })
        .await
    }

    async fn field_keys(&self, t: TenantId, scope: FieldKeyScope) -> Result<Vec<StoredFieldKey>, StoreError> {
        let (kind, scope) = scope.to_parts();
        let sql = format!(
            "SELECT {} FROM field_keys WHERE tenant_id = ? AND scope_kind = ? AND scope_id = ? ORDER BY generation",
            row::FIELD_KEY_COLUMNS
        );
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c.exec(sql, (b(t.as_bytes()), int(kind), b(&scope))).await.my()?;
        rows.iter().map(row::field_key).collect()
    }

    async fn field_keys_shred(&self, t: TenantId, scope: FieldKeyScope, now_ms: i64) -> Result<Vec<u32>, StoreError> {
        retried("field_keys_shred", || async {
            let (kind, scope) = scope.to_parts();
            let (tb, kind, scope) = (b(t.as_bytes()), int(kind), b(&scope));
            let mut tx = self.write_tx().await?;
            // Waits for a server making the first key right now, so the update below sees it.
            tx.exec_drop(
                "INSERT IGNORE INTO field_keys
                     (tenant_id, scope_kind, scope_id, generation, wrapped, created_ms, shredded_ms)
                 VALUES (?, ?, ?, 1, '', ?, ?)",
                (tb.clone(), kind.clone(), scope.clone(), int(now_ms), int(now_ms)),
            )
            .await
            .my()?;
            tx.exec_drop(
                "UPDATE field_keys SET wrapped = '', shredded_ms = ?
                 WHERE tenant_id = ? AND scope_kind = ? AND scope_id = ? AND shredded_ms = 0",
                (int(now_ms), tb.clone(), kind.clone(), scope.clone()),
            )
            .await
            .my()?;
            let rows: Vec<Row> = tx
                .exec(
                    "SELECT generation FROM field_keys WHERE tenant_id = ? AND scope_kind = ? AND scope_id = ?
                     ORDER BY generation",
                    (tb, kind, scope),
                )
                .await
                .my()?;
            tx.commit().await.my()?;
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
        let sql = format!(
            "SELECT {} FROM field_keys
             WHERE shredded_ms <> 0 AND (tenant_id, scope_kind, scope_id, generation) > (?, ?, ?, ?)
             ORDER BY tenant_id, scope_kind, scope_id, generation LIMIT ?",
            row::FIELD_KEY_NAME_COLUMNS
        );
        let mut c = self.conn().await?;
        let from = (b(after.tenant.as_bytes()), int(kind), b(&scope), int(after.generation), int(limit));
        let rows: Vec<Row> = c.exec(sql, from).await.my()?;
        rows.iter().map(row::field_key_name).collect()
    }

    async fn switch_put(&self, sw: MutationSwitch) -> Result<(), StoreError> {
        let (tenant, version) = row::switch_key(sw.tenant, sw.version);
        retried("switch_put", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "INSERT INTO mutation_switches (tenant_id, name, version, retryable, message, updated_ms)
                 VALUES (?, ?, ?, ?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE
                    retryable = new.retryable, message = new.message, updated_ms = new.updated_ms",
                (b(&tenant), sw.name.as_str(), int(version), sw.retryable, sw.message.as_str(), int(sw.updated_ms)),
            )
            .await
            .my()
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
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM mutation_switches WHERE tenant_id = ? AND name = ? AND version = ?",
                (b(&tenant), name, int(version)),
            )
            .await
            .my()?;
            Ok(c.affected_rows() > 0)
        })
        .await
    }

    async fn switches(&self) -> Result<Vec<MutationSwitch>, StoreError> {
        let sql = format!("SELECT {} FROM mutation_switches ORDER BY tenant_id, name, version", row::SWITCH_COLUMNS);
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c.exec(sql, ()).await.my()?;
        rows.iter().map(row::mutation_switch).collect()
    }

    async fn members(&self, t: TenantId, s: SpaceId) -> Result<Vec<Member>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c
            .exec(
                "SELECT account_id, role, state FROM members WHERE tenant_id = ? AND space_id = ? ORDER BY account_id",
                (b(t.as_bytes()), b(s.as_bytes())),
            )
            .await
            .my()?;
        let own = rows.iter().map(|r| row::member_at(r, 0)).collect::<Result<_, _>>()?;
        Ok(row::with_inherited(own, parent_members(&mut c, t, s, None).await?))
    }

    async fn spaces_page(&self, t: TenantId, after: Option<SpaceId>, limit: u32) -> Result<Vec<SpaceInfo>, StoreError> {
        let mut c = self.conn().await?;
        let after = after.as_ref().map_or(&[][..], |a| &a.as_bytes()[..]);
        let rows: Vec<Row> = c
            .exec(
                "SELECT space_id, kind, mode, status, parent, seq, floor, created, bytes, account_id FROM spaces
                 WHERE tenant_id = ? AND space_id > ? ORDER BY space_id LIMIT ?",
                (b(t.as_bytes()), b(after), int(limit)),
            )
            .await
            .my()?;
        rows.iter().map(|r| row::space_at(r, Columns::id(r, 0, SpaceId::from_slice, "space id")?, 1)).collect()
    }

    async fn members_page(
        &self,
        t: TenantId,
        s: SpaceId,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<Member>, StoreError> {
        let mut c = self.conn().await?;
        let after = after.as_ref().map_or(&[][..], |a| &a.as_bytes()[..]);
        let rows: Vec<Row> = c
            .exec(
                "SELECT account_id, role, state FROM members
                 WHERE tenant_id = ? AND space_id = ? AND account_id > ? ORDER BY account_id LIMIT ?",
                (b(t.as_bytes()), b(s.as_bytes()), b(after), int(limit)),
            )
            .await
            .my()?;
        rows.iter().map(|r| row::member_at(r, 0)).collect()
    }

    async fn space_delete(
        &self,
        t: TenantId,
        s: SpaceId,
        events: Vec<NewOutboxEvent>,
    ) -> Result<Vec<[u8; 16]>, StoreError> {
        retried("space_delete", || async {
            let mut tx = self.write_tx().await?;
            // The row lock waits for a commit in flight; writers that come after find no space.
            let info = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let billed = match info.account {
                Some(a) => Some((a, space_usage(&mut tx, t, s, info.bytes).await?)),
                None => None,
            };
            let key = (b(t.as_bytes()), b(s.as_bytes()));
            let orphans: Vec<Vec<u8>> = tx
                .exec(
                    "SELECT x.blob_id FROM blobs x WHERE x.tenant_id = ? AND x.space_id = ? AND NOT EXISTS
                       (SELECT 1 FROM blobs o WHERE o.tenant_id = x.tenant_id AND o.blob_id = x.blob_id
                          AND o.space_id <> x.space_id)",
                    key.clone(),
                )
                .await
                .my()?;
            let orphans = orphans
                .iter()
                .map(|id| <[u8; 16]>::try_from(id.as_slice()).map_err(|_| corrupt("blob id")))
                .collect::<Result<Vec<_>, _>>()?;
            // Everyone who could reach the space or its children through it loses them (the account feed lists them).
            let old =
                concat!("DELETE FROM space_departures WHERE tenant_id = ? AND at_ms < ", now_ms!(), " - 691200000");
            tx.exec_drop(old, (b(t.as_bytes()),)).await.my()?;
            let depart = concat!(
                "INSERT INTO space_departures (tenant_id, account_id, space_id, at_ms)
                 SELECT * FROM (SELECT DISTINCT m.tenant_id, m.account_id, x.space_id, ",
                now_ms!(),
                " AS at_ms FROM spaces x JOIN members m
                   ON m.tenant_id = x.tenant_id AND (m.space_id = x.space_id OR m.space_id = x.parent)
                 WHERE x.tenant_id = ? AND (x.space_id = ? OR x.parent = ?)) AS d
                 ON DUPLICATE KEY UPDATE at_ms = d.at_ms"
            );
            tx.exec_drop(depart, (b(t.as_bytes()), b(s.as_bytes()), b(s.as_bytes()))).await.my()?;
            let gone: Vec<(String, bool, i64)> = tx
                .exec(
                    "SELECT stream, `key` LIKE 'account:%' AS accounts, max(version) FROM windows
                     WHERE tenant_id = ? AND space_id = ? AND `key` <> '' GROUP BY stream, accounts
                     ORDER BY stream, accounts",
                    key.clone(),
                )
                .await
                .my()?;
            for table in SPACE_TABLES {
                tx.exec_drop(format!("DELETE FROM {table} WHERE tenant_id = ? AND space_id = ?"), key.clone())
                    .await
                    .my()?;
            }
            // After the deletes: `mark_restored` locks device sequences before windows too.
            raise_windows(&mut tx, t, &gone).await?;
            let detach = concat!(
                "UPDATE spaces SET parent = NULL, changed_ms = ",
                now_ms!(),
                " WHERE tenant_id = ? AND parent = ?"
            );
            tx.exec_drop(detach, key).await.my()?;
            // Last: the children's rows above are locked before the account's.
            if let Some((a, held)) = billed {
                let gone: Vec<(i64, i64)> = held.into_iter().map(|(item, n)| (item, -n)).collect();
                add_usage(&mut tx, t, a, &gone).await?;
            }
            insert_events(&mut tx, t, s, &events, |_| head).await?;
            tx.commit().await.my()?;
            Ok(orphans)
        })
        .await
    }

    async fn purge_trash(&self, t: TenantId, before: Hlc) -> Result<u64, StoreError> {
        retried("purge_trash", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM records WHERE tenant_id = ? AND deleted AND EXISTS
                   (SELECT 1 FROM changes c WHERE c.tenant_id = records.tenant_id AND c.space_id = records.space_id
                      AND c.seq = records.seq AND c.hlc < ?)",
                (b(t.as_bytes()), u(before.as_u64())),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn audit_append(&self, e: AuditEntry) -> Result<u64, StoreError> {
        retried("audit_append", || async {
            let e = e.clone();
            let mut c = self.conn().await?;
            c.exec_drop(
                "INSERT INTO admin_audit (at_ms, tenant_id, action, target, request_id, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    int(e.at_ms),
                    opt_b(e.tenant.as_ref().map(|t| &t.as_bytes()[..])),
                    e.action,
                    e.target,
                    e.request_id,
                    e.detail,
                ),
            )
            .await
            .my()?;
            c.last_insert_id().ok_or_else(|| corrupt("audit id"))
        })
        .await
    }

    async fn audit_page(&self, t: Option<TenantId>, after: u64, limit: u32) -> Result<Vec<AuditRecord>, StoreError> {
        let mut c = self.conn().await?;
        let tenant = opt_b(t.as_ref().map(|t| &t.as_bytes()[..]));
        let rows: Vec<Row> = c
            .exec(
                "SELECT id, at_ms, tenant_id, action, target, request_id, detail FROM admin_audit
                 WHERE id > ? AND (? IS NULL OR tenant_id = ?) ORDER BY id LIMIT ?",
                (u(after), tenant.clone(), tenant, int(limit)),
            )
            .await
            .my()?;
        rows.iter()
            .map(|r| {
                let tenant = get::<Option<Vec<u8>>>(r, 2)?
                    .map(|b| TenantId::from_slice(&b).ok_or_else(|| corrupt("tenant id")))
                    .transpose()?;
                let entry = AuditEntry {
                    at_ms: get(r, 1)?,
                    tenant,
                    action: get(r, 3)?,
                    target: get(r, 4)?,
                    request_id: get(r, 5)?,
                    detail: get(r, 6)?,
                };
                #[allow(clippy::cast_sign_loss)] // an auto-increment id
                Ok(AuditRecord { id: get::<i64>(r, 0)? as u64, entry })
            })
            .collect()
    }

    async fn feed_put(&self, feed: &FeedId, spec: &str, now_ms: i64) -> Result<(), StoreError> {
        retried("feed_put", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "INSERT INTO event_feeds (feed, spec, updated_ms) VALUES (?, ?, ?) AS new
                 ON DUPLICATE KEY UPDATE spec = new.spec, updated_ms = new.updated_ms",
                (feed.0.as_str(), spec, int(now_ms)),
            )
            .await
            .my()
        })
        .await
    }

    async fn feed_delete(&self, feed: &FeedId) -> Result<bool, StoreError> {
        retried("feed_delete", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop("DELETE FROM event_feeds WHERE feed = ?", (feed.0.as_str(),)).await.my()?;
            let existed = tx.affected_rows() > 0;
            tx.exec_drop("DELETE FROM outbox WHERE feed = ?", (feed.0.as_str(),)).await.my()?;
            tx.commit().await.my()?;
            Ok(existed)
        })
        .await
    }

    async fn feeds(&self) -> Result<Vec<StoredFeed>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> = c.query("SELECT feed, spec, updated_ms FROM event_feeds ORDER BY feed").await.my()?;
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
        let mut c = self.conn().await?;
        let columns: Vec<String> = OUTBOX_COLUMNS.split(", ").map(|c| format!("o.{c}")).collect();
        let sql = fitting(
            &columns.join(", "),
            "SELECT id, LENGTH(payload) AS len FROM outbox WHERE feed = ? AND state = ? AND id > ? ORDER BY id LIMIT ?",
            "id",
            "JOIN outbox o ON o.id = q.id",
        );
        let p = (feed.0.as_str(), int(state.code()), u(after.0), int(limit), PAGE_BYTES);
        let rows: Vec<Row> = c.exec(sql, p).await.my()?;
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
            let mut tx = self.write_tx().await?;
            // The feed's row serialises leases: each one sees the leases before it.
            let known: Option<i64> =
                tx.exec_first("SELECT 1 FROM event_feeds WHERE feed = ? FOR UPDATE", (feed.0.as_str(),)).await.my()?;
            if known.is_none() {
                return Ok(Vec::new());
            }
            let p = (feed.0.as_str(), int(now_ms), int(now_ms), int(limit), PAGE_BYTES);
            let due: Vec<(i64, i64)> = tx.exec(fitting("q.id", LEASE_DUE, "id", ""), p).await.my()?;
            let ids: Vec<i64> = due.into_iter().map(|(id, _)| id).collect();
            if ids.is_empty() {
                tx.commit().await.my()?;
                return Ok(Vec::new());
            }
            let marks = vec!["?"; ids.len()].join(",");
            let mut p = vec![int(now_ms.saturating_add(lease_ms))];
            p.extend(ids.iter().map(|i| int(*i)));
            tx.exec_drop(format!("UPDATE outbox SET next_ms = ?, attempts = attempts + 1 WHERE id IN ({marks})"), p)
                .await
                .my()?;
            let rows: Vec<Row> = tx
                .exec(
                    format!("SELECT {OUTBOX_COLUMNS} FROM outbox WHERE id IN ({marks}) ORDER BY id"),
                    ids.iter().map(|i| int(*i)).collect::<Vec<_>>(),
                )
                .await
                .my()?;
            tx.commit().await.my()?;
            rows.iter().map(row::outbox_event).collect()
        })
        .await
    }

    async fn outbox_ack(&self, feed: &FeedId, events: &[OutboxPos], now_ms: i64) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        update_pending(&mut c, "state = 1, done_ms = ?", &[int(now_ms)], feed, events).await
    }

    async fn outbox_fail(
        &self,
        feed: &FeedId,
        events: &[OutboxPos],
        retry_at_ms: Option<i64>,
        error: &str,
        now_ms: i64,
    ) -> Result<u64, StoreError> {
        let mut c = self.conn().await?;
        let error = Value::from(outbox_error(error));
        let (set, at) = match retry_at_ms {
            Some(at) => ("next_ms = ?, last_error = ?", at),
            None => ("state = 2, done_ms = ?, last_error = ?", now_ms),
        };
        update_pending(&mut c, set, &[int(at), error], feed, events).await
    }

    async fn outbox_requeue(&self, feed: &FeedId, now_ms: i64) -> Result<u64, StoreError> {
        retried("outbox_requeue", || async {
            let mut c = self.conn().await?;
            c.exec_drop(
                "UPDATE outbox SET state = 0, attempts = 0, next_ms = ?, done_ms = NULL WHERE feed = ? AND state = 2",
                (int(now_ms), feed.0.as_str()),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn outbox_redo(&self, feed: &FeedId, pick: &OutboxPick, now_ms: i64) -> Result<Vec<OutboxPos>, StoreError> {
        if pick.limit == 0 || pick.events.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        let listed = pick.events.as_deref().map_or(String::new(), |e| format!(" AND id IN ({})", outbox_ids(e)));
        let select = format!(
            "SELECT id, tenant_id, space_id FROM outbox WHERE feed = ? AND (state = 2 OR (? AND state = 1)) AND id > ?
               AND (? IS NULL OR id <= ?) AND (? IS NULL OR created_ms >= ?){listed} ORDER BY id LIMIT ? FOR UPDATE"
        );
        let until = pick.until.map(|u| u.0 as i64);
        retried("outbox_redo", || async {
            let mut tx = self.write_tx().await?;
            let p = vec![
                Value::from(feed.0.as_str()),
                Value::from(pick.delivered),
                u(pick.after.0),
                Value::from(until),
                Value::from(until),
                Value::from(pick.since_ms),
                Value::from(pick.since_ms),
                int(pick.limit),
            ];
            let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = tx.exec(select.as_str(), p).await.my()?;
            // Per space: not due while a later event of it is out (leased, or waiting for a retry), so one space's
            // events never go to two consumers at once.
            let mut by_space: std::collections::BTreeMap<(Vec<u8>, Vec<u8>), Vec<i64>> = std::collections::BTreeMap::new();
            for (id, t, s) in &rows {
                by_space.entry((t.clone(), s.clone())).or_default().push(*id);
            }
            for ((t, s), ids) in by_space {
                let held: Option<Option<i64>> = tx
                    .exec_first(
                        "SELECT MAX(next_ms) FROM outbox WHERE feed = ? AND tenant_id = ? AND space_id = ? AND state = 0",
                        (feed.0.as_str(), t, s),
                    )
                    .await
                    .my()?;
                let due = held.flatten().map_or(now_ms, |h| h.max(now_ms));
                for chunk in ids.chunks(CHUNK) {
                    let marks = vec!["?"; chunk.len()].join(",");
                    let mut p = vec![int(due)];
                    p.extend(chunk.iter().map(|i| int(*i)));
                    tx.exec_drop(
                        format!(
                            "UPDATE outbox SET state = 0, attempts = 0, next_ms = ?, done_ms = NULL WHERE id IN ({marks})"
                        ),
                        p,
                    )
                    .await
                    .my()?;
                }
            }
            tx.commit().await.my()?;
            Ok(rows.into_iter().map(|(i, _, _)| OutboxPos(i as u64)).collect())
        })
        .await
    }

    async fn outbox_discard(&self, feed: &FeedId, events: Option<&[OutboxPos]>) -> Result<u64, StoreError> {
        if events.is_some_and(<[OutboxPos]>::is_empty) {
            return Ok(0);
        }
        let listed = events.map_or(String::new(), |e| format!(" AND id IN ({})", outbox_ids(e)));
        retried("outbox_discard", || async {
            let mut c = self.conn().await?;
            c.exec_drop(format!("DELETE FROM outbox WHERE feed = ? AND state = 2{listed}"), (feed.0.as_str(),))
                .await
                .my()?;
            Ok(c.affected_rows())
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
            let mut c = self.conn().await?;
            c.exec_drop(
                "DELETE FROM outbox WHERE feed = ? AND ((state = 1 AND done_ms < ?) OR (state = 2 AND done_ms < ?))
                 ORDER BY id LIMIT ?",
                (feed.0.as_str(), int(delivered_before_ms), int(dead_before_ms), int(limit)),
            )
            .await
            .my()?;
            Ok(c.affected_rows())
        })
        .await
    }

    async fn notify_stats(&self) -> Result<NotifyStats, StoreError> {
        let mut c = self.conn().await?;
        let r: Option<Row> = c
            .query_first(
                "SELECT (SELECT count(*) FROM notify_jobs), (SELECT min(created_ms) FROM notify_jobs), \
                 (SELECT min(due_ms) FROM notify_jobs), (SELECT count(*) FROM scheduled_notify), \
                 (SELECT min(due_ms) FROM scheduled_notify)",
            )
            .await
            .my()?;
        let r = r.ok_or_else(|| corrupt("notify stats"))?;
        Ok(NotifyStats {
            jobs: get::<i64>(&r, 0)?.max(0) as u64,
            oldest_job_ms: get(&r, 1)?,
            next_job_ms: get(&r, 2)?,
            timers: get::<i64>(&r, 3)?.max(0) as u64,
            next_timer_ms: get(&r, 4)?,
        })
    }

    async fn outbox_stats(&self) -> Result<Vec<FeedStats>, StoreError> {
        let mut c = self.conn().await?;
        let rows: Vec<Row> =
            c.query("SELECT feed, state, count(*), min(created_ms) FROM outbox GROUP BY feed, state").await.my()?;
        #[allow(clippy::cast_sign_loss)]
        let rows = rows
            .iter()
            .map(|r| Ok((get::<String>(r, 0)?, get::<i16>(r, 1)?, get::<i64>(r, 2)? as u64, get(r, 3)?)))
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(feed_stats(rows))
    }

    async fn storage_size(&self) -> Result<StorageSize, StoreError> {
        let mut c = self.conn().await?;
        // MySQL caches these figures for a day by default; this connection asks InnoDB for fresh ones. They are
        // estimates from its statistics: nothing here reads a table.
        c.query_drop("SET SESSION information_schema_stats_expiry = 0").await.my()?;
        let tables: Vec<Row> = c
            .query(
                "SELECT TABLE_NAME, TABLE_ROWS, DATA_LENGTH + INDEX_LENGTH FROM information_schema.TABLES \
                 WHERE TABLE_SCHEMA = DATABASE()",
            )
            .await
            .my()?;
        let _ = c.query_drop("SET SESSION information_schema_stats_expiry = DEFAULT").await;
        let mut db = 0u64;
        let mut rows = Vec::with_capacity(SIZED_TABLES.len());
        for r in &tables {
            let name: String = get(r, 0)?;
            let n: Option<u64> = get(r, 1)?;
            let bytes: Option<u64> = get(r, 2)?;
            let bytes = bytes.unwrap_or(0);
            db = db.saturating_add(bytes);
            rows.push((name, n.unwrap_or(0), bytes));
        }
        Ok(storage_size(db, rows))
    }

    async fn bucket_page(
        &self,
        t: TenantId,
        s: SpaceId,
        bk: BucketId,
        read: BucketRead,
    ) -> Result<BucketPage, StoreError> {
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        // Without a record, nothing more of the position's commit: a collection past every real one.
        let (coll, rec): (i64, &[u8]) = read
            .after
            .key
            .as_ref()
            .map_or((i64::from(u32::MAX) + 1, &[]), |(c, r)| (i64::from(c.0), &r.as_bytes()[..]));
        let rows_max = read.limit.rows.max(1) as usize;
        let seq = u(read.after.seq.0);
        let found: Vec<Row> = tx
            .exec(
                fitting(
                    "q.coll, q.rec, q.seq, q.present, q.sort, r.body",
                    "SELECT b.coll, b.rec, b.seq, b.present, b.sort, COALESCE(LENGTH(r.body), 0) AS len
                 FROM bucket_rows b
                 LEFT JOIN records r ON b.present AND r.tenant_id = b.tenant_id AND r.space_id = b.space_id
                   AND r.coll = b.coll AND r.rec = b.rec
                 WHERE b.tenant_id = ? AND b.space_id = ? AND b.bucket = ?
                   AND (b.seq > ? OR (b.seq = ? AND (b.coll > ? OR (b.coll = ? AND b.rec > ?))))
                   AND (? = 0 OR (b.present AND (? IS NULL OR b.sort >= ?)))
                 ORDER BY b.seq, b.coll, b.rec LIMIT ?",
                    "seq, coll, rec",
                    "LEFT JOIN records r ON q.present AND r.tenant_id = ? AND r.space_id = ?
                       AND r.coll = q.coll AND r.rec = q.rec",
                ),
                vec![
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    b(&bk.0),
                    seq.clone(),
                    seq,
                    int(coll),
                    int(coll),
                    b(rec),
                    Value::from(read.present_only),
                    read.min_sort.map_or(Value::NULL, Value::from),
                    read.min_sort.map_or(Value::NULL, Value::from),
                    u(rows_max as u64 + 1),
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    int(read.limit.bytes),
                ],
            )
            .await
            .my()?;
        tx.commit().await.my()?;
        let more = found.len() > rows_max || cut(&found)?;
        let mut rows = Vec::with_capacity(found.len());
        for r in found.iter().take(rows_max) {
            let present: bool = get(r, 3)?;
            let body: Option<Vec<u8>> = get(r, 5)?;
            let coll = u32::try_from(get::<i64>(r, 0)?).map_err(|_| corrupt("collection id"))?;
            rows.push(BucketRow {
                key: RecordKey { coll: CollectionId(coll), rec: Columns::id(r, 1, RecordId::from_slice, "record id")? },
                seq: Columns::seq(r, 2)?,
                present: present && body.is_some(),
                sort: get(r, 4)?,
                body,
            });
        }
        Ok(BucketPage { rows, head: info.seq, floor: info.floor, more })
    }

    async fn bucket_index(&self, t: TenantId, s: SpaceId, rows: &[(BucketUpsert, Seq)]) -> Result<(), StoreError> {
        retried("bucket_index", || async {
            let mut tx = self.write_tx().await?;
            upsert_bucket_rows(&mut tx, t, s, rows, true).await?;
            tx.commit().await.my()
        })
        .await
    }

    async fn records_scan(
        &self,
        coll: CollectionId,
        after: Option<(TenantId, SpaceId, RecordId)>,
        limit: u32,
    ) -> Result<Vec<ScannedRecord>, StoreError> {
        let mut conn = self.conn().await?;
        let (at, asp, ar): (&[u8], &[u8], &[u8]) = after
            .as_ref()
            .map_or((&[], &[], &[]), |(t, s, r)| (&t.as_bytes()[..], &s.as_bytes()[..], &r.as_bytes()[..]));
        let rows: Vec<Row> = conn
            .exec(
                fitting(
                    &format!("{RECORD_COLUMNS}, r.tenant_id, r.space_id"),
                    "SELECT tenant_id, space_id, coll, rec, LENGTH(body) AS len FROM records
                     WHERE coll = ? AND (tenant_id, space_id, rec) > (?, ?, ?)
                     ORDER BY tenant_id, space_id, rec LIMIT ?",
                    "tenant_id, space_id, rec",
                    "JOIN records r ON r.tenant_id = q.tenant_id AND r.space_id = q.space_id
                       AND r.coll = q.coll AND r.rec = q.rec",
                ),
                (int(coll.0), b(at), b(asp), b(ar), int(limit.max(1)), PAGE_BYTES),
            )
            .await
            .my()?;
        rows.iter()
            .map(|r| {
                Ok(ScannedRecord {
                    tenant: Columns::id(r, 6, TenantId::from_slice, "tenant id")?,
                    space: Columns::id(r, 7, SpaceId::from_slice, "space id")?,
                    row: row::record_at(r, 0)?,
                })
            })
            .collect()
    }

    async fn search_index(&self, t: TenantId, s: SpaceId, rows: &[(SearchUpsert, Seq)]) -> Result<(), StoreError> {
        retried("search_index", || async {
            let mut tx = self.write_tx().await?;
            // A space deleted since the scan keeps no rows.
            let there: Option<i64> = tx
                .exec_first(
                    "SELECT 1 FROM spaces WHERE tenant_id = ? AND space_id = ? LOCK IN SHARE MODE",
                    (b(t.as_bytes()), b(s.as_bytes())),
                )
                .await
                .my()?;
            if there.is_some() {
                write_search(&mut tx, t, s, rows).await?;
            }
            tx.commit().await.my()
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
        let Some(against) = search_against(terms) else { return Ok(Vec::new()) };
        let mut conn = self.conn().await?;
        let rows: Vec<Vec<u8>> = conn
            .exec(
                "SELECT rec FROM record_search
                 WHERE tenant_id = ? AND space_id = ? AND coll = ? AND MATCH (terms) AGAINST (? IN BOOLEAN MODE)
                 ORDER BY rec LIMIT ?",
                (
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    int(coll.0),
                    Value::from(against.as_str()),
                    int(limit.clamp(1, 1000)),
                ),
            )
            .await
            .my()?;
        rows.iter().map(|rec| RecordId::from_slice(rec).ok_or_else(|| corrupt("record id"))).collect()
    }

    async fn search_built(&self) -> Result<Vec<(CollectionId, [u8; 16])>, StoreError> {
        let mut conn = self.conn().await?;
        let rows: Vec<(i64, Vec<u8>)> = conn.query("SELECT coll, spec FROM search_builds ORDER BY coll").await.my()?;
        rows.into_iter()
            .map(|(coll, spec)| {
                let coll = u32::try_from(coll).map_err(|_| corrupt("collection id"))?;
                let spec = <[u8; 16]>::try_from(spec.as_slice()).map_err(|_| corrupt("search spec"))?;
                Ok((CollectionId(coll), spec))
            })
            .collect()
    }

    async fn search_mark(&self, coll: CollectionId, spec: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        retried("search_mark", || async {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "INSERT INTO search_builds (coll, spec, built_ms) VALUES (?, ?, ?)
                 AS new ON DUPLICATE KEY UPDATE spec = new.spec, built_ms = new.built_ms",
                (int(coll.0), b(&spec), int(now_ms)),
            )
            .await
            .my()
        })
        .await
    }

    async fn search_forget(&self, coll: CollectionId) -> Result<u64, StoreError> {
        retried("search_forget", || async {
            let mut tx = self.write_tx().await?;
            tx.exec_drop("DELETE FROM record_search WHERE coll = ?", (int(coll.0),)).await.my()?;
            let n = tx.affected_rows();
            tx.exec_drop("DELETE FROM search_builds WHERE coll = ?", (int(coll.0),)).await.my()?;
            tx.commit().await.my()?;
            Ok(n)
        })
        .await
    }

    async fn rules_built(&self) -> Result<Vec<[u8; 16]>, StoreError> {
        let mut conn = self.conn().await?;
        let rows: Vec<Vec<u8>> = conn.query("SELECT rule FROM rules_built").await.my()?;
        rows.iter().map(|r| <[u8; 16]>::try_from(r.as_slice()).map_err(|_| corrupt("rule id"))).collect()
    }

    async fn rule_built(&self, rule: [u8; 16], now_ms: i64) -> Result<(), StoreError> {
        retried("rule_built", || async {
            let mut conn = self.conn().await?;
            conn.exec_drop(
                "INSERT INTO rules_built (rule, built_ms) VALUES (?, ?) AS new ON DUPLICATE KEY UPDATE built_ms = new.built_ms",
                (b(&rule), int(now_ms)),
            )
            .await
            .my()
        })
        .await
    }

    async fn rules_retire(&self, keep: &[[u8; 16]]) -> Result<u64, StoreError> {
        retried("rules_retire", || async {
            let mut tx = self.write_tx().await?;
            let (cond, args): (String, Vec<Value>) = if keep.is_empty() {
                (String::new(), Vec::new())
            } else {
                (
                    format!(" WHERE rule NOT IN ({})", vec!["?"; keep.len()].join(",")),
                    keep.iter().map(|k| b(k)).collect(),
                )
            };
            tx.exec_drop(format!("DELETE FROM rules_built{cond}"), args.clone()).await.my()?;
            tx.exec_drop(format!("DELETE FROM bucket_rows{cond}"), args).await.my()?;
            let n = tx.affected_rows();
            tx.commit().await.my()?;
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
        let mut c = self.conn().await?;
        let (seq, change) = after.map_or((-1, 0), |(n, ch)| (sql_u64(n), sql_u64(ch.0)));
        let rows: Vec<Row> = c
            .exec(
                "SELECT seq, change_seq, bytes FROM series
                 WHERE tenant_id = ? AND space_id = ? AND coll = ? AND parent = ? AND (seq, change_seq) > (?, ?)
                 ORDER BY seq, change_seq LIMIT ?",
                vec![
                    b(t.as_bytes()),
                    b(s.as_bytes()),
                    int(series.coll.0),
                    b(series.parent.as_bytes()),
                    int(seq),
                    int(change),
                    int(limit),
                ],
            )
            .await
            .my()?;
        #[allow(clippy::cast_sign_loss)]
        rows.iter()
            .map(|r| {
                Ok(SeriesChunkRow {
                    seq: get::<i64>(r, 0)? as u64,
                    change: Columns::seq(r, 1)?,
                    bytes: get::<i64>(r, 2)? as u64,
                })
            })
            .collect()
    }

    async fn first_seq_since(&self, t: TenantId, s: SpaceId, stamp: Hlc) -> Result<Seq, StoreError> {
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let seq: Option<u64> = tx
            .exec_first(
                "SELECT seq FROM changes WHERE tenant_id = ? AND space_id = ? AND seq >= ? AND hlc >= ?
                 ORDER BY seq LIMIT 1",
                (b(t.as_bytes()), b(s.as_bytes()), u(info.floor.0), u(stamp.as_u64())),
            )
            .await
            .my()?;
        tx.commit().await.my()?;
        Ok(seq.map_or(info.seq.next(), Seq))
    }

    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError> {
        retried("prune", || async {
            let mut tx = self.write_tx().await?;
            let info = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let before = before.min(info.seq.next());
            if before <= info.floor {
                return Ok(0);
            }
            let key = (b(t.as_bytes()), b(s.as_bytes()), u(before.0));
            // The change each latest kv key keeps stays below the floor: snapshots send it.
            let freed: i64 = tx
                .exec_first(
                    format!("SELECT CAST(COALESCE(SUM(LENGTH(body)), 0) AS SIGNED) FROM changes WHERE {PRUNED_CHANGES}"),
                    key.clone(),
                )
                .await
                .my()?
                .unwrap_or(0);
            tx.exec_drop(format!("DELETE FROM changes WHERE {PRUNED_CHANGES}"), key.clone()).await.my()?;
            let n = tx.affected_rows();
            tx.exec_drop("DELETE FROM dedupe WHERE tenant_id = ? AND space_id = ? AND seq < ?", key.clone()).await.my()?;
            tx.exec_drop(
                "DELETE FROM bucket_rows WHERE tenant_id = ? AND space_id = ? AND NOT present AND seq < ?",
                key.clone(),
            )
            .await
            .my()?;
            tx.exec_drop("DELETE FROM series WHERE tenant_id = ? AND space_id = ? AND change_seq < ?", key.clone())
                .await
                .my()?;
            tx.exec_drop("DELETE FROM change_months WHERE tenant_id = ? AND space_id = ? AND change_seq < ?", key.clone())
                .await
                .my()?;
            tx.exec_drop("DELETE FROM kv_stale WHERE tenant_id = ? AND space_id = ? AND change_seq < ?", key.clone())
                .await
                .my()?;
            tx.exec_drop(
                "UPDATE spaces SET floor = ?, bytes = GREATEST(CAST(bytes AS SIGNED) - ?, 0) WHERE tenant_id = ? AND space_id = ?",
                (key.2, int(freed), key.0, key.1),
            )
            .await
            .my()?;
            follow_account(&mut tx, t, &info, &BTreeMap::new()).await?;
            tx.commit().await.my()?;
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
        let mut tx = self.read_tx().await?;
        read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |r| &r.as_bytes()[..]);
        let sql = fitting(
            RECORD_COLUMNS,
            "SELECT coll, rec, LENGTH(body) AS len FROM records
             WHERE tenant_id = ? AND space_id = ? AND coll = ? AND rec > ? AND deleted ORDER BY rec LIMIT ?",
            "rec",
            PAGE_RECORDS,
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let p = (tb.clone(), sb.clone(), int(coll.0), b(after), int(limit.max(1)), tb, sb, PAGE_BYTES);
        let rows: Vec<Row> = tx.exec(sql, p).await.my()?;
        tx.commit().await.my()?;
        rows.iter().map(|r| row::record_at(r, 0)).collect()
    }

    async fn trash_expire(&self, t: TenantId, s: SpaceId, records: &[(RecordKey, Seq)]) -> Result<u64, StoreError> {
        retried("trash_expire", || async {
            let mut tx = self.write_tx().await?;
            read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let mut n = 0;
            for (key, seq) in records {
                let k = (b(t.as_bytes()), b(s.as_bytes()), int(key.coll.0), b(key.rec.as_bytes()));
                tx.exec_drop(
                    "DELETE FROM records
                     WHERE tenant_id = ? AND space_id = ? AND coll = ? AND rec = ? AND deleted AND seq = ?",
                    (k.0.clone(), k.1.clone(), k.2.clone(), k.3.clone(), u(seq.0)),
                )
                .await
                .my()?;
                if tx.affected_rows() > 0 {
                    tx.exec_drop(
                        "INSERT INTO records_expired (tenant_id, space_id, coll, rec) VALUES (?, ?, ?, ?)
                         ON DUPLICATE KEY UPDATE coll = records_expired.coll",
                        k,
                    )
                    .await
                    .my()?;
                    n += 1;
                }
            }
            tx.commit().await.my()?;
            Ok(n)
        })
        .await
    }

    async fn kv_expire(&self, t: TenantId, s: SpaceId, now_ms: u64, limit: u32) -> Result<u64, StoreError> {
        retried("kv_expire", || async {
            let mut tx = self.write_tx().await?;
            let info = read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let head = info.seq;
            let rows: Vec<Row> = tx
                .exec(
                    format!(
                        "SELECT {KV_LATEST_COLUMNS} FROM kv_latest
                         WHERE tenant_id = ? AND space_id = ? AND lapses_ms > 0 AND lapses_ms <= ? AND change_seq < ?
                         ORDER BY lapses_ms LIMIT ?"
                    ),
                    (b(t.as_bytes()), b(s.as_bytes()), int(sql_u64(now_ms)), u(head.0), int(limit)),
                )
                .await
                .my()?;
            let lapsed = rows.iter().map(kv_latest).collect::<Result<Vec<_>, _>>()?;
            let gone = expired_plan(&lapsed, &read_stale(&mut tx, t, s, head).await?);
            write_kv(&mut tx, t, s, &gone).await?;
            for chunk in lapsed.chunks(CHUNK) {
                let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
                for (k, _) in chunk {
                    p.extend([int(k.coll.0), b(&k.key)]);
                }
                tx.exec_drop(
                    format!(
                        "DELETE FROM kv_latest WHERE tenant_id = ? AND space_id = ? AND (coll, kv_key) IN ({})",
                        marks(chunk.len(), 2)
                    ),
                    p,
                )
                .await
                .my()?;
            }
            follow_account(&mut tx, t, &info, &BTreeMap::new()).await?;
            tx.commit().await.my()?;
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
        let mut tx = self.read_tx().await?;
        let info = read_space(&mut tx, t, s, false).await?.ok_or(StoreError::SpaceNotFound)?;
        let after: &[u8] = after.as_ref().map_or(&[], |k| &k[..]);
        let max = limit.rows.max(1) as usize;
        let sql = fitting(
            &format!("q.kv_key, {CHANGE_COLUMNS}"),
            "SELECT k.kv_key, c.seq, LENGTH(c.body) AS len FROM kv_latest k JOIN changes c
               ON c.tenant_id = k.tenant_id AND c.space_id = k.space_id AND c.seq = k.change_seq
             WHERE k.tenant_id = ? AND k.space_id = ? AND k.coll = ? AND k.kv_key > ?
             ORDER BY k.kv_key LIMIT ?",
            "kv_key",
            PAGE_CHANGES,
        );
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let p = (tb.clone(), sb.clone(), int(coll.0), b(after), u(max as u64 + 1), tb, sb, limit.bytes);
        let rows: Vec<Row> = tx.exec(sql, p).await.my()?;
        tx.commit().await.my()?;
        let changes = rows.iter().take(max).map(|r| row::change_at(r, 1)).collect::<Result<_, _>>()?;
        let next = match rows.iter().take(max).next_back() {
            Some(last) if rows.len() > max || cut(&rows)? => {
                Some(get::<Vec<u8>>(last, 0)?.try_into().map_err(|_| corrupt("kv key"))?)
            }
            _ => None,
        };
        Ok(KvPage { as_of: info.seq, changes, next })
    }

    async fn kv_reindex(&self, t: TenantId, s: SpaceId, found: &[(KvKey, KvLatestRow)]) -> Result<u64, StoreError> {
        retried("kv_reindex", || async {
            let mut tx = self.write_tx().await?;
            read_space(&mut tx, t, s, true).await?.ok_or(StoreError::SpaceNotFound)?;
            let mut there = BTreeSet::new();
            for chunk in found.chunks(CHUNK) {
                let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
                p.extend(chunk.iter().map(|(_, r)| u(r.change.0)));
                let rows: Vec<Row> = tx
                    .exec(
                        format!(
                            "SELECT seq FROM changes WHERE tenant_id = ? AND space_id = ? AND seq IN ({})",
                            vec!["?"; chunk.len()].join(",")
                        ),
                        p,
                    )
                    .await
                    .my()?;
                for r in &rows {
                    there.insert(Columns::seq(r, 0)?);
                }
            }
            let present: Vec<(KvKey, KvLatestRow)> =
                found.iter().filter(|(_, r)| there.contains(&r.change)).copied().collect();
            let keys: Vec<KvKey> = present.iter().map(|(k, _)| *k).collect();
            let current = read_kv(&mut tx, t, s, &keys).await?;
            let stale = read_stale(&mut tx, t, s, Seq(u64::MAX)).await?;
            let plan = reindex_plan(&current, &present, &stale);
            write_kv(&mut tx, t, s, &plan).await?;
            tx.commit().await.my()?;
            Ok(plan.rows.len() as u64)
        })
        .await
    }
}

/// An open MySQL write: one transaction that holds the space row's lock. Dropping it without
/// [`SpaceWrite::commit`] rolls back.
pub struct MyWrite {
    tx: Option<Transaction<'static>>,
    tenant: TenantId,
    info: SpaceInfo,
    caps: StoreCaps,
}

impl std::fmt::Debug for MyWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyWrite").field("tenant", &self.tenant).field("space", &self.info).finish_non_exhaustive()
    }
}

impl MyWrite {
    fn tx(&mut self) -> Result<&mut Transaction<'static>, StoreError> {
        self.tx.as_mut().ok_or_else(|| StoreError::backend(ErrorKind::Internal, "the write lost its transaction"))
    }

    #[allow(clippy::too_many_lines, clippy::cast_possible_wrap)] // one transaction, one statement per table, in order
    async fn commit_batch(&mut self, batch: &CommitBatch) -> Result<CommitOutcome, StoreError> {
        let (t, s, head, caps) = (self.tenant, self.info.id, self.info.seq, self.caps.clone());
        let (tb, sb) = (b(t.as_bytes()), b(s.as_bytes()));
        let before = self.info.clone();
        let tx = self.tx()?;
        let live = if before.account.is_some() && !batch.records.is_empty() {
            live_delta(tx, t, s, &batch.records).await?
        } else {
            BTreeMap::new()
        };

        let last = device_seqs(tx, t, s, &batch.devices()).await?;
        let plan = plan_commit(head, batch, &last, &caps)?;
        let keys = batch.kv_keys();
        let stale = if keys.is_empty() { Vec::new() } else { read_stale(tx, t, s, Seq(u64::MAX)).await? };
        let kv = plan_kv(batch, &plan.seqs, read_kv(tx, t, s, &keys).await?, &stale);

        let change_ids: Vec<ChangeId> = batch.entries.iter().map(BatchEntry::change_id).collect();
        for chunk in change_ids.chunks(CHUNK) {
            let sql = format!(
                "SELECT change_id FROM dedupe WHERE tenant_id = ? AND space_id = ? AND change_id IN ({}) LIMIT 1",
                vec!["?"; chunk.len()].join(",")
            );
            let mut p = vec![tb.clone(), sb.clone()];
            p.extend(chunk.iter().map(|c| b(c.as_bytes())));
            if let Some(id) = tx.exec_first::<Vec<u8>, _, _>(sql, p).await.my()? {
                return Err(StoreError::DuplicateChange(
                    ChangeId::from_slice(&id).ok_or_else(|| corrupt("change id"))?,
                ));
            }
        }

        // The head moves first, under the row lock this write already holds. LAST_INSERT_ID(expr) hands the new
        // head back in the OK packet, so there is no second round trip.
        // Nothing accepted (only refusals or membership): the head stays.
        let new_head = if plan.accepted == 0 {
            head.0
        } else {
            tx.exec_drop(
                concat!(
                    "UPDATE spaces SET seq = LAST_INSERT_ID(seq + ?), bytes = bytes + ?, changed_ms = ",
                    now_ms!(),
                    " WHERE tenant_id = ? AND space_id = ?"
                ),
                (u(plan.accepted as u64), u(batch.change_bytes()), tb.clone(), sb.clone()),
            )
            .await
            .my()?;
            tx.last_insert_id().ok_or_else(|| corrupt("space head"))?
        };
        if new_head != plan.head.0 {
            return Err(StoreError::backend(ErrorKind::Internal, "space head moved under the write lock"));
        }

        let mut at = head;
        let mut changes: Vec<[Value; 8]> = Vec::new();
        let mut indexed: Vec<[Value; 7]> = Vec::new();
        let mut month_rows: Vec<[Value; 4]> = Vec::new();
        let mut dedupe: Vec<[Value; 8]> = Vec::with_capacity(batch.entries.len());
        for (e, seq) in batch.entries.iter().zip(&plan.seqs) {
            let (rejected, message) = match (e, seq) {
                (BatchEntry::Accept(ch), Some(seq)) => {
                    at = *seq;
                    changes.push([
                        tb.clone(),
                        sb.clone(),
                        u(seq.0),
                        b(ch.change_id.as_bytes()),
                        b(ch.device_id.as_bytes()),
                        u(ch.device_seq.0),
                        u(ch.hlc.as_u64()),
                        b(&ch.body),
                    ]);
                    if let Some((key, first)) = ch.series {
                        indexed.push([
                            tb.clone(),
                            sb.clone(),
                            int(key.coll.0),
                            b(key.parent.as_bytes()),
                            int(sql_u64(first)),
                            u(seq.0),
                            u(ch.body.len() as u64),
                        ]);
                    }
                    month_rows.extend(ch.months.iter().map(|m| [tb.clone(), sb.clone(), b(m), u(seq.0)]));
                    (Value::NULL, Value::NULL)
                }
                (BatchEntry::Reject(r), _) => (Value::from(r.code.as_str()), Value::from(r.message.as_deref())),
                (BatchEntry::Accept(_), None) => {
                    return Err(StoreError::backend(ErrorKind::Internal, "unplanned entry"));
                }
            };
            dedupe.push([
                tb.clone(),
                sb.clone(),
                b(e.change_id().as_bytes()),
                b(e.device_id().as_bytes()),
                u(e.device_seq().0),
                u(at.0),
                rejected,
                message,
            ]);
        }
        insert_rows(
            tx,
            "INSERT INTO changes (tenant_id, space_id, seq, change_id, device_id, device_seq, hlc, body) VALUES",
            "",
            changes,
        )
        .await?;
        insert_rows(
            tx,
            "INSERT INTO series (tenant_id, space_id, coll, parent, seq, change_seq, bytes) VALUES",
            "",
            indexed,
        )
        .await?;
        insert_rows(
            tx,
            "INSERT IGNORE INTO change_months (tenant_id, space_id, month, change_seq) VALUES",
            "",
            month_rows,
        )
        .await?;
        insert_rows(
            tx,
            "INSERT INTO dedupe (tenant_id, space_id, change_id, device_id, device_seq, seq, rejected, message) VALUES",
            "",
            dedupe,
        )
        .await?;
        let device_rows: Vec<[Value; 4]> =
            plan.device_seqs.iter().map(|(d, n)| [tb.clone(), sb.clone(), b(d.as_bytes()), u(n.0)]).collect();
        insert_rows(
            tx,
            "INSERT INTO device_seqs (tenant_id, space_id, device_id, last_seq) VALUES",
            "AS new ON DUPLICATE KEY UPDATE last_seq = new.last_seq, restored = FALSE",
            device_rows,
        )
        .await?;
        let author_rows: Vec<[Value; 4]> = batch
            .authors
            .iter()
            .map(|a| [tb.clone(), sb.clone(), b(a.device.as_bytes()), b(a.account.as_bytes())])
            .collect();
        // A device already bound keeps its account.
        insert_rows(
            tx,
            "INSERT INTO space_authors (tenant_id, space_id, device_id, account_id) VALUES",
            "AS new ON DUPLICATE KEY UPDATE account_id = space_authors.account_id",
            author_rows,
        )
        .await?;
        // The last upsert per key wins.
        let recs: BTreeMap<RecordKey, _> = batch.records.iter().map(|r| (r.key, r)).collect();
        let record_rows: Vec<[Value; 8]> = recs
            .iter()
            .map(|(k, r)| {
                [
                    tb.clone(),
                    sb.clone(),
                    int(k.coll.0),
                    b(k.rec.as_bytes()),
                    Value::from(r.deleted),
                    b(&r.body),
                    r.redirect_to.map_or(Value::NULL, |id| b(id.as_bytes())),
                    u(plan.head.0),
                ]
            })
            .collect();
        insert_rows(
            tx,
            "INSERT INTO records (tenant_id, space_id, coll, rec, deleted, body, redirect_to, seq) VALUES",
            "AS new ON DUPLICATE KEY UPDATE seq = new.seq, deleted = new.deleted, body = new.body, \
             redirect_to = new.redirect_to",
            record_rows,
        )
        .await?;
        let search: Vec<(SearchUpsert, Seq)> = batch.search.iter().map(|su| (su.clone(), plan.head)).collect();
        write_search(tx, t, s, &search).await?;
        let buckets: Vec<(BucketUpsert, Seq)> = batch.buckets.iter().map(|bu| (*bu, plan.head)).collect();
        upsert_bucket_rows(tx, t, s, &buckets, false).await?;
        upsert_members(tx, t, s, &batch.members).await?;
        insert_events(tx, t, s, &batch.outbox, |ev| plan.event_seq(ev)).await?;
        delete_series(tx, t, s, &batch.series_deleted, plan.head).await?;
        write_kv(tx, t, s, &kv).await?;
        follow_account(tx, t, &before, &live).await?;
        let tx = self.tx.take().ok_or_else(|| StoreError::backend(ErrorKind::Internal, "no transaction"))?;
        tx.commit().await.my()?;
        Ok(CommitOutcome { head: plan.head, seqs: plan.seqs })
    }
}

/// The changes kept for `keys` of kv collections that keep only their latest entries.
async fn read_kv(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    keys: &[KvKey],
) -> Result<BTreeMap<KvKey, KvLatestRow>, StoreError> {
    let mut out = BTreeMap::new();
    for chunk in keys.chunks(CHUNK) {
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        for k in chunk {
            p.extend([int(k.coll.0), b(&k.key)]);
        }
        let rows: Vec<Row> = tx
            .exec(
                format!(
                    "SELECT {KV_LATEST_COLUMNS} FROM kv_latest
                     WHERE tenant_id = ? AND space_id = ? AND (coll, kv_key) IN ({})",
                    marks(chunk.len(), 2)
                ),
                p,
            )
            .await
            .my()?;
        for r in &rows {
            let (key, row) = kv_latest(r)?;
            out.insert(key, row);
        }
    }
    Ok(out)
}

/// The changes kept as heads that lost (`kv_stale`), below `below`: `(seq, bytes)`.
async fn read_stale(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    below: Seq,
) -> Result<Vec<(Seq, u64)>, StoreError> {
    let rows: Vec<Row> = tx
        .exec(
            "SELECT change_seq, bytes FROM kv_stale WHERE tenant_id = ? AND space_id = ? AND change_seq < ?",
            (b(t.as_bytes()), b(s.as_bytes()), int(sql_u64(below.0))),
        )
        .await
        .my()?;
    rows.iter().map(|r| Ok((r.seq(0)?, r.int_as(1, "bytes")?))).collect()
}

/// Drops the changes `kv` supersedes from the log (and from `kv_stale`) and the space's byte count, remembers the new
/// stale heads, and keeps the winners.
async fn write_kv(tx: &mut Transaction<'static>, t: TenantId, s: SpaceId, kv: &KvPlan) -> Result<(), StoreError> {
    for chunk in kv.dropped.chunks(CHUNK) {
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        p.extend(chunk.iter().map(|q| u(q.0)));
        let seqs = vec!["?"; chunk.len()].join(",");
        tx.exec_drop(
            format!("DELETE FROM changes WHERE tenant_id = ? AND space_id = ? AND seq IN ({seqs})"),
            p.clone(),
        )
        .await
        .my()?;
        tx.exec_drop(
            format!("DELETE FROM kv_stale WHERE tenant_id = ? AND space_id = ? AND change_seq IN ({seqs})"),
            p,
        )
        .await
        .my()?;
    }
    let stale: Vec<[Value; 4]> =
        kv.stale.iter().map(|(q, n)| [b(t.as_bytes()), b(s.as_bytes()), u(q.0), int(sql_u64(*n))]).collect();
    insert_rows(tx, "INSERT INTO kv_stale (tenant_id, space_id, change_seq, bytes) VALUES", "", stale).await?;
    if kv.freed > 0 {
        tx.exec_drop(
            "UPDATE spaces SET bytes = GREATEST(CAST(bytes AS SIGNED) - ?, 0) WHERE tenant_id = ? AND space_id = ?",
            (int(sql_u64(kv.freed)), b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()?;
    }
    let rows: Vec<[Value; 9]> = kv
        .rows
        .iter()
        .map(|(k, r)| {
            [
                b(t.as_bytes()),
                b(s.as_bytes()),
                int(k.coll.0),
                b(&k.key),
                u(r.change.0),
                u(r.stamp.hlc.as_u64()),
                b(r.stamp.device.as_bytes()),
                int(sql_u64(r.bytes)),
                int(r.lapses_ms.map_or(0, sql_u64)),
            ]
        })
        .collect();
    insert_rows(
        tx,
        "INSERT INTO kv_latest (tenant_id, space_id, coll, kv_key, change_seq, hlc, device_id, bytes, lapses_ms) VALUES",
        "AS new ON DUPLICATE KEY UPDATE change_seq = new.change_seq, hlc = new.hlc, device_id = new.device_id,
           bytes = new.bytes, lapses_ms = new.lapses_ms",
        rows,
    )
    .await
}

/// Drops the indexed changes of `series` from the log and the space's byte count, and remembers the series as
/// deleted (at `head`).
async fn delete_series(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    series: &[SeriesKey],
    head: Seq,
) -> Result<(), StoreError> {
    for chunk in series.chunks(CHUNK) {
        let keys = marks(chunk.len(), 2);
        let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
        for k in chunk {
            p.extend([int(k.coll.0), b(k.parent.as_bytes())]);
        }
        let freed: i64 = tx
            .exec_first(
                format!(
                    "SELECT CAST(COALESCE(SUM(bytes), 0) AS SIGNED) FROM series
                     WHERE tenant_id = ? AND space_id = ? AND (coll, parent) IN ({keys})"
                ),
                p.clone(),
            )
            .await
            .my()?
            .unwrap_or(0);
        tx.exec_drop(
            format!(
                "DELETE c FROM changes c JOIN series x
                   ON x.tenant_id = c.tenant_id AND x.space_id = c.space_id AND x.change_seq = c.seq
                 WHERE x.tenant_id = ? AND x.space_id = ? AND (x.coll, x.parent) IN ({keys})"
            ),
            p.clone(),
        )
        .await
        .my()?;
        tx.exec_drop(
            format!(
                "DELETE m FROM change_months m JOIN series x
                   ON x.tenant_id = m.tenant_id AND x.space_id = m.space_id AND x.change_seq = m.change_seq
                 WHERE x.tenant_id = ? AND x.space_id = ? AND (x.coll, x.parent) IN ({keys})"
            ),
            p.clone(),
        )
        .await
        .my()?;
        tx.exec_drop(
            format!("DELETE FROM series WHERE tenant_id = ? AND space_id = ? AND (coll, parent) IN ({keys})"),
            p,
        )
        .await
        .my()?;
        tx.exec_drop(
            "UPDATE spaces SET bytes = GREATEST(CAST(bytes AS SIGNED) - ?, 0) WHERE tenant_id = ? AND space_id = ?",
            (int(freed), b(t.as_bytes()), b(s.as_bytes())),
        )
        .await
        .my()?;
    }
    let rows: Vec<[Value; 5]> = series
        .iter()
        .map(|k| [b(t.as_bytes()), b(s.as_bytes()), int(k.coll.0), b(k.parent.as_bytes()), u(head.0)])
        .collect();
    insert_rows(
        tx,
        "INSERT INTO series_deleted (tenant_id, space_id, coll, parent, seq) VALUES",
        "AS new ON DUPLICATE KEY UPDATE seq = series_deleted.seq",
        rows,
    )
    .await
}

/// Upserts bucket rows; with `if_newer`, a row only replaces one from an earlier commit (the assignments run left to
/// right, so `seq` goes last).
async fn upsert_bucket_rows(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    rows: &[(BucketUpsert, Seq)],
    if_newer: bool,
) -> Result<(), StoreError> {
    let mut last: BTreeMap<(BucketId, RecordKey), (&BucketUpsert, Seq)> = BTreeMap::new();
    for (bu, seq) in rows {
        let e = last.entry((bu.bucket, bu.key)).or_insert((bu, *seq));
        if *seq >= e.1 {
            *e = (bu, *seq);
        }
    }
    let values: Vec<[Value; 9]> = last
        .iter()
        .map(|((bucket, k), (bu, seq))| {
            [
                b(t.as_bytes()),
                b(s.as_bytes()),
                b(&bucket.0),
                int(k.coll.0),
                b(k.rec.as_bytes()),
                u(seq.0),
                Value::from(bu.present),
                bu.sort.map_or(Value::NULL, Value::from),
                b(&bu.rule),
            ]
        })
        .collect();
    let tail = if if_newer {
        "AS new ON DUPLICATE KEY UPDATE present = IF(new.seq > bucket_rows.seq, new.present, bucket_rows.present),
           sort = IF(new.seq > bucket_rows.seq, new.sort, bucket_rows.sort),
           rule = IF(new.seq > bucket_rows.seq, new.rule, bucket_rows.rule),
           seq = IF(new.seq > bucket_rows.seq, new.seq, bucket_rows.seq)"
    } else {
        "AS new ON DUPLICATE KEY UPDATE present = new.present, sort = new.sort, rule = new.rule, seq = new.seq"
    };
    insert_rows(
        tx,
        "INSERT INTO bucket_rows (tenant_id, space_id, bucket, coll, rec, seq, present, sort, rule) VALUES",
        tail,
        values,
    )
    .await
}

/// Writes search rows, each at its seq and only over a row no later than it (a commit's head is always later; a
/// build's seq may not be).
async fn write_search(
    tx: &mut Transaction<'static>,
    t: TenantId,
    s: SpaceId,
    rows: &[(SearchUpsert, Seq)],
) -> Result<(), StoreError> {
    let mut last: BTreeMap<RecordKey, (&Option<String>, Seq)> = BTreeMap::new();
    for (su, seq) in rows {
        last.insert(su.key, (&su.terms, *seq));
    }
    let mut put = Vec::new();
    for (k, (terms, seq)) in &last {
        match terms {
            Some(terms) => put.push([
                b(t.as_bytes()),
                b(s.as_bytes()),
                int(k.coll.0),
                b(k.rec.as_bytes()),
                u(seq.0),
                Value::from(terms.as_str()),
            ]),
            None => {
                tx.exec_drop(
                    "DELETE FROM record_search WHERE tenant_id = ? AND space_id = ? AND coll = ? AND rec = ? AND seq <= ?",
                    (b(t.as_bytes()), b(s.as_bytes()), int(k.coll.0), b(k.rec.as_bytes()), u(seq.0)),
                )
                .await
                .my()?;
            }
        }
    }
    // `terms` before `seq`: MySQL reads the updated `seq` in the assignments after it.
    insert_rows(
        tx,
        "INSERT INTO record_search (tenant_id, space_id, coll, rec, seq, terms) VALUES",
        "AS new ON DUPLICATE KEY UPDATE terms = IF(new.seq >= record_search.seq, new.terms, record_search.terms),
           seq = IF(new.seq >= record_search.seq, new.seq, record_search.seq)",
        put,
    )
    .await
}

/// The boolean-mode `AGAINST` text for `terms`: each word a required group of its terms (as prefixes when it says
/// so). `None` when there is nothing to look for, or a term isn't clean (ASCII letters and digits are never
/// boolean-mode syntax).
fn search_against(terms: &[SearchTerm]) -> Option<String> {
    if terms.is_empty() || !terms.iter().all(SearchTerm::is_clean) {
        return None;
    }
    let word = |t: &SearchTerm| {
        let star = if t.prefix { "*" } else { "" };
        let any: Vec<String> = t.any.iter().map(|a| format!("{a}{star}")).collect();
        format!("+({})", any.join(" "))
    };
    Some(terms.iter().map(word).collect::<Vec<_>>().join(" "))
}

/// Inserts `rows` with `head VALUES (…),(…) tail`, in chunks, in order.
async fn insert_rows<const N: usize>(
    tx: &mut Transaction<'static>,
    head: &str,
    tail: &str,
    rows: Vec<[Value; N]>,
) -> Result<(), StoreError> {
    let mut rows = rows.into_iter().peekable();
    while rows.peek().is_some() {
        let chunk: Vec<[Value; N]> = rows.by_ref().take(CHUNK).collect();
        let sql = format!("{head} {} {tail}", marks(chunk.len(), N));
        tx.exec_drop(sql, chunk.into_iter().flatten().collect::<Vec<_>>()).await.my()?;
    }
    Ok(())
}

impl SpaceWrite for MyWrite {
    fn head(&self) -> Seq {
        self.info.seq
    }

    fn space(&self) -> &SpaceInfo {
        &self.info
    }

    async fn known_changes(&mut self, ids: &[ChangeId]) -> Result<Vec<KnownChange>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        known_changes(self.tx()?, t, s, ids).await
    }

    async fn device_seqs(&mut self, devices: &[DeviceId]) -> Result<Vec<(DeviceId, DeviceSeq)>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        Ok(device_seqs(self.tx()?, t, s, devices).await?.into_iter().collect())
    }

    async fn restored(&mut self, device: DeviceId, since_ms: i64) -> Result<bool, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        let row: Option<(Option<i64>, Option<Vec<u8>>)> = self
            .tx()?
            .exec_first(
                "SELECT (SELECT CAST(restored AS SIGNED) FROM device_seqs
                         WHERE tenant_id = ? AND space_id = ? AND device_id = ?),
                        (SELECT value FROM meta WHERE `key` = 'restored_ms')",
                (b(t.as_bytes()), b(s.as_bytes()), b(device.as_bytes())),
            )
            .await
            .my()?;
        let (mark, at) = row.unwrap_or_default();
        Ok(match mark {
            Some(mark) => mark != 0,
            None => at
                .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
                .is_some_and(|v| i64::from_be_bytes(v) >= since_ms),
        })
    }

    async fn authors(&mut self, devices: &[DeviceId]) -> Result<Vec<SpaceAuthor>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        authors_of(self.tx()?, t, s, devices).await
    }

    async fn device_account(&mut self, device: DeviceId) -> Result<Option<AccountId>, StoreError> {
        let t = self.tenant;
        let row = self
            .tx()?
            .exec_first::<Row, _, _>(
                "SELECT account_id FROM space_authors WHERE tenant_id = ? AND device_id = ? LIMIT 1",
                (b(t.as_bytes()), b(device.as_bytes())),
            )
            .await
            .my()?;
        row.map(|r| Columns::id(&r, 0, AccountId::from_slice, "account id")).transpose()
    }

    async fn series_deleted(&mut self, series: &[SeriesKey]) -> Result<Vec<SeriesKey>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        let tx = self.tx()?;
        let mut out = Vec::new();
        for chunk in series.chunks(CHUNK) {
            let sql = format!(
                "SELECT coll, parent FROM series_deleted WHERE tenant_id = ? AND space_id = ? AND (coll, parent) IN ({})",
                marks(chunk.len(), 2)
            );
            let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
            for k in chunk {
                p.extend([int(k.coll.0), b(k.parent.as_bytes())]);
            }
            for r in tx.exec::<Row, _, _>(sql, p).await.my()? {
                let coll = u32::try_from(get::<i64>(&r, 0)?).map_err(|_| corrupt("collection id"))?;
                out.push(SeriesKey {
                    coll: CollectionId(coll),
                    parent: Columns::id(&r, 1, RecordId::from_slice, "parent id")?,
                });
            }
        }
        Ok(out)
    }

    async fn expired(&mut self, records: &[RecordKey]) -> Result<Vec<RecordKey>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        let tx = self.tx()?;
        let mut out = Vec::new();
        for chunk in records.chunks(CHUNK) {
            let sql = format!(
                "SELECT coll, rec FROM records_expired WHERE tenant_id = ? AND space_id = ? AND (coll, rec) IN ({})",
                marks(chunk.len(), 2)
            );
            let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
            for k in chunk {
                p.extend([int(k.coll.0), b(k.rec.as_bytes())]);
            }
            for r in tx.exec::<Row, _, _>(sql, p).await.my()? {
                let coll = u32::try_from(get::<i64>(&r, 0)?).map_err(|_| corrupt("collection id"))?;
                out.push(RecordKey {
                    coll: CollectionId(coll),
                    rec: Columns::id(&r, 1, RecordId::from_slice, "record id")?,
                });
            }
        }
        Ok(out)
    }

    async fn limits(&mut self) -> Result<SpaceLimits, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        read_limits(self.tx()?, t, s).await
    }

    async fn account_limits(&mut self) -> Result<Option<AccountHold>, StoreError> {
        let Some(account) = self.info.account else { return Ok(None) };
        let t = self.tenant;
        let tx = self.tx()?;
        let limits = read_account_limits(tx, t, account).await?;
        if limits.is_empty() {
            return Ok(None);
        }
        lock_account(tx, t, account).await?;
        // A read after the lock (at read committed): it sees what the write that held it last committed.
        let usage = read_usage(tx, t, account).await?;
        Ok(Some(AccountHold { account, limits, usage }))
    }

    async fn live_records(&mut self, coll: CollectionId) -> Result<u64, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        let n: Option<i64> = self
            .tx()?
            .exec_first(
                "SELECT COUNT(*) FROM records WHERE tenant_id = ? AND space_id = ? AND coll = ? AND NOT deleted",
                (b(t.as_bytes()), b(s.as_bytes()), int(coll.0)),
            )
            .await
            .my()?;
        u64::try_from(n.unwrap_or(0)).map_err(|_| corrupt("record count"))
    }

    async fn record_heads(&mut self, keys: &[RecordKey], _most: u64) -> Result<Vec<Option<RecordHead>>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        let tx = self.tx()?;
        let mut found: HashMap<RecordKey, RecordHead> = HashMap::with_capacity(keys.len());
        for chunk in keys.chunks(CHUNK) {
            let sql = format!(
                "SELECT coll, rec, CAST(LENGTH(body) AS SIGNED), deleted, redirect_to FROM records
                 WHERE tenant_id = ? AND space_id = ? AND (coll, rec) IN ({})",
                marks(chunk.len(), 2)
            );
            let mut p = vec![b(t.as_bytes()), b(s.as_bytes())];
            for k in chunk {
                p.extend([int(k.coll.0), b(k.rec.as_bytes())]);
            }
            for r in tx.exec::<Row, _, _>(sql, p).await.my()? {
                let (key, head) = row::head_at(&r, 0)?;
                found.insert(key, head);
            }
        }
        Ok(keys.iter().map(|k| found.get(k).copied()).collect())
    }

    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError> {
        let (t, s) = (self.tenant, self.info.id);
        read_records(self.tx()?, t, s, keys).await
    }

    async fn commit(mut self, batch: CommitBatch) -> Result<CommitOutcome, StoreError> {
        match self.commit_batch(&batch).await {
            Ok(out) => Ok(out),
            Err(e) => {
                if let Some(tx) = self.tx.take() {
                    let _ = tx.rollback().await;
                }
                Err(e)
            }
        }
    }
}

/// `GET_LOCK` answers 1, 0 or NULL.
trait FlattenLock {
    fn flatten_lock(self) -> Option<i64>;
}

impl FlattenLock for Option<Option<i64>> {
    fn flatten_lock(self) -> Option<i64> {
        self.flatten()
    }
}

/// The changes a prune below the third parameter drops: all of them but the ones latest kv keys keep (parameters:
/// tenant, space, the cut).
const PRUNED_CHANGES: &str = "tenant_id = ? AND space_id = ? AND seq < ? AND NOT EXISTS (SELECT 1 FROM kv_latest k \
     WHERE k.tenant_id = changes.tenant_id AND k.space_id = changes.space_id AND k.change_seq = changes.seq)";
