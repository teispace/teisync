//! Sync rules (design §6.3) through the server and a device store: records move in and out of buckets, a device
//! resumes from its positions and starts over when they were pruned, the time window holds, a new stream is built
//! from records already stored, and no subscription ever carries a record its account may not read.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{
    AccountId, Clock, CollectionId, ErrorKind, FieldTag, RecordId, Seq, SpaceId, TenantId, Value,
};
use teisync_merge::{Op, Record};
use teisync_schema::Schema;
use teisync_server_core::{Config, ROLE_READER, ROLE_WRITER, SPACE_PARAM, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SpaceWrite, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[spaces.team]
sync = "rules"

[collections.task]
id = 1
[collections.task.fields]
owner   = { tag = 1, type = "uuid" }
status  = { tag = 2, type = "text" }
title   = { tag = 3, type = "text" }
list    = { tag = 4, type = "text" }
due     = { tag = 5, type = "i64" }
shared  = { tag = 6, type = "set<uuid>" }

[streams.my_open_tasks]
collection = "task"
kinds = ["team", "board"]
where = { status = "open" }
by = { owner = "account" }

[streams.shared_with_me]
collection = "task"
by = { shared = "account" }

[streams.list_recent]
collection = "task"
by = { list = "param:list" }
since = { field = "due", days = 90 }

[streams.catalogue]
collection = "task"
kinds = ["shop"]
who = "anyone"
"#;
const TASK: CollectionId = CollectionId(1);
const OWNER: FieldTag = FieldTag(1);
const STATUS: FieldTag = FieldTag(2);
const LIST: FieldTag = FieldTag(4);
const DUE: FieldTag = FieldTag(5);
const SHARED: FieldTag = FieldTag(6);
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;

/// A clock the test moves.
#[derive(Debug)]
struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct World {
    server: Server<SqliteStore>,
    schema: Arc<Schema>,
    clock: Arc<TestClock>,
    tenant: TenantId,
    path: std::path::PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

async fn world(schema: &str, config: Config) -> World {
    let path = std::env::temp_dir().join(format!("teisync-rules-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let clock = Arc::new(TestClock(AtomicU64::new(NOW)));
    let server = Server::new(Arc::new(store), Some(schema.clone()), clock.clone())
        .with_config(Config { require_device_keys: false, ..config });
    World { server, schema, clock, tenant: TenantId::new_random(), path }
}

impl World {
    async fn space(&self, kind: &str, mode: SpaceMode, members: &[AccountId]) -> SpaceId {
        let id = SpaceId::new_v7(NOW);
        let members =
            members.iter().map(|&account| Member { account, role: ROLE_WRITER, state: MemberState::Active }).collect();
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: kind.into(),
            mode,
            parent: None,
            created_ms: 1,
            members,
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        id
    }

    async fn write(&self, space: SpaceId, ops: Vec<Op>) {
        self.server.write_as_server(self.tenant, space, ops).await.unwrap();
    }

    async fn task(&self, space: SpaceId, fields: Vec<(FieldTag, Value)>) -> RecordId {
        let rec = RecordId::new_v7(NOW);
        self.write(space, vec![Op::Create { coll: TASK, rec, fields }]).await;
        rec
    }

    /// Removes `who` from a task's `shared` set, observing every add the server has.
    async fn unshare(&self, space: SpaceId, rec: RecordId, who: AccountId) {
        let key = teisync_storage::RecordKey { coll: TASK, rec };
        let row = self.server.store().records(self.tenant, space, &[key]).await.unwrap().remove(0).unwrap();
        let r: Record = postcard::from_bytes(&row.body).unwrap();
        let Some(teisync_merge::FieldState::Set(m)) = r.fields.get(&SHARED) else { panic!("a set") };
        let observed = m.get(&uuid(who).canonical()).map(|e| e.adds.iter().copied().collect()).unwrap_or_default();
        self.write(space, vec![Op::SetRemove { coll: TASK, rec, tag: SHARED, elem: uuid(who), observed }]).await;
    }

    async fn set(&self, space: SpaceId, rec: RecordId, tag: FieldTag, value: Value) {
        self.write(space, vec![Op::Set { coll: TASK, rec, tag, value }]).await;
    }

    /// A signed-in device: a session, and a store that knows the account's spaces.
    async fn device(&self, account: AccountId) -> (Session, Store) {
        let dev = Store::open_in_memory(self.schema.clone(), self.clock.clone()).unwrap();
        let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
        let (session, out) = self.server.hello(self.tenant, account, &hello).await.unwrap();
        let Incoming::Welcome { spaces, .. } = &out[0] else { panic!() };
        let mut dev = dev;
        dev.set_grants(account, spaces).unwrap();
        // A space that syncs by rules sends no log at the handshake.
        for m in &out[1..] {
            if let Incoming::Changes { space, .. } = m {
                assert!(!dev.syncs_by_rules(*space).unwrap(), "no log for a space that syncs by rules");
            }
        }
        (session, dev)
    }
}

/// What a sync brought: every record any page carried, and the messages.
#[derive(Default)]
struct Got {
    records: Vec<Record>,
    pages: usize,
    resets: usize,
    error: Option<ErrorKind>,
}

/// Subscribes the device's way until nothing more is due, applying every page and status.
async fn sync(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, id: u64) -> Got {
    let mut got = Got::default();
    for _ in 0..100 {
        let sub = dev.subscriptions().unwrap().into_iter().find(|s| s.id == id).unwrap();
        let answer = server
            .subscribe_rules(session, id, &sub.stream, &sub.params, &sub.positions, None)
            .await
            .unwrap()
            .expect("a sync-rule stream");
        let mut again = false;
        for m in answer.msgs {
            match m {
                Incoming::Rows { id, space, bucket, after, upto, records, removed, reset, more } => {
                    got.pages += 1;
                    got.resets += usize::from(reset);
                    got.records.extend(records.iter().cloned());
                    let took = dev.apply_rows(id, space, bucket, after, upto, &records, &removed, reset).unwrap();
                    again |= more || took.is_none();
                }
                Incoming::StreamStatus { id, buckets, since } => {
                    dev.set_stream_buckets(id, &buckets, since).unwrap();
                }
                Incoming::StreamError { kind, .. } => {
                    got.error = Some(kind);
                    return got;
                }
                m => panic!("unexpected {m:?}"),
            }
        }
        if !again {
            return got;
        }
    }
    panic!("a subscription that never finishes");
}

fn ids(dev: &Store, space: SpaceId) -> BTreeSet<RecordId> {
    dev.list(space, "task", false).unwrap().into_iter().map(|r| r.id).collect()
}

fn uuid(a: AccountId) -> Value {
    Value::Uuid(*a.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_move_in_and_out_of_buckets_and_never_leak() {
    let w = world(SCHEMA, Config::default()).await;
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let team = w.space("team", SpaceMode::Readable, &[alice, bob]).await;
    let open = |who| vec![(OWNER, uuid(who)), (STATUS, Value::from("open"))];
    let a1 = w.task(team, open(alice)).await;
    let b1 = w.task(team, open(bob)).await;
    let a_done = w.task(team, vec![(OWNER, uuid(alice)), (STATUS, Value::from("done"))]).await;

    let (sa, mut da) = w.device(alice).await;
    let (sb, mut db) = w.device(bob).await;
    assert!(da.syncs_by_rules(team).unwrap());
    let ia = da.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    let ib = db.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    let mut seen_by_alice = sync(&w.server, &sa, &mut da, ia).await.records;
    seen_by_bob_check(&sync(&w.server, &sb, &mut db, ib).await.records, bob);
    assert_eq!(ids(&da, team), [a1].into());
    assert_eq!(ids(&db, team), [b1].into());

    // Pull is refused: the log of a space that syncs by rules goes to nobody.
    let refused = w.server.pull(&sa, team, Seq::ZERO).await.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Forbidden);

    // a1 is done: it leaves alice's device. a_done reopens: it arrives. b1 moves to alice: bob drops it.
    w.set(team, a1, STATUS, Value::from("done")).await;
    w.set(team, a_done, STATUS, Value::from("open")).await;
    w.set(team, b1, OWNER, uuid(alice)).await;
    seen_by_alice.extend(sync(&w.server, &sa, &mut da, ia).await.records);
    sync(&w.server, &sb, &mut db, ib).await;
    assert_eq!(ids(&da, team), [a_done, b1].into());
    assert_eq!(ids(&db, team), BTreeSet::new());
    assert_eq!(db.rule_held(ib).unwrap(), vec![]);

    // Deleted: it leaves too.
    w.write(team, vec![Op::Delete { coll: TASK, rec: b1 }]).await;
    seen_by_alice.extend(sync(&w.server, &sa, &mut da, ia).await.records);
    assert_eq!(ids(&da, team), [a_done].into());

    // Nothing alice was ever sent belonged to bob at the time.
    for r in &seen_by_alice {
        assert_eq!(r.get(OWNER), Some(uuid(alice)), "alice got a record she can't read");
    }

    // A bucket holds by set: a task shared with both reaches both, then only the one it stays shared with.
    let shared = w.task(team, vec![(SHARED, Value::List(vec![uuid(alice), uuid(bob)]))]).await;
    let sha = da.subscribe("shared_with_me", &BTreeMap::new()).unwrap();
    let shb = db.subscribe("shared_with_me", &BTreeMap::new()).unwrap();
    sync(&w.server, &sa, &mut da, sha).await;
    sync(&w.server, &sb, &mut db, shb).await;
    assert!(ids(&da, team).contains(&shared) && ids(&db, team).contains(&shared));
    w.unshare(team, shared, bob).await;
    sync(&w.server, &sa, &mut da, sha).await;
    sync(&w.server, &sb, &mut db, shb).await;
    assert!(ids(&da, team).contains(&shared));
    assert!(!ids(&db, team).contains(&shared), "unshared: it leaves bob's device");

    // One record held by two subscriptions stays until both let go.
    let both = w
        .task(team, vec![(OWNER, uuid(alice)), (STATUS, Value::from("open")), (SHARED, Value::List(vec![uuid(alice)]))])
        .await;
    sync(&w.server, &sa, &mut da, ia).await;
    sync(&w.server, &sa, &mut da, sha).await;
    w.set(team, both, STATUS, Value::from("done")).await;
    sync(&w.server, &sa, &mut da, ia).await;
    assert!(ids(&da, team).contains(&both), "still shared with alice");
    w.unshare(team, both, alice).await;
    sync(&w.server, &sa, &mut da, sha).await;
    assert!(!ids(&da, team).contains(&both));
}

fn seen_by_bob_check(records: &[Record], bob: AccountId) {
    for r in records {
        assert_eq!(r.get(OWNER), Some(uuid(bob)), "bob got a record he can't read");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spaces_access_and_parameters_bound_what_a_subscription_reads() {
    let w = world(SCHEMA, Config::default()).await;
    let (alice, mallory) = (AccountId::new_random(), AccountId::new_random());
    let team = w.space("team", SpaceMode::Readable, &[alice]).await;
    let board = w.space("board", SpaceMode::Readable, &[alice, mallory]).await;
    let secret = w.space("team", SpaceMode::Private, &[alice]).await;
    let other = w.space("other", SpaceMode::Readable, &[alice]).await;
    let open = vec![(OWNER, uuid(alice)), (STATUS, Value::from("open")), (LIST, Value::from("x"))];
    let in_team = w.task(team, open.clone()).await;
    let in_board = w.task(board, open.clone()).await;
    w.task(other, open.clone()).await;

    // Without a space: every space of the account the stream reads (its kinds; never private ones).
    let (sa, mut da) = w.device(alice).await;
    let ia = da.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    sync(&w.server, &sa, &mut da, ia).await;
    assert_eq!(ids(&da, team), [in_team].into());
    assert_eq!(ids(&da, board), [in_board].into());
    assert_eq!(ids(&da, other), BTreeSet::new(), "kind `other` isn't read by the stream");
    let spaces: BTreeSet<SpaceId> = da.rule_positions(ia).unwrap().into_iter().map(|(s, _, _)| s).collect();
    assert_eq!(spaces, [team, board].into());

    // Mallory, in `board` but not `team`, reads only his own bucket there: nothing of alice's.
    let (sm, mut dm) = w.device(mallory).await;
    let im = dm.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    assert_eq!(sync(&w.server, &sm, &mut dm, im).await.records.len(), 0);
    // Naming a space he isn't in, or a private one, looks like a space that doesn't exist.
    for space in [team, secret] {
        let params = BTreeMap::from([(SPACE_PARAM.to_owned(), Value::Uuid(*space.as_bytes()))]);
        let id = dm.subscribe("my_open_tasks", &params).unwrap();
        assert_eq!(sync(&w.server, &sm, &mut dm, id).await.error, Some(ErrorKind::NotFound));
    }
    let params = BTreeMap::from([(SPACE_PARAM.to_owned(), Value::Uuid(*secret.as_bytes()))]);
    let id = da.subscribe("my_open_tasks", &params).unwrap();
    assert_eq!(sync(&w.server, &sa, &mut da, id).await.error, Some(ErrorKind::NotFound), "never a private space");

    // A parameter selects a bucket; one that is missing or of the wrong type is refused.
    let id = da.subscribe("list_recent", &BTreeMap::new()).unwrap();
    assert_eq!(sync(&w.server, &sa, &mut da, id).await.error, Some(ErrorKind::Invalid));
    let id = da.subscribe("list_recent", &BTreeMap::from([("list".to_owned(), Value::I64(3))])).unwrap();
    assert_eq!(sync(&w.server, &sa, &mut da, id).await.error, Some(ErrorKind::Invalid));
    // A rule stream is read whole: asking it for a page is refused (design §6.4, queries).
    let paged = BTreeMap::from([(teisync_client::LIMIT_PARAM.to_owned(), Value::I64(10))]);
    let id = da.subscribe("my_open_tasks", &paged).unwrap();
    assert_eq!(sync(&w.server, &sa, &mut da, id).await.error, Some(ErrorKind::Invalid));
    // An unknown stream isn't a rule (it may be a window).
    assert!(w.server.subscribe_rules(&sa, 9, "nope", &BTreeMap::new(), &[], None).await.unwrap().is_none());

    // `who = anyone` in a server space: a non-member reads it by naming it; in a readable space, never.
    let shop = w.space("shop", SpaceMode::Server, &[]).await;
    let item = w.task(shop, vec![(STATUS, Value::from("for sale"))]).await;
    let stranger = AccountId::new_random();
    let (ss, mut ds) = w.device(stranger).await;
    let params = BTreeMap::from([(SPACE_PARAM.to_owned(), Value::Text(shop.to_string()))]);
    let id = ds.subscribe("catalogue", &params).unwrap();
    sync(&w.server, &ss, &mut ds, id).await;
    assert_eq!(ids(&ds, shop), [item].into());
    let params = BTreeMap::from([(SPACE_PARAM.to_owned(), Value::Uuid(*board.as_bytes()))]);
    let id = ds.subscribe("my_open_tasks", &params).unwrap();
    assert_eq!(sync(&w.server, &ss, &mut ds, id).await.error, Some(ErrorKind::NotFound));

    // Leaving a space: the next status no longer lists it, and the device drops what it held there.
    let gone = Member { account: alice, role: ROLE_READER, state: MemberState::Removed };
    let wr = w.server.store().begin_write(w.tenant, board).await.unwrap();
    let batch = teisync_storage::CommitBatch { members: vec![gone], ..Default::default() };
    wr.commit(batch).await.unwrap();
    // The open connection gets the account's spaces again: `board` syncs in full, so only its grant going lets
    // what the subscription held there leave.
    let Incoming::Welcome { spaces, .. } = w.server.regrant(&sa).await.unwrap() else { panic!() };
    da.set_grants(alice, &spaces).unwrap();
    sync(&w.server, &sa, &mut da, ia).await;
    assert_eq!(ids(&da, board), BTreeSet::new(), "a space left: its records leave the device");
    assert_eq!(ids(&da, team), [in_team].into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_resumes_from_its_positions_and_starts_over_after_a_prune() {
    // Two rows a page: every sync is several pages, resumed from where the last one stopped.
    let w = world(SCHEMA, Config { pull_rows: 2, ..Config::default() }).await;
    let alice = AccountId::new_random();
    let team = w.space("team", SpaceMode::Readable, &[alice]).await;
    let mut tasks = Vec::new();
    for _ in 0..9 {
        tasks.push(w.task(team, vec![(OWNER, uuid(alice)), (STATUS, Value::from("open"))]).await);
    }
    // One commit putting several records in the bucket, so a page stops inside a commit.
    let many: Vec<Op> = (0..5)
        .map(|i| Op::Create {
            coll: TASK,
            rec: RecordId::new_v7(NOW + i),
            fields: vec![(OWNER, uuid(alice)), (STATUS, Value::from("open"))],
        })
        .collect();
    let many_ids: Vec<RecordId> = many.iter().filter_map(Op::record).collect();
    w.write(team, many).await;
    let (sa, mut da) = w.device(alice).await;
    let ia = da.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    let got = sync(&w.server, &sa, &mut da, ia).await;
    assert!(got.pages >= 7, "fourteen records, two a page: {}", got.pages);
    let mut want: BTreeSet<RecordId> = tasks.iter().copied().collect();
    want.extend(many_ids);
    assert_eq!(ids(&da, team), want);

    // Nothing new: one empty page, no records.
    let got = sync(&w.server, &sa, &mut da, ia).await;
    assert_eq!((got.records.len(), got.resets), (0, 0));

    // A page that doesn't follow on is refused, and asking again from the stored position recovers.
    let (_, bucket, pos) = da.rule_positions(ia).unwrap()[0];
    let ahead = teisync_foundation::BucketPos::at(Seq(pos.seq.0 + 5));
    assert!(da.apply_rows(ia, team, bucket, ahead, ahead, &[], &[], false).unwrap().is_none());

    // Close three tasks, then prune the log past the device's position: the removals it needs are gone, so it
    // reads the bucket again from the start and ends up exactly right.
    for t in &tasks[..3] {
        w.set(team, *t, STATUS, Value::from("done")).await;
    }
    let head = w.server.store().space_head(w.tenant, team).await.unwrap().seq;
    w.server.store().prune(w.tenant, team, head.next()).await.unwrap();
    let got = sync(&w.server, &sa, &mut da, ia).await;
    assert_eq!(got.resets, 1);
    for t in &tasks[..3] {
        want.remove(t);
    }
    assert_eq!(ids(&da, team), want);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_time_window_keeps_only_recent_records() {
    let w = world(SCHEMA, Config::default()).await;
    let alice = AccountId::new_random();
    let team = w.space("team", SpaceMode::Readable, &[alice]).await;
    let at = |days_ago: u64| Value::I64(i64::try_from(NOW - days_ago * DAY).unwrap());
    let list = |d| vec![(LIST, Value::from("inbox")), (DUE, at(d))];
    let old = w.task(team, list(200)).await;
    let recent = w.task(team, list(10)).await;
    let ageing = w.task(team, list(80)).await;
    w.task(team, vec![(LIST, Value::from("other")), (DUE, at(1))]).await;

    let (sa, mut da) = w.device(alice).await;
    let id = da.subscribe("list_recent", &BTreeMap::from([("list".to_owned(), Value::from("inbox"))])).unwrap();
    let got = sync(&w.server, &sa, &mut da, id).await;
    assert_eq!(got.records.len(), 2, "the old record isn't sent");
    assert_eq!(ids(&da, team), [recent, ageing].into());

    // Twenty days later, with no write at all, `ageing` is past the window: the device lets it go itself.
    w.clock.0.fetch_add(20 * DAY, Ordering::SeqCst);
    da.evict_aged().unwrap();
    assert_eq!(ids(&da, team), [recent].into());
    // An edit that moves `old` into the window brings it.
    w.set(team, old, DUE, at(0)).await;
    sync(&w.server, &sa, &mut da, id).await;
    assert_eq!(ids(&da, team), [recent, old].into());
    // One that moves a held record out of it takes it away.
    w.set(team, recent, DUE, at(400)).await;
    sync(&w.server, &sa, &mut da, id).await;
    assert_eq!(ids(&da, team), [old].into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_stream_is_built_from_the_records_already_stored() {
    let before = SCHEMA.split("[streams.").next().unwrap().to_owned();
    let w = world(&before, Config::default()).await;
    let alice = AccountId::new_random();
    let team = w.space("board", SpaceMode::Readable, &[alice]).await;
    let a = w.task(team, vec![(OWNER, uuid(alice)), (STATUS, Value::from("open"))]).await;
    w.task(team, vec![(OWNER, uuid(alice)), (STATUS, Value::from("done"))]).await;

    // The same database under a schema with the streams: nothing indexed yet, then built once.
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let store = SqliteStore::open(&w.path).await.unwrap();
    let server = Server::new(Arc::new(store), Some(schema.clone()), w.clock.clone())
        .with_config(Config { require_device_keys: false, ..Config::default() });
    let built = server.build_rules().await.unwrap();
    assert_eq!((built.streams >= 1, built.rows >= 1, built.skipped), (true, true, 0));
    assert_eq!(server.build_rules().await.unwrap(), teisync_server_core::RulesBuilt::default(), "built once");
    let w2 = World { server, schema, clock: w.clock.clone(), tenant: w.tenant, path: w.path.clone() };
    let (sa, mut da) = w2.device(alice).await;
    let id = da.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    sync(&w2.server, &sa, &mut da, id).await;
    assert_eq!(ids(&da, team), [a].into());
    // Retiring keeps every rule the schema has.
    assert_eq!(w2.server.retire_rules().await.unwrap(), 0);
}
