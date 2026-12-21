//! The rule cases (`crates/schema/conformance/rules.toml`, design §14.1 Rules) on both sides: each case's change is
//! pushed to the server as the case's role, and written through a device's write API with that role, whose engine
//! pushes it. The server takes exactly the allowed ones and refuses the rest `forbidden`, which the device puts in
//! "Couldn't sync". Private spaces, where devices decide, run the same cases in `crates/client` (sealed changes)
//! and `crates/store` (a device's own writes).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Action, Envelope, Event, Incoming, Outgoing, PushOutcome, SyncEngine};
use teisync_foundation::{AccountId, ChangeId, Clock, DeviceId, DeviceSeq, ErrorKind, Hlc, Seq, SpaceId, TenantId};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_schema::conformance::{Case, CaseOp, CaseValue, Suite, record_id, sample, seed};
use teisync_server_core::{Config, Server};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::{Store, Writer};

const NOW: u64 = 1_800_000_000_000;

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

async fn world(schema: Schema) -> World {
    let path = std::env::temp_dir().join(format!("teisync-rules-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(schema);
    let clock = Arc::new(TestClock(AtomicU64::new(NOW)));
    let server = Server::new(Arc::new(store), Some(schema.clone()), clock.clone())
        .with_config(Config { require_device_keys: false, ..Config::default() });
    World { server, schema, clock, tenant: TenantId::new_random(), path }
}

impl World {
    /// A readable space of the case's kind with the account in the case's role, holding the records it changes.
    async fn space(&self, case: &Case, account: AccountId) -> SpaceId {
        let id = SpaceId::new_v7(NOW);
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: case.kind.clone(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: case.role, state: MemberState::Active }],
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        for op in &case.ops {
            if let Some(rec) = op.existing() {
                let coll = self.schema.collection(op.collection()).unwrap();
                self.server.write_as_server(self.tenant, id, vec![seed(coll, rec)]).await.unwrap();
            }
        }
        id
    }

    /// Whether the server's log of `space` holds `change`.
    async fn logged(&self, space: SpaceId, change: ChangeId) -> bool {
        let limit = teisync_storage::Limit { rows: 1000, bytes: 1 << 24 };
        let page = self.server.store().changes_after(self.tenant, space, Seq::ZERO, limit).await.unwrap();
        page.changes.iter().any(|c| c.change_id == change)
    }
}

/// Makes a case's op through the device's write API, as an app would.
fn write(w: &mut Writer<'_>, schema: &Schema, op: &CaseOp) {
    let ty = |coll: &str, f: &str| sample(&schema.collection(coll).unwrap().fields[f].ty);
    match op {
        CaseOp::Create { coll, rec, fields, .. } => {
            let values: Vec<_> = fields.iter().map(|f| (f.as_str(), ty(coll, f))).collect();
            w.create_with_id(coll, record_id(rec), values).unwrap();
        }
        CaseOp::Set { coll, rec, field, value } => {
            let v = value.as_ref().map_or_else(|| ty(coll, field), CaseValue::value);
            w.set(coll, record_id(rec), field, v).unwrap();
        }
        CaseOp::Add { coll, rec, field, delta } => w.add(coll, record_id(rec), field, delta.unwrap_or(1)).unwrap(),
        CaseOp::Delete { coll, rec } => w.delete(coll, record_id(rec)).unwrap(),
        CaseOp::Restore { coll, rec } => w.restore(coll, record_id(rec)).unwrap(),
        CaseOp::Append { coll, rec } => {
            w.append_with_id(coll, record_id(rec), vec![teisync_foundation::Value::I64(1)]).unwrap();
        }
        CaseOp::KvPut { coll, key } => w.kv_put(coll, key.as_bytes(), teisync_foundation::Value::I64(1), None).unwrap(),
        CaseOp::KvDel { coll, key } => w.kv_del(coll, key.as_bytes()).unwrap(),
        op => panic!("no device write for {op:?}"),
    }
}

/// The server side: the case's change, pushed by a member in the case's role.
async fn on_the_server(w: &World, case: &Case) {
    let account = AccountId::new_random();
    let space = w.space(case, account).await;
    let device = DeviceId::new_random();
    let hello = Outgoing::Hello { device, schema: 1, cursors: vec![] };
    let (session, _) = w.server.hello(w.tenant, account, &hello).await.unwrap();
    let ops: Vec<Op> = case.ops.iter().map(|o| o.op(&w.schema).unwrap()).collect();
    let cs = ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: DeviceSeq(1),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(NOW, 0),
        schema: 1,
        mutation: None,
        ops,
    };
    let pushed = w.server.push(&session, space, vec![Envelope::Plain(cs)]).await.unwrap();
    let Incoming::PushResult { results, .. } = pushed.reply else { panic!("{}: a push result", case.name) };
    match (&results[0].1, case.allowed) {
        (PushOutcome::Accepted(_), true)
        | (PushOutcome::Rejected { kind: ErrorKind::Forbidden, retryable: false, .. }, false) => {}
        (got, _) => panic!("{}: the server answered {got:?}", case.name),
    }
}

/// The device side: the case's change written on a device in the case's role, then synced by its engine.
async fn on_a_device(w: &World, case: &Case) {
    let account = AccountId::new_random();
    let space = w.space(case, account).await;
    let mut store = Store::open_in_memory(w.schema.clone(), w.clock.clone()).unwrap();
    let mut engine = SyncEngine::new(7);
    let mut session = None;
    let mut pushed = Vec::new();
    let now = w.clock.now_ms();
    let mut queue = engine.handle(&mut store, now, Event::Start).unwrap();
    // The first round goes Live and pulls the seeded records; the second writes and pushes.
    for round in 0..2 {
        if round == 1 {
            let ((), change) = store
                .write(space, |wr| {
                    case.ops.iter().for_each(|op| write(wr, &w.schema, op));
                    Ok(())
                })
                .unwrap();
            pushed.push(change.unwrap());
            queue = engine.handle(&mut store, now, Event::LocalWrite(space)).unwrap();
        }
        let mut sent = Vec::new();
        for _ in 0..100 {
            let Some(a) = (!queue.is_empty()).then(|| queue.remove(0)) else { break };
            let replies = match a {
                Action::Connect => {
                    queue.extend(engine.handle(&mut store, now, Event::Connected).unwrap());
                    continue;
                }
                Action::Send(Outgoing::Hello { device, schema, cursors }) => {
                    let hello = Outgoing::Hello { device, schema, cursors };
                    let (s, out) = w.server.hello(w.tenant, account, &hello).await.unwrap();
                    session = Some(s);
                    out
                }
                Action::Send(msg) => {
                    if let Outgoing::Push { changes, .. } = &msg {
                        sent.extend(changes.iter().map(Envelope::change_id));
                    }
                    w.server.handle(session.as_ref().unwrap(), msg).await.unwrap().0
                }
                _ => continue,
            };
            for r in replies {
                queue.extend(engine.handle(&mut store, now, Event::Received(r)).unwrap());
            }
        }
        if round == 1 {
            let change = pushed[0];
            let couldnt: Vec<_> = store.couldnt_sync().unwrap();
            let refused = couldnt.iter().find(|(cs, _, _)| cs.change_id == change);
            if case.allowed {
                assert!(refused.is_none(), "{}: the device refused it: {couldnt:?}", case.name);
                assert!(sent.contains(&change), "{}: the device pushed it", case.name);
                assert!(w.logged(space, change).await, "{}: the server took it", case.name);
            } else {
                let (_, code, _) = refused.unwrap_or_else(|| panic!("{}: in Couldn't sync", case.name));
                assert_eq!(code, "forbidden", "{}", case.name);
                assert!(sent.contains(&change), "{}: in a readable space the server decides", case.name);
                assert!(!w.logged(space, change).await, "{}", case.name);
            }
            assert!(store.pending(space, 10).unwrap().is_empty(), "{}: nothing left to push", case.name);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rule_cases_hold_on_the_server_and_on_devices() {
    let suite = Suite::rules().unwrap();
    let w = world(suite.schema.clone()).await;
    for case in &suite.cases {
        on_the_server(&w, case).await;
        on_a_device(&w, case).await;
    }
}
