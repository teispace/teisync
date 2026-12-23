//! Visibility (design §6.3.2) through the server and device stores: readers with different roles and subjects
//! each get exactly what they may see, through the visibility buckets, declared streams, windows and the read API;
//! restricted collections never travel in the log or snapshots; narrowing drops what a reader held and widening
//! sends it whole.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_client::{Envelope, Incoming, Outgoing, SnapshotPos};
use teisync_foundation::{AccountId, Clock, CollectionId, FieldTag, RecordId, Seq, SpaceId, TenantId, Value};
use teisync_merge::{Op, Record};
use teisync_schema::Schema;
use teisync_server_core::{Config, ROLE_ADMIN, ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{CommitBatch, Member, MemberState, NewSpace, RecordKey, SpaceMode, SpaceWrite, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[spaces.shop]
sync = "rules"

[collections.order]
id = 1
visibility = "subject:buyer"
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }
total  = { tag = 2, type = "i64" }
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }

[collections.person]
id = 2
[collections.person.fields]
name  = { tag = 1, type = "text" }
me    = { tag = 2, type = "uuid" }
birth = { tag = 3, type = "i64", visibility = "subject:me" }

[collections.ledger]
id = 3
visibility = "roles:[1]"
[collections.ledger.fields]
amount = { tag = 1, type = "i64" }

[collections.note]
id = 4
[collections.note.fields]
title = { tag = 1, type = "text" }

[streams.people]
collection = "person"
"#;
const ORDER: CollectionId = CollectionId(1);
const PERSON: CollectionId = CollectionId(2);
const LEDGER: CollectionId = CollectionId(3);
const NOTE: CollectionId = CollectionId(4);
const BUYER: FieldTag = FieldTag(1);
const MARGIN: FieldTag = FieldTag(3);
const BIRTH: FieldTag = FieldTag(3);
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

async fn world() -> World {
    let path = std::env::temp_dir().join(format!("teisync-visibility-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let clock = Arc::new(TestClock(AtomicU64::new(NOW)));
    let server = Server::new(Arc::new(store), Some(schema.clone()), clock.clone())
        .with_config(Config { require_device_keys: false, ..Config::default() });
    World { server, schema, clock, tenant: TenantId::new_random(), path }
}

impl World {
    async fn space(&self, kind: &str, members: &[(AccountId, u16)]) -> SpaceId {
        let id = SpaceId::new_v7(NOW);
        let members =
            members.iter().map(|&(account, role)| Member { account, role, state: MemberState::Active }).collect();
        let ns = NewSpace {
            account: None,
            capped: false,
            id,
            kind: kind.into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members,
        };
        self.server.store().create_space(self.tenant, ns).await.unwrap();
        id
    }

    async fn set_role(&self, space: SpaceId, account: AccountId, role: u16) {
        let w = self.server.store().begin_write(self.tenant, space).await.unwrap();
        let members = vec![Member { account, role, state: MemberState::Active }];
        w.commit(CommitBatch { members, ..CommitBatch::default() }).await.unwrap();
    }

    async fn create(&self, space: SpaceId, coll: CollectionId, fields: Vec<(u32, Value)>) -> RecordId {
        let rec = RecordId::new_v7(NOW);
        let fields = fields.into_iter().map(|(t, v)| (FieldTag(t), v)).collect();
        self.server.write_as_server(self.tenant, space, vec![Op::Create { coll, rec, fields }]).await.unwrap();
        rec
    }

    async fn set(&self, space: SpaceId, coll: CollectionId, rec: RecordId, tag: FieldTag, value: Value) {
        self.server.write_as_server(self.tenant, space, vec![Op::Set { coll, rec, tag, value }]).await.unwrap();
    }

    async fn device(&self, account: AccountId) -> (Session, Store) {
        let mut dev = Store::open_in_memory(self.schema.clone(), self.clock.clone()).unwrap();
        let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
        let (session, out) = self.server.hello(self.tenant, account, &hello).await.unwrap();
        let Incoming::Welcome { spaces, .. } = &out[0] else { panic!() };
        dev.set_grants(account, spaces).unwrap();
        // The handshake's catch-up never carries a restricted collection.
        for m in &out[1..] {
            if let Incoming::Changes { changes, .. } = m {
                assert_no_restricted(changes);
            }
        }
        (session, dev)
    }
}

fn assert_no_restricted(changes: &[(Seq, Envelope)]) {
    for (_, e) in changes {
        let Envelope::Plain(cs) = e else { panic!("readable spaces send plain changes") };
        for op in &cs.ops {
            assert!(![ORDER, PERSON, LEDGER].contains(&op.collection()), "a restricted op in the log: {op:?}");
        }
    }
}

/// Subscribes the device's way until nothing more is due; returns every record the pages carried and the resets.
async fn sync(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, id: u64) -> (Vec<Record>, usize) {
    let (mut got, mut resets) = (Vec::new(), 0);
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
                    resets += usize::from(reset);
                    got.extend(records.iter().cloned());
                    let took = dev.apply_rows(id, space, bucket, after, upto, &records, &removed, reset).unwrap();
                    again |= more || took.is_none();
                }
                Incoming::StreamStatus { id, buckets, since } => {
                    dev.set_stream_buckets(id, &buckets, since).unwrap();
                }
                m => panic!("unexpected {m:?}"),
            }
        }
        if !again {
            return (got, resets);
        }
    }
    panic!("a subscription that never finishes");
}

fn held(dev: &Store, space: SpaceId, coll: &str) -> BTreeSet<RecordId> {
    dev.list(space, coll, false).unwrap().into_iter().map(|r| r.id).collect()
}

fn uuid(a: AccountId) -> Value {
    Value::Uuid(*a.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readers_get_only_their_records_and_fields_and_follow_changes() {
    let w = world().await;
    let (boss, alice, bob) = (AccountId::new_random(), AccountId::new_random(), AccountId::new_random());
    let shop = w.space("shop", &[(boss, ROLE_ADMIN), (alice, ROLE_WRITER), (bob, ROLE_WRITER)]).await;
    let order = |who, total| vec![(1, uuid(who)), (2, Value::I64(total)), (3, Value::I64(total / 4))];
    let o1 = w.create(shop, ORDER, order(alice, 100)).await;
    let o2 = w.create(shop, ORDER, order(bob, 200)).await;
    let o3 = w.create(shop, ORDER, order(alice, 300)).await;
    let l1 = w.create(shop, LEDGER, vec![(1, Value::I64(5))]).await;

    let (sa, mut da) = w.device(alice).await;
    let (sb, mut db) = w.device(bob).await;
    let (sx, mut dx) = w.device(boss).await;
    let none = BTreeMap::new();
    let subs =
        |d: &mut Store| (d.subscribe("@visible/order", &none).unwrap(), d.subscribe("@visible/ledger", &none).unwrap());
    let (ao, al) = subs(&mut da);
    let (bo, bl) = subs(&mut db);
    let (xo, xl) = subs(&mut dx);
    let mut seen_by_bob = sync(&w.server, &sb, &mut db, bo).await.0;
    seen_by_bob.extend(sync(&w.server, &sb, &mut db, bl).await.0);
    let alice_got = sync(&w.server, &sa, &mut da, ao).await.0;
    sync(&w.server, &sa, &mut da, al).await;
    sync(&w.server, &sx, &mut dx, xo).await;
    sync(&w.server, &sx, &mut dx, xl).await;

    // Each buyer holds their own orders, without the margin; the admin is no buyer; only the admin has the ledger.
    assert_eq!(held(&da, shop, "order"), [o1, o3].into());
    assert_eq!(held(&db, shop, "order"), [o2].into());
    assert!(held(&dx, shop, "order").is_empty());
    assert_eq!((held(&dx, shop, "ledger"), held(&da, shop, "ledger")), ([l1].into(), BTreeSet::new()));
    assert!(alice_got.iter().all(|r| !r.fields.contains_key(&MARGIN)));
    assert_eq!(da.get(shop, "order", o1).unwrap().unwrap().get("total"), Value::I64(100));

    // Narrowing by subject: o1 moves to bob. Alice drops it; bob gets it whole (as he may see it).
    w.set(shop, ORDER, o1, BUYER, uuid(bob)).await;
    sync(&w.server, &sa, &mut da, ao).await;
    seen_by_bob.extend(sync(&w.server, &sb, &mut db, bo).await.0);
    assert_eq!(held(&da, shop, "order"), [o3].into());
    assert_eq!(held(&db, shop, "order"), [o1, o2].into());

    // Widening by role: alice becomes an admin. She reads the ledger, and her orders again from the start of
    // her new class's bucket, now with the margin.
    w.set_role(shop, alice, ROLE_ADMIN).await;
    let (again, resets) = sync(&w.server, &sa, &mut da, ao).await;
    assert_eq!(resets, 1, "another class bucket: read from the start, dropping the old one's");
    assert_eq!(again.iter().map(|r| r.id).collect::<BTreeSet<_>>(), [o3].into());
    assert_eq!(da.get(shop, "order", o3).unwrap().unwrap().get("margin"), Value::I64(75));
    sync(&w.server, &sa, &mut da, al).await;
    assert_eq!(held(&da, shop, "ledger"), [l1].into());

    // Narrowing by role: back to writer. The ledger goes, and the margin with it.
    w.set_role(shop, alice, ROLE_WRITER).await;
    sync(&w.server, &sa, &mut da, al).await;
    sync(&w.server, &sa, &mut da, ao).await;
    assert!(held(&da, shop, "ledger").is_empty());
    assert_eq!(held(&da, shop, "order"), [o3].into());
    assert_eq!(da.get(shop, "order", o3).unwrap().unwrap().get("margin"), Value::Null);

    // Nothing bob was ever sent was someone else's or held the margin.
    for r in &seen_by_bob {
        assert_eq!(r.coll, ORDER, "bob never reads the ledger");
        assert_eq!(r.get(BUYER), Some(uuid(bob)));
        assert!(!r.fields.contains_key(&MARGIN));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_collections_leave_the_log_snapshots_windows_and_reads() {
    let w = world().await;
    let (alice, bob) = (AccountId::new_random(), AccountId::new_random());
    let home = w.space("family", &[(alice, ROLE_WRITER), (bob, ROLE_WRITER)]).await;
    let p = w.create(home, PERSON, vec![(1, "Ana".into()), (2, uuid(alice)), (3, Value::I64(1990))]).await;
    let n = w.create(home, NOTE, vec![(1, "milk".into())]).await;
    let l = w.create(home, LEDGER, vec![(1, Value::I64(7))]).await;

    // The log: every change is there (seqs stay), but only the note's ops.
    let (sb, mut db) = w.device(bob).await;
    let out = w.server.pull(&sb, home, Seq::ZERO).await.unwrap();
    let Incoming::Changes { changes, .. } = &out[0] else { panic!("{out:?}") };
    assert_eq!(changes.len(), 3, "every seq is sent");
    assert_no_restricted(changes);
    assert!(changes.iter().any(|(_, e)| matches!(e, Envelope::Plain(cs) if cs.ops.len() == 1)));

    // A snapshot leaves them out too.
    let snap = w.server.pull_snapshot(&sb, home, Seq(3), SnapshotPos::START).await.unwrap();
    let mut colls = BTreeSet::new();
    for m in snap {
        if let Incoming::Snapshot { records, .. } = m {
            colls.extend(records.iter().map(|r| r.coll));
        }
    }
    assert_eq!(colls, [NOTE].into());

    // The visibility stream: bob sees the person without the birth details; alice, its subject, with them.
    let none = BTreeMap::new();
    let id = db.subscribe("@visible/person", &none).unwrap();
    let got = sync(&w.server, &sb, &mut db, id).await.0;
    assert_eq!(got.len(), 1);
    assert!(!got[0].fields.contains_key(&BIRTH));
    assert_eq!(db.get(home, "person", p).unwrap().unwrap().get("name"), Value::from("Ana"));
    let (sa, mut da) = w.device(alice).await;
    let id = da.subscribe("@visible/person", &none).unwrap();
    sync(&w.server, &sa, &mut da, id).await;
    assert_eq!(da.get(home, "person", p).unwrap().unwrap().get("birth"), Value::I64(1990));
    // A declared stream over it cuts the same way.
    let people = db.subscribe("people", &none).unwrap();
    let got = sync(&w.server, &sb, &mut db, people).await.0;
    assert!(got.len() == 1 && !got[0].fields.contains_key(&BIRTH));

    // In a space that syncs in full, the log keeps its records on the device, but not a restricted collection's:
    // an order handed to another buyer leaves this one's device.
    let order = w.create(home, ORDER, vec![(1, uuid(bob)), (2, Value::I64(9))]).await;
    let orders = db.subscribe("@visible/order", &none).unwrap();
    sync(&w.server, &sb, &mut db, orders).await;
    assert_eq!(held(&db, home, "order"), [order].into());
    w.set(home, ORDER, order, BUYER, uuid(alice)).await;
    sync(&w.server, &sb, &mut db, orders).await;
    assert_eq!(held(&db, home, "order"), BTreeSet::new());

    // A window over them grants nothing more: the ledger isn't listed to a writer, the birth is cut.
    let keys =
        [RecordKey { coll: PERSON, rec: p }, RecordKey { coll: NOTE, rec: n }, RecordKey { coll: LEDGER, rec: l }];
    w.server.publish_window(w.tenant, "home", "", home, &keys).await.unwrap();
    let (win, _) = w.server.subscribe(&sb, 9, "home", &none, &teisync_server_core::Have::default()).await.unwrap();
    let Incoming::Window { ids, records, .. } = win else { panic!() };
    assert_eq!(ids, vec![(PERSON, p), (NOTE, n)]);
    assert!(records.iter().all(|r| !r.fields.contains_key(&BIRTH)));

    // The read API: an account as its devices see it; the backend everything.
    let query = |c| RecordsQuery { collection: c, after: None, limit: 100, deleted: false };
    let read = |r, c| w.server.read_records(w.tenant, home, r, query(c));
    let bobs = read(Reader::Account(bob), "person").await.unwrap();
    assert!(!bobs.records[0].record.fields.contains_key(&BIRTH));
    let alices = read(Reader::Account(alice), "person").await.unwrap();
    assert!(alices.records[0].record.fields.contains_key(&BIRTH));
    assert_eq!(read(Reader::Account(bob), "ledger").await.unwrap().records, vec![]);
    assert_eq!(read(Reader::Backend, "ledger").await.unwrap().records.len(), 1);
    let json = bobs.json(&w.schema).to_string();
    assert!(!json.contains("1990"), "{json}");
}
