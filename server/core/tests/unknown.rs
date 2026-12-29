//! Ops and field states an earlier server build stored as unknown read as what they are once the server knows them
//! (design §4.3): its folds, reads and the changes it sends devices are those of a server that knew them from the
//! start.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use prost::Message;
use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{AccountId, CollectionId, FieldTag, Seq, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::{ChangeSet, FieldState, Op, Record};
use teisync_proto::pb::{FieldStateMsg, OpMsg};
use teisync_schema::Schema;
use teisync_server_core::{ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{
    BatchEntry, CommitBatch, Member, MemberState, NewChange, NewSpace, RecordKey, RecordUpsert, SpaceMode, SpaceWrite,
    SyncStore,
};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

// `secret` is restricted, so the log reaches devices without ops it can't place.
const SCHEMA: &str = r#"
version = 1
[collections.player]
id = 1
fields = { best = { tag = 1, type = "i64", merge = "max", resettable = true }, name = { tag = 2, type = "text" } }
[collections.secret]
id = 2
visibility = "roles:[1]"
fields = { note = { tag = 1, type = "text" } }
"#;
const PLAYER: CollectionId = CollectionId(1);
const BEST: FieldTag = FieldTag(1);

struct World {
    server: Server<SqliteStore>,
    tenant: TenantId,
    space: SpaceId,
    session: Session,
    path: PathBuf,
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

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn device() -> Store {
    Store::open_in_memory(schema(), Arc::new(SystemClock)).unwrap()
}

/// A server with readable space `space`, where `dev` (of `account`) writes.
async fn world(tenant: TenantId, space: SpaceId, account: AccountId, dev: &Store) -> World {
    let path = std::env::temp_dir().join(format!("teisync-unknown-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), Some(schema()), Arc::new(SystemClock));
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "games".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_WRITER, state: MemberState::Active }],
    };
    server.store().create_space(tenant, ns).await.unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
    World { server, tenant, space, session, path }
}

impl World {
    /// Pushes `dev`'s pending changes; acks them on `dev` when `ack`.
    async fn push(&self, dev: &mut Store, ack: bool) {
        let pending: Vec<Envelope> = dev.pending(self.space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
        let pushed = self.server.push(&self.session, self.space, pending.clone()).await.unwrap();
        let Incoming::PushResult { results, .. } = &pushed.reply else { panic!("a push result expected") };
        for (e, (_, o)) in pending.iter().zip(results) {
            let PushOutcome::Accepted(seq) = o else { panic!("{o:?}") };
            if ack {
                dev.ack(e.change_id(), *seq).unwrap();
            }
        }
    }

    async fn record(&self) -> Record {
        let query = RecordsQuery { collection: "player", after: None, limit: 10, deleted: false };
        let page = self.server.read_records(self.tenant, self.space, Reader::Backend, query).await.unwrap();
        page.records[0].record.clone()
    }

    /// Stores `rec` over the record the server holds, as a build that didn't know one of its states stored it.
    async fn store_record(&self, rec: &Record) {
        let key = RecordKey { coll: rec.coll, rec: rec.id };
        let body = postcard::to_stdvec(rec).unwrap();
        let w = self.server.store().begin_write(self.tenant, self.space).await.unwrap();
        w.commit(CommitBatch {
            records: vec![RecordUpsert { key, deleted: false, body, redirect_to: None }],
            ..CommitBatch::default()
        })
        .await
        .unwrap();
    }

    /// Logs `cs` as it is: what a server took and stored.
    async fn log(&self, cs: &ChangeSet) {
        let logged = NewChange {
            change_id: cs.change_id,
            device_id: cs.device_id,
            device_seq: cs.device_seq,
            hlc: cs.hlc,
            body: postcard::to_stdvec(cs).unwrap(),
            series: None,
            kv: None,
            months: Vec::new(),
        };
        let w = self.server.store().begin_write(self.tenant, self.space).await.unwrap();
        w.commit(CommitBatch { entries: vec![BatchEntry::Accept(logged)], ..CommitBatch::default() }).await.unwrap();
    }

    /// The changes a device is sent from the start of the log.
    async fn sent(&self) -> Vec<(Seq, ChangeSet)> {
        let out = self.server.pull(&self.session, self.space, Seq::ZERO).await.unwrap();
        out.into_iter()
            .filter_map(|m| match m {
                Incoming::Changes { changes, .. } => Some(changes),
                _ => None,
            })
            .flatten()
            .filter_map(|(seq, e)| match e {
                Envelope::Plain(cs) => Some((seq, cs)),
                Envelope::Sealed(_) => None,
            })
            .collect()
    }
}

/// What a build that doesn't know the `Ranked` state stored of one: its whole `FieldStateMsg` encoding.
fn stored_by_an_older_build(rec: &Record) -> Record {
    let mut older = rec.clone();
    for state in older.fields.values_mut() {
        if matches!(state, FieldState::Ranked { .. }) {
            *state = FieldState::Unknown(FieldStateMsg::from(state.clone()).encode_to_vec());
        }
    }
    older
}

/// A record whose reset state an earlier build stored as unknown: the upgraded server reads it as the reset, a set
/// from the backend goes at its generation, and the record ends as on a server that knew resets from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_stored_unknown_folds_as_the_state_after_an_upgrade() {
    let (tenant, space, account) = (TenantId::new_random(), SpaceId::new_v7(1), AccountId::new_random());
    let mut dev = device();
    let (knew, upgraded) = (world(tenant, space, account, &dev).await, world(tenant, space, account, &dev).await);
    let (id, _) = dev.write(space, |x| x.create("player", [("best", Value::I64(90))])).unwrap();
    dev.write(space, |x| x.reset("player", id, "best", 5)).unwrap();
    upgraded.push(&mut dev, false).await;
    knew.push(&mut dev, true).await;
    let ranked = knew.record().await;
    assert!(matches!(ranked.fields.get(&BEST), Some(FieldState::Ranked { generation: 1, .. })), "{ranked:?}");

    let older = stored_by_an_older_build(&upgraded.record().await);
    assert_ne!(older, ranked);
    upgraded.store_record(&older).await;
    assert_eq!(upgraded.record().await, ranked, "read as the reset");

    // The backend can't name a generation: its set goes at the field's (1), where 7 beats the reset's 5.
    let set = Op::Set { coll: PLAYER, rec: id, tag: BEST, value: Value::I64(7) };
    for w in [&knew, &upgraded] {
        w.server.write_as_server_at(tenant, space, vec![set.clone()], Some(1_000_000)).await.unwrap();
    }
    let after = knew.record().await;
    assert_eq!(after.get(BEST), Some(Value::I64(7)));
    assert_eq!(upgraded.record().await, after);
}

/// A change in the log whose reset an earlier build stored as unknown reaches devices as the reset, even where a
/// collection is restricted (where an unknown op is left out), so a device reading the log ends as one that read
/// it from a server that knew resets from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_op_stored_unknown_reaches_devices_as_the_op_after_an_upgrade() {
    let mut dev = device();
    let w = world(TenantId::new_random(), SpaceId::new_v7(1), AccountId::new_random(), &dev).await;
    let (id, _) = dev.write(w.space, |x| x.create("player", [("best", Value::I64(90))])).unwrap();
    w.push(&mut dev, true).await;
    dev.write(w.space, |x| x.reset("player", id, "best", 5)).unwrap();
    let mut cs = dev.pending(w.space, 1).unwrap().remove(0);
    let reset = cs.ops[0].clone();
    assert!(matches!(reset, Op::Reset { .. }));
    let known = cs.clone();
    cs.ops = vec![Op::Unknown { bytes: OpMsg::try_from(reset).unwrap().encode_to_vec() }];
    w.log(&cs).await;

    let sent = w.sent().await;
    let got = sent.iter().find(|(_, c)| c.change_id == cs.change_id).map(|(_, c)| c.clone());
    assert_eq!(got, Some(known), "sent as the reset");

    let mut fresh = device();
    fresh.apply_remote(w.space, &sent).unwrap();
    assert_eq!(fresh.get(w.space, "player", id).unwrap().unwrap().get("best"), Value::I64(5));
}
