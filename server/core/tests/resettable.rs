//! Resettable `max` and `min` (design §4.2): the server knows the `Reset` op, so in a readable space it takes it,
//! folds it into the record it serves (a reset beats the larger value before it), and refuses one for a field that
//! isn't resettable, from a device or the backend.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{AccountId, CollectionId, ErrorKind, FieldTag, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::{FieldState, Op};
use teisync_schema::Schema;
use teisync_server_core::{CoreError, Pushed, ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.player]
id = 1
fields = { best = { tag = 1, type = "i64", merge = "max", resettable = true }, top = { tag = 2, type = "i64", merge = "max" } }
"#;
const PLAYER: CollectionId = CollectionId(1);
const BEST: FieldTag = FieldTag(1);

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

async fn push(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, space: SpaceId) -> Vec<PushOutcome> {
    let pending: Vec<Envelope> = dev.pending(space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
    let pushed = server.push(session, space, pending.clone()).await.unwrap();
    let got = outcomes(&pushed);
    for (e, o) in pending.iter().zip(&got) {
        if let PushOutcome::Accepted(seq) = o {
            dev.ack(e.change_id(), *seq).unwrap();
        }
    }
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_folds_resets_and_refuses_them_elsewhere() {
    let path = std::env::temp_dir().join(format!("teisync-resettable-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let ns = NewSpace {
        account: None,
        capped: false,
        id: SpaceId::new_v7(1),
        kind: "games".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_WRITER, state: MemberState::Active }],
    };
    let space = ns.id;
    server.store().create_space(tenant, ns).await.unwrap();
    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();

    // A season's best of 90, then a reset to 5: the server serves 5, at generation 1.
    let (player, _) = dev.write(space, |w| w.create("player", [("best", Value::I64(90))])).unwrap();
    dev.write(space, |w| w.reset("player", player, "best", 5)).unwrap();
    let got = push(&server, &session, &mut dev, space).await;
    assert!(got.iter().all(|o| matches!(o, PushOutcome::Accepted(_))), "{got:?}");
    let query = RecordsQuery { collection: "player", after: None, limit: 10, deleted: false };
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let state = page.records[0].record.fields.get(&BEST).cloned();
    assert!(matches!(state, Some(FieldState::Ranked { value: Value::I64(5), generation: 1, .. })), "{state:?}");

    // A write at the old generation (one that hadn't seen the reset) loses to it.
    let old_season = Op::Reset { coll: PLAYER, rec: player, tag: BEST, generation: 0, value: Value::I64(500) };
    server.write_as_server(tenant, space, vec![old_season]).await.unwrap();
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    assert_eq!(page.records[0].record.get(BEST), Some(Value::I64(5)));

    // A reset of a field that isn't resettable is refused.
    let wrong = Op::Reset { coll: PLAYER, rec: player, tag: FieldTag(2), generation: 1, value: Value::I64(1) };
    match server.write_as_server(tenant, space, vec![wrong]).await {
        Err(CoreError::Refused(ErrorKind::Invalid, why)) => assert!(why.contains("isn't resettable"), "{why}"),
        other => panic!("{other:?}"),
    }

    // A reset goes at most MAX_GENERATION_SKIP past the field's (as its earlier ops leave it), from a device or the
    // backend, so no write puts the field out of reach of later resets.
    let far = |generation| Op::Reset { coll: PLAYER, rec: player, tag: BEST, generation, value: Value::I64(1) };
    match server.write_as_server(tenant, space, vec![far(u64::MAX - 1)]).await {
        Err(CoreError::Refused(ErrorKind::Invalid, why)) => assert!(why.starts_with("generation_skip"), "{why}"),
        other => panic!("{other:?}"),
    }
    let mut cs = dev.pending(space, 1).unwrap().pop().unwrap_or_else(|| {
        dev.write(space, |w| w.set("player", player, "top", 1)).unwrap();
        dev.pending(space, 1).unwrap().remove(0)
    });
    cs.ops = vec![far(2), far(3 + teisync_server_core::MAX_GENERATION_SKIP)];
    let pushed = server.push(&session, space, vec![Envelope::Plain(cs)]).await.unwrap();
    let got = outcomes(&pushed);
    assert!(
        matches!(&got[0], PushOutcome::Rejected { kind: ErrorKind::Invalid, message, .. } if message.starts_with("generation_skip")),
        "{got:?}"
    );

    // The backend can't read the generation: its set goes at the field's, its reset without one a step past it.
    let set = Op::Set { coll: PLAYER, rec: player, tag: BEST, value: Value::I64(7) };
    server.write_as_server(tenant, space, vec![set]).await.unwrap();
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    assert_eq!(page.records[0].record.get(BEST), Some(Value::I64(7)), "a set in generation 1 merges as max");
    server.write_as_server(tenant, space, vec![far(teisync_server_core::RESET_NEXT)]).await.unwrap();
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let state = page.records[0].record.fields.get(&BEST).cloned();
    assert!(matches!(state, Some(FieldState::Ranked { value: Value::I64(1), generation: 2, .. })), "{state:?}");
    // A set after a reset the backend names a generation for goes at that generation.
    let named = Op::Reset { coll: PLAYER, rec: player, tag: BEST, generation: 3, value: Value::I64(0) };
    let after = Op::Set { coll: PLAYER, rec: player, tag: BEST, value: Value::I64(40) };
    server.write_as_server(tenant, space, vec![named, after]).await.unwrap();
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let state3 = page.records[0].record.fields.get(&BEST).cloned();
    assert!(matches!(state3, Some(FieldState::Ranked { value: Value::I64(40), generation: 3, .. })), "{state3:?}");

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
