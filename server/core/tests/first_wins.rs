//! `first_wins` (design §4.2): in a readable space the server folds claims by the seq its commit gives them, so
//! the record it serves holds the first claim in its order, with that seq, whatever the stamps say.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{AccountId, FieldTag, Seq, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::FieldState;
use teisync_schema::Schema;
use teisync_server_core::{Pushed, ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.account]
id = 1
fields = { handle = { tag = 1, type = "text", merge = "first_wins" }, bio = { tag = 2, type = "text" } }
"#;
const HANDLE: FieldTag = FieldTag(1);

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

async fn push(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, space: SpaceId) -> Vec<Seq> {
    let pending: Vec<Envelope> = dev.pending(space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
    let pushed = server.push(session, space, pending.clone()).await.unwrap();
    pending
        .iter()
        .zip(outcomes(&pushed))
        .map(|(e, o)| {
            let PushOutcome::Accepted(seq) = o else { panic!("{o:?}") };
            dev.ack(e.change_id(), seq).unwrap();
            seq
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_keeps_the_first_claim_in_its_order() {
    let path = std::env::temp_dir().join(format!("teisync-first-wins-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let ns = NewSpace {
        account: None,
        capped: false,
        id: SpaceId::new_v7(1),
        kind: "accounts".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_WRITER, state: MemberState::Active }],
    };
    let space = ns.id;
    server.store().create_space(tenant, ns).await.unwrap();
    let open = async || {
        let dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
        let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
        let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
        (dev, session)
    };
    let ((mut a, sa), (mut b, sb)) = (open().await, open().await);
    let query = RecordsQuery { collection: "account", after: None, limit: 10, deleted: false };
    let held = |page: &teisync_server_core::RecordsPage| page.records[0].record.fields.get(&HANDLE).cloned();

    // Two claims of one record's handle: the second device wrote first (its stamp is earlier), but the first
    // device's change reaches the server first.
    let (rec, _) = a.write(space, |w| w.create("account", [("bio", "hi".into())])).unwrap();
    push(&server, &sa, &mut a, space).await;
    b.write(space, |w| w.create_with_id("account", rec, [("handle", "bee".into())])).unwrap();
    a.write(space, |w| w.set("account", rec, "handle", "ann")).unwrap();
    let first = push(&server, &sa, &mut a, space).await;
    let second = push(&server, &sb, &mut b, space).await;
    assert!(first[0] < second[0]);
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let state = held(&page);
    assert!(
        matches!(&state, Some(FieldState::Claim { value: Value::Text(t), seq: Some(s), .. }) if t == "ann" && *s == first[0]),
        "the claim holds the seq its change got: {state:?}"
    );

    // Several changes in one commit: each claim gets its own seq, the first wins.
    let (rec2, _) = a.write(space, |w| w.create("account", [("handle", "cat".into())])).unwrap();
    a.write(space, |w| w.set("account", rec2, "handle", "dog")).unwrap();
    let seqs = push(&server, &sa, &mut a, space).await;
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let state = page.records.iter().find(|r| r.record.id == rec2).and_then(|r| r.record.fields.get(&HANDLE).cloned());
    assert!(
        matches!(&state, Some(FieldState::Claim { value: Value::Text(t), seq: Some(s), .. }) if t == "cat" && *s == seqs[0]),
        "{state:?}"
    );

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
