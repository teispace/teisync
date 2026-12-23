//! Strict refs (design §4.2): in a readable space the server refuses a write that points a strict ref at no live
//! record (`missing_ref`), counts a target created earlier in the same push or by the change itself, refuses a target
//! in Trash, lets a referenced record be deleted (the reference dangles), and holds the backend's writes to it too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{CoreError, Pushed, ROLE_WRITER, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.event]
id = 1
fields = { name = { tag = 1, type = "text" } }
[collections.rsvp]
id = 2
fields = { event = { tag = 1, type = "ref<event>", strict = true }, note = { tag = 2, type = "ref<event>" } }
"#;
const RSVP: CollectionId = CollectionId(2);

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

async fn push(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, space: SpaceId) -> Vec<PushOutcome> {
    let pending: Vec<Envelope> = dev.pending(space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
    let pushed = server.push(session, space, pending.clone()).await.unwrap();
    let got = outcomes(&pushed);
    for (e, o) in pending.iter().zip(&got) {
        match o {
            PushOutcome::Accepted(seq) => dev.ack(e.change_id(), *seq).unwrap(),
            PushOutcome::Rejected { retryable: false, kind, message } => {
                dev.reject(e.change_id(), kind.code(), message).unwrap();
            }
            _ => {}
        }
    }
    got
}

fn missing_ref(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Rejected { kind: ErrorKind::Invalid, retryable: false, message }
        if message.starts_with("missing_ref: rsvp.event"))
}

fn accepted(o: &[PushOutcome]) -> bool {
    o.iter().all(|o| matches!(o, PushOutcome::Accepted(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strict_ref_points_at_a_live_record() {
    let path = std::env::temp_dir().join(format!("teisync-strict-refs-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let ns = NewSpace {
        account: None,
        capped: false,
        id: SpaceId::new_v7(1),
        kind: "events".into(),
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
    let id = |r: RecordId| Value::Uuid(*r.as_bytes());
    let event = |dev: &mut Store| dev.write(space, |w| w.create("event", [("name", Value::from("party"))])).unwrap().0;
    let rsvp = |dev: &mut Store, to: Value| dev.write(space, |w| w.create("rsvp", [("event", to)])).unwrap().0;

    // Nowhere: refused for good. A plain ref to nowhere still goes through.
    let nowhere = RecordId::new_v7(1);
    rsvp(&mut dev, id(nowhere));
    dev.write(space, |w| w.create("rsvp", [("note", id(nowhere))])).unwrap();
    let got = push(&server, &session, &mut dev, space).await;
    assert!(missing_ref(&got[0]) && matches!(got[1], PushOutcome::Accepted(_)), "{got:?}");

    // A target made earlier in the same push, or in the same change, counts; null always goes through.
    let party = event(&mut dev);
    let first = rsvp(&mut dev, id(party));
    dev.write(space, |w| {
        let e = w.create("event", [("name", Value::from("dinner"))])?;
        w.create("rsvp", [("event", id(e))]).map(|_| ())
    })
    .unwrap();
    dev.write(space, |w| w.set("rsvp", first, "event", Value::Null)).unwrap();
    let got = push(&server, &session, &mut dev, space).await;
    assert!(accepted(&got), "{got:?}");

    // A referenced record may be deleted: the reference dangles. New references to it are refused, and a restore
    // lets them in again.
    dev.write(space, |w| w.set("rsvp", first, "event", id(party))).unwrap();
    dev.write(space, |w| w.delete("event", party)).unwrap();
    dev.write(space, |w| w.set("rsvp", first, "event", id(party))).unwrap();
    let got = push(&server, &session, &mut dev, space).await;
    assert!(
        matches!(got[..2], [PushOutcome::Accepted(_), PushOutcome::Accepted(_)]) && missing_ref(&got[2]),
        "{got:?}"
    );
    dev.write(space, |w| w.restore("event", party)).unwrap();
    rsvp(&mut dev, id(party));
    assert!(accepted(&push(&server, &session, &mut dev, space).await));

    // The backend's writes too.
    let rec = RecordId::new_v7(2);
    let create = Op::Create { coll: RSVP, rec, fields: vec![(FieldTag(1), id(nowhere))] };
    match server.write_as_server(tenant, space, vec![create]).await {
        Err(CoreError::Refused(ErrorKind::Invalid, why)) => assert!(why.starts_with("missing_ref"), "{why}"),
        other => panic!("{other:?}"),
    }

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
