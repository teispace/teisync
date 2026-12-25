//! Strict refs (design §4.2): in a readable space the server refuses a write that points a strict ref at no live
//! record (`missing_ref`), counts a target created earlier in the same push or by the change itself, refuses a target
//! in Trash, lets a referenced record be deleted (the reference dangles), and holds the backend's writes to it too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, Clock, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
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

async fn open_server(path: &std::path::Path, schema: &Arc<Schema>) -> Server<SqliteStore> {
    let store = SqliteStore::open(path).await.unwrap();
    store.migrate().await.unwrap();
    Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock))
}

fn remove_db(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.to_path_buf().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// Pushes `dev`'s queue as its engine does: the changes going again after a restore first, flagged as such.
async fn push_queue(
    server: &Server<SqliteStore>,
    session: &Session,
    dev: &mut Store,
    space: SpaceId,
) -> Vec<PushOutcome> {
    let queue: Vec<Envelope> =
        dev.pending_within(space, 100, usize::MAX).unwrap().into_iter().map(Envelope::Plain).collect();
    let again = queue.iter().take_while(|e| dev.pushed_again(e.change_id()).unwrap()).count();
    let msg = Outgoing::Push { space, changes: queue.clone(), again };
    let (_, pushed) = server.handle(session, msg).await.unwrap();
    let got = outcomes(&pushed.unwrap());
    for (e, o) in queue.iter().zip(&got) {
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

/// After a server restore (design §6.5), a strict ref the server took before it goes again and is taken again,
/// though its target's change hasn't come back yet (#445): it was valid once, and may dangle as after a delete.
/// A new write pointing at the missing target is still refused, and so is a change flagged as going again on a
/// server that was never restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strict_ref_pushed_again_after_a_restore_is_taken_again() {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let before = std::env::temp_dir().join(format!("teisync-strict-refs-{}.db", uuid::Uuid::new_v4()));
    let after = std::env::temp_dir().join(format!("teisync-strict-refs-{}.db", uuid::Uuid::new_v4()));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let space = SpaceId::new_v7(1);
    let ns = || NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "events".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_WRITER, state: MemberState::Active }],
    };
    let id = |r: RecordId| Value::Uuid(*r.as_bytes());
    let old = open_server(&before, &schema).await;
    old.store().create_space(tenant, ns()).await.unwrap();
    let epoch = old.store().backend_epoch().await.unwrap();
    let mut host = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let mut guest = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    for dev in [&mut host, &mut guest] {
        assert!(!dev.note_backend_epoch(epoch.0).unwrap());
    }
    let hello = |dev: &Store| Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (host_old, _) = old.hello(tenant, account, &hello(&host)).await.unwrap();
    let (guest_old, _) = old.hello(tenant, account, &hello(&guest)).await.unwrap();

    // The host makes an event, the guest answers it: both taken.
    let party = host.write(space, |w| w.create("event", [("name", Value::from("party"))])).unwrap().0;
    assert!(accepted(&push_queue(&old, &host_old, &mut host, space).await));
    let answer = guest.write(space, |w| w.create("rsvp", [("event", id(party))])).unwrap().0;
    assert!(accepted(&push_queue(&old, &guest_old, &mut guest, space).await));
    // Flagged as going again on a server never restored, a strict ref at nothing is still refused.
    let nowhere = RecordId::new_v7(2);
    guest.write(space, |w| w.create("rsvp", [("event", id(nowhere))])).unwrap();
    let queue: Vec<Envelope> = guest.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    let (_, pushed) = old.handle(&guest_old, Outgoing::Push { space, changes: queue.clone(), again: 1 }).await.unwrap();
    let got = outcomes(&pushed.unwrap());
    assert!(missing_ref(&got[0]), "{got:?}");
    guest.reject(queue[0].change_id(), "invalid", "missing_ref").unwrap();

    // The server is restored from before both: the guest's answer comes back first, and is taken again.
    let new = open_server(&after, &schema).await;
    new.store().create_space(tenant, ns()).await.unwrap();
    let restored = new.store().new_epoch(i64::try_from(SystemClock.now_ms()).unwrap()).await.unwrap();
    for dev in [&mut host, &mut guest] {
        assert!(dev.note_backend_epoch(restored.0).unwrap());
    }
    let (guest_new, _) = new.hello(tenant, account, &hello(&guest)).await.unwrap();
    let (host_new, _) = new.hello(tenant, account, &hello(&host)).await.unwrap();
    // A new write of the guest's at the event, which the restored server doesn't hold yet: refused.
    guest.write(space, |w| w.create("rsvp", [("event", id(party))])).unwrap();
    let got = push_queue(&new, &guest_new, &mut guest, space).await;
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(matches!(got[0], PushOutcome::Accepted(_)), "the answer, pushed again: {got:?}");
    assert!(matches!(got[1], PushOutcome::Accepted(_)), "the refused one's turn: {got:?}");
    assert!(missing_ref(&got[2]), "the new write: {got:?}");
    assert!(guest.get(space, "rsvp", answer).unwrap().is_some_and(|r| !r.deleted));
    // The host's event comes back after it.
    assert!(accepted(&push_queue(&new, &host_new, &mut host, space).await));

    remove_db(&before);
    remove_db(&after);
}
