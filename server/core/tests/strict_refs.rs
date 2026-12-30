//! Strict refs (design §4.2): in a readable space the server refuses a write that points a strict ref at no live
//! record (`missing_ref`), counts a target created earlier in the same push or by the change itself, refuses a target
//! in Trash, lets a referenced record be deleted (the reference dangles), and holds the backend's writes to it too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceSeq, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId,
    Value,
};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{CoreError, Pushed, ROLE_WRITER, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SpaceStatus, SyncStore};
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
/// A new write pointing at the missing target is still refused.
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
    // A new write at nothing is refused, as ever.
    let nowhere = RecordId::new_v7(2);
    guest.write(space, |w| w.create("rsvp", [("event", id(nowhere))])).unwrap();
    assert!(missing_ref(&push_queue(&old, &guest_old, &mut guest, space).await[0]));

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

/// Pushes that wait for the space together share a commit (design §4.5): each push's own count of changes going
/// again exempts those changes only, whatever else its group holds or refuses (#445).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn pushes_grouped_together_each_exempt_only_their_own_changes() {
    use teisync_foundation::{ChangeId, DeviceSeq, Hlc, Seq};
    let path = std::env::temp_dir().join(format!("teisync-strict-refs-{}.db", uuid::Uuid::new_v4()));
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Arc::new(open_server(&path, &schema).await);
    let tenant = TenantId::new_random();
    let accounts: Vec<AccountId> = (0..16).map(|_| AccountId::new_random()).collect();
    let space = SpaceId::new_v7(1);
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "events".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: accounts[1..]
            .iter()
            .map(|&account| Member { account, role: ROLE_WRITER, state: MemberState::Active })
            .collect(),
    };
    server.store().create_space(tenant, ns).await.unwrap();
    // Account 0 isn't a member: its pushes are refused whole, before any strict ref is looked at.
    let mut sessions = Vec::new();
    for &account in &accounts {
        let hello = Outgoing::Hello {
            device: teisync_foundation::DeviceId::new_random(),
            schema: 1,
            cursors: vec![],
            account: None,
        };
        sessions.push(server.hello(tenant, account, &hello).await.unwrap().0);
    }
    let nowhere = RecordId::new_v7(9);
    let rsvp = move |device, seq| {
        Envelope::Plain(teisync_merge::ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: space,
            device_id: device,
            device_seq: DeviceSeq(seq),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(SystemClock.now_ms(), 0),
            schema: 1,
            mutation: None,
            ops: vec![Op::Create {
                coll: RSVP,
                rec: RecordId::new_v7(seq),
                fields: vec![(FieldTag(1), Value::Uuid(*nowhere.as_bytes()))],
            }],
        })
    };
    // Every device pushes three rsvps at a missing event, four times at once with the others: the first one or
    // two go again (odd devices), or none (even devices).
    let mut tasks = Vec::new();
    for (i, session) in sessions.iter().cloned().enumerate() {
        let server = server.clone();
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for p in 0..4u64 {
                let changes: Vec<Envelope> = (1..=3).map(|k| rsvp(session.device, p * 3 + k)).collect();
                let again = if i % 2 == 1 { 1 + (p as usize % 2) } else { 0 };
                let pushed = server.push_again(&session, space, changes, again).await.unwrap();
                out.push((i, again, pushed));
            }
            out
        }));
    }
    let mut grouped = 0;
    for t in tasks {
        for (i, again, pushed) in t.await.unwrap() {
            grouped += usize::from(pushed.group > 1);
            for (k, o) in outcomes(&pushed).iter().enumerate() {
                match o {
                    PushOutcome::Rejected { kind: ErrorKind::Forbidden, .. } if i == 0 => {}
                    PushOutcome::Accepted(_) if i > 0 && k < again => {}
                    o if i > 0 && k >= again && missing_ref(o) => {}
                    o => panic!("device {i}, change {k} (again {again}): {o:?}"),
                }
            }
        }
    }
    assert!(grouped > 0, "some pushes shared a commit");
    remove_db(&path);
}

/// A push sent again because its answer was lost gets the first answer's words, not the error code alone (#444), also
/// when the space takes no writes any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_pushed_again_keeps_its_reason() {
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
    let mut dev = Store::open_in_memory(schema, Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();

    // Refused by three rules, around a change that is taken.
    let nowhere = Value::Uuid(*RecordId::new_v7(1).as_bytes());
    dev.write(space, |w| w.create("rsvp", [("event", nowhere)])).unwrap();
    dev.write(space, |w| w.create("event", [("name", Value::from("party"))])).unwrap();
    let mut sent: Vec<Envelope> = dev.pending(space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
    for (n, coll) in [(3, 77), (4, 1)] {
        let Envelope::Plain(mut cs) = sent[1].clone() else { panic!() };
        (cs.change_id, cs.device_seq) = (ChangeId::new_random(), DeviceSeq(n));
        let tag = FieldTag(if coll == 1 { 99 } else { 1 });
        cs.ops =
            vec![Op::Create { coll: CollectionId(coll), rec: RecordId::new_v7(n), fields: vec![(tag, "x".into())] }];
        sent.push(Envelope::Plain(cs));
    }
    let first = outcomes(&server.push(&session, space, sent.clone()).await.unwrap());
    assert!(missing_ref(&first[0]) && matches!(first[1], PushOutcome::Accepted(_)), "{first:?}");
    assert!(first[2..].iter().all(|o| matches!(o, PushOutcome::Rejected { retryable: false, .. })), "{first:?}");

    let again = outcomes(&server.push(&session, space, sent.clone()).await.unwrap());
    assert_eq!((&again[0], &again[2..]), (&first[0], &first[2..]));
    assert!(matches!(again[1], PushOutcome::Duplicate(_)), "{again:?}");

    server.store().set_space_status(tenant, space, SpaceStatus::Archived).await.unwrap();
    let closed = outcomes(&server.push(&session, space, sent).await.unwrap());
    assert_eq!((&closed[0], &closed[2..]), (&first[0], &first[2..]));

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
