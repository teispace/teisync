//! Account limits at push time (design §8.3): an account's record cap holds across its spaces and within one push,
//! deletes make room, its bytes cap makes changes wait, and the backend's own writes aren't held to either.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{AccountId, CollectionId, ErrorKind, RecordId, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{PlanLimit, Pushed, ROLE_WRITER, Server, Session};
use teisync_storage::{AccountLimits, Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const NOTE: CollectionId = CollectionId(1);

fn outcomes(p: &Pushed) -> Vec<PushOutcome> {
    let Incoming::PushResult { results, .. } = &p.reply else { panic!("a push result expected") };
    results.iter().map(|(_, o)| o.clone()).collect()
}

async fn push(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, space: SpaceId) -> Pushed {
    let pending: Vec<Envelope> = dev.pending(space, 100).unwrap().into_iter().map(Envelope::Plain).collect();
    let pushed = server.push(session, space, pending.clone()).await.unwrap();
    for (e, o) in pending.iter().zip(outcomes(&pushed)) {
        match o {
            PushOutcome::Accepted(seq) => dev.ack(e.change_id(), seq).unwrap(),
            PushOutcome::Rejected { retryable: false, kind, message } => {
                dev.reject(e.change_id(), kind.code(), &message).unwrap();
            }
            _ => {}
        }
    }
    pushed
}

fn rejected_for_good(o: &PushOutcome) -> bool {
    matches!(o, PushOutcome::Rejected { kind: ErrorKind::Quota, retryable: false, message }
        if message.starts_with("limit_reached: the account's spaces hold"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_cap_holds_across_its_spaces() {
    let path = std::env::temp_dir().join(format!("teisync-account-limits-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let ns = NewSpace {
            account: Some(account),
            capped: false,
            id: SpaceId::new_v7(1),
            kind: "notes".into(),
            mode: SpaceMode::Readable,
            parent: None,
            created_ms: 1,
            members: vec![Member { account, role: ROLE_WRITER, state: MemberState::Active }],
        };
        spaces.push(ns.id);
        server.store().create_space(tenant, ns).await.unwrap();
    }
    let (a, b) = (spaces[0], spaces[1]);
    let limits = AccountLimits { records: [(NOTE, 3)].into(), ..AccountLimits::default() };
    server.store().set_account_limits(tenant, account, &limits).await.unwrap();

    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
    let note = |dev: &mut Store, space, body: &str| {
        dev.write(space, |w| w.create("note", [("body", Value::from(body))])).unwrap().0
    };

    // Two in one space, then two in one push to the other: the third fits, the fourth is refused for good.
    let first = note(&mut dev, a, "one");
    note(&mut dev, a, "two");
    let p = push(&server, &session, &mut dev, a).await;
    assert!(outcomes(&p).iter().all(|o| matches!(o, PushOutcome::Accepted(_))), "{:?}", outcomes(&p));
    assert_eq!(p.limited, vec![]);
    note(&mut dev, b, "three");
    note(&mut dev, b, "four");
    let p = push(&server, &session, &mut dev, b).await;
    let got = outcomes(&p);
    assert!(matches!(got[0], PushOutcome::Accepted(_)), "{got:?}");
    assert!(rejected_for_good(&got[1]), "{got:?}");
    assert_eq!(p.limited, vec![PlanLimit { scope: "account", limit: "records" }]);
    assert_eq!(server.store().account_usage(tenant, account).await.unwrap().records.get(&NOTE), Some(&3));

    // A delete in one space makes room in the other.
    dev.write(a, |w| w.delete("note", first)).unwrap();
    push(&server, &session, &mut dev, a).await;
    note(&mut dev, b, "five");
    let p = push(&server, &session, &mut dev, b).await;
    assert!(matches!(outcomes(&p)[..], [PushOutcome::Accepted(_)]), "{:?}", outcomes(&p));

    // The backend's own writes aren't held to it, but count.
    let rec = RecordId::new_v7(1);
    let create = Op::Create { coll: NOTE, rec, fields: vec![(teisync_foundation::FieldTag(1), Value::from("srv"))] };
    server.write_as_server(tenant, a, vec![create]).await.unwrap();
    assert_eq!(server.store().account_usage(tenant, account).await.unwrap().records.get(&NOTE), Some(&4));

    // Bytes: the account's spaces store about what they hold now; the next note waits (retried), not refused.
    let used = server.store().account_usage(tenant, account).await.unwrap().bytes;
    let limits = AccountLimits { bytes: Some(used + 10), ..AccountLimits::default() };
    server.store().set_account_limits(tenant, account, &limits).await.unwrap();
    note(&mut dev, b, &"x".repeat(200));
    let p = push(&server, &session, &mut dev, b).await;
    let got = outcomes(&p);
    assert!(
        matches!(&got[..], [PushOutcome::Rejected { kind: ErrorKind::Quota, retryable: true, message }]
            if message.starts_with("the account is full")),
        "{got:?}"
    );
    assert_eq!(p.limited, vec![PlanLimit { scope: "account", limit: "bytes" }]);
    assert_eq!(dev.pending(b, 10).unwrap().len(), 1, "the note waits on the device");
    server.store().set_account_limits(tenant, account, &AccountLimits::default()).await.unwrap();
    let p = push(&server, &session, &mut dev, b).await;
    assert!(matches!(outcomes(&p)[..], [PushOutcome::Accepted(_)]), "{:?}", outcomes(&p));

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
