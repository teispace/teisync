//! `map<counter>` and `map<set>` (design §4.2): the server knows their ops, so in a readable space it takes them from
//! devices and the backend, folds them into the record it serves key by key (each change counted once per key), and
//! passes them on to other devices.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{AccountId, CollectionId, FieldTag, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{Pushed, ROLE_WRITER, Reader, RecordsQuery, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.poll]
id = 1
fields = { votes = { tag = 1, type = "map<i64>", merge = "map<counter>" }, reacts = { tag = 2, type = "map<set<text>>", merge = "map<set>" } }
"#;
const POLL: CollectionId = CollectionId(1);
const VOTES: FieldTag = FieldTag(1);
const REACTS: FieldTag = FieldTag(2);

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

fn map(entries: &[(&str, Value)]) -> Value {
    Value::Map(entries.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect::<BTreeMap<_, _>>())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_folds_counter_and_set_maps_key_by_key() {
    let path = std::env::temp_dir().join(format!("teisync-typed-maps-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let ns = NewSpace {
        account: None,
        capped: false,
        id: SpaceId::new_v7(1),
        kind: "polls".into(),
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

    // A create with first votes and a 👍, then more votes, a ❤️, and the 👍 taken back, all from the device.
    let (poll, _) = dev
        .write(space, |w| {
            w.create(
                "poll",
                [
                    ("votes", map(&[("yes", Value::I64(1))])),
                    ("reacts", map(&[("up", Value::List(vec!["ana".into()]))])),
                ],
            )
        })
        .unwrap();
    dev.write(space, |w| {
        w.map_add("poll", poll, "votes", "yes", 2)?;
        w.map_add("poll", poll, "votes", "no", 1)?;
        w.map_set_add("poll", poll, "reacts", "heart", "bo")?;
        w.map_set_remove("poll", poll, "reacts", "up", "ana")
    })
    .unwrap();
    let got = push(&server, &session, &mut dev, space).await;
    assert!(got.iter().all(|o| matches!(o, PushOutcome::Accepted(_))), "{got:?}");
    let query = RecordsQuery { collection: "poll", after: None, limit: 10, deleted: false };
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let rec = &page.records[0].record;
    assert_eq!(rec.get(VOTES), Some(map(&[("no", Value::I64(1)), ("yes", Value::I64(3))])));
    assert_eq!(rec.get(REACTS), Some(map(&[("heart", Value::List(vec!["bo".into()]))])));

    // The backend adds to a key and adds an element; a plain add or set add doesn't fit the fields and is skipped.
    let ops = vec![
        Op::MapAdd { coll: POLL, rec: poll, tag: VOTES, key: "no".into(), delta: 4 },
        Op::MapSetAdd { coll: POLL, rec: poll, tag: REACTS, key: "up".into(), elem: "cy".into() },
        Op::Add { coll: POLL, rec: poll, tag: VOTES, delta: 100 },
        Op::SetAdd { coll: POLL, rec: poll, tag: REACTS, elem: "zed".into() },
    ];
    server.write_as_server(tenant, space, ops).await.unwrap();
    let page = server.read_records(tenant, space, Reader::Backend, query).await.unwrap();
    let rec = &page.records[0].record;
    assert_eq!(rec.get(VOTES), Some(map(&[("no", Value::I64(5)), ("yes", Value::I64(3))])));
    assert_eq!(
        rec.get(REACTS),
        Some(map(&[("heart", Value::List(vec!["bo".into()])), ("up", Value::List(vec!["cy".into()]))]))
    );

    // Another device reading the log gets the same record.
    let mut other = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let pulled = server.pull(&session, space, teisync_foundation::Seq::ZERO).await.unwrap();
    let log: Vec<_> = pulled
        .iter()
        .filter_map(|m| if let Incoming::Changes { changes, .. } = m { Some(changes) } else { None })
        .flatten()
        .map(|(seq, e)| match e {
            Envelope::Plain(cs) => (*seq, cs.clone()),
            sealed @ Envelope::Sealed(_) => panic!("{sealed:?}"),
        })
        .collect();
    assert_eq!(log.len(), 3, "{pulled:?}");
    other.apply_remote(space, &log).unwrap();
    let theirs = other.get(space, "poll", poll).unwrap().unwrap();
    assert_eq!(theirs.get("votes"), rec.get(VOTES).unwrap());
    assert_eq!(theirs.get("reacts"), rec.get(REACTS).unwrap());

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
