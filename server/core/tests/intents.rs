//! Intents: an offline like lands once, the server's ops replace the device's guess.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value,
};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_server_core::{IntentMap, ROLE_READER, Server, server_device};
use teisync_storage::{Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { likes = { tag = 1, type = "i64", merge = "counter" }, likers = { tag = 2, type = "set<text>", merge = "set" }, body = { tag = 3, type = "text" } }
"#;
const POST: CollectionId = CollectionId(1);

fn plain(e: &Envelope) -> ChangeSet {
    match e {
        Envelope::Plain(cs) => cs.clone(),
        Envelope::Sealed(_) => panic!("plain expected"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_like_lands_once() {
    let path = std::env::temp_dir().join(format!("teisync-intents-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let intents = IntentMap::new().on("post.like", 1, |ctx, args| {
        let Value::Text(id) = args else { return Err((ErrorKind::Invalid, "post id expected".into())) };
        let rec: RecordId = id.parse().map_err(|_| (ErrorKind::Invalid, "bad post id".to_owned()))?;
        Ok(vec![
            Op::Add { coll: POST, rec, tag: FieldTag(1), delta: 1 },
            Op::SetAdd { coll: POST, rec, tag: FieldTag(2), elem: Value::Text(ctx.account.to_string()) },
        ])
    });
    let server =
        Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock)).with_intents(Arc::new(intents));
    let (tenant, account, space) = (TenantId::new_random(), AccountId::new_random(), SpaceId::new_v7(1));
    let ns = NewSpace {
        account: None,
        capped: false,
        id: space,
        kind: "feed".into(),
        mode: SpaceMode::Server,
        parent: None,
        created_ms: 1,
        members: vec![Member { account, role: ROLE_READER, state: MemberState::Active }],
    };
    server.store().create_space(tenant, ns).await.unwrap();

    // The app's backend posts.
    let post = RecordId::new_v7(1);
    let create = Op::Create { coll: POST, rec: post, fields: vec![(FieldTag(3), Value::from("first post"))] };
    let pushed = server.write_as_server(tenant, space, vec![create]).await.unwrap();
    assert_eq!(plain(&pushed.accepted[0].1).device_id, server_device(tenant));

    // A reader's device gets the post.
    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, out) = server.hello(tenant, account, &hello).await.unwrap();
    let Some(Incoming::Changes { changes, .. }) = out.into_iter().find(|m| matches!(m, Incoming::Changes { .. }))
    else {
        panic!("catch-up expected")
    };
    let changes: Vec<_> = changes.iter().map(|(s, e)| (*s, plain(e))).collect();
    dev.apply_remote(space, &changes).unwrap();

    // Plain writes to a server space are refused; calls without a handler too.
    dev.write(space, |w| w.set("post", post, "body", "mine")).unwrap();
    let bad: Vec<Envelope> = dev.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    let r = server.push(&session, space, bad.clone()).await.unwrap();
    let Incoming::PushResult { results, .. } = r.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Rejected { kind: ErrorKind::Forbidden, .. }), "{results:?}");
    dev.reject(bad[0].change_id(), "forbidden", "no").unwrap();

    // Offline: the device likes with its own guess and the call.
    dev.write(space, |w| {
        w.add("post", post, "likes", 1)?;
        w.mutation("post.like", 1, Value::Text(post.to_string()));
        Ok(())
    })
    .unwrap();
    assert_eq!(dev.get(space, "post", post).unwrap().unwrap().get("likes"), Value::I64(1));
    let like: Vec<Envelope> = dev.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();

    // Online: the push is answered with the handler's ops; a retry is a duplicate.
    let first = server.push(&session, space, like.clone()).await.unwrap();
    let Incoming::PushResult { results, .. } = first.reply else { panic!() };
    let PushOutcome::Rewritten(seq, ops) = results[0].1.clone() else { panic!("rewritten expected: {results:?}") };
    assert_eq!(ops.len(), 2);
    let again = server.push(&session, space, like.clone()).await.unwrap();
    let Incoming::PushResult { results, .. } = again.reply else { panic!() };
    assert_eq!(results[0].1, PushOutcome::Duplicate(seq));

    dev.rewritten(like[0].change_id(), seq, ops).unwrap();
    let row = dev.get(space, "post", post).unwrap().unwrap();
    assert_eq!(row.get("likes"), Value::I64(1), "counted once");
    assert_eq!(dev.pending(space, 10).unwrap(), vec![]);

    // A feed reader who isn't a member can like too (the handler decides), but can't write plainly.
    let stranger = AccountId::new_random();
    let mut other = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: other.device_id(), schema: 1, cursors: vec![], account: None };
    let (s2, _) = server.hello(tenant, stranger, &hello).await.unwrap();
    other
        .write(space, |w| {
            w.mutation("post.like", 1, Value::Text(post.to_string()));
            Ok(())
        })
        .unwrap();
    let call: Vec<Envelope> = other.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    let r = server.push(&s2, space, call).await.unwrap();
    let Incoming::PushResult { results, .. } = r.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Rewritten(..)), "{results:?}");

    // An unknown call in a server space is refused.
    dev.write(space, |w| {
        w.mutation("post.boost", 1, Value::Null);
        Ok(())
    })
    .unwrap();
    let boost: Vec<Envelope> = dev.pending(space, 10).unwrap().into_iter().map(Envelope::Plain).collect();
    let r = server.push(&session, space, boost).await.unwrap();
    let Incoming::PushResult { results, .. } = r.reply else { panic!() };
    assert!(matches!(results[0].1, PushOutcome::Rejected { kind: ErrorKind::Invalid, .. }), "{results:?}");

    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
