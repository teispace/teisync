//! A window sends only the records a device doesn't already hold: the device names the versions it has
//! (fingerprints of each record's encoded state), and a refresh with nothing new sends no records at all.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{AccountId, CollectionId, FieldTag, RecordId, SpaceId, SystemClock, TenantId, Value};
use teisync_merge::Op;
use teisync_schema::Schema;
use teisync_server_core::{Have, ROLE_READER, Server, Session};
use teisync_storage::{Member, MemberState, NewSpace, RecordKey, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
const POST: CollectionId = CollectionId(1);

/// Subscribes the device's way (with what its store holds, exact or as a filter) and applies the answer; returns
/// how many records came and the fingerprints the server listed. The device's checksum must match the server's.
async fn refresh_with(
    server: &Server<SqliteStore>,
    session: &Session,
    dev: &mut Store,
    id: u64,
    exact: bool,
) -> (usize, Vec<u64>) {
    let sub = dev.subscriptions().unwrap().into_iter().find(|s| s.id == id).unwrap();
    let (have, filter) = sub.have(exact);
    let (reply, listed) =
        server.subscribe(session, id, &sub.stream, &sub.params, &Have::new(have, &filter)).await.unwrap();
    let Incoming::Window { space, list_version, ids, records, checksum, .. } = reply else { panic!("{reply:?}") };
    let n = records.len();
    dev.apply_window(id, space, list_version, &ids, &records).unwrap();
    assert_eq!(dev.window_checksum(id).unwrap(), checksum, "the device holds what the server listed");
    (n, listed)
}

async fn refresh(server: &Server<SqliteStore>, session: &Session, dev: &mut Store, id: u64) -> (usize, Vec<u64>) {
    refresh_with(server, session, dev, id, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_sends_only_what_changed() {
    let path = std::env::temp_dir().join(format!("teisync-windows-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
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
    let posts: Vec<RecordId> = (1..=3).map(RecordId::new_v7).collect();
    let ops = posts
        .iter()
        .map(|&rec| Op::Create { coll: POST, rec, fields: vec![(FieldTag(1), Value::from("a post"))] })
        .collect();
    server.write_as_server(tenant, space, ops).await.unwrap();
    let keys: Vec<RecordKey> = posts.iter().map(|&rec| RecordKey { coll: POST, rec }).collect();
    server.publish_window(tenant, "feed", "", space, &keys).await.unwrap();

    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
    let id = dev.subscribe("feed", &BTreeMap::new()).unwrap();

    // First load: everything comes.
    let (sent, listed) = refresh(&server, &session, &mut dev, id).await;
    assert_eq!(sent, 3);
    // The device's fingerprints of what it stored match the server's: the cache really is recognised.
    let held: HashSet<u64> = dev.subscriptions().unwrap()[0].held.iter().copied().collect();
    assert_eq!(held, listed.into_iter().collect::<HashSet<_>>());

    // Pull to refresh with nothing new: no records travel.
    assert_eq!(refresh(&server, &session, &mut dev, id).await.0, 0);

    // One post gets a like and a fourth is published: only those two travel.
    server
        .write_as_server(tenant, space, vec![Op::Add { coll: POST, rec: posts[0], tag: FieldTag(2), delta: 1 }])
        .await
        .unwrap();
    let fresh = RecordId::new_v7(4);
    let create = Op::Create { coll: POST, rec: fresh, fields: vec![(FieldTag(1), Value::from("new post"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    let mut keys = keys;
    keys.insert(0, RecordKey { coll: POST, rec: fresh });
    server.publish_window(tenant, "feed", "", space, &keys).await.unwrap();
    assert_eq!(refresh(&server, &session, &mut dev, id).await.0, 2);
    let w = dev.window(id).unwrap().unwrap();
    assert_eq!(w.rows.len(), 4);
    assert_eq!(w.rows[1].get("likes"), Value::I64(1), "the liked post is the new version");

    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// A long window goes as a Bloom filter (about 10 bits a record). A false positive, which would leave the device
/// without a record, shows as a checksum mismatch; asking again with exact fingerprints fixes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_says_what_the_device_holds_and_its_mistakes_are_caught() {
    let path = std::env::temp_dir().join(format!("teisync-windows-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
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
    let posts: Vec<RecordId> = (1..=300).map(|_| RecordId::new_v7(1)).collect();
    let ops = posts
        .iter()
        .map(|&rec| Op::Create { coll: POST, rec, fields: vec![(FieldTag(1), Value::from("a ride"))] })
        .collect();
    server.write_as_server(tenant, space, ops).await.unwrap();
    let mut keys: Vec<RecordKey> = posts.iter().map(|&rec| RecordKey { coll: POST, rec }).collect();
    server.publish_window(tenant, "feed", "", space, &keys).await.unwrap();

    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
    let id = dev.subscribe("feed", &BTreeMap::new()).unwrap();
    assert_eq!(refresh(&server, &session, &mut dev, id).await.0, 300);

    // 300 held versions travel as a filter of about 375 bytes, not 2,400 bytes of fingerprints.
    let sub = dev.subscriptions().unwrap().remove(0);
    let (exact, filter) = sub.have(false);
    assert_eq!(exact, Vec::<u64>::new());
    assert!(filter.len() < 400, "{} bytes", filter.len());
    // Nothing new: nothing travels (a filter never misses what the device holds).
    let (have, f) = sub.have(false);
    let (reply, _) = server.subscribe(&session, id, "feed", &BTreeMap::new(), &Have::new(have, &f)).await.unwrap();
    let Incoming::Window { records, checksum, .. } = reply else { panic!() };
    assert_eq!(records.len(), 0);
    assert_eq!(dev.window_checksum(id).unwrap(), checksum);

    // A new post, and a filter that claims everything (the worst false positive): the server skips the post, and
    // the checksum shows it.
    let fresh = RecordId::new_v7(1);
    let create = Op::Create { coll: POST, rec: fresh, fields: vec![(FieldTag(1), Value::from("new ride"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    keys.insert(0, RecordKey { coll: POST, rec: fresh });
    server.publish_window(tenant, "feed", "", space, &keys).await.unwrap();
    let all = [&[1u8, 1][..], &[0xff; 8]].concat();
    let (reply, _) = server.subscribe(&session, id, "feed", &BTreeMap::new(), &Have::new([], &all)).await.unwrap();
    let Incoming::Window { space: sp, list_version, ids, records, checksum, .. } = reply else { panic!() };
    assert_eq!(records.len(), 0);
    dev.apply_window(id, sp, list_version, &ids, &records).unwrap();
    assert_ne!(dev.window_checksum(id).unwrap(), checksum, "the skipped post is noticed");
    // Asking again with exact fingerprints brings exactly the missing post.
    assert_eq!(refresh_with(&server, &session, &mut dev, id, true).await.0, 1);
    assert_eq!(dev.window(id).unwrap().unwrap().rows.len(), 301);

    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

/// A long list goes a page at a time (design §6.4, queries): each page is a subscription with `limit` and the
/// previous page's `cursor`, kept on the device as a window of its own; the last page has no cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_window_goes_a_page_at_a_time() {
    let path = std::env::temp_dir().join(format!("teisync-windows-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let server = Server::new(Arc::new(store), Some(schema.clone()), Arc::new(SystemClock));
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
    let posts: Vec<RecordId> = (1..=5).map(RecordId::new_v7).collect();
    let ops = posts
        .iter()
        .map(|&rec| Op::Create { coll: POST, rec, fields: vec![(FieldTag(1), Value::from("a post"))] })
        .collect();
    server.write_as_server(tenant, space, ops).await.unwrap();
    let keys: Vec<RecordKey> = posts.iter().map(|&rec| RecordKey { coll: POST, rec }).collect();
    server.publish_window(tenant, "feed", "", space, &keys).await.unwrap();

    let mut dev = Store::open_in_memory(schema.clone(), Arc::new(SystemClock)).unwrap();
    let hello = Outgoing::Hello { device: dev.device_id(), schema: 1, cursors: vec![], account: None };
    let (session, _) = server.hello(tenant, account, &hello).await.unwrap();
    let page = |cursor: Option<Vec<u8>>| {
        let mut params = BTreeMap::from([(teisync_client::LIMIT_PARAM.to_owned(), Value::I64(2))]);
        if let Some(c) = cursor {
            params.insert(teisync_client::CURSOR_PARAM.to_owned(), Value::Bytes(c));
        }
        params
    };
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut subs = HashSet::new();
    for _ in 0..3 {
        let params = page(cursor.take());
        let id = dev.subscribe("feed", &params).unwrap();
        assert!(subs.insert(id), "each page is a subscription of its own");
        let (reply, _) = server.subscribe(&session, id, "feed", &params, &Have::new(vec![], &[])).await.unwrap();
        let Incoming::Window { space, list_version, ids, records, next_cursor, .. } = reply else {
            panic!("{reply:?}")
        };
        dev.apply_window_page(id, space, list_version, &ids, &records, &next_cursor).unwrap();
        let w = dev.window(id).unwrap().unwrap();
        seen.extend(w.rows.iter().map(|r| r.id));
        assert_eq!(w.next_cursor, (!next_cursor.is_empty()).then_some(next_cursor));
        cursor = w.next_cursor;
    }
    assert_eq!(seen, posts, "every post once, in the list's order");
    assert_eq!(cursor, None, "the last page says there is no more");

    // Without limit or cursor the list comes whole, as before paging; a cursor this server didn't give is refused.
    let (whole, _) = server.subscribe(&session, 9, "feed", &BTreeMap::new(), &Have::new(vec![], &[])).await.unwrap();
    assert!(
        matches!(whole, Incoming::Window { ref ids, ref next_cursor, .. } if ids.len() == 5 && next_cursor.is_empty())
    );
    let bad = BTreeMap::from([(teisync_client::CURSOR_PARAM.to_owned(), Value::Bytes(vec![1, 2]))]);
    let (refused, _) = server.subscribe(&session, 10, "feed", &bad, &Have::new(vec![], &[])).await.unwrap();
    assert!(
        matches!(refused, Incoming::StreamError { kind: teisync_foundation::ErrorKind::Invalid, .. }),
        "{refused:?}"
    );
    let big = BTreeMap::from([(teisync_client::LIMIT_PARAM.to_owned(), Value::I64(5000))]);
    let (refused, _) = server.subscribe(&session, 11, "feed", &big, &Have::new(vec![], &[])).await.unwrap();
    assert!(matches!(refused, Incoming::StreamError { .. }));

    // The list is published again with a new post on top between two pages: the second page goes on after the
    // last post the first listed, so nothing shows twice or is skipped.
    let first = page(None);
    let (reply, _) = server.subscribe(&session, 12, "feed", &first, &Have::new(vec![], &[])).await.unwrap();
    let Incoming::Window { ids, next_cursor, .. } = reply else { panic!("{reply:?}") };
    assert_eq!(ids.iter().map(|(_, r)| *r).collect::<Vec<_>>(), posts[..2]);
    let fresh = RecordId::new_v7(9);
    let create = Op::Create { coll: POST, rec: fresh, fields: vec![(FieldTag(1), Value::from("new post"))] };
    server.write_as_server(tenant, space, vec![create]).await.unwrap();
    let mut republished = vec![RecordKey { coll: POST, rec: fresh }];
    republished.extend(keys.iter().copied());
    server.publish_window(tenant, "feed", "", space, &republished).await.unwrap();
    let second = page(Some(next_cursor.clone()));
    let (reply, _) = server.subscribe(&session, 13, "feed", &second, &Have::new(vec![], &[])).await.unwrap();
    let Incoming::Window { ids, .. } = reply else { panic!("{reply:?}") };
    assert_eq!(ids.iter().map(|(_, r)| *r).collect::<Vec<_>>(), posts[2..4]);
    // When the post the first page ended on has left the list, the app starts over.
    let without: Vec<RecordKey> = republished.iter().copied().filter(|k| k.rec != posts[1]).collect();
    server.publish_window(tenant, "feed", "", space, &without).await.unwrap();
    let (reply, _) = server.subscribe(&session, 14, "feed", &second, &Have::new(vec![], &[])).await.unwrap();
    assert!(matches!(reply, Incoming::StreamError { kind: teisync_foundation::ErrorKind::Conflict, .. }), "{reply:?}");
}
