//! Load by recency through the real binary (design §6.3, #175): a device keeps only the rides of the last 90 days,
//! opening an older one fetches it (with its track) from `POST /v1/spaces/{space}/fetch`, a change made while it
//! was gone merges, and one that makes a ride recent brings it back unasked. In a private space the fetch is of the
//! sealed changes of the month the ride was made in, which the device opens.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use teisync::{Client, Config, Points, RecordId, Schema, SeriesRange, SpaceId, SyncStatus, Value, WsTransport};
use teisync_proto::pb;

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started", else = "lazy" }
fields = { title = { tag = 1, type = "text" }, started = { tag = 2, type = "i64" }, likes = { tag = 3, type = "i64", merge = "counter" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;
const DAY: i64 = 86_400_000;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn field(c: &Client, space: SpaceId, ride: RecordId, name: &str) -> Option<Value> {
    c.read(|s| s.get(space, "ride", ride)).unwrap().map(|r| r.get(name))
}

fn points(c: &Client, space: SpaceId, ride: RecordId) -> usize {
    c.read_series(space, "track", ride, SeriesRange::default()).unwrap().len()
}

fn now_ms() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_rides_leave_the_device_and_come_back_when_opened() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let name = common::subject("rider");
    let open = |db: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{db}.db")))
                .token(common::token(&name))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let body = serde_json::json!({ "tenant": common::TENANT, "kind": "rides", "mode": "readable",
        "members": [{ "subject": name, "role": 2 }] });
    let (status, out) = common::http(&addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    // The phone records two rides from half a year ago, one with its track, and one from today.
    let phone = open("phone");
    live(&phone).await;
    let now = now_ms();
    let ride = |title: &str, started: i64| {
        phone.write(space, |w| w.create("ride", [("title", title.into()), ("started", Value::I64(started))])).unwrap().0
    };
    let (old, older, new) = (ride("lakeside", now - 180 * DAY), ride("pass", now - 200 * DAY), ride("today", now));
    let track = Points::new(2, (0..50).flat_map(|i| [i * 1000, 277_000_000 + i]).collect()).unwrap();
    phone.append_series(space, "track", old, &track).unwrap();
    phone.write(space, |w| w.add("ride", old, "likes", 2)).unwrap();
    eventually("the phone's writes upload", || phone.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;

    // A tablet signs in: it keeps today's ride, and lists the old ones without holding them.
    let tablet = open("tablet");
    live(&tablet).await;
    eventually("today's ride arrives", || field(&tablet, space, new, "title").is_some()).await;
    eventually("the old ones are let go of", || tablet.evicted(space, "ride", 0).unwrap().len() == 2).await;
    let listed: Vec<RecordId> = tablet.evicted(space, "ride", 0).unwrap().into_iter().map(|(id, _)| id).collect();
    assert_eq!(listed, vec![old, older], "newest first");
    assert_eq!((field(&tablet, space, old, "title"), points(&tablet, space, old)), (None, 0));

    // A like from the phone while the tablet doesn't hold the ride: it merges once the tablet opens it, with the
    // track.
    phone.write(space, |w| w.add("ride", old, "likes", 1)).unwrap();
    eventually("the like uploads", || phone.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let row = tablet.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!((row.get("title"), row.get("likes")), (Value::from("lakeside"), Value::I64(3)));
    assert_eq!(points(&tablet, space, old), 50);
    assert_eq!(tablet.evicted(space, "ride", 0).unwrap().len(), 1);

    // Opened, it is an ordinary record again: the tablet's edit reaches the phone, which lets the old ride go as
    // the edit arrives (the phone never opened it) and fetches it with the edit when opened.
    tablet.write(space, |w| w.add("ride", old, "likes", 1)).unwrap();
    eventually("the tablet's like uploads", || tablet.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;
    eventually("the phone lets it go", || phone.evicted(space, "ride", 0).unwrap().iter().any(|(id, _)| *id == old))
        .await;
    let row = phone.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!(row.get("likes"), Value::I64(4));

    // The phone moves the older ride to today: the tablet takes it back unasked.
    phone.write(space, |w| w.set("ride", older, "started", Value::I64(now))).unwrap();
    eventually("the moved ride comes back", || field(&tablet, space, older, "title") == Some(Value::from("pass")))
        .await;
    assert_eq!(tablet.evicted(space, "ride", 0).unwrap(), vec![]);

    // The endpoint itself: a stranger may not, a bad body or too many records are refused, a record the server
    // doesn't have comes back as removed.
    let url = format!("http://{addr}/v1/spaces/{space}/fetch");
    let ask = |records: Vec<pb::RecordKey>| pb::Fetch { records, ..pb::Fetch::default() }.encode_to_vec();
    let post = |token: String, body: Vec<u8>| {
        let url = url.clone();
        async move {
            let r = reqwest::Client::new()
                .post(url)
                .bearer_auth(token)
                .header("content-type", "application/x-protobuf")
                .body(body)
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.bytes().await.unwrap())
        }
    };
    let key = |id: RecordId| pb::RecordKey { coll: 1, id: id.as_bytes().to_vec() };
    let unknown = RecordId::new_v7(1);
    let (status, bytes) = post(common::token(&name), ask(vec![key(new), key(unknown)])).await;
    assert_eq!(status, 200);
    let page = pb::SnapshotPage::decode(bytes).unwrap();
    assert_eq!((page.records.len(), page.removed, page.kv_changes.len()), (1, vec![key(unknown)], 0));
    assert!(page.snapshot_seq > 0);
    assert_eq!(post(common::token(&common::subject("stranger")), ask(vec![key(new)])).await.0, 403);
    assert_eq!(post(common::token(&name), b"\xff\xff".to_vec()).await.0, 400);
    assert_eq!(post(common::token(&name), ask(vec![key(new); 101])).await.0, 400);
}

/// More large rides come due than one answer holds: the server says it left some out, and the device asks again until
/// it has every one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_rides_come_back_in_more_than_one_answer() {
    const RIDES: usize = 12;
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let name = common::subject("rider");
    let open = |db: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{db}.db")))
                .token(common::token(&name))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let body = serde_json::json!({ "tenant": common::TENANT, "kind": "rides", "mode": "readable",
        "members": [{ "subject": name, "role": 2 }] });
    let (status, out) = common::http(&addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let phone = open("phone");
    live(&phone).await;
    let now = now_ms();
    let uploaded = || phone.read(teisync::Store::pending_spaces).unwrap().is_empty();
    let mut rides = Vec::new();
    for i in 0..RIDES as i64 {
        let title = "x".repeat(900 << 10);
        let fields = [("title", title.into()), ("started", Value::I64(now - (180 + i) * DAY))];
        rides.push(phone.write(space, |w| w.create("ride", fields)).unwrap().0);
        eventually("the ride uploads", uploaded).await;
    }

    let records = rides.iter().map(|r| pb::RecordKey { coll: 1, id: r.as_bytes().to_vec() }).collect();
    let answer = reqwest::Client::new()
        .post(format!("http://{addr}/v1/spaces/{space}/fetch"))
        .bearer_auth(common::token(&name))
        .header("content-type", "application/x-protobuf")
        .body(pb::Fetch { records, ..pb::Fetch::default() }.encode_to_vec())
        .send()
        .await
        .unwrap();
    let page = pb::SnapshotPage::decode(answer.bytes().await.unwrap()).unwrap();
    assert_eq!((page.records.len(), page.removed.len(), page.has_more), (9, 0, true));

    let tablet = open("tablet");
    live(&tablet).await;
    eventually("the rides are let go of", || tablet.evicted(space, "ride", 0).unwrap().len() == RIDES).await;
    phone.write(space, |w| rides.iter().try_for_each(|r| w.set("ride", *r, "started", Value::I64(now)))).unwrap();
    eventually("every ride comes back", || {
        rides.iter().all(|r| field(&tablet, space, *r, "started") == Some(Value::I64(now)))
    })
    .await;
    assert_eq!(tablet.evicted(space, "ride", 0).unwrap(), vec![]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, evict, open, then the endpoint and what the server stores
async fn old_rides_of_a_private_space_come_back_from_their_month() {
    use teisync::keys::{AccountKeys, ROLE_WRITER};
    // On its own SQLite file: the test reads what the server stores.
    let server = common::start_with(SCHEMA, &common::Options { sqlite: true, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (ana, bo) = (common::subject("ana"), common::subject("bo"));
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{sub}.db")))
                .token(common::token(sub))
                .account(Arc::new(AccountKeys::generate().unwrap()))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&ana), open(&bo));
    live(&a).await;
    live(&b).await;
    let space = a.create_private_space("rides").await.unwrap();
    eventually("ana holds the space's key", || a.has_key(space).unwrap()).await;
    let bo_account = teisync_auth::account_id(common::TENANT.parse().unwrap(), "https://auth.test", &bo);
    let mut added = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..100 {
        added = a.add_account(space, bo_account, ROLE_WRITER).await;
        if added.as_ref().is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    added.unwrap();

    // Ana records a ride from half a year ago with its track and a like, and one from today.
    let now = now_ms();
    let ride = |title: &str, started: i64| {
        a.write(space, |w| w.create("ride", [("title", title.into()), ("started", Value::I64(started))])).unwrap().0
    };
    let (old, new) = (ride("lakeside", now - 180 * DAY), ride("today", now));
    let track = Points::new(2, (0..50).flat_map(|i| [i * 1000, 277_000_000 + i]).collect()).unwrap();
    a.append_series(space, "track", old, &track).unwrap();
    a.write(space, |w| w.add("ride", old, "likes", 2)).unwrap();
    eventually("ana's writes upload", || a.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;

    // Bo's device opens the sealed changes, keeps today's ride and lets the old one go.
    eventually("today's ride arrives", || field(&b, space, new, "title").is_some()).await;
    eventually("the old one is let go of", || b.evicted(space, "ride", 0).unwrap().len() == 1).await;
    assert_eq!((field(&b, space, old, "title"), points(&b, space, old)), (None, 0));

    // A like from Ana while Bo doesn't hold the ride; Bo opens it: the server hands back the sealed changes of its
    // month, and the ride comes back with its track and both likes.
    a.write(space, |w| w.add("ride", old, "likes", 1)).unwrap();
    eventually("the like uploads", || a.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let row = b.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!((row.get("title"), row.get("likes")), (Value::from("lakeside"), Value::I64(3)));
    assert_eq!(points(&b, space, old), 50);
    assert_eq!(b.evicted(space, "ride", 0).unwrap(), vec![]);

    // The endpoint: months of a private space for a member only, never records; a readable space's by records.
    let url = format!("http://{addr}/v1/spaces/{space}/fetch");
    let post = |token: String, body: Vec<u8>| {
        let url = url.clone();
        async move {
            let r = reqwest::Client::new()
                .post(url)
                .bearer_auth(token)
                .header("content-type", "application/x-protobuf")
                .body(body)
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.bytes().await.unwrap())
        }
    };
    let ask = |month_buckets: Vec<Vec<u8>>, limit: u32, page_token: Vec<u8>| {
        pb::Fetch { month_buckets, limit, page_token, ..pb::Fetch::default() }.encode_to_vec()
    };
    // The server holds each change under opaque 16-byte buckets, no month in the clear: here, one bucket for this
    // month's changes (all sealed in the space's first epoch).
    let db = rusqlite::Connection::open(server.dir.join("data.db")).unwrap();
    let mut st = db.prepare("SELECT DISTINCT month, typeof(month) FROM change_months WHERE space_id = ?1").unwrap();
    let stored: Vec<(Vec<u8>, String)> = st
        .query_map([space.as_bytes().as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let month = old.created_month().unwrap();
    assert_eq!(stored.len(), 1, "{stored:?}");
    let (bucket, kind) = stored[0].clone();
    assert_eq!((kind.as_str(), bucket.len()), ("blob", 16));
    assert!(!bucket.windows(4).any(|w| w == month.to_be_bytes() || w == month.to_le_bytes()), "no plain month");
    let (status, bytes) = post(common::token(&bo), ask(vec![bucket.clone()], 0, vec![])).await;
    assert_eq!(status, 200);
    let page = pb::SnapshotPage::decode(bytes).unwrap();
    // Both rides, the track and two likes, all made this month; sealed.
    assert_eq!(page.changes.len(), 5);
    assert!(!page.has_more && page.snapshot_seq >= page.changes.last().unwrap().seq);
    let (status, bytes) = post(common::token(&bo), ask(vec![bucket.clone()], 2, vec![])).await;
    let first = pb::SnapshotPage::decode(bytes).unwrap();
    assert_eq!((status, first.changes.len(), first.has_more), (200, 2, true));
    let (_, bytes) = post(common::token(&bo), ask(vec![bucket.clone()], 0, first.next_page_token.clone())).await;
    assert_eq!(pb::SnapshotPage::decode(bytes).unwrap().changes.len(), 3);
    // The month in the clear names no bucket.
    let mut plain = vec![0; 12];
    plain.extend(month.to_be_bytes());
    let (_, bytes) = post(common::token(&bo), ask(vec![plain], 0, vec![])).await;
    assert_eq!(pb::SnapshotPage::decode(bytes).unwrap().changes.len(), 0);
    assert_eq!(post(common::token(&common::subject("stranger")), ask(vec![bucket.clone()], 0, vec![])).await.0, 403);
    assert_eq!(post(common::token(&bo), ask(vec![bucket.clone(); 101], 0, vec![])).await.0, 400);
    assert_eq!(post(common::token(&bo), ask(vec![vec![1; 15]], 0, vec![])).await.0, 400, "a bucket is 16 bytes");
    assert_eq!(post(common::token(&bo), ask(vec![bucket], 0, vec![1, 2])).await.0, 400, "a bad page token");
    let records =
        pb::Fetch { records: vec![pb::RecordKey { coll: 1, id: old.as_bytes().to_vec() }], ..pb::Fetch::default() };
    assert_eq!(post(common::token(&bo), records.encode_to_vec()).await.0, 409, "its records are sealed");
}

/// A private space `names[0]` made, with everyone else a writer: the clients and
/// their accounts' keys by name order, all live and holding the space's key.
async fn private_space(
    server: &common::Running,
    schema: &str,
    names: &[String],
) -> (Vec<Client>, Vec<Arc<teisync::keys::AccountKeys>>, SpaceId) {
    use teisync::keys::{AccountKeys, ROLE_WRITER};
    let schema = Arc::new(Schema::from_toml(schema).unwrap());
    let (mut clients, mut accounts) = (Vec::new(), Vec::new());
    for name in names {
        let keys = Arc::new(AccountKeys::generate().unwrap());
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{name}.db")))
                .token(common::token(name))
                .account(keys.clone())
                .server(format!("http://{}", server.addr)),
            WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
        )
        .unwrap();
        c.start();
        live(&c).await;
        clients.push(c);
        accounts.push(keys);
    }
    let space = clients[0].create_private_space("rides").await.unwrap();
    eventually("the space's key", || clients[0].has_key(space).unwrap()).await;
    for (name, c) in names.iter().zip(&clients).skip(1) {
        let mut added = Err(teisync::Error::NotConfigured("not yet"));
        for _ in 0..100 {
            added = clients[0].add_account(space, account(name), ROLE_WRITER).await;
            if !added.as_ref().is_err_and(|e| e.kind() == teisync::ErrorKind::NotFound) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        added.unwrap();
        eventually("a member's key", || c.has_key(space).unwrap()).await;
    }
    (clients, accounts, space)
}

fn account(name: &str) -> teisync::AccountId {
    teisync_auth::account_id(common::TENANT.parse().unwrap(), "https://auth.test", name)
}

/// `writer` records a ride of half a year ago and one of today; returns the old one once `reader` let go of it.
async fn old_ride(writer: &Client, reader: &Client, space: SpaceId) -> RecordId {
    let now = now_ms();
    let ride = |title: &str, started: i64| {
        let fields = [("title", title.into()), ("started", Value::I64(started))];
        writer.write(space, |w| w.create("ride", fields)).unwrap().0
    };
    let (old, new) = (ride("lakeside", now - 180 * DAY), ride("today", now));
    eventually("today's ride arrives", || field(reader, space, new, "title").is_some()).await;
    eventually("the old one is let go of", || reader.read(|s| s.is_evicted(space, "ride", old)).unwrap()).await;
    old
}

/// [`SCHEMA`] where writers may record a ride or a place, and only admins change one.
fn create_only() -> String {
    const ACCESS: &str = r#"access = { create = ["admin", "writer"], update = ["admin"], delete = ["admin"] }"#;
    let schema = SCHEMA.replace("[collections.track]", &format!("{ACCESS}\n[collections.track]"));
    let place = "[collections.place]\nid = 3\nfields = { name = { tag = 1, type = \"text\" } }";
    format!("{schema}{place}\n{ACCESS}\n")
}

/// Writers may record a ride but only admins change one: the ride's create, checked again when its month comes back,
/// is still a create, though the device counts the evicted ride as held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_ride_its_writer_may_only_create_comes_back() {
    let schema = create_only();
    let server = common::start(&schema).await;
    let names = ["ana", "bo"].map(common::subject);
    let (clients, _, space) = private_space(&server, &schema, &names).await;
    let (ana, bo) = (&clients[0], &clients[1]);
    // One made in the same change as a place, which Ana's device keeps.
    let with_place = bo
        .write(space, |w| {
            w.create("place", [("name", "the lake".into())])?;
            w.create("ride", [("title", "to the lake".into()), ("started", Value::I64(now_ms() - 200 * DAY))])
        })
        .unwrap()
        .0;
    let old = old_ride(bo, ana, space).await;
    for (ride, title) in [(old, "lakeside"), (with_place, "to the lake")] {
        assert!(ana.read(|s| s.is_evicted(space, "ride", ride)).unwrap());
        let row = ana.open_record(space, "ride", ride).await.unwrap().unwrap();
        assert_eq!(row.get("title"), Value::from(title));
    }
}

/// Opens `name`'s client again on its database.
async fn reopen(
    server: &common::Running,
    schema: &str,
    name: &str,
    account: &Arc<teisync::keys::AccountKeys>,
) -> Client {
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(schema).unwrap()))
            .path(server.dir.join(format!("{name}.db")))
            .token(common::token(name))
            .account(account.clone())
            .server(format!("http://{}", server.addr)),
        WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
    )
    .unwrap();
    c.start();
    live(&c).await;
    c
}

/// The server is restored from a backup: devices read the log again from its start, with the ids of what they applied
/// long ago gone. An old ride's create is still its create there and in a fetch, and so is one its own device pushes
/// again, though the rides are held or evicted by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restore_an_old_ride_its_writer_may_only_create_still_comes_back() {
    let schema = create_only();
    let options = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(&schema, &options).await;
    let names = ["ana", "bo"].map(common::subject);
    let (clients, accounts, space) = private_space(&server, &schema, &names).await;
    let old = old_ride(&clients[1], &clients[0], space).await;
    eventually("bo's rides are taken", || clients[1].read(teisync::Store::pending_spaces).unwrap().is_empty()).await;
    drop(clients);
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    // An hour goes by: the next change that arrives prunes the ids of the applied ones.
    let db = server.dir.join(format!("{}.db", names[0]));
    let changed = rusqlite::Connection::open(&db)
        .unwrap()
        .execute("DELETE FROM _ts_meta WHERE k = 'applied_pruned_ms'", [])
        .unwrap();
    assert_eq!(changed, 1);
    server.restart(&options).await;
    let (ana, bo) = (
        reopen(&server, &schema, &names[0], &accounts[0]).await,
        reopen(&server, &schema, &names[1], &accounts[1]).await,
    );
    let place = bo.write(space, |w| w.create("place", [("name", "the lake".into())])).unwrap().0;
    let holds = |c: &Client| c.read(|s| s.get(space, "place", place)).unwrap().is_some();
    eventually("the place arrives", || holds(&ana)).await;
    eventually("bo's place is taken", || bo.read(teisync::Store::pending_spaces).unwrap().is_empty()).await;
    drop((ana, bo));
    let left: i64 = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row("SELECT count(*) FROM _ts_applied WHERE again = 1", [], |r| r.get(0))
        .unwrap();
    assert!(left <= 1, "the applied ids went: {left} left");

    // The backup held everything; only the server's epoch is new.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    new_epoch(&server);
    server.restart(&options).await;
    let (ana, bo) = (
        reopen(&server, &schema, &names[0], &accounts[0]).await,
        reopen(&server, &schema, &names[1], &accounts[1]).await,
    );
    // A new ride from Bo comes after the whole log, and after what Bo's device pushes again.
    let last = bo.write(space, |w| w.create("ride", [("title", "last".into()), ("started", Value::I64(now_ms()))]));
    let last = last.unwrap().0;
    eventually("the log is read again", || field(&ana, space, last, "title").is_some()).await;
    for c in [&ana, &bo] {
        let held: Vec<String> = c.read(teisync::Store::quarantined).unwrap().into_iter().map(|q| q.reason).collect();
        assert_eq!(held, Vec::<String>::new(), "nothing is refused the second time");
    }
    eventually("bo's queue empties", || bo.read(teisync::Store::push_spaces).unwrap().is_empty()).await;
    assert_eq!(bo.read(teisync::Store::couldnt_sync).unwrap(), vec![], "bo's creates went again");
    assert!(ana.read(|s| s.is_evicted(space, "ride", old)).unwrap());
    let row = ana.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!(row.get("title"), Value::from("lakeside"));
}

/// A server that isn't honest works with a member who may only create: it answers a fetch with that member's `Create`
/// of an admin's old ride, at a seq the device's log is past. It isn't the change that created the ride, so it is
/// judged as an update and left out; the ride comes back as the admin wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_create_of_an_old_ride_is_left_out_of_an_answer() {
    forged_create(false).await;
}

/// The same, with the id of the change that created the ride, which every member can read: it is signed by another
/// device, so it still isn't that change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_create_with_the_real_ones_id_is_left_out_of_an_answer() {
    forged_create(true).await;
}

async fn forged_create(same_id: bool) {
    use teisync_client::{Envelope, Keyring as _, StoreKeyring, seal};
    use teisync_merge::{ChangeSet, Op};
    let schema = create_only();
    let server = common::start_with(&schema, &common::Options { sqlite: true, ..common::Options::default() }).await;
    let names = ["ana", "bo", "cy"].map(common::subject);
    let (mut clients, accounts, space) = private_space(&server, &schema, &names).await;
    let cy = clients.pop().unwrap();
    // Bo's place takes a seq before the ride; the server gives the forged change in its stead.
    let (place, stood_in) = clients[1].write(space, |w| w.create("place", [("name", "the lake".into())])).unwrap();
    eventually("the place arrives", || cy.read(|s| s.get(space, "place", place)).unwrap().is_some()).await;
    let now = now_ms();
    let fields = [("title", "lakeside".into()), ("started", Value::I64(now - 180 * DAY))];
    let (old, made_by) = clients[0].write(space, |w| w.create("ride", fields)).unwrap();
    eventually("cy lets go of ana's old ride", || cy.read(|s| s.is_evicted(space, "ride", old)).unwrap()).await;

    // Bo's keys, outside the SDK, which would refuse the write.
    drop(clients.pop());
    let parsed = Arc::new(Schema::from_toml(&schema).unwrap());
    let clock = Arc::new(teisync_foundation::SystemClock);
    let path = server.dir.join(format!("{}.db", names[1]));
    let mut store = teisync::Store::open(path, parsed.clone(), clock).unwrap();
    let ring = StoreKeyring::open(&mut store, accounts[1].clone()).unwrap();
    let forged = ChangeSet {
        change_id: if same_id { made_by.unwrap() } else { teisync_foundation::ChangeId::new_random() },
        space_id: space,
        device_id: store.device_id(),
        device_seq: teisync_foundation::DeviceSeq(1_000),
        base_seq: teisync_foundation::Seq(0),
        hlc: teisync_foundation::Hlc::new(u64::try_from(now).unwrap() + 60_000, 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Create {
            coll: teisync_foundation::CollectionId(1),
            rec: old,
            fields: vec![
                (teisync_foundation::FieldTag(1), Value::from("forged")),
                (teisync_foundation::FieldTag(2), Value::I64(now - 180 * DAY)),
            ],
        }],
    };
    let Envelope::Sealed(sealed) = seal(forged, &ring, &parsed).unwrap() else { panic!("sealed") };
    let bucket = ring.current(space).unwrap().blind_month(old.created_month().unwrap());
    let db = rusqlite::Connection::open(server.dir.join("data.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let (s, stood_in) = (space.as_bytes().as_slice(), stood_in.unwrap());
    let n = db
        .execute(
            "UPDATE changes SET body = ?1 WHERE space_id = ?2 AND change_id = ?3",
            rusqlite::params![postcard::to_allocvec(&sealed).unwrap(), s, stood_in.as_bytes().as_slice()],
        )
        .unwrap();
    assert_eq!(n, 1);
    let n = db
        .execute(
            "INSERT INTO change_months (tenant_id, space_id, month, change_seq)
             SELECT tenant_id, space_id, ?1, seq FROM changes WHERE space_id = ?2 AND change_id = ?3",
            rusqlite::params![bucket.as_slice(), s, stood_in.as_bytes().as_slice()],
        )
        .unwrap();
    assert_eq!(n, 1);

    let row = cy.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!(row.get("title"), Value::from("lakeside"));
}

/// A change is known by its contents: a create with the id, clock reading and device of the one that created the ride
/// but another title is judged as an update, which its writer may not make. The ride stays away until an answer holds
/// the change that created it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_its_writer_signed_again_is_left_out_of_an_answer() {
    use teisync_client::{Envelope, StoreKeyring, open, seal};
    use teisync_crypto::sealed::SealedChange;
    use teisync_merge::Op;
    let schema = create_only();
    let server = common::start_with(&schema, &common::Options { sqlite: true, ..common::Options::default() }).await;
    let names = ["ana", "bo", "cy"].map(common::subject);
    let (mut clients, accounts, space) = private_space(&server, &schema, &names).await;
    let cy = clients.pop().unwrap();
    let fields = [("title", "lakeside".into()), ("started", Value::I64(now_ms() - 180 * DAY))];
    let (old, made_by) = clients[1].write(space, |w| w.create("ride", fields)).unwrap();
    eventually("cy lets go of bo's old ride", || cy.read(|s| s.is_evicted(space, "ride", old)).unwrap()).await;

    drop(clients.pop());
    let parsed = Arc::new(Schema::from_toml(&schema).unwrap());
    let path = server.dir.join(format!("{}.db", names[1]));
    let mut store = teisync::Store::open(path, parsed.clone(), Arc::new(teisync_foundation::SystemClock)).unwrap();
    let ring = StoreKeyring::open(&mut store, accounts[1].clone()).unwrap();
    let db = rusqlite::Connection::open(server.dir.join("data.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    let (s, id) = (space.as_bytes().as_slice(), made_by.unwrap());
    let real: Vec<u8> = db
        .query_row(
            "SELECT body FROM changes WHERE space_id = ?1 AND change_id = ?2",
            rusqlite::params![s, id.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let serve = |body: &[u8]| {
        let n = db
            .execute(
                "UPDATE changes SET body = ?1 WHERE space_id = ?2 AND change_id = ?3",
                rusqlite::params![body, s, id.as_bytes().as_slice()],
            )
            .unwrap();
        assert_eq!(n, 1);
    };
    let sealed: SealedChange = postcard::from_bytes(&real).unwrap();
    let mut again = open(space, &Envelope::Sealed(sealed), &ring, &[1, 2]).unwrap();
    let Some(Op::Create { fields, .. }) = again.ops.first_mut() else { panic!("a create") };
    fields.iter_mut().find(|(t, _)| t.0 == 1).unwrap().1 = Value::from("another");
    let Envelope::Sealed(again) = seal(again, &ring, &parsed).unwrap() else { panic!("sealed") };
    serve(&postcard::to_allocvec(&again).unwrap());
    let refused = cy.open_record(space, "ride", old).await.unwrap_err().to_string();
    assert!(refused.contains("lacks changes this device has seen"), "the answer lacks its create: {refused}");
    assert!(cy.read(|s| s.is_evicted(space, "ride", old)).unwrap());

    serve(&real);
    let row = cy.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!(row.get("title"), Value::from("lakeside"));
}

/// The backend removes a member while the only admin is away, so nothing may be sealed and there is no current key:
/// the old rides, sealed under a later epoch than the first, open with the keys the device holds.
async fn an_old_ride_opens_while_a_removal_waits(under_a_parent: bool) {
    let server = common::start(SCHEMA).await;
    let names = ["ana", "bo", "cy", "dee"].map(common::subject);
    let (clients, _, space) = private_space(&server, SCHEMA, &names).await;
    let (ana, bo) = (&clients[0], &clients[1]);
    if under_a_parent {
        let family = ana.create_private_space("family").await.unwrap();
        eventually("the family's key", || ana.has_key(family).unwrap()).await;
        ana.attach_space(space, family).await.unwrap();
    }
    // Cy goes: a new epoch starts, and the rides are sealed under it.
    ana.remove_account(space, account(&names[2])).await.unwrap();
    let old = old_ride(ana, bo, space).await;

    ana.stop();
    let gone = serde_json::json!({ "tenant": common::TENANT,
        "members": [{ "subject": names[3], "role": 2, "removed": true }] });
    let path = format!("/v1/admin/spaces/{space}/members");
    let (status, out) = common::http(&server.addr, "PUT", &path, common::ADMIN, &gone.to_string()).await;
    assert_eq!(status, 204, "{out}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    bo.write(space, |w| w.create("ride", [("title", "waits".into()), ("started", Value::I64(now_ms()))])).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(bo.read(|s| s.pending(space, 10)).unwrap().len(), 1, "nothing is sealed until an admin is back");

    let row = bo.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!(row.get("title"), Value::from("lakeside"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_ride_opens_while_a_removal_waits_for_an_admin() {
    an_old_ride_opens_while_a_removal_waits(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_ride_of_a_space_under_a_parent_opens_while_a_removal_waits_for_an_admin() {
    an_old_ride_opens_while_a_removal_waits(true).await;
}

/// The server, then the apps are updated to a schema that drops `load` from the collection: a private space's old rides
/// come back unasked, whole, with the changes made while they were away by a device of either schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_update_that_drops_load_brings_a_private_spaces_old_rides_back() {
    let updated = SCHEMA
        .replace("version = 1", "version = 2")
        .replace("load = { instant_within = \"90d\", by = \"started\", else = \"lazy\" }\n", "");
    let server = common::start(&updated).await;
    let names = ["ana", "bo"].map(common::subject);
    let (mut clients, accounts, space) = private_space(&server, SCHEMA, &names).await;
    let old = old_ride(&clients[0], &clients[1], space).await;
    let track = Points::new(2, (0..20).flat_map(|i| [i * 1000, 277_000_000 + i]).collect()).unwrap();
    clients[0].append_series(space, "track", old, &track).unwrap();
    clients[0].write(space, |w| w.add("ride", old, "likes", 1)).unwrap();
    let uploaded = |c: &Client| c.read(teisync::Store::pending_spaces).unwrap().is_empty();
    eventually("the track and the like upload", || uploaded(&clients[0])).await;

    // Ana's app is updated first: what she changes names no month from then on, and Bo's device keeps it.
    drop(clients.remove(0));
    let ana = reopen(&server, &updated, &names[0], &accounts[0]).await;
    eventually("ana holds the old ride", || field(&ana, space, old, "likes") == Some(Value::I64(1))).await;
    ana.write(space, |w| w.add("ride", old, "likes", 1)).unwrap();
    let marker = ana.write(space, |w| w.create("ride", [("title", "after".into())])).unwrap().0;
    eventually("bo hears of it", || field(&clients[0], space, marker, "title").is_some()).await;
    assert!(clients[0].read(|s| s.is_evicted(space, "ride", old)).unwrap());

    drop(clients.remove(0));
    let bo = reopen(&server, &updated, &names[1], &accounts[1]).await;
    eventually("the old ride is back", || field(&bo, space, old, "title").is_some()).await;
    assert_eq!(field(&bo, space, old, "title"), Some("lakeside".into()));
    assert_eq!((field(&bo, space, old, "likes"), points(&bo, space, old)), (Some(Value::I64(2)), 20));
}

/// The server's database, copied from `from` to `to` in its directory (the server is down).
fn copy_db(server: &common::Running, from: &str, to: &str) {
    for suffix in ["", "-wal", "-shm"] {
        let path = |name: &str| server.dir.join(format!("{name}{suffix}"));
        let _ = std::fs::remove_file(path(to));
        if path(from).exists() {
            std::fs::copy(path(from), path(to)).unwrap();
        }
    }
}

/// Gives the server's own SQLite file a new epoch, as after a restore (the server is down). Not the shared database
/// `TEISYNC_DATABASE_URL` names in some CI jobs: these tests' servers stay off it, and would keep their old epoch.
fn new_epoch(server: &common::Running) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg("new-epoch")
        .arg(server.dir.join("teisync.toml"))
        .env_remove("TEISYNC_DATABASE_URL")
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// Bo opens an old ride of a readable space right after the server was restored to before Ana's last edit of it, which
/// Bo's device had seen: it comes back without the edit. Ana's device pushes the edit again, and Bo's takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ride_opened_after_a_restore_takes_the_edit_it_lost_when_it_goes_again() {
    let options = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &options).await;
    let names = ["ana", "bo"].map(common::subject);
    let keys = [(); 2].map(|()| Arc::new(teisync::keys::AccountKeys::generate().unwrap()));
    let body = serde_json::json!({ "tenant": common::TENANT, "kind": "rides", "mode": "readable",
        "members": names.iter().map(|n| serde_json::json!({ "subject": n, "role": 2 })).collect::<Vec<_>>() });
    let (status, out) = common::http(&server.addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let synced = |c: &Client| c.read(teisync::Store::push_spaces).unwrap().is_empty();

    let ana = reopen(&server, SCHEMA, &names[0], &keys[0]).await;
    let bo = reopen(&server, SCHEMA, &names[1], &keys[1]).await;
    let old = old_ride(&ana, &bo, space).await;
    drop((ana, bo));
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&server, "data.db", "backup.db");

    // After the backup: Ana edits the old ride, and Bo's device reads the edit without holding the ride.
    server.restart(&options).await;
    let ana = reopen(&server, SCHEMA, &names[0], &keys[0]).await;
    let bo = reopen(&server, SCHEMA, &names[1], &keys[1]).await;
    ana.write(space, |w| {
        w.set("ride", old, "title", "lakeside, edited")?;
        w.add("ride", old, "likes", 1)
    })
    .unwrap();
    eventually("the edit uploads", || synced(&ana)).await;
    let head = ana.read(|s| s.applied_seq(space)).unwrap();
    eventually("bo's device reads the edit", || bo.read(|s| s.applied_seq(space)).unwrap() >= head).await;
    assert!(bo.read(|s| s.is_evicted(space, "ride", old)).unwrap());
    drop((ana, bo));

    // The restore, with Ana's device away.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&server, "backup.db", "data.db");
    new_epoch(&server);
    server.restart(&options).await;
    let bo = reopen(&server, SCHEMA, &names[1], &keys[1]).await;
    let row = bo.open_record(space, "ride", old).await.unwrap().unwrap();
    assert_eq!((row.get("title"), row.get("likes")), (Value::from("lakeside"), Value::Null), "the server lost it");

    let ana = reopen(&server, SCHEMA, &names[0], &keys[0]).await;
    eventually("the edit goes again", || synced(&ana)).await;
    eventually("bo's ride takes it", || field(&bo, space, old, "title") == Some(Value::from("lakeside, edited"))).await;
    assert_eq!(field(&bo, space, old, "likes"), Some(Value::I64(1)));
}
