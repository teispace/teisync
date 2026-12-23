//! Load by recency through the real binary (design §6.3, #175): a device keeps only the rides of the last 90 days,
//! opening an older one fetches it (with its track) from `POST /v1/spaces/{space}/fetch`, a change made while it
//! was gone merges, and one that makes a ride recent brings it back unasked.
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
