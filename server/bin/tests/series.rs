//! Series over the admin API: a device appends chunks, the backend reads them by range a page at a time, a private
//! space is refused, and a deleted series reads empty. The backend appends chunks too, and devices get them live.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, Points, RecordId, Schema, SeriesRange, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

async fn create(addr: &str, mode: &str, subject: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"rides","mode":"{mode}","members":[{{"subject":"{subject}","role":1}}]}}"#
    );
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    json(&body)["id"].as_str().unwrap().parse().unwrap()
}

/// Points `t0..t0 + n` of a 1 Hz track: time (ms) and latitude (degrees × 10⁷).
fn track(t0: i64, n: i64) -> Points {
    Points::new(2, (t0..t0 + n).flat_map(|t| [t * 1000, 277_000_000 + t * 95]).collect()).unwrap()
}

/// The keys (column 0) of a read's parts.
fn keys(read: &serde_json::Value) -> Vec<i64> {
    read["parts"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| {
            let columns = p["columns"].as_u64().unwrap() as usize;
            p["values"].as_array().unwrap().iter().step_by(columns).map(|v| v.as_i64().unwrap()).collect::<Vec<_>>()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_api_reads_a_series_by_range() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let rider = common::subject("series");
    let space = create(&addr, "readable", &rider).await;

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(Config::new(schema).token(token(&rider)), WsTransport::new(format!("ws://{addr}/v1/sync")))
        .unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    let (ride, _) = c.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    for chunk in 0..3 {
        c.append_series(space, "track", ride, &track(chunk * 100, 100)).unwrap();
    }

    let read = |query: String, collection: &'static str, parent: RecordId| {
        let addr = addr.clone();
        async move {
            let path = format!("/v1/admin/spaces/{space}/series/{collection}/{parent}?tenant={TENANT}{query}");
            http(&addr, "GET", &path, ADMIN, "").await
        }
    };
    // Every chunk reaches the server.
    let mut all = serde_json::Value::Null;
    for _ in 0..100 {
        let (status, body) = read(String::new(), "track", ride).await;
        assert_eq!(status, 200, "{body}");
        all = json(&body);
        if all["parts"].as_array().unwrap().len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(keys(&all), (0..300).map(|t| t * 1000).collect::<Vec<_>>());
    assert_eq!(
        all["parts"].as_array().unwrap().iter().map(|p| p["seq"].as_u64().unwrap()).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(all["parts"][0]["values"][1], 277_000_000);
    assert_eq!((&all["more"], &all["next_from"]), (&false.into(), &serde_json::Value::Null));
    // By id as well as by name.
    assert_eq!(json(&read(String::new(), "2", ride).await.1)["parts"], all["parts"]);

    // A range across a chunk boundary, then the whole track in pages of 120 points.
    let range = json(&read("&from=95000&to=105000".into(), "track", ride).await.1);
    assert_eq!(keys(&range), (95..105).map(|t| t * 1000).collect::<Vec<_>>());
    let (mut from, mut pages, mut got) = (String::new(), 0, Vec::new());
    loop {
        let page = json(&read(format!("{from}&limit=120"), "track", ride).await.1);
        pages += 1;
        got.extend(keys(&page));
        if page["more"] == false {
            assert_eq!(page["next_from"], serde_json::Value::Null);
            break;
        }
        from = format!("&from={}", page["next_from"].as_i64().unwrap());
    }
    assert_eq!((pages, got), (3, (0..300).map(|t| t * 1000).collect::<Vec<_>>()));

    // Refusals: no token, a collection that isn't a series, an unknown one, a bad parent, a private space.
    let path = format!("/v1/admin/spaces/{space}/series/track/{ride}?tenant={TENANT}");
    assert_eq!(http(&addr, "GET", &path, "nope", "").await.0, 401);
    assert_eq!(read(String::new(), "ride", ride).await.0, 400);
    assert_eq!(read(String::new(), "nope", ride).await.0, 404);
    let path = format!("/v1/admin/spaces/{space}/series/track/not-an-id?tenant={TENANT}");
    assert_eq!(http(&addr, "GET", &path, ADMIN, "").await.0, 400);
    let sealed = create(&addr, "private", &rider).await;
    let path = format!("/v1/admin/spaces/{sealed}/series/track/{ride}?tenant={TENANT}");
    assert_eq!(http(&addr, "GET", &path, ADMIN, "").await.0, 409);
    let path = format!("/v1/admin/spaces/{}/series/track/{ride}?tenant={TENANT}", SpaceId::new_v7(1));
    assert_eq!(http(&addr, "GET", &path, ADMIN, "").await.0, 404);
    // An unknown parent has no series.
    let none = json(&read(String::new(), "track", RecordId::new_v7(1)).await.1);
    assert_eq!(none["parts"], serde_json::json!([]));

    // Once deleted, the series reads empty.
    c.delete_series(space, "track", ride).unwrap();
    let mut gone = false;
    for _ in 0..100 {
        if json(&read(String::new(), "track", ride).await.1)["parts"] == serde_json::json!([]) {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(gone, "the deleted series still reads");
    c.stop();
}

/// Every `series.append` entry the audit log holds for `space`, following `next`.
async fn appends_audited(addr: &str, space: SpaceId) -> Vec<serde_json::Value> {
    let (mut out, mut after) = (Vec::new(), String::new());
    loop {
        let (status, body) = http(addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}{after}"), ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let page = json(&body);
        let ours = |e: &&serde_json::Value| e["target"] == space.to_string() && e["action"] == "series.append";
        out.extend(page["entries"].as_array().unwrap().iter().filter(ours).cloned());
        match page["next"].as_str() {
            Some(next) => after = format!("&after={next}"),
            None => return out,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_api_appends_to_a_series() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let rider = common::subject("series");
    let space = create(&addr, "readable", &rider).await;

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(Config::new(schema).token(token(&rider)), WsTransport::new(format!("ws://{addr}/v1/sync")))
        .unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    let (ride, _) = c.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap();
    for chunk in 0..2 {
        c.append_series(space, "track", ride, &track(chunk * 100, 100)).unwrap();
    }
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);

    let append = |collection: &'static str, parent: RecordId, body: String| {
        let addr = addr.clone();
        async move {
            let path = format!("/v1/admin/spaces/{space}/series/{collection}/{parent}");
            http(&addr, "POST", &path, ADMIN, &body).await
        }
    };
    let points = |p: &Points| {
        let values = serde_json::to_string(p.values()).unwrap();
        format!(r#"{{"tenant":"{TENANT}","columns":{},"values":{values}}}"#, p.columns())
    };
    // The backend seeds the third chunk: numbered after the device's two.
    let (status, body) = append("track", ride, points(&track(200, 100))).await;
    assert_eq!(status, 201, "{body}");
    let seeded = json(&body);
    assert_eq!(seeded["seq"], 3);
    assert!(seeded["change"].as_u64().unwrap() > 0);

    // The device gets it live, and its next chunk is the fourth.
    let on_device = || c.read_series(space, "track", ride, SeriesRange::default()).unwrap();
    assert!(common::eventually(|| on_device().parts.len() == 3).await);
    let third = &on_device().parts[2];
    assert_eq!((third.seq, &third.points), (3, &track(200, 100)));
    let (fourth, _) = c.append_series(space, "track", ride, &track(300, 100)).unwrap();
    assert_eq!(fourth, 4);

    // The backend reads all four back.
    let path = format!("/v1/admin/spaces/{space}/series/2/{ride}?tenant={TENANT}");
    let mut all = serde_json::Value::Null;
    for _ in 0..100 {
        all = json(&http(&addr, "GET", &path, ADMIN, "").await.1);
        if all["parts"].as_array().unwrap().len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(keys(&all), (0..400).map(|t| t * 1000).collect::<Vec<_>>());
    let seqs: Vec<u64> = all["parts"].as_array().unwrap().iter().map(|p| p["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3, 4]);
    assert_eq!((&all["parts"][2]["id"], &all["parts"][2]["change"]), (&seeded["id"], &seeded["change"]));
    // The collection by id, too.
    let (status, body) = append("2", ride, points(&track(400, 10))).await;
    assert_eq!((status, json(&body)["seq"].as_u64()), (201, Some(5)), "{body}");

    // The audit log says where and how many, never the values.
    let audited = appends_audited(&addr, space).await;
    assert_eq!(audited.len(), 2);
    assert_eq!((&audited[0]["detail"]["seq"], &audited[0]["detail"]["points"]), (&3.into(), &100.into()));
    assert!(!serde_json::Value::Array(audited).to_string().contains("277000"), "values never reach the audit log");

    // Refusals: no token (whatever the body); a bad body; points of the wrong shape or with the key going down; a
    // table collection, an unknown one; a bad parent, an unknown one; a private space; an unknown space.
    let path = format!("/v1/admin/spaces/{space}/series/track/{ride}");
    assert_eq!(http(&addr, "POST", &path, "nope", &points(&track(0, 1))).await.0, 401);
    assert_eq!(http(&addr, "POST", &path, "nope", r#"{"x":1}"#).await.0, 401);
    assert_eq!(http(&addr, "POST", &path, ADMIN, r#"{"x":1}"#).await.0, 400);
    for (columns, values) in [(0, "[1]"), (2, "[1,2,3]"), (1, "[]"), (65, "[1]"), (1, "[5,4]")] {
        let body = format!(r#"{{"tenant":"{TENANT}","columns":{columns},"values":{values}}}"#);
        assert_eq!(append("track", ride, body).await.0, 400, "{columns} columns, {values}");
    }
    assert_eq!(append("ride", ride, points(&track(0, 1))).await.0, 400);
    assert_eq!(append("nope", ride, points(&track(0, 1))).await.0, 404);
    let path = format!("/v1/admin/spaces/{space}/series/track/not-an-id");
    assert_eq!(http(&addr, "POST", &path, ADMIN, &points(&track(0, 1))).await.0, 400);
    assert_eq!(append("track", RecordId::new_v7(1), points(&track(0, 1))).await.0, 404);
    let sealed = create(&addr, "private", &rider).await;
    let path = format!("/v1/admin/spaces/{sealed}/series/track/{ride}");
    assert_eq!(http(&addr, "POST", &path, ADMIN, &points(&track(0, 1))).await.0, 409);
    let path = format!("/v1/admin/spaces/{}/series/track/{ride}", SpaceId::new_v7(1));
    assert_eq!(http(&addr, "POST", &path, ADMIN, &points(&track(0, 1))).await.0, 404);

    // Once the series is deleted it takes no more chunks.
    c.delete_series(space, "track", ride).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);
    let (status, body) = append("track", ride, points(&track(500, 10))).await;
    assert_eq!(status, 404, "{body}");
    c.stop();
}
