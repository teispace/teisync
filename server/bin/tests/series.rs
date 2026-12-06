//! Reading a series over the admin API: a device appends chunks, the backend reads them by range a page at a time,
//! a private space is refused, and a deleted series reads empty.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, Points, RecordId, Schema, SpaceId, SyncStatus, WsTransport};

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
