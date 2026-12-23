//! A feed through the real binary: the backend posts into a server space and publishes a window; a device that
//! isn't a member subscribes, reads it, gets a new order live, and still reads it offline after a restart.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
const P1: &str = "0193a1b2-0000-7000-8000-0000000000a1";
const P2: &str = "0193a1b2-0000-7000-8000-0000000000a2";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_reads_offline() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"feed","mode":"server","members":[]}}"#);
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    // The backend posts twice and publishes the feed for everyone, newest first.
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"post","id":"{P1}","fields":{{"body":"first post"}}}},
           {{"op":"create","collection":"post","id":"{P2}","fields":{{"body":"second post"}}}}]}}"#
    );
    assert_eq!(http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await.0, 201);
    let window = |first: &str, second: &str| {
        format!(
            r#"{{"tenant":"{TENANT}","space":"{space}","ids":[{{"collection":"post","id":"{first}"}},{{"collection":"post","id":"{second}"}}]}}"#
        )
    };
    let (status, out) = http(&addr, "PUT", "/v1/admin/windows/feed", ADMIN, &window(P2, P1)).await;
    assert_eq!(status, 200, "{out}");

    // A user who isn't a member of the space subscribes.
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let db = server.dir.join("device.db");
    let url = format!("ws://{addr}/v1/sync");
    let open =
        || Client::open(Config::new(schema.clone()).path(&db).token(token("user-9")), WsTransport::new(&url)).unwrap();
    let c = open();
    c.start();
    let id = c.subscribe("feed", &BTreeMap::new()).unwrap();
    let bodies = |c: &Client| -> Vec<Value> {
        c.window(id).unwrap().map(|w| w.rows.iter().map(|r| r.get("body")).collect()).unwrap_or_default()
    };
    assert!(
        eventually(|| bodies(&c) == vec![Value::from("second post"), Value::from("first post")]).await,
        "{:?}",
        c.window(id)
    );

    let first = c.window(id).unwrap().unwrap().list_version;

    // The backend reorders; the connected user gets it live, and pull to refresh asks again.
    assert_eq!(http(&addr, "PUT", "/v1/admin/windows/feed", ADMIN, &window(P1, P2)).await.0, 200);
    assert!(eventually(|| bodies(&c) == vec![Value::from("first post"), Value::from("second post")]).await);
    c.refresh(id);
    let w = c.window(id).unwrap().unwrap();
    assert_eq!(w.list_version, first + 1, "one publish later");
    assert!(w.updated_ms > 0);

    // Restarted without a connection, the feed is still there.
    c.stop();
    drop(c);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let offline = open();
    assert_eq!(bodies(&offline), vec![Value::from("first post"), Value::from("second post")]);

    // A stream nobody published is an error the app can show.
    offline.start();
    let missing = offline.subscribe("nope", &BTreeMap::new()).unwrap();
    assert!(eventually(|| offline.window(missing).unwrap().is_some_and(|w| w.error.is_some())).await);
}

/// A long feed a page at a time (design §6.4, queries): the device asks for pages of two with the cursor each page
/// gives, reads every post once in order, and still reads the pages offline after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_feed_reads_a_page_at_a_time() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"feed","mode":"server","members":[]}}"#);
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let ids: Vec<String> = (1..=5).map(|i| format!("0193a1b2-0000-7000-8000-0000000001a{i}")).collect();
    let creates: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            format!(r#"{{"op":"create","collection":"post","id":"{id}","fields":{{"body":"post {}"}}}}"#, i + 1)
        })
        .collect();
    let ops = format!(r#"{{"tenant":"{TENANT}","ops":[{}]}}"#, creates.join(","));
    assert_eq!(http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await.0, 201);
    let listed: Vec<String> = ids.iter().map(|id| format!(r#"{{"collection":"post","id":"{id}"}}"#)).collect();
    let window = format!(r#"{{"tenant":"{TENANT}","space":"{space}","ids":[{}]}}"#, listed.join(","));
    assert_eq!(http(&addr, "PUT", "/v1/admin/windows/long", ADMIN, &window).await.0, 200);

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let db = server.dir.join("pages.db");
    let url = format!("ws://{addr}/v1/sync");
    let open =
        || Client::open(Config::new(schema.clone()).path(&db).token(token("user-7")), WsTransport::new(&url)).unwrap();
    let c = open();
    c.start();
    let mut cursor: Vec<u8> = Vec::new();
    let mut pages = Vec::new();
    let mut bodies = Vec::new();
    loop {
        let id = c.subscribe_page("long", &BTreeMap::new(), 2, &cursor).unwrap();
        assert!(eventually(|| c.window(id).unwrap().is_some_and(|w| w.list_version > 0)).await, "page {}", pages.len());
        let w = c.window(id).unwrap().unwrap();
        bodies.extend(w.rows.iter().map(|r| r.get("body")));
        pages.push(id);
        match w.next_cursor {
            Some(next) => cursor = next,
            None => break,
        }
    }
    let want: Vec<Value> = (1..=5).map(|i| Value::from(format!("post {i}"))).collect();
    assert_eq!(bodies, want);
    assert_eq!(pages.len(), 3, "two, two and one");

    // Offline after a restart, the pages are still there, cursors included.
    c.stop();
    drop(c);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let offline = open();
    let again: Vec<Value> =
        pages.iter().flat_map(|&id| offline.window(id).unwrap().unwrap().rows).map(|r| r.get("body")).collect();
    assert_eq!(again, want);
    assert!(offline.window(pages[0]).unwrap().unwrap().next_cursor.is_some());
}
