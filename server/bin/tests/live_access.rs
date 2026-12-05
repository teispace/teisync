//! Membership and device changes reach connections that are already open: a removed member stops getting a
//! space's changes at once and gets them again when re-added, without reconnecting; a removed device is
//! disconnected and can't connect again.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::keys::AccountKeys;
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn has(c: &Client, space: SpaceId, note: teisync::RecordId) -> bool {
    c.read(|s| s.get(space, "note", note)).unwrap().is_some_and(|r| r.get("body") != Value::Null)
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_and_device_changes_reach_open_connections() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (one, two) = (common::subject("live"), common::subject("live"));
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable",
            "members":[{{"subject":"{one}","role":1}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let a = Client::open(Config::new(schema.clone()).token(token(&one)), WsTransport::new(&url)).unwrap();
    // B registers its device (account keys and the HTTP server), so it can be removed.
    let b = Client::open(
        Config::new(schema)
            .token(token(&two))
            .account(Arc::new(AccountKeys::generate().unwrap()))
            .server(format!("http://{addr}")),
        WsTransport::new(&url),
    )
    .unwrap();
    a.start();
    b.start();
    live(&a).await;
    live(&b).await;
    let mut b_status = b.status();
    b_status.borrow_and_update();

    let (first, _) = a.write(space, |w| w.create("note", [("body", "first".into())])).unwrap();
    assert!(common::eventually(|| has(&b, space, first)).await, "b gets the first note");

    // The admin removes B: B's open connection leaves the space at once.
    let members = |removed: bool| {
        format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{two}","role":2,"removed":{removed}}}]}}"#)
    };
    let path = format!("/v1/admin/spaces/{space}/members");
    assert_eq!(http(&addr, "PUT", &path, ADMIN, &members(true)).await.0, 204);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (second, _) = a.write(space, |w| w.create("note", [("body", "second".into())])).unwrap();
    assert!(common::eventually(|| a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await, "a's note is stored");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!has(&b, space, second), "a removed member gets nothing more");

    // Re-added, B's same connection follows the space again and catches up.
    assert_eq!(http(&addr, "PUT", &path, ADMIN, &members(false)).await.0, 204);
    assert!(common::eventually(|| has(&b, space, second)).await, "b catches up once re-added");
    assert!(!b_status.has_changed().unwrap(), "b never reconnected");

    // B's device is removed: its connection closes, and it can't connect again.
    let device = b.read(|s| Ok(s.device_id())).unwrap();
    let gone = format!("/v1/devices/{device}");
    let mut removed = false;
    for _ in 0..250 {
        // 404 until B's background task has registered the device.
        if http(&addr, "DELETE", &gone, &token(&two), "").await.0 == 204 {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(removed, "b's device was registered and removed");
    tokio::time::timeout(Duration::from_secs(5), b.status().wait_for(|s| *s != SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    b.start();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(*b.status().borrow(), SyncStatus::Live, "a removed device can't connect again");
    assert_eq!(*a.status().borrow(), SyncStatus::Live, "other connections stay");

    drop((a, b));
    drop(server);
}
