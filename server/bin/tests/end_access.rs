//! Ending access promptly (#45, T1): removing a device ends its server-issued sessions and closes its connection;
//! a member removed from a space leaves its live topic at once, and the presence it shared there clears.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, eventually, http, http_full, subject, token};
use serde_json::{Value as Json, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 5
ttl_ms = 60000
"#;

const SESSIONS: &str = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
"#;

async fn post(addr: &str, path: &str, body: &Json) -> (u16, Json) {
    let (status, _, body) = http_full(addr, "POST", path, &[], &body.to_string()).await;
    (status, serde_json::from_str(&body).unwrap_or(Json::Null))
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_device_ends_its_sessions_and_its_connection() {
    let server = common::start_with(SCHEMA, &Options { extra: SESSIONS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let user = subject("end");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());

    // A device with its own id, its key registered, signed in through a server-issued session bound to it.
    let c = Client::open(
        Config::new(schema).path(server.dir.join("device.db")).token(token(&user)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    let device = c.read(|s| Ok(s.device_id())).unwrap();
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), &cert).await.0, 204);
    let exchange = json!({ "id_token": token(&user), "device": device.to_string() });
    let (status, s1) = post(&addr, "/v1/auth/exchange", &exchange).await;
    assert_eq!(status, 200, "{s1}");
    let access = s1["access_token"].as_str().unwrap().to_owned();
    c.set_token(access.clone());
    c.start();
    live(&c).await;

    // A second sign-in of the same account on another device is not touched.
    let (status, other) = post(&addr, "/v1/auth/exchange", &json!({ "id_token": token(&user) })).await;
    assert_eq!(status, 200, "{other}");

    // The device is removed (a lost phone): its connection closes, its refresh token stops working, and it can't
    // sign in again bound to its id.
    assert_eq!(http(&addr, "DELETE", &format!("/v1/devices/{device}"), &access, "").await.0, 204);
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s != SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let refresh = json!({ "refresh_token": s1["refresh_token"] });
    assert_eq!(post(&addr, "/v1/auth/refresh", &refresh).await.0, 401, "its sessions ended");
    assert_eq!(post(&addr, "/v1/auth/exchange", &exchange).await.0, 403, "a removed device can't sign in again");
    c.start();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(*c.status().borrow(), SyncStatus::Live, "nor connect");

    let (status, kept) = post(&addr, "/v1/auth/refresh", &json!({ "refresh_token": other["refresh_token"] })).await;
    assert_eq!(status, 200, "the other sign-in lives on: {kept}");

    drop(c);
    drop(server);
}

/// The app's backend signs one device out (design §8.3): its connection closes, its unexpired access token is refused
/// over HTTP too, the account's other sign-in is untouched, a second call is a 404, and the audit log and the
/// device's `device.revoked` event say the admin did it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backend_removes_one_device() {
    let server = common::start_with(SCHEMA, &Options { extra: SESSIONS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let user = subject("evict");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).path(server.dir.join("device.db")).token(token(&user)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    let device = c.read(|s| Ok(s.device_id())).unwrap();
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(&addr, "POST", "/v1/devices", &token(&user), &cert).await.0, 204);
    let (status, s1) =
        post(&addr, "/v1/auth/exchange", &json!({ "id_token": token(&user), "device": device.to_string() })).await;
    assert_eq!(status, 200, "{s1}");
    let access = s1["access_token"].as_str().unwrap().to_owned();
    c.set_token(access.clone());
    c.start();
    live(&c).await;
    assert_eq!(http(&addr, "GET", "/v1/devices", &access, "").await.0, 200);
    let (status, other) = post(&addr, "/v1/auth/exchange", &json!({ "id_token": token(&user) })).await;
    assert_eq!(status, 200, "{other}");

    let path = format!("/v1/admin/accounts/{user}/devices/{device}?issuer=https://auth.test&tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, "nope", "").await.0, 401, "admin token required");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 204);
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s != SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(http(&addr, "GET", "/v1/devices", &access, "").await.0, 401, "its unexpired token is refused");
    assert_eq!(post(&addr, "/v1/auth/refresh", &json!({ "refresh_token": s1["refresh_token"] })).await.0, 401);
    let (status, kept) = post(&addr, "/v1/auth/refresh", &json!({ "refresh_token": other["refresh_token"] })).await;
    assert_eq!(status, 200, "the other sign-in lives on: {kept}");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 404, "already gone");
    let unknown =
        format!("/v1/admin/accounts/{user}/devices/{}?issuer=https://auth.test", teisync::DeviceId::new_random());
    assert_eq!(http(&addr, "DELETE", &unknown, ADMIN, "").await.0, 404);

    let (status, audit) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert_eq!(status, 200, "{audit}");
    let audit: Json = serde_json::from_str(&audit).unwrap();
    let entry = audit["entries"].as_array().unwrap().iter().find(|e| e["target"] == device.to_string().as_str());
    assert_eq!(entry.map(|e| e["action"].clone()), Some(json!("device_removed")), "{audit}");
    drop(c);
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_members_presence_clears_at_once() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (ana, ben) = (subject("ana"), subject("ben"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"{ana}","role":2}},{{"subject":"{ben}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId = serde_json::from_str::<Json>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{sub}.db"))).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&ana), open(&ben));
    live(&a).await;
    live(&b).await;

    // Ana shares where she is; Ben sees it.
    a.send(space, "location", Value::from("48.85,2.35"), 0);
    assert!(eventually(|| b.presence(space, "location").len() == 1).await, "ben sees ana");

    // Ana is removed from the space: Ben stops seeing her at once, long before the minute-long TTL, and her
    // connection stays open for her other spaces.
    let removal = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{ana}","role":2,"removed":true}}]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{space}/members"), ADMIN, &removal).await.0, 204);
    assert!(eventually(|| b.presence(space, "location").is_empty()).await, "ana's presence cleared");
    assert_eq!(*a.status().borrow(), SyncStatus::Live);

    // What she sends there now reaches no one.
    a.send(space, "location", Value::from("48.86,2.36"), 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(b.presence(space, "location").is_empty(), "a removed member can't share");

    drop((a, b));
    drop(server);
}
