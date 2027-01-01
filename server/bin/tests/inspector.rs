//! The sync inspector (#194): an operator debugs "my phone doesn't sync" from `GET /v1/admin/inspect` alone. Devices
//! are driven into each failure (a rejected write, a schema the server doesn't know, too many connects, behind while
//! offline, removed, out of a space) and the checklist names the cause; and no answer carries a record value, a
//! token, a key or a payload (the classes of docs/security-model.md §6.9, as `redaction.rs` checks the logs).
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, http, http_full, subject, token};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use teisync::keys::AccountKeys;
use teisync::{Client, Config, DeviceId, Schema, SpaceId, SyncStatus, WsTransport};
use teisync_client::{Incoming, Outgoing};
use teisync_proto::{decode_frame, encode_frame};
use teisync_wire::ClientCodec;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// Connects and says `Hello` as `device` writing `schema`; the first answer. The connection closes on return.
async fn hello(addr: &str, user: &str, device: DeviceId, schema: u32) -> Incoming {
    let mut req = format!("ws://{addr}/v1/sync").into_client_request().unwrap();
    req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut tx, mut rx) = ws.split();
    let mut codec = ClientCodec::new(token(user), "teisync-test/1");
    let frame =
        encode_frame(&codec.encode(Outgoing::Hello { device, schema, cursors: vec![], account: None }).unwrap());
    tx.send(Message::Binary(frame.into())).await.unwrap();
    let mut welcome = None;
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), rx.next()).await.unwrap().unwrap().unwrap();
        let Message::Binary(b) = msg else { continue };
        match codec.decode(decode_frame(&b).unwrap()) {
            // The space's changes follow a welcome.
            Ok(Some(w @ Incoming::Welcome { .. })) => welcome = Some(w),
            Ok(Some(Incoming::Changes { .. })) if welcome.is_some() => return welcome.unwrap(),
            Ok(Some(incoming)) => return incoming,
            _ => {}
        }
    }
}

/// The inspector's answer for `user` (and `device`).
async fn inspect(addr: &str, user: &str, device: Option<DeviceId>) -> Value {
    let device = device.map_or_else(String::new, |d| format!("&device={d}"));
    let (status, body) =
        http(addr, "GET", &format!("/v1/admin/inspect?tenant={TENANT}&subject={user}{device}"), ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The checklist step `step` of `device` in `v`.
fn step(v: &Value, device: DeviceId, step: &str) -> Value {
    let d = v["devices"].as_array().unwrap().iter().find(|d| d["device"] == device.to_string()).unwrap_or_else(|| {
        panic!("{device} isn't listed: {v:#}");
    });
    d["checks"].as_array().unwrap().iter().find(|c| c["step"] == step).unwrap().clone()
}

/// Polls the inspector until `step` of `device` has `cause`; the last answer.
async fn until_cause(addr: &str, user: &str, device: DeviceId, which: &str, cause: &str) -> Value {
    let mut last = Value::Null;
    for _ in 0..150 {
        last = inspect(addr, user, Some(device)).await;
        if step(&last, device, which)["cause"] == cause {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("{which} of {device} never became {cause}: {:#}", step(&last, device, which));
}

async fn readable_space(addr: &str, members: &[(&str, u16)]) -> SpaceId {
    let members: Vec<Value> = members.iter().map(|(s, r)| json!({ "subject": s, "role": r })).collect();
    let body = json!({ "tenant": TENANT, "kind": "notes", "mode": "readable", "members": members }).to_string();
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

fn client(server: &common::Running, user: &str, name: &str, keys: Option<Arc<AccountKeys>>) -> Client {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let mut config = Config::new(schema)
        .path(server.dir.join(format!("{name}.db")))
        .token(token(user))
        .server(format!("http://{}", server.addr));
    if let Some(k) = keys {
        config = config.account(k);
    }
    let c = Client::open(config, WsTransport::new(format!("ws://{}/v1/sync", server.addr))).unwrap();
    c.start();
    c
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn device_of(c: &Client) -> DeviceId {
    c.read(|s| Ok(s.device_id())).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_inspector_names_why_a_phone_doesnt_sync() {
    let extra = r"
[limits.connect]
device = { per_sec = 1, burst = 2 }
";
    let server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let (user, other) = (subject("phone"), subject("left"));
    let space = readable_space(&addr, &[(&user, 2), (&other, 2)]).await;
    let (status, out) = http(
        &addr,
        "PUT",
        &format!("/v1/admin/spaces/{space}/limits"),
        ADMIN,
        &json!({ "tenant": TENANT, "records": { "note": 1 } }).to_string(),
    )
    .await;
    assert_eq!(status, 204, "{out}");

    // A phone that syncs: connected, a member, caught up.
    let phone = client(&server, &user, "phone", None);
    live(&phone).await;
    let ph = device_of(&phone);
    let v = until_cause(&addr, &user, ph, "connected", "connected").await;
    assert_eq!(step(&v, ph, "spaces")["status"], "ok", "{v:#}");
    assert_eq!(v["nodes"], json!({ "up": 1, "answered": 1 }));
    assert_eq!(v["connections"][0]["device"], ph.to_string());

    // A rejected write: the space's plan holds one note.
    let (fits, _) = phone.write(space, |w| w.create("note", [("body", "fits".into())])).unwrap();
    phone.write(space, |w| w.create("note", [("body", "over the plan".into())])).unwrap();
    let v = until_cause(&addr, &user, ph, "pushes", "push_rejected").await;
    let detail = step(&v, ph, "pushes")["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("limit_reached") && detail.contains("quota"), "{detail}");
    let e = v["events"].as_array().unwrap().iter().find(|e| e["what"] == "push_rejected").unwrap().clone();
    assert_eq!((e["space"].as_str(), e["op"].as_str()), (Some(space.to_string().as_str()), Some("push")));
    assert_eq!(step(&v, ph, "caught_up")["cause"], "caught_up", "{v:#}");

    // A newer app than the server's schema: upgrade required.
    let newer = DeviceId::new_random();
    assert!(matches!(hello(&addr, &user, newer, 99).await, Incoming::Error { .. }));
    let v = until_cause(&addr, &user, newer, "refusals", "upgrade_required").await;
    assert_eq!(step(&v, newer, "registered")["cause"], "unknown_device", "never connected: {v:#}");

    // Too many connects: rate-limited, with the wait.
    let flappy = DeviceId::new_random();
    for _ in 0..2 {
        assert!(matches!(hello(&addr, &user, flappy, 1).await, Incoming::Welcome { .. }));
    }
    assert!(matches!(hello(&addr, &user, flappy, 1).await, Incoming::Error { .. }));
    let v = until_cause(&addr, &user, flappy, "rate_limit", "rate_limited").await;
    assert!(step(&v, flappy, "rate_limit")["detail"].as_str().unwrap().contains("connect"), "{v:#}");

    // Offline while the space moves on: not connected, and behind by what it missed.
    let offline = DeviceId::new_random();
    assert!(matches!(hello(&addr, &user, offline, 1).await, Incoming::Welcome { .. }));
    let v = until_cause(&addr, &user, offline, "connected", "not_connected").await;
    assert_eq!(step(&v, offline, "caught_up")["cause"], "caught_up", "it had everything: {v:#}");
    let head = |v: &Value| {
        v["spaces"].as_array().unwrap().iter().find(|s| s["space"] == space.to_string()).unwrap()["head"]
            .as_u64()
            .unwrap()
    };
    let before = head(&inspect(&addr, &user, Some(offline)).await);
    // A delete goes through whatever the plan.
    phone.write(space, |w| w.delete("note", fits)).unwrap();
    let mut v = Value::Null;
    for _ in 0..150 {
        v = inspect(&addr, &user, Some(offline)).await;
        if head(&v) > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let behind = step(&v, offline, "caught_up");
    assert_eq!(behind["cause"], "behind", "{v:#}");
    assert!(behind["detail"].as_str().unwrap().contains(&space.to_string()), "{behind}");
    assert!(v["devices"][0]["last_seen"]["close_reason"].is_string(), "{v:#}");

    // Removed by the backend: not removed fails first.
    let removed = common::push_device(&addr, &user, json!({ "platform": "fcm", "token": "fcm-token-1" })).await;
    let v = inspect(&addr, &user, Some(removed)).await;
    assert_eq!(step(&v, removed, "not_revoked")["status"], "ok");
    assert_eq!(v["devices"][0]["push_targets"][0]["platform"], "fcm");
    let path = format!("/v1/admin/accounts/{user}/devices/{removed}?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 204);
    let v = until_cause(&addr, &user, removed, "not_revoked", "device_revoked").await;
    assert_eq!(step(&v, removed, "registered")["status"], "ok");

    // Taken out of the space: the other member's device names it.
    let left = client(&server, &other, "left", None);
    live(&left).await;
    let lf = device_of(&left);
    let body = json!({ "tenant": TENANT, "members": [{ "subject": other, "role": 2, "state": "removed" }] });
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{space}/members"), ADMIN, &body.to_string()).await.0, 204);
    let v = until_cause(&addr, &other, lf, "spaces", "removed_from_space").await;
    assert!(step(&v, lf, "spaces")["detail"].as_str().unwrap().contains(&space.to_string()));
    let s = v["spaces"].as_array().unwrap().iter().find(|s| s["space"] == space.to_string()).unwrap().clone();
    assert_eq!(s["state"], "removed", "{s}");

    // Every lookup is audited; without the admin token there is nothing.
    let (_, audit) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert!(audit.contains("\"inspect.account\""), "{audit}");
    let (status, _) =
        http(&addr, "GET", &format!("/v1/admin/inspect?tenant={TENANT}&subject={user}"), "wrong", "").await;
    assert_eq!(status, 401);
    let (status, _) = http(&addr, "GET", &format!("/v1/admin/inspect?tenant={TENANT}"), ADMIN, "").await;
    assert_eq!(status, 400, "an account or a subject");
    drop((phone, left));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_page_runs_only_its_own_code() {
    let server = common::start(SCHEMA).await;
    for (path, kind) in [
        ("/v1/admin/inspector", "text/html"),
        ("/v1/admin/inspector.js", "text/javascript"),
        ("/v1/admin/inspector.css", "text/css"),
    ] {
        let (status, head, body) = http_full(&server.addr, "GET", path, &[], "").await;
        assert_eq!(status, 200, "{path}");
        let head = head.to_ascii_lowercase();
        assert!(head.contains(&format!("content-type: {kind}")), "{head}");
        assert!(head.contains("content-security-policy: default-src 'none'; script-src 'self';"), "{head}");
        assert!(head.contains("connect-src 'self'") && head.contains("frame-ancestors 'none'"), "{head}");
        assert!(!body.contains("http://") && !body.contains("https://"), "{path} names no other origin");
    }
    let (_, _, js) = http_full(&server.addr, "GET", "/v1/admin/inspector.js", &[], "").await;
    for banned in ["innerHTML", "localStorage", "sessionStorage", "document.cookie", "eval("] {
        assert!(!js.contains(banned), "the page uses {banned}");
    }
}

const READABLE: &str = "readable-value-5e2a91";
const REFUSED: &str = "refused-value-0b7c44";
const PRIVATE: &str = "private-plaintext-93d1fa";
const PUSH_TOKEN: &str = "push-token-c4f81e";
const REASON: &str = "support-reason-7a19b2";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_carries_a_value_a_token_or_a_key() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let user = subject("secrets");
    let space = readable_space(&addr, &[(&user, 2)]).await;
    let body = json!({ "tenant": TENANT, "records": { "note": 1 } }).to_string();
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{space}/limits"), ADMIN, &body).await.0, 204);

    // A readable value, a refused one, a private space's plaintext.
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let phone = client(&server, &user, "phone", Some(keys));
    live(&phone).await;
    let ph = device_of(&phone);
    phone.write(space, |w| w.create("note", [("body", READABLE.into())])).unwrap();
    phone.write(space, |w| w.create("note", [("body", REFUSED.into())])).unwrap();
    let private = phone.create_private_space("diary").await.unwrap();
    phone.write(private, |w| w.create("note", [("body", PRIVATE.into())])).unwrap();
    // A push target, an API key, a support request.
    // The phone registered its key (it holds the account's keys): its push target.
    let target = json!({ "device": ph.to_string(), "platform": "fcm", "token": PUSH_TOKEN }).to_string();
    let mut put = (0, String::new());
    for _ in 0..150 {
        put = http(&addr, "PUT", "/v1/push/targets/app", &token(&user), &target).await;
        if put.0 == 204 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(put.0, 204, "{}", put.1);
    let body = json!({ "tenant": TENANT, "subject": user, "name": "export" }).to_string();
    let (status, out) = http(&addr, "POST", "/v1/admin/api-keys", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let api_key = serde_json::from_str::<Value>(&out).unwrap()["key"].as_str().unwrap().to_owned();
    let body = json!({ "tenant": TENANT, "subject": user, "operator": "desk", "reason": REASON }).to_string();
    let (status, out) = http(&addr, "POST", "/v1/admin/support/requests", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let request_token = serde_json::from_str::<Value>(&out).unwrap()["request_token"].as_str().unwrap().to_owned();
    let user_token = token(&user);

    let v = until_cause(&addr, &user, ph, "pushes", "push_rejected").await;
    for _ in 0..150 {
        let v = inspect(&addr, &user, None).await;
        if v["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["space"] == private.to_string() && s["head"].as_u64() > Some(0))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let all = inspect(&addr, &user, None).await;
    let mine = all["devices"].as_array().unwrap().iter().find(|d| d["device"] == ph.to_string()).unwrap().clone();
    assert_eq!(mine["push_targets"][0]["platform"], "fcm", "{all:#}");
    assert!(mine["registered_ms"].is_i64(), "{all:#}");
    assert_eq!(all["api_keys"].as_array().unwrap().len(), 1, "{all:#}");
    assert_eq!(all["support"].as_array().unwrap().len(), 1, "{all:#}");
    for answer in [v, all] {
        let text = answer.to_string();
        for secret in [READABLE, REFUSED, PRIVATE, PUSH_TOKEN, REASON, ADMIN, &api_key, &request_token, &user_token] {
            assert!(!text.contains(secret), "the inspector shows {secret}: {text}");
        }
        // Not even a part of a credential: its secret half.
        for t in [&api_key, &request_token] {
            let tail = &t[t.len() - 16..];
            assert!(!text.contains(tail), "a token's secret part shows: {text}");
        }
    }
    drop(phone);
}
