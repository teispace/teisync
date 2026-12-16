//! Push targets (#180): a device registers where notifications reach it, lists and removes them; they are per
//! device, capped, never returned with their tokens, and gone once the device is removed.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, TENANT, http, subject, token};
use serde_json::{Value, json};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

/// Registers a new device for `user`, certified by the account's keys `me`, and returns its id.
async fn register(addr: &str, user: &str, me: &teisync_crypto::keys::AccountKeys) -> teisync::DeviceId {
    let device = teisync::DeviceId::new_random();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(addr, "POST", "/v1/devices", &token(user), &cert).await.0, 204);
    device
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn devices_register_list_and_lose_their_push_targets() {
    let server = common::start_with(SCHEMA, &common::Options::default()).await;
    let addr = server.addr.clone();
    let user = subject("push");
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let (phone, laptop) = (register(&addr, &user, &me).await, register(&addr, &user, &me).await);
    let tok = token(&user);
    let apns = "ab".repeat(32);
    let put = |id: &str, body: Value| {
        let (addr, tok, path) = (addr.clone(), tok.clone(), format!("/v1/push/targets/{id}"));
        async move { http(&addr, "PUT", &path, &tok, &body.to_string()).await }
    };
    let list = |device: teisync::DeviceId| {
        let (addr, tok) = (addr.clone(), tok.clone());
        async move {
            let (status, body) = http(&addr, "GET", &format!("/v1/push/targets?device={device}"), &tok, "").await;
            assert_eq!(status, 200, "{body}");
            serde_json::from_str::<Value>(&body).unwrap()["targets"].as_array().unwrap().clone()
        }
    };

    let app = json!({ "device": phone.to_string(), "platform": "apns", "token": apns, "topic": "app.example" });
    assert_eq!(http(&addr, "PUT", "/v1/push/targets/app", "nope", &app.to_string()).await.0, 401);
    assert_eq!(put("app", app.clone()).await.0, 204);
    assert_eq!(put("app", app.clone()).await.0, 204, "the same again replaces it");
    let live = json!({ "device": phone.to_string(), "platform": "apns", "token": apns, "topic": "app.example",
        "kind": "live_activity" });
    assert_eq!(put("ride", live).await.0, 204);
    let fcm = json!({ "device": laptop.to_string(), "platform": "fcm", "token": "fcm-registration-token" });
    assert_eq!(put("app", fcm).await.0, 204, "ids are per device");

    // Refusals: a bad shape, an unknown device, no device named, too many targets.
    let bad = json!({ "device": phone.to_string(), "platform": "apns", "token": "zz", "topic": "app.example" });
    assert_eq!(put("bad", bad).await.0, 400);
    let stranger = json!({ "device": teisync::DeviceId::new_random().to_string(), "platform": "fcm", "token": "t" });
    assert_eq!(put("x", stranger).await.0, 404, "only the account's own active devices");
    assert_eq!(put("x", json!({ "platform": "fcm", "token": "t" })).await.0, 400, "which device?");
    for i in 0..6 {
        let more = json!({ "device": phone.to_string(), "platform": "fcm", "token": format!("t{i}") });
        assert_eq!(put(&format!("more-{i}"), more).await.0, 204);
    }
    let ninth = json!({ "device": phone.to_string(), "platform": "fcm", "token": "t9" });
    assert_eq!(put("ninth", ninth).await.0, 409, "eight per device");

    // Listed per device, never with the token.
    let listed = list(phone).await;
    assert_eq!(listed.len(), 8);
    let ride = listed.iter().find(|t| t["id"] == "ride").unwrap();
    assert_eq!((ride["platform"].as_str(), ride["kind"].as_str()), (Some("apns"), Some("live_activity")));
    assert!(listed.iter().all(|t| t.get("token").is_none()), "{listed:?}");
    assert_eq!(list(laptop).await.len(), 1);
    // Another account sees none of them and can't name this account's devices.
    let other = token(&subject("push-other"));
    assert_eq!(http(&addr, "GET", &format!("/v1/push/targets?device={phone}"), &other, "").await.0, 404);

    let path = format!("/v1/push/targets/ride?device={phone}");
    assert_eq!(http(&addr, "DELETE", &path, &tok, "").await.0, 204);
    assert_eq!(http(&addr, "DELETE", &path, &tok, "").await.0, 404);
    assert_eq!(list(phone).await.len(), 7);

    // Removing the phone (as the app's backend) removes its targets; the laptop's stay.
    let remove = format!("/v1/admin/accounts/{user}/devices/{phone}?issuer=https://auth.test&tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &remove, ADMIN, "").await.0, 204);
    assert_eq!(http(&addr, "GET", &format!("/v1/push/targets?device={phone}"), &tok, "").await.0, 404);
    assert_eq!(list(laptop).await.len(), 1);
    drop(server);
}
