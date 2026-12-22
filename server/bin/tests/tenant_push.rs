//! Per-tenant push credentials (#198) end to end: one server, two tenants. Tenant A has its own APNs key, alert text
//! and relay (`[[notify.tenant]]`); tenant B has no entry. A's pushes go to A's APNs and A's relay, signed with A's
//! secret; B's go to the server's relay, signed with the server's, and neither tenant's pushes reach the other's.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::{ADMIN, TENANT, hex, http, push_device, subject};
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, encode};
use serde_json::{Value, json};
use sha2::Sha256;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// Tenant B: its own issuer and secret.
const TENANT_B: &str = "0193a1b2-0000-7000-8000-0000000000b2";
const ISSUER_B: &str = "https://b.test";
const SECRET_B: &str = "tenant b's dev-only secret, at least thirty-two bytes";

const SERVER_RELAY_SECRET: &str = "the server's relay secret";
const A_RELAY_SECRET: &str = "tenant a's own relay secret";
const TEAM_A: &str = "TEAMA12345";
const KEY_ID_A: &str = "KEYA123456";
const PLACEHOLDER_A: &str = "Something happened in A";

fn fixture(name: &str) -> String {
    format!("{}/tests/push/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// A sign-in token from tenant B's issuer for `sub`.
fn token_b(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims = json!({ "iss": ISSUER_B, "sub": sub, "aud": "teisync", "exp": now + 3600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(SECRET_B.as_bytes()).unwrap()).unwrap()
}

/// What the stand-ins were sent: `(where, headers, body)`; `where` is `apns` or the relay's name.
type Seen = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

async fn relay(State(seen): State<Seen>, Path(who): Path<String>, h: HeaderMap, body: String) -> StatusCode {
    verify(&who, &h, &body);
    seen.lock().unwrap().push((who, h, serde_json::from_str(&body).unwrap()));
    StatusCode::OK
}

async fn apns(State(seen): State<Seen>, Path(_token): Path<String>, h: HeaderMap, body: String) -> StatusCode {
    seen.lock().unwrap().push(("apns".into(), h, serde_json::from_str(&body).unwrap()));
    StatusCode::OK
}

/// Checks a relay push's signature with the secret of the relay `who`: HMAC-SHA256 of `"<t>.<body>"`.
fn verify(who: &str, headers: &HeaderMap, body: &str) {
    let secret = if who == "a" { A_RELAY_SECRET } else { SERVER_RELAY_SECRET };
    let sig = headers["teisync-signature"].to_str().unwrap();
    let (t, v1) = sig.strip_prefix("t=").unwrap().split_once(",v1=").unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{t}.{body}").as_bytes());
    assert_eq!(v1, hex(&mac.finalize().into_bytes()), "signed with the {who} relay's secret");
}

/// The stand-ins, on one address: APNs (HTTP/2 by prior knowledge) and the relays `/a/push` and `/server/push`.
async fn services() -> (Seen, String) {
    let seen: Seen = Arc::default();
    let app = axum::Router::new()
        .route("/3/device/{token}", post(apns))
        .route("/{who}/push", post(relay))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (seen, url)
}

/// Registers a device for tenant B's `user` with the push target `target`; returns the device.
async fn push_device_b(addr: &str, user: &str, mut target: Value) -> teisync::DeviceId {
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let device = teisync::DeviceId::new_random();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(addr, "POST", "/v1/devices", &token_b(user), &cert).await.0, 204);
    target["device"] = device.to_string().into();
    let (status, body) = http(addr, "PUT", "/v1/push/targets/app", &token_b(user), &target.to_string()).await;
    assert_eq!(status, 204, "{body}");
    device
}

/// A space of `tenant` with `members` (subjects); returns its id.
async fn space(addr: &str, tenant: &str, members: &[&str]) -> String {
    let members: Vec<Value> = members.iter().map(|s| json!({ "subject": s, "role": 1 })).collect();
    let body = json!({ "tenant": tenant, "kind": "family", "mode": "private", "members": members });
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_owned()
}

/// The app's backend notifies `to` (account ids) in `space` of `tenant`.
async fn notify(addr: &str, tenant: &str, space: &str, to: &[String]) {
    let body = json!({ "to": to, "class": "normal", "collapse_key": "hello", "sealed": hex(&[5; 32]) });
    let path = format!("/v1/admin/spaces/{space}/notify?tenant={tenant}");
    let (status, out) = http(addr, "POST", &path, ADMIN, &body.to_string()).await;
    assert_eq!(status, 202, "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_tenant_pushes_with_its_own_credentials_or_the_servers() {
    let (seen, url) = services().await;
    let extra = format!(
        r#"
[[tenants]]
id = "{TENANT_B}"
issuer = "{ISSUER_B}"
audiences = ["teisync"]
hs256_dev_secret = "{SECRET_B}"
[notify]
poll_ms = 50
[notify.relay]
url = "{url}/server/push"
secret = "{SERVER_RELAY_SECRET}"
[[notify.tenant]]
id = "{TENANT}"
placeholder = "{PLACEHOLDER_A}"
[notify.tenant.apns]
team_id = "{TEAM_A}"
key_id = "{KEY_ID_A}"
key_file = "{apns_key}"
url = "{url}"
sandbox_url = "{url}"
[notify.tenant.relay]
url = "{url}/a/push"
secret = "{A_RELAY_SECRET}"
"#,
        apns_key = fixture("apns-test.p8"),
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let (tenant_a, tenant_b): (teisync::TenantId, teisync::TenantId) =
        (TENANT.parse().unwrap(), TENANT_B.parse().unwrap());

    // Tenant A: an iPhone (A's own APNs) and an Android phone (no FCM anywhere: A's relay).
    let (ann, al) = (subject("ann"), subject("al"));
    let space_a = space(&addr, TENANT, &[&ann, &al]).await;
    let a_iphone = push_device(&addr, &ann, json!({ "platform": "apns", "token": "aa11", "topic": "com.a" })).await;
    let a_android = push_device(&addr, &al, json!({ "platform": "fcm", "token": "a-fcm" })).await;
    // Tenant B, with no entry: both phones go to the server's relay (the server has no APNs or FCM of its own).
    let (bea, bo) = (subject("bea"), subject("bo"));
    let space_b = space(&addr, TENANT_B, &[&bea, &bo]).await;
    let b_iphone = push_device_b(&addr, &bea, json!({ "platform": "apns", "token": "bb22", "topic": "com.b" })).await;
    let b_android = push_device_b(&addr, &bo, json!({ "platform": "fcm", "token": "b-fcm" })).await;

    let a_of = |who: &str| teisync_auth::account_id(tenant_a, "https://auth.test", who).to_string();
    let b_of = |who: &str| teisync_auth::account_id(tenant_b, ISSUER_B, who).to_string();
    notify(&addr, TENANT, &space_a, &[a_of(&ann), a_of(&al)]).await;
    notify(&addr, TENANT_B, &space_b, &[b_of(&bea), b_of(&bo)]).await;

    let count = || seen.lock().unwrap().len();
    assert!(common::eventually_async(|| async { count() >= 4 }).await, "{:#?}", seen.lock().unwrap());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "one push per target: {seen:#?}");
    let to = |place: &str| -> Vec<&Value> { seen.iter().filter(|(w, ..)| w == place).map(|(.., b)| b).collect() };
    let devices = |place: &str| -> Vec<String> {
        let mut d: Vec<String> =
            to(place).iter().map(|b| b.get("teisync").unwrap_or(b)["device"].as_str().unwrap().to_owned()).collect();
        d.sort();
        d
    };
    let sorted = |mut d: Vec<String>| {
        d.sort();
        d
    };

    // A's iPhone: A's APNs key and team, with A's alert text.
    assert_eq!(devices("apns"), [a_iphone.to_string()]);
    let (_, h, body) = seen.iter().find(|(w, ..)| w == "apns").unwrap();
    let jwt = h["authorization"].to_str().unwrap().strip_prefix("Bearer ").unwrap();
    let key = DecodingKey::from_ec_pem(std::fs::read(fixture("apns-test.pub.pem")).unwrap().as_slice()).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    let t = jsonwebtoken::decode::<Value>(jwt, &key, &v).unwrap();
    assert_eq!((t.header.kid.as_deref(), t.claims["iss"].as_str()), (Some(KEY_ID_A), Some(TEAM_A)));
    assert_eq!(body["aps"]["alert"]["body"], PLACEHOLDER_A);
    assert_eq!(h["apns-topic"], "com.a");

    // A's Android phone: A's relay. B's phones: the server's relay. Each relay hears only its tenant.
    assert_eq!(devices("a"), [a_android.to_string()]);
    assert!(to("a").iter().all(|p| p["tenant"] == TENANT));
    assert_eq!(devices("server"), sorted(vec![b_iphone.to_string(), b_android.to_string()]));
    assert!(to("server").iter().all(|p| p["tenant"] == TENANT_B));
    let platforms: HashMap<&str, &str> = to("server")
        .iter()
        .map(|p| (p["target"]["token"].as_str().unwrap(), p["target"]["platform"].as_str().unwrap()))
        .collect();
    assert_eq!(platforms, HashMap::from([("bb22", "apns"), ("b-fcm", "fcm")]));
    drop(server);
}
