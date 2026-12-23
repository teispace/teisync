//! Native push senders (#180) end to end against stand-ins for APNs (HTTP/2) and FCM: each target goes to its
//! platform's sender with a provider token Apple or Google would accept, alerts carry the sealed payload for the
//! app to open, a token the service calls bad is forgotten, and a platform with no sender is given up on. The notify
//! metrics count each of those by sender, class and outcome, with no token in a label.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::{ADMIN, TENANT, http, http_full, push_device, subject, token};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const TEAM: &str = "TEAM123456";
const KEY_ID: &str = "KEY1234567";
const ACCESS: &str = "an-access-token";

fn fixture(name: &str) -> String {
    format!("{}/tests/push/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// What the stand-ins were sent: `(service, headers, path, body)`.
type Seen = Arc<Mutex<Vec<(&'static str, HeaderMap, String, Value)>>>;

async fn apns(State(seen): State<Seen>, Path(token): Path<String>, h: HeaderMap, body: String) -> (StatusCode, String) {
    seen.lock().unwrap().push(("apns", h, token.clone(), serde_json::from_str(&body).unwrap()));
    if token == "0bad" {
        return (StatusCode::BAD_REQUEST, r#"{"reason":"BadDeviceToken"}"#.into());
    }
    (StatusCode::OK, String::new())
}

async fn oauth(State(seen): State<Seen>, h: HeaderMap, body: String) -> (StatusCode, String) {
    let assertion = body.split("assertion=").nth(1).unwrap_or_default().to_owned();
    seen.lock().unwrap().push(("token", h, String::new(), json!({ "body": body, "assertion": assertion })));
    (StatusCode::OK, json!({ "access_token": ACCESS, "expires_in": 3600, "token_type": "Bearer" }).to_string())
}

async fn fcm(State(seen): State<Seen>, h: HeaderMap, body: String) -> (StatusCode, String) {
    let msg: Value = serde_json::from_str(&body).unwrap();
    let gone = msg["message"]["token"] == "gone";
    seen.lock().unwrap().push(("fcm", h, String::new(), msg));
    if gone {
        let e = r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#;
        return (StatusCode::NOT_FOUND, e.into());
    }
    (StatusCode::OK, r#"{"name":"projects/p1/messages/1"}"#.into())
}

/// Starts both stand-ins on one address (HTTP/1 and, without TLS, HTTP/2 by prior knowledge).
async fn services() -> (Seen, String) {
    let seen: Seen = Arc::default();
    let app = axum::Router::new()
        .route("/3/device/{token}", post(apns))
        .route("/token", post(oauth))
        .route("/v1/projects/p1/messages:send", post(fcm))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (seen, url)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: every sender, its answers, then the metrics
async fn apns_and_fcm_get_their_own_pushes() {
    let (seen, url) = services().await;
    let creds = json!({
        "type": "service_account",
        "project_id": "p1",
        "client_email": "sender@p1.iam.gserviceaccount.com",
        "private_key": std::fs::read_to_string(fixture("fcm-test.key.pem")).unwrap(),
        "token_uri": format!("{url}/token"),
    });
    let creds_file = std::env::temp_dir().join(format!("teisync-fcm-{}.json", uuid::Uuid::new_v4().simple()));
    std::fs::write(&creds_file, creds.to_string()).unwrap();
    let extra = format!(
        "[notify]\npoll_ms = 50\n\
         [notify.apns]\nteam_id = \"{TEAM}\"\nkey_id = \"{KEY_ID}\"\nkey_file = \"{}\"\nurl = \"{url}\"\nsandbox_url = \"{url}\"\n\
         [notify.fcm]\ncredentials_file = \"{}\"\nurl = \"{url}\"\n",
        fixture("apns-test.p8"),
        creds_file.display()
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let (ann, bo, cy, dee, eve) = (subject("ann"), subject("bo"), subject("cy"), subject("dee"), subject("eve"));
    let members: Vec<Value> = [&ann, &bo, &cy, &dee, &eve].iter().map(|s| json!({ "subject": s, "role": 1 })).collect();
    let body = json!({ "tenant": TENANT, "kind": "family", "mode": "private", "members": members });
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_owned();

    let topic = "com.example.family";
    push_device(&addr, &bo, json!({ "platform": "apns", "token": "aa11", "topic": topic })).await;
    push_device(&addr, &cy, json!({ "platform": "fcm", "token": "cy-token" })).await;
    let dee_phone =
        push_device(&addr, &dee, json!({ "platform": "apns_sandbox", "token": "0bad", "topic": topic })).await;
    let point = format!("BA{}", "A".repeat(85));
    let sub = json!({ "endpoint": "https://push.example/x", "keys": { "p256dh": point, "auth": "A".repeat(22) } })
        .to_string();
    push_device(&addr, &eve, json!({ "platform": "webpush", "token": sub })).await;

    let sealed = common::hex(&[9; 64]);
    let sos = json!({ "to": "members", "class": "critical", "collapse_key": "sos", "sealed": sealed,
        "disclosed": { "title": "Family" } });
    let (status, out) =
        http(&addr, "POST", &format!("/v1/spaces/{space}/notify"), &token(&ann), &sos.to_string()).await;
    assert_eq!(status, 202, "{out}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["recipients"], 4);

    let count = |svc: &str| seen.lock().unwrap().iter().filter(|(s, ..)| *s == svc).count();
    assert!(common::eventually_async(|| async { count("apns") >= 2 && count("fcm") >= 1 }).await);
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [9; 64]);
    let seen = seen.lock().unwrap().clone();

    // APNs: a provider token signed with the team's key, the alert headers, and the payload for the extension.
    let (_, h, _, body) = seen.iter().find(|(s, _, t, _)| *s == "apns" && t == "aa11").unwrap();
    assert_eq!(h["apns-topic"], topic);
    assert_eq!((h["apns-push-type"].to_str().unwrap(), h["apns-priority"].to_str().unwrap()), ("alert", "10"));
    assert_eq!(h["apns-collapse-id"], "sos");
    let jwt = h["authorization"].to_str().unwrap().strip_prefix("Bearer ").unwrap();
    let key = DecodingKey::from_ec_pem(std::fs::read(fixture("apns-test.pub.pem")).unwrap().as_slice()).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    let t = jsonwebtoken::decode::<Value>(jwt, &key, &v).unwrap();
    assert_eq!((t.header.kid.as_deref(), t.claims["iss"].as_str()), (Some(KEY_ID), Some(TEAM)));
    assert_eq!(body["aps"]["alert"]["title"], "Family");
    assert_eq!(
        (body["aps"]["mutable-content"].as_u64(), body["aps"]["interruption-level"].as_str()),
        (Some(1), Some("critical"))
    );
    assert_eq!(body["teisync"]["sealed"], b64.as_str());
    assert_eq!(body["teisync"]["space"], space.as_str());

    // FCM: an access token from the service account, then a data-only message at high priority.
    let (_, _, _, grant) = seen.iter().find(|(s, ..)| *s == "token").unwrap();
    let key = DecodingKey::from_rsa_pem(std::fs::read(fixture("fcm-test.pub.pem")).unwrap().as_slice()).unwrap();
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&[format!("{url}/token")]);
    let t = jsonwebtoken::decode::<Value>(grant["assertion"].as_str().unwrap(), &key, &v).unwrap();
    assert_eq!(t.claims["scope"], "https://www.googleapis.com/auth/firebase.messaging");
    let (_, h, _, msg) = seen.iter().find(|(s, ..)| *s == "fcm").unwrap();
    assert_eq!(h["authorization"], format!("Bearer {ACCESS}"));
    let m = &msg["message"];
    assert_eq!((m["token"].as_str(), m["android"]["priority"].as_str()), (Some("cy-token"), Some("HIGH")));
    assert_eq!(m["android"]["collapse_key"], "sos");
    assert!(m.get("notification").is_none(), "data only");
    let app: Value = serde_json::from_str(m["data"]["teisync"].as_str().unwrap()).unwrap();
    assert_eq!(app["sealed"], b64.as_str());
    assert_eq!(serde_json::from_str::<Value>(m["data"]["disclosed"].as_str().unwrap()).unwrap()["title"], "Family");

    // The token APNs called bad is forgotten; Web Push, with no sender here, is given up on.
    let list = format!("/v1/push/targets?device={dee_phone}");
    assert!(
        common::eventually_async(|| async {
            let (_, out) = http(&addr, "GET", &list, &token(&dee), "").await;
            serde_json::from_str::<Value>(&out).unwrap()["targets"] == json!([])
        })
        .await
    );

    // The metrics count each push by sender, class and outcome; the backlog is sampled at start.
    let metrics = server.metrics.clone();
    let scrape = || async { http_full(&metrics, "GET", "/metrics", &[], "").await.2 };
    let want = [
        "teisync_notify_queued_total{source=\"member\",class=\"critical\"} 1",
        "teisync_notify_pushes_total{sender=\"apns\",class=\"critical\",outcome=\"sent\"} 1",
        "teisync_notify_pushes_total{sender=\"apns\",class=\"critical\",outcome=\"gone\"} 1",
        "teisync_notify_pushes_total{sender=\"fcm\",class=\"critical\",outcome=\"sent\"} 1",
        "teisync_notify_pushes_total{sender=\"none\",class=\"critical\",outcome=\"failed\"} 1",
        "teisync_notify_send_seconds_count{sender=\"apns\"} 2",
        "teisync_notify_delivery_seconds_count{class=\"critical\"} 2",
        "teisync_notify_jobs_pending ",
        "teisync_notify_jobs_overdue_seconds ",
        "teisync_notify_scheduled_armed ",
    ];
    assert!(
        common::eventually_async(|| async {
            let text = scrape().await;
            want.iter().all(|w| text.contains(w))
        })
        .await,
        "{}",
        scrape().await
    );
    let text = scrape().await;
    for secret in ["aa11", "cy-token", "0bad", "push.example", ACCESS, &ann, &space] {
        assert!(!text.contains(secret), "{secret} in the metrics");
    }
    let _ = std::fs::remove_file(creds_file);
    drop(server);
}
