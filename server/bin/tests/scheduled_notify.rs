//! Scheduled notifications (#181), the dead-man's switch, end to end through the relay: a rider's phone arms an
//! alert sealed for the family and keeps extending it during the ride; the phone dies (and the server restarts),
//! and the alert reaches the family's push targets when the silence runs out, not before, once. Timers fire at a
//! set time too, are cancelled and re-armed, and are refused as notifications are. A rider's live location on a
//! channel the alert names keeps it quiet without heartbeats, from the socket and from the background (#292).
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{ADMIN, TENANT, http, http_full, subject, token};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

const SECRET: &str = "a-relay-secret-for-tests";

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// The app's backend: takes every push (200) and notes when it came.
#[derive(Default)]
struct Backend {
    pushes: Mutex<Vec<(u64, Value)>>,
}

impl Backend {
    async fn start() -> (Arc<Self>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let me = Arc::new(Self::default());
        let backend = me.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { return };
                tokio::spawn(backend.clone().serve(sock));
            }
        });
        (me, format!("http://{addr}/push"))
    }

    async fn serve(self: Arc<Self>, mut sock: tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let body_start = loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..body_start]).to_ascii_lowercase();
        let len: usize =
            head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap();
        while buf.len() < body_start + len {
            let n = sock.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        let push: Value = serde_json::from_slice(&buf[body_start..body_start + len]).unwrap();
        self.pushes.lock().unwrap().push((now_ms(), push));
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    }

    /// The pushes for `space` so far, with when each came. (On a shared database, other tests' servers may hand
    /// this one their notifications too.)
    fn pushes(&self, space: &str) -> Vec<(u64, Value)> {
        self.pushes.lock().unwrap().iter().filter(|(_, p)| p["space"] == space).cloned().collect()
    }

    /// Waits up to `within` for at least `n` pushes for `space`.
    async fn wait_for(&self, space: &str, n: usize, within: Duration) -> bool {
        let until = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < until {
            if self.pushes(space).len() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

/// Registers a device for `user` with one FCM push target whose token is `token_value`; returns the device.
async fn device(addr: &str, user: &str, token_value: &str) -> teisync::DeviceId {
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let device = teisync::DeviceId::new_random();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = format!(r#"{{"cert":"{}"}}"#, hex(&cert.to_bytes().unwrap()));
    assert_eq!(http(addr, "POST", "/v1/devices", &token(user), &cert).await.0, 204);
    let target = json!({ "device": device.to_string(), "platform": "fcm", "token": token_value });
    assert_eq!(http(addr, "PUT", "/v1/push/targets/app", &token(user), &target.to_string()).await.0, 204);
    device
}

/// A family space of `members` (subjects); returns its id.
async fn family(addr: &str, members: &[&str]) -> String {
    let members: Vec<Value> = members.iter().map(|m| json!({ "subject": m, "role": 1 })).collect();
    let body = json!({ "tenant": TENANT, "kind": "family", "mode": "private", "members": members });
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_owned()
}

fn relay(url: &str) -> String {
    format!("[notify]\npoll_ms = 50\n[notify.relay]\nurl = \"{url}\"\nsecret = \"{SECRET}\"\n")
}

/// One server with notifications at a time: on a shared database (the MySQL job), every server's timer loop and
/// notify worker take any tenant's work, so two at once could deliver each other's alerts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduled_notifications() {
    a_silent_phone_alerts_the_family_on_time().await;
    timers_fire_at_a_time_and_are_cancelled_and_checked().await;
    live_location_keeps_the_alert_quiet_until_it_stops().await;
}

async fn a_silent_phone_alerts_the_family_on_time() {
    let (backend, url) = Backend::start().await;
    let extra = relay(&url);
    let opts = common::Options { extra: &extra, ..Default::default() };
    let mut server = common::start_with(SCHEMA, &opts).await;
    let (ann, bo, cy, dee) = (subject("ann"), subject("bo"), subject("cy"), subject("dee"));
    let tenant: teisync::TenantId = TENANT.parse().unwrap();
    let account = |who: &str| teisync_auth::account_id(tenant, "https://auth.test", who).to_string();
    let space = family(&server.addr, &[&ann, &bo, &cy]).await;
    for (who, push_token) in [(&ann, "ann-phone"), (&bo, "bo-phone"), (&cy, "cy-phone"), (&dee, "dee-phone")] {
        device(&server.addr, who, push_token).await;
    }

    // Ann starts a ride: the family hears about it, and her phone arms the alert, sealed before she sets off.
    let sealed = hex(&[0x5e; 96]);
    let started = json!({ "to": "members", "class": "normal", "sealed": sealed });
    let path = format!("/v1/spaces/{space}/notify");
    assert_eq!(http(&server.addr, "POST", &path, &token(&ann), &started.to_string()).await.0, 202);
    assert!(backend.wait_for(&space, 2, Duration::from_secs(5)).await);
    let sealed_as_pushed = backend.pushes(&space)[0].1["sealed"].clone();
    let silence = 5_000;
    let alert = json!({ "space": space, "to": "members", "class": "critical", "collapse_key": "ride",
        "sealed": sealed, "disclosed": { "kind": "ride_silent" }, "silence_ms": silence });
    let (status, out) = http(&server.addr, "PUT", "/v1/scheduled/ride-1", &token(&ann), &alert.to_string()).await;
    assert_eq!(status, 200, "{out}");
    let armed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(armed["name"], "ride-1");
    let (_, list) = http(&server.addr, "GET", "/v1/scheduled", &token(&ann), "").await;
    let list: Value = serde_json::from_str(&list).unwrap();
    assert_eq!(list["scheduled"][0]["name"], "ride-1");
    assert_eq!(list["scheduled"][0]["space"], space.as_str());
    assert_eq!(list["scheduled"][0]["silence_ms"], silence);
    assert!(list["scheduled"][0].get("sealed").is_none(), "the payload isn't listed");

    // The phone checks in every second, for longer than the silence: nothing goes out.
    let mut due = 0;
    for _ in 0..7 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (status, out) = http(&server.addr, "POST", "/v1/scheduled/ride-1/extend", &token(&ann), "").await;
        assert_eq!(status, 200, "{out}");
        due = serde_json::from_str::<Value>(&out).unwrap()["due_ms"].as_u64().unwrap();
    }
    assert_eq!(backend.pushes(&space).len(), 2, "no alert while the phone checks in");

    // Mid-ride the phone dies, and the server crashes and comes back: the alert is still armed.
    server.restart(&opts).await;
    // A slow start (a loaded CI runner) may outlast the silence: then the alert goes as soon as the server is up.
    let up = now_ms();
    assert!(
        backend.wait_for(&space, 4, Duration::from_secs(10)).await,
        "the alert went out: {:#?}",
        backend.pushes(&space)
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let pushes = backend.pushes(&space);
    assert_eq!(pushes.len(), 4, "once to each of the family: {pushes:#?}");
    let alerts = &pushes[2..];
    for (at, p) in alerts {
        assert!(*at >= due, "not before the silence ran out ({at} < {due})");
        assert!(*at < due.max(up) + 2_000, "on time: {} ms late", at - due.max(up));
        assert_eq!((p["class"].as_str(), p["collapse_key"].as_str()), (Some("critical"), Some("ride")));
        assert_eq!(p["sealed"], sealed_as_pushed, "the payload as Ann's phone sealed it");
        assert_eq!(p["disclosed"]["kind"], "ride_silent");
        assert_eq!(p["from"], account(&ann));
        assert_eq!(p["space"], space.as_str());
    }
    let mut to: Vec<&str> = alerts.iter().map(|(_, p)| p["account"].as_str().unwrap()).collect();
    to.sort_unstable();
    let mut family = vec![account(&bo), account(&cy)];
    family.sort_unstable();
    assert_eq!(to, family, "the family, not Ann and not Dee");

    // Fired: it is gone, and a late check-in learns so.
    let (status, _) = http(&server.addr, "POST", "/v1/scheduled/ride-1/extend", &token(&ann), "").await;
    assert_eq!(status, 404);
    let (_, list) = http(&server.addr, "GET", "/v1/scheduled", &token(&ann), "").await;
    assert_eq!(serde_json::from_str::<Value>(&list).unwrap()["scheduled"], json!([]));

    // The restarted server's metrics: the timer fired, its notification was queued and relayed to both.
    let text = http_full(&server.metrics, "GET", "/metrics", &[], "").await.2;
    for line in [
        "teisync_notify_scheduled_fired_total{result=\"sent\"} 1",
        "teisync_notify_queued_total{source=\"scheduled\",class=\"critical\"} 1",
        "teisync_notify_pushes_total{sender=\"relay\",class=\"critical\",outcome=\"sent\"} 2",
    ] {
        assert!(text.contains(line), "{line} missing from:\n{text}");
    }
    drop(server);
}

async fn timers_fire_at_a_time_and_are_cancelled_and_checked() {
    let (backend, url) = Backend::start().await;
    // Room to arm past the cap without waiting for the notify limit.
    let extra = format!("{}[limits.notify]\naccount = {{ per_sec = 100, burst = 100 }}\n", relay(&url));
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let (ann, bo, cy, eve) = (subject("ann"), subject("bo"), subject("cy"), subject("eve"));
    let tenant: teisync::TenantId = TENANT.parse().unwrap();
    let account = |who: &str| teisync_auth::account_id(tenant, "https://auth.test", who).to_string();
    let space = family(&addr, &[&ann, &bo, &eve]).await;
    device(&addr, &bo, "bo-phone").await;
    device(&addr, &eve, "eve-phone").await;
    let arm = |name: &str, body: &Value, who: &str| {
        let (addr, path, who, body) = (addr.clone(), format!("/v1/scheduled/{name}"), token(who), body.to_string());
        async move { http(&addr, "PUT", &path, &who, &body).await.0 }
    };
    let check_in = |at: u64| json!({ "space": space, "to": [account(&bo)], "class": "time_sensitive", "sealed": "c0ffee", "fire_at_ms": at });

    // A cancelled check-in never goes out; cancelling it again finds nothing.
    assert_eq!(arm("check-in", &check_in(now_ms() + 1_000), &ann).await, 200);
    assert_eq!(http(&addr, "DELETE", "/v1/scheduled/check-in", &token(&ann), "").await.0, 204);
    assert_eq!(http(&addr, "DELETE", "/v1/scheduled/check-in", &token(&ann), "").await.0, 404);

    // One moved later fires then, once.
    assert_eq!(arm("check-in", &check_in(now_ms() + 500), &ann).await, 200);
    let later = now_ms() + 2_000;
    let moved = json!({ "fire_at_ms": later }).to_string();
    let (status, out) = http(&addr, "POST", "/v1/scheduled/check-in/extend", &token(&ann), &moved).await;
    assert_eq!((status, serde_json::from_str::<Value>(&out).unwrap()["due_ms"].as_u64()), (200, Some(later)));
    assert!(backend.wait_for(&space, 1, Duration::from_secs(6)).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let pushes = backend.pushes(&space);
    assert_eq!(pushes.len(), 1, "once: {pushes:#?}");
    assert!(pushes[0].0 >= later, "not at the first time");
    assert_eq!(pushes[0].1["account"], account(&bo));
    assert_eq!(pushes[0].1["class"], "time_sensitive");

    // One of the people an alert names leaves before it fires: it still reaches the rest.
    let mut to_both = check_in(now_ms() + 1_500);
    to_both["to"] = json!([account(&bo), account(&eve)]);
    assert_eq!(arm("both", &to_both, &ann).await, 200);
    let removal = json!({ "tenant": TENANT, "members": [{ "subject": eve, "role": 1, "removed": true }] });
    let members = format!("/v1/admin/spaces/{space}/members");
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &removal.to_string()).await.0, 204);
    assert!(backend.wait_for(&space, 2, Duration::from_secs(6)).await, "it went out");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let pushes = backend.pushes(&space);
    assert_eq!(pushes.len(), 2, "to Bo only: {pushes:#?}");
    assert_eq!(pushes[1].1["account"], account(&bo));

    // Refused like a notification: by when, by name, by who sends it and who gets it.
    let mut both = check_in(now_ms() + 60_000);
    both["silence_ms"] = json!(60_000);
    assert_eq!(arm("x", &both, &ann).await, 400, "fire_at_ms and silence_ms");
    let mut silent = both.clone();
    silent.as_object_mut().unwrap().remove("fire_at_ms");
    let mut neither = silent.clone();
    neither.as_object_mut().unwrap().remove("silence_ms");
    assert_eq!(arm("x", &neither, &ann).await, 400, "neither");
    silent["silence_ms"] = json!(1_000);
    assert_eq!(arm("x", &silent, &ann).await, 400, "too short a silence");
    assert_eq!(arm("x", &check_in(now_ms() + 31 * 24 * 3_600_000), &ann).await, 400, "too far ahead");
    assert_eq!(arm(&"x".repeat(65), &check_in(now_ms() + 60_000), &ann).await, 400, "too long a name");
    assert_eq!(arm("x", &check_in(now_ms() + 60_000), &cy).await, 403, "not a member");
    let mut to_cy = check_in(now_ms() + 60_000);
    to_cy["to"] = json!([account(&cy)]);
    assert_eq!(arm("x", &to_cy, &ann).await, 403, "to a non-member");
    assert_eq!(http(&addr, "PUT", "/v1/scheduled/x", "nope", &check_in(now_ms()).to_string()).await.0, 401);

    // A set time needs a new one to move; another account can't touch it; the body is checked.
    assert_eq!(arm("far", &check_in(now_ms() + 3_600_000), &ann).await, 200);
    assert_eq!(http(&addr, "POST", "/v1/scheduled/far/extend", &token(&ann), "").await.0, 400);
    assert_eq!(http(&addr, "POST", "/v1/scheduled/far/extend", &token(&ann), "{\"x\":1}").await.0, 400);
    assert_eq!(http(&addr, "POST", "/v1/scheduled/far/extend", &token(&bo), &moved).await.0, 404, "per account");
    assert_eq!(http(&addr, "DELETE", "/v1/scheduled/far", &token(&bo), "").await.0, 404, "per account");

    // Sixteen per account; re-arming one isn't one more, and may change how it fires.
    for i in 0..15 {
        assert_eq!(arm(&format!("t{i}"), &check_in(now_ms() + 3_600_000), &ann).await, 200);
    }
    assert_eq!(arm("t15", &check_in(now_ms() + 3_600_000), &ann).await, 409);
    silent["silence_ms"] = json!(600_000);
    assert_eq!(arm("far", &silent, &ann).await, 200);
    let (_, list) = http(&addr, "GET", "/v1/scheduled", &token(&ann), "").await;
    let list: Value = serde_json::from_str(&list).unwrap();
    assert_eq!(list["scheduled"].as_array().unwrap().len(), 16);
    let far = list["scheduled"].as_array().unwrap().iter().find(|s| s["name"] == "far").unwrap();
    assert_eq!(far["silence_ms"], 600_000);
    assert!(far["due_ms"].as_u64().unwrap() > now_ms() + 500_000);
    let (_, bo_list) = http(&addr, "GET", "/v1/scheduled", &token(&bo), "").await;
    assert_eq!(serde_json::from_str::<Value>(&bo_list).unwrap()["scheduled"], json!([]));
    assert_eq!(backend.pushes(&space).len(), 2, "nothing else went out");
    drop(server);
}

/// A session token bound to `device`, as a phone in the background posts with.
async fn session(addr: &str, who: &str, device: teisync::DeviceId) -> String {
    let exchange = json!({ "id_token": token(who), "device": device.to_string() }).to_string();
    let (status, _, session) = http_full(addr, "POST", "/v1/auth/exchange", &[], &exchange).await;
    assert_eq!(status, 200, "{session}");
    serde_json::from_str::<Value>(&session).unwrap()["access_token"].as_str().unwrap().to_owned()
}

/// Posts one location from the background; the answer's status.
async fn post_location(addr: &str, access: &str, space: &str) -> String {
    let body = json!({ "messages": [{ "space": space, "channel": "location", "payload": "0102" }] });
    let (status, out) = http(addr, "POST", "/v1/ephemeral", access, &body.to_string()).await;
    assert_eq!(status, 200, "{out}");
    serde_json::from_str::<Value>(&out).unwrap()["results"][0]["status"].as_str().unwrap().to_owned()
}

/// Ann's alert names the location channel. Her phone streams its location over the socket while the app is open,
/// then over HTTP from the background, for longer than the silence: no heartbeats, and no alert. Bo's location on
/// the same channel doesn't count for her: once hers stops, the alert goes a silence after her last one.
async fn live_location_keeps_the_alert_quiet_until_it_stops() {
    let (backend, url) = Backend::start().await;
    let extra = format!("{}{SESSIONS}", relay(&url));
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let (ann, bo) = (subject("ann"), subject("bo"));
    let members = json!([{ "subject": ann, "role": 1 }, { "subject": bo, "role": 1 }]);
    let body = json!({ "tenant": TENANT, "kind": "family", "mode": "readable", "members": members });
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_owned();
    let ann_phone = device(&addr, &ann, "ann-phone").await;
    let bo_phone = device(&addr, &bo, "bo-phone").await;
    let (ann_bg, bo_bg) = (session(&addr, &ann, ann_phone).await, session(&addr, &bo, bo_phone).await);

    // An undeclared channel, or one on a set time, is refused.
    let silence = 5_000;
    let alert = |extend_on: Value| {
        json!({ "space": space, "to": "members", "class": "critical", "sealed": "5e5e",
            "silence_ms": silence, "extend_on": extend_on })
    };
    let arm = |body: Value| {
        let (addr, who) = (addr.clone(), token(&ann));
        async move { http(&addr, "PUT", "/v1/scheduled/ride", &who, &body.to_string()).await }
    };
    assert_eq!(arm(alert(json!({ "channel": "typing" }))).await.0, 404);
    let mut at_a_time = alert(json!({ "channel": "location" }));
    at_a_time.as_object_mut().unwrap().remove("silence_ms");
    at_a_time["fire_at_ms"] = json!(now_ms() + 60_000);
    assert_eq!(arm(at_a_time).await.0, 400);

    let (status, out) = arm(alert(json!({ "channel": "location" }))).await;
    assert_eq!(status, 200, "{out}");
    let first_due = serde_json::from_str::<Value>(&out).unwrap()["due_ms"].as_u64().unwrap();

    // The app is open: the location goes over the socket, every second, while Bo's goes too.
    let schema = Arc::new(teisync::Schema::from_toml(SCHEMA).unwrap());
    let app = teisync::Client::open(
        teisync::Config::new(schema).path(server.dir.join("ann.db")).token(token(&ann)),
        teisync::WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    app.start();
    app.status().wait_for(|s| *s == teisync::SyncStatus::Live).await.unwrap();
    let space_id: teisync::SpaceId = space.parse().unwrap();
    for i in 0..4 {
        app.send(space_id, "location", teisync::Value::from(format!("27.7{i},85.3")), 0);
        assert_eq!(post_location(&addr, &bo_bg, &space).await, "sent");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (_, list) = http(&addr, "GET", "/v1/scheduled", &token(&ann), "").await;
    let listed = serde_json::from_str::<Value>(&list).unwrap()["scheduled"][0].clone();
    assert_eq!(listed["extend_on"], json!({ "channel": "location" }));
    assert!(listed["due_ms"].as_u64().unwrap() > first_due, "the messages moved it: {listed}");
    drop(app);

    // In the pocket: the location goes over HTTP, every second, past the first silence.
    let mut last_sent = 0;
    for _ in 0..5 {
        last_sent = now_ms();
        assert_eq!(post_location(&addr, &ann_bg, &space).await, "sent");
        assert_eq!(post_location(&addr, &bo_bg, &space).await, "sent");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(now_ms() > first_due + 3_000);
    assert_eq!(backend.pushes(&space), vec![], "no alert while her location streams");

    // Her phone goes quiet; Bo's location keeps coming, and doesn't count for her.
    let until = tokio::time::Instant::now() + Duration::from_millis(u64::try_from(silence).unwrap() + 3_000);
    while tokio::time::Instant::now() < until && backend.pushes(&space).is_empty() {
        post_location(&addr, &bo_bg, &space).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(backend.wait_for(&space, 1, Duration::from_secs(2)).await, "the alert went out");
    let pushes = backend.pushes(&space);
    assert_eq!(pushes.len(), 1, "once, to Bo: {pushes:#?}");
    let (at, push) = &pushes[0];
    assert!(
        *at >= last_sent + 5_000,
        "not before a silence after her last location ({} ms early)",
        last_sent + 5_000 - at
    );
    assert!(*at < last_sent + 5_000 + 2_500, "on time: {} ms late", at - last_sent - 5_000);
    assert_eq!((push["class"].as_str(), push["space"].as_str()), (Some("critical"), Some(space.as_str())));
    let (_, list) = http(&addr, "GET", "/v1/scheduled", &token(&ann), "").await;
    assert_eq!(serde_json::from_str::<Value>(&list).unwrap()["scheduled"], json!([]));
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_notify_refuses_timers() {
    let server = common::start_with(SCHEMA, &common::Options::default()).await;
    let ann = subject("ann");
    let space = family(&server.addr, &[&ann]).await;
    let alert = json!({ "space": space, "to": "members", "class": "critical", "sealed": "00", "silence_ms": 60_000 });
    let (status, _) = http(&server.addr, "PUT", "/v1/scheduled/ride", &token(&ann), &alert.to_string()).await;
    assert_eq!(status, 501);
    drop(server);
}
