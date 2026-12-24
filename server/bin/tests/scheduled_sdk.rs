//! Scheduled notifications from the SDK through the real binary (#181). A rider's device arms an alert for her
//! private space; the SDK seals its payload for the space's members before it leaves the device, the server fires
//! it, and a member opens what the push carried, which names the rider. Silence timers are extended, listed and
//! cancelled by name. The rider's live location on a channel keeps a silence alert quiet, and it fires a silence after
//! her last one, whatever another member sends there (#292). In a readable space the payload goes as given, and
//! nothing is sent for a space the device doesn't know.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{ADMIN, TENANT, http, subject, token};
use serde_json::{Value as Json, json};
use teisync::keys::{AccountKeys, ROLE_WRITER, SealPurpose};
use teisync::{
    Client, Config, ErrorKind, FireWhen, Notice, NotifyClass, NotifyTo, Schema, SpaceId, SyncStatus, Value, WsTransport,
};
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

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// The app's backend behind the relay: takes every push and keeps it.
#[derive(Default)]
struct Backend {
    pushes: Mutex<Vec<Json>>,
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
        let start = loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..start]).to_ascii_lowercase();
        let len: usize =
            head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse().unwrap()).unwrap();
        while buf.len() < start + len {
            let n = sock.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        self.pushes.lock().unwrap().push(serde_json::from_slice(&buf[start..start + len]).unwrap());
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    }

    /// The pushes for `space` so far.
    fn pushes(&self, space: SpaceId) -> Vec<Json> {
        let space = space.to_string();
        self.pushes.lock().unwrap().iter().filter(|p| p["space"] == space.as_str()).cloned().collect()
    }

    /// Waits up to `within` for a push for `space`, and returns the first.
    async fn first(&self, space: SpaceId, within: Duration) -> Json {
        let until = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < until {
            if let Some(p) = self.pushes(space).into_iter().next() {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no push for {space}");
    }
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    assert!(common::eventually(&mut f).await, "timed out: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: a sealed alert fires, a switch is extended and cancelled, refusals
async fn a_device_schedules_a_sealed_alert_and_a_member_opens_it() {
    let (backend, relay) = Backend::start().await;
    let extra = format!(
        "[notify]\npoll_ms = 50\n[notify.relay]\nurl = \"{relay}\"\nsecret = \"a-relay-secret-for-tests\"\n\
         [limits.notify]\naccount = {{ per_sec = 100, burst = 100 }}\n"
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (ann, bo) = (subject("ann"), subject("bo"));
    let tenant: teisync::TenantId = TENANT.parse().unwrap();
    let bo_account = teisync_auth::account_id(tenant, "https://auth.test", &bo);
    let ann_keys = Arc::new(AccountKeys::generate().unwrap());
    let open = |who: &str, keys: Arc<AccountKeys>| {
        Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{who}.db")))
                .token(token(who))
                .account(keys)
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap()
    };
    let a = open(&ann, ann_keys.clone());
    let b = open(&bo, Arc::new(AccountKeys::generate().unwrap()));
    for c in [&a, &b] {
        c.start();
        live(c).await;
    }

    // Ann's ride space, with Bo in it; Bo's phone takes pushes.
    let ride = a.create_private_space("ride").await.unwrap();
    until("ann holds the ride's key", || a.has_key(ride).unwrap()).await;
    let mut added = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..100 {
        added = a.add_account(ride, bo_account, ROLE_WRITER).await;
        if added.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    added.unwrap();
    until("bo holds the ride's key", || b.has_key(ride).unwrap()).await;
    // Ann's device seals nothing until it applied the key events it posted to add Bo (a hold, when another event
    // reached the log first): they come back on her sync connection, maybe after Bo already has his key.
    until("ann can seal in the ride again", || a.has_key(ride).unwrap()).await;
    let bo_device = b.read(|s| Ok(s.device_id())).unwrap();
    let target = json!({ "device": bo_device.to_string(), "platform": "fcm", "token": "bo-phone" });
    assert_eq!(http(&addr, "PUT", "/v1/push/targets/app", &token(&bo), &target.to_string()).await.0, 204);

    // Ann's phone arms a check-in alert. The SDK seals it for the ride's members before it leaves the device.
    let words = "rider down near km 12";
    let alert = Notice {
        to: NotifyTo::Members,
        class: NotifyClass::Critical,
        collapse_key: Some("ride".into()),
        payload: words.as_bytes().to_vec(),
        label: "test/v1/alert".into(),
        context: b"check-in".to_vec(),
        disclosed: [("kind".to_owned(), Value::from("check_in"))].into(),
        ..Notice::default()
    };
    let at = now_ms() + 1_500;
    assert_eq!(a.schedule_notify("check-in", ride, FireWhen::At(at), &alert).await.unwrap(), at);
    let listed = a.scheduled().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), listed[0].space, listed[0].due_ms), ("check-in", ride, at));
    assert_eq!(listed[0].silence_ms, None);

    // It fires to Bo, once; the push carries ciphertext that Bo opens, from Ann.
    let push = backend.first(ride, Duration::from_secs(10)).await;
    assert!(now_ms() >= at, "not before its time");
    assert_eq!(
        (push["account"].as_str(), push["class"].as_str()),
        (Some(bo_account.to_string().as_str()), Some("critical"))
    );
    assert_eq!(push["disclosed"]["kind"], "check_in");
    let sealed = STANDARD.decode(push["sealed"].as_str().unwrap()).unwrap();
    assert!(!sealed.windows(words.len()).any(|w| w == words.as_bytes()), "sealed on the device");
    let purpose = SealPurpose::new("test/v1/alert");
    let opened = b.open_sealed(ride, &purpose, b"check-in", &sealed).unwrap();
    assert_eq!((opened.plaintext.as_slice(), opened.sender), (words.as_bytes(), ann_keys.identity_public()));
    assert_eq!(b.open_sealed(ride, &purpose, b"other", &sealed).unwrap_err().kind(), ErrorKind::Corrupt);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(backend.pushes(ride).len(), 1, "once");
    assert_eq!(a.scheduled().await.unwrap(), [], "fired, so gone");

    // A dead-man's switch: extended by name, moved, listed, cancelled; gone after that.
    let silence = FireWhen::Silence(Duration::from_secs(60));
    let first = a.schedule_notify("ride", ride, silence.clone(), &alert).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let extended = a.extend_scheduled("ride", None).await.unwrap();
    assert!(extended > first && extended <= now_ms() + 60_000, "{first} {extended}");
    let later = now_ms() + 3_600_000;
    assert_eq!(a.extend_scheduled("ride", Some(later)).await.unwrap(), later);
    let listed = a.scheduled().await.unwrap();
    assert_eq!((listed.len(), listed[0].silence_ms, listed[0].due_ms), (1, Some(60_000), later));
    assert_eq!(b.scheduled().await.unwrap(), [], "per account");
    assert!(!b.cancel_scheduled("ride").await.unwrap(), "Bo can't cancel Ann's");
    assert!(a.cancel_scheduled("ride").await.unwrap());
    assert!(!a.cancel_scheduled("ride").await.unwrap());
    assert_eq!(a.extend_scheduled("ride", None).await.unwrap_err().kind(), ErrorKind::NotFound, "it won't fire");

    // Refused: a bad name before anything is sent, a space the device doesn't know, too short a silence, a
    // recipient outside the space.
    let e = a.schedule_notify("../x", ride, silence.clone(), &alert).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Invalid);
    assert_eq!(a.extend_scheduled("a b", None).await.unwrap_err().kind(), ErrorKind::Invalid);
    let unknown = SpaceId::new_v7(now_ms());
    let e = a.schedule_notify("x", unknown, silence.clone(), &alert).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
    let short = FireWhen::Silence(Duration::from_secs(1));
    assert_eq!(a.schedule_notify("x", ride, short, &alert).await.unwrap_err().kind(), ErrorKind::Invalid);
    let stranger = teisync_auth::account_id(tenant, "https://auth.test", &subject("dee"));
    let to_stranger = Notice { to: NotifyTo::Accounts(vec![stranger]), ..alert.clone() };
    let e = a.schedule_notify("x", ride, silence, &to_stranger).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e}");
    assert_eq!(a.scheduled().await.unwrap(), []);

    // A silence alert her live location keeps quiet: no heartbeats while it streams, sealed, over the connection.
    let on = |channel: &str| FireWhen::SilenceOn { silence: Duration::from_secs(5), channel: channel.into() };
    let e = a.schedule_notify("silent", ride, on("typing"), &alert).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotFound, "an undeclared channel: {e}");
    let armed = a.schedule_notify("silent", ride, on("location"), &alert).await.unwrap();
    let listed = a.scheduled().await.unwrap();
    assert_eq!((listed[0].name.as_str(), listed[0].extend_on.as_deref()), ("silent", Some("location")));
    let mut last_sent = 0;
    for i in 0..8 {
        last_sent = now_ms();
        a.send(ride, "location", Value::from(format!("27.7{i},85.3")), 0);
        b.send(ride, "location", Value::from("27.68,85.31"), 0);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(now_ms() > armed + 2_000, "past the first silence");
    assert_eq!(backend.pushes(ride).len(), 1, "only the check-in: no alert while her location streams");
    let listed = a.scheduled().await.unwrap();
    assert!(listed[0].due_ms > armed, "her location moved it: {listed:?}");
    // Her phone goes quiet; Bo's location keeps coming and doesn't count for her.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(9);
    while backend.pushes(ride).len() < 2 && tokio::time::Instant::now() < deadline {
        b.send(ride, "location", Value::from("27.68,85.31"), 0);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let fired = now_ms();
    assert_eq!(backend.pushes(ride).len(), 2, "the alert went out");
    assert!(fired >= last_sent + 5_000, "not before a silence after her last location");
    assert!(fired < last_sent + 5_000 + 2_500, "on time: {} ms late", fired - last_sent - 5_000);
    assert_eq!(a.scheduled().await.unwrap(), [], "fired, so gone");

    // In a readable space the server reads everything anyway: the payload goes as given.
    let members = json!([{ "subject": ann, "role": 1 }, { "subject": bo, "role": 1 }]);
    let body = json!({ "tenant": TENANT, "kind": "club", "mode": "readable", "members": members });
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let club: SpaceId = serde_json::from_str::<Json>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    until("ann's device knows the club", || a.spaces().unwrap().iter().any(|g| g.space == club)).await;
    let plain = Notice { payload: b"ride at six".to_vec(), class: NotifyClass::Normal, ..Notice::default() };
    a.schedule_notify("club", club, FireWhen::At(now_ms()), &plain).await.unwrap();
    let push = backend.first(club, Duration::from_secs(10)).await;
    assert_eq!(STANDARD.decode(push["sealed"].as_str().unwrap()).unwrap(), b"ride at six");

    // Without the server's URL there is nothing to call.
    let offline =
        Client::open(Config::new(schema.clone()).token(token(&ann)), WsTransport::new("ws://127.0.0.1:9")).unwrap();
    assert_eq!(offline.scheduled().await.unwrap_err().kind(), ErrorKind::Invalid);
    drop(server);
}
