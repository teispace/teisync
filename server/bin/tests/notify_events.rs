//! `notify.sent` and `notify.failed` events (#180) end to end through the relay. Its own test binary: two servers
//! with notifications on, sharing a database, would each lease the other's notifications.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ADMIN, TENANT, hex, http, subject, token};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const SECRET: &str = "a-relay-secret-for-tests";

/// The app's backend: records every push and answers by the target's token: `fail-once` gets a 503 the first
/// time, `gone` a 410, anything else a 200.
#[derive(Default)]
struct Backend {
    posts: Mutex<Vec<(HashMap<String, String>, String)>>,
    failed: Mutex<bool>,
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
        let head = String::from_utf8_lossy(&buf[..body_start]).to_string();
        let headers: HashMap<String, String> = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let len: usize = headers.get("content-length").unwrap().parse().unwrap();
        while buf.len() < body_start + len {
            let n = sock.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = String::from_utf8(buf[body_start..body_start + len].to_vec()).unwrap();
        let push: Value = serde_json::from_str(&body).unwrap();
        let status = match push["target"]["token"].as_str().unwrap() {
            "gone" => 410,
            "fail-once" => {
                let mut f = self.failed.lock().unwrap();
                if *f {
                    200
                } else {
                    *f = true;
                    503
                }
            }
            _ => 200,
        };
        self.posts.lock().unwrap().push((headers, body));
        let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(reply.as_bytes()).await;
    }

    fn pushes(&self) -> Vec<Value> {
        self.posts.lock().unwrap().iter().map(|(_, b)| serde_json::from_str(b).unwrap()).collect()
    }
}

/// A device of `user` with one FCM push target whose token is `token_value`.
async fn device(addr: &str, user: &str, token_value: &str) -> teisync::DeviceId {
    common::push_device(addr, user, json!({ "platform": "fcm", "token": token_value })).await
}

/// What became of a notification goes on the event feeds (#180): `notify.sent` per recipient and platform once a
/// push there went through (after its retry), `notify.failed` with why when none did (gone) or when the recipient
/// has no push target, each once, without the payload or a token. Background wake-ups report nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backend_hears_what_became_of_each_notification() {
    let (backend, url) = Backend::start().await;
    let extra = format!(
        "[notify]\npoll_ms = 50\n[notify.relay]\nurl = \"{url}\"\nsecret = \"{SECRET}\"\n\
         [events]\npoll_ms = 20\n[[events.feeds]]\nname = \"pushes\"\nkind = \"pull\"\nkinds = [\"notify.*\"]\n"
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..Default::default() }).await;
    let addr = server.addr.clone();
    let (ann, bo, dee, eve) = (subject("ann"), subject("bo"), subject("dee"), subject("eve"));
    let tenant: teisync::TenantId = TENANT.parse().unwrap();
    let account = |who: &str| teisync_auth::account_id(tenant, "https://auth.test", who).to_string();
    let members = json!({ "tenant": TENANT, "kind": "family", "mode": "private", "members": [
        { "subject": ann, "role": 1 }, { "subject": bo, "role": 1 }, { "subject": dee, "role": 1 },
        { "subject": eve, "role": 1 } ] });
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &members.to_string()).await;
    assert_eq!(status, 201, "{body}");
    let space: String = serde_json::from_str::<Value>(&body).unwrap()["id"].as_str().unwrap().to_owned();
    device(&addr, &bo, "fail-once").await;
    device(&addr, &dee, "gone").await;
    // Eve is a member with no push target at all.

    let secret_words = [7u8; 48];
    let sos = json!({ "to": "members", "class": "critical", "collapse_key": "sos", "sealed": hex(&secret_words),
        "disclosed": { "title": "Ride" } });
    let (status, out) =
        http(&addr, "POST", &format!("/v1/spaces/{space}/notify"), &token(&ann), &sos.to_string()).await;
    assert_eq!(status, 202, "{out}");
    let notice = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().to_owned();

    let events = || async {
        let (status, page) = http(&addr, "GET", "/v1/admin/events/pushes?limit=100", ADMIN, "").await;
        assert_eq!(status, 200, "{page}");
        let page: Value = serde_json::from_str(&page).unwrap();
        page["events"].as_array().unwrap().iter().filter(|e| e["space"] == space.as_str()).cloned().collect::<Vec<_>>()
    };
    // Dee's and Eve's come at once; Bo's after the 2 s backoff of his retry.
    assert!(common::eventually_async(|| async { events().await.len() >= 3 }).await, "{:#?}", events().await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = events().await;
    assert_eq!(got.len(), 3, "once each: {got:#?}");
    let of = |who: &str| got.iter().find(|e| e["recipient"] == account(who).as_str()).unwrap().clone();
    let (to_bo, to_dee, to_eve) = (of(&bo), of(&dee), of(&eve));
    assert_eq!(to_bo["kind"], "notify.sent");
    assert_eq!(
        (to_bo["platform"].as_str(), to_bo["targets"].as_u64(), to_bo["tries"].as_u64()),
        (Some("fcm"), Some(1), Some(2))
    );
    assert!(to_bo.get("reason").is_none());
    assert_eq!((to_dee["kind"].as_str(), to_dee["reason"].as_str()), (Some("notify.failed"), Some("gone")));
    assert_eq!((to_eve["kind"].as_str(), to_eve["reason"].as_str()), (Some("notify.failed"), Some("no_targets")));
    assert!(to_eve.get("platform").is_none());
    for e in &got {
        assert_eq!((e["notice"].as_str(), e["class"].as_str()), (Some(notice.as_str()), Some("critical")));
        assert_eq!((e["source"].as_str(), e["account"].as_str()), (Some("device"), Some(account(&ann).as_str())));
        assert_eq!((e["space_kind"].as_str(), e["space_mode"].as_str()), (Some("family"), Some("private")));
        let text = e.to_string();
        let sealed = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secret_words);
        for private in [sealed.as_str(), "Ride", "fail-once", "sos"] {
            assert!(!text.contains(private), "{private} in {text}");
        }
    }

    // The app's backend notifying is `admin`; a background wake-up reports nothing.
    let reminder = json!({ "to": [account(&bo)], "class": "normal", "disclosed": { "title": "Service due" } });
    let admin_path = format!("/v1/admin/spaces/{space}/notify?tenant={TENANT}");
    assert_eq!(http(&addr, "POST", &admin_path, ADMIN, &reminder.to_string()).await.0, 202);
    let wake = json!({ "to": [account(&bo)], "class": "background" });
    assert_eq!(http(&addr, "POST", &admin_path, ADMIN, &wake.to_string()).await.0, 202);
    assert!(common::eventually_async(|| async { events().await.len() >= 4 }).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let got = events().await;
    assert_eq!(got.len(), 4, "nothing for the wake-up: {got:#?}");
    let last = &got[3];
    assert_eq!(
        (last["kind"].as_str(), last["source"].as_str(), last["class"].as_str()),
        (Some("notify.sent"), Some("admin"), Some("normal"))
    );
    assert!(last.get("account").is_none());
    assert!(backend.pushes().iter().any(|p| p["class"] == "background"), "the wake-up went");
    drop(server);
}
