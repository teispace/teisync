//! Logs and traces never carry private values (#193; field classes in docs/security-model.md §6.6): one run
//! through the flows that handle them (the sync handshake, a readable write sent to a webhook with its values, a
//! private-space write, a device and its push target, a sealed notification through the relay, a session exchange
//! and refresh, admin calls, a feed defined with a secret), with JSON logs at `trace` and, with `otel`, every span
//! sent to a collector. None of the tokens, secrets, keys or values shows up in either.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use common::{ADMIN, FILES_SECRET, Options, SECRET, TENANT, http, subject, token};
use serde_json::{Value, json};
use teisync::keys::AccountKeys;
use teisync::{Client, Config, Schema, SyncStatus, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const READABLE: &str = "readable-value-4f1c9a";
const PRIVATE: &str = "private-plaintext-8d2e7b";
const PUSH_TOKEN: &str = "push-token-6a3f0c";
const RELAY_SECRET: &str = "relay-secret-2b9d4e";
const HOOK_SECRET: &str = "config-hook-secret-7e1a5c";
const ADMIN_HOOK_SECRET: &str = "admin-hook-secret-3c8f2d";
const SESSIONS_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
/// Hex that is base64 too, so the notification is valid whichever the server reads.
const SEALED: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

/// An HTTP receiver for the webhook, the relay and the trace collector: keeps every request (path and body) and
/// answers 200, except the first webhook post, refused with its own body echoed back (as some receivers do).
#[derive(Default)]
struct Sink {
    requests: Mutex<Vec<(String, Vec<u8>)>>,
    echoed: Mutex<bool>,
}

impl Sink {
    async fn start() -> (Arc<Self>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let me = Arc::new(Self::default());
        let sink = me.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { return };
                tokio::spawn(sink.clone().serve(sock));
            }
        });
        (me, addr)
    }

    async fn serve(self: Arc<Self>, mut sock: tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16384];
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
        let head = String::from_utf8_lossy(&buf[..start]).to_string();
        let len = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < start + len {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let path = head.split_whitespace().nth(1).unwrap_or_default().to_owned();
        let body = buf[start..].to_vec();
        let echo = path.starts_with("/hook") && !std::mem::replace(&mut *self.echoed.lock().unwrap(), true);
        self.requests.lock().unwrap().push((path, body.clone()));
        let reply = if echo {
            let mut r =
                format!("HTTP/1.1 400 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).into_bytes();
            r.extend(body);
            r
        } else {
            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()
        };
        let _ = sock.write_all(&reply).await;
    }

    /// The bodies of the requests to paths starting with `prefix`.
    fn bodies(&self, prefix: &str) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().iter().filter(|(p, _)| p.starts_with(prefix)).map(|(_, b)| b.clone()).collect()
    }

    async fn got(&self, prefix: &str, needle: &str) -> bool {
        common::eventually(|| self.bodies(prefix).iter().any(|b| contains(b, needle.as_bytes()))).await
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write;
        let _ = write!(h, "{b:02x}");
        h
    })
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

async fn post_json(addr: &str, path: &str, body: &Value) -> Value {
    let (status, _, out) = common::http_full(addr, "POST", path, &[], &body.to_string()).await;
    assert_eq!(status, 200, "{path}: {out}");
    serde_json::from_str(&out).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_values_tokens_and_keys_stay_out_of_logs_and_traces() {
    let (sink, sink_addr) = Sink::start().await;
    let run = uuid::Uuid::new_v4().simple().to_string();
    let otel = if cfg!(feature = "otel") {
        format!("[otel]\nendpoint = \"http://{sink_addr}\"\nsample_ratio = 1.0\n")
    } else {
        String::new()
    };
    let extra = format!(
        r#"
[log]
format = "json"
[sessions]
issuer = "https://sync.test"
key = "{SESSIONS_KEY}"
access_ttl_secs = 600
refresh_ttl_secs = 86400
[notify]
poll_ms = 50
[notify.relay]
url = "http://{sink_addr}/push"
secret = "{RELAY_SECRET}"
[events]
poll_ms = 20
max_backoff_secs = 1
[[events.feeds]]
name = "redact-{run8}"
url = "http://{sink_addr}/hook"
secret = "{HOOK_SECRET}"
tenant = "{TENANT}"
kinds = ["record.*"]
values = ["note"]
{otel}"#,
        run8 = &run[..8]
    );
    let opts = Options { extra: &extra, rust_log: "trace", logs: true, ..Options::default() };
    let mut server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let ws = format!("ws://{addr}/v1/sync");
    let (ann, bo) = (subject("ann"), subject("bo"));
    let (ann_token, bo_token) = (token(&ann), token(&bo));

    // Admin calls: a readable space for Ann and Bo, and a webhook feed defined with its secret.
    let space = json!({ "tenant": TENANT, "kind": "notes", "mode": "readable", "members": [
        { "subject": ann, "role": 1 }, { "subject": bo, "role": 1 } ] });
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space.to_string()).await;
    assert_eq!(status, 201, "{out}");
    let space: teisync::SpaceId = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let feed = json!({ "url": format!("http://{sink_addr}/admin-hook"), "secret": ADMIN_HOOK_SECRET,
        "kinds": ["space.created"] });
    let feed_path = format!("/v1/admin/events/feeds/admin-{}", &run[..8]);
    let (status, out) = http(&addr, "PUT", &feed_path, ADMIN, &feed.to_string()).await;
    assert_eq!(status, 201, "{out}");

    // The handshake and a readable write, whose value goes to the webhook.
    let c = Client::open(Config::new(schema.clone()).token(ann_token.clone()), WsTransport::new(ws.clone())).unwrap();
    c.start();
    live(&c).await;
    c.write(space, |w| w.create("note", [("body", READABLE.into())])).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);
    assert!(sink.got("/hook", READABLE).await, "the webhook got the value");
    // Refused once, with the value echoed back: sent again.
    assert!(common::eventually(|| sink.bodies("/hook").len() >= 2).await, "the webhook post was retried");

    // A private space: the device seals its write; keys travel through the server.
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let root = *keys.root().expose();
    let p = Client::open(
        Config::new(schema.clone())
            .path(server.dir.join("private.db"))
            .token(token(&subject("pat")))
            .account(keys)
            .server(format!("http://{addr}")),
        WsTransport::new(ws.clone()),
    )
    .unwrap();
    p.start();
    live(&p).await;
    let private = p.create_private_space("notes").await.unwrap();
    assert!(common::eventually(|| p.has_key(private).unwrap()).await);
    p.write(private, |w| w.create("note", [("body", PRIVATE.into())])).unwrap();
    assert!(common::eventually(|| p.read(|s| s.pending(private, 10)).unwrap().is_empty()).await);

    // Bo's device and its push target; Ann notifies the space with a sealed payload, sent through the relay.
    let me = teisync_crypto::keys::AccountKeys::generate().unwrap();
    let device = teisync::DeviceId::new_random();
    let cert = me.certify(device, &teisync_crypto::keys::DeviceKeys::generate().unwrap().public(), 1);
    let cert = json!({ "cert": hex(&cert.to_bytes().unwrap()) });
    assert_eq!(http(&addr, "POST", "/v1/devices", &bo_token, &cert.to_string()).await.0, 204);
    let target = json!({ "device": device.to_string(), "platform": "fcm", "token": PUSH_TOKEN });
    assert_eq!(http(&addr, "PUT", "/v1/push/targets/app", &bo_token, &target.to_string()).await.0, 204);
    let notice = json!({ "to": "members", "class": "critical", "sealed": SEALED });
    let (status, out) =
        http(&addr, "POST", &format!("/v1/spaces/{space}/notify"), &ann_token, &notice.to_string()).await;
    assert_eq!(status, 202, "{out}");
    assert!(sink.got("/push", PUSH_TOKEN).await, "the relay got the push");

    // A session: an ID token exchanged once, then a refresh.
    let s1 = post_json(
        &addr,
        "/v1/auth/exchange",
        &json!({ "id_token": token(&ann), "device": uuid::Uuid::new_v4().to_string() }),
    )
    .await;
    let s2 = post_json(&addr, "/v1/auth/refresh", &json!({ "refresh_token": s1["refresh_token"] })).await;
    let mut session_tokens = Vec::new();
    for s in [&s1, &s2] {
        for k in ["access_token", "refresh_token"] {
            session_tokens.push(s[k].as_str().unwrap().to_owned());
        }
    }
    drop((c, p));
    // On MySQL and Postgres the suites share one database: the feed goes with the run.
    assert_eq!(http(&addr, "DELETE", &feed_path, ADMIN, "").await.0, 200);

    // A clean stop flushes the spans still queued.
    assert!(server.terminate(Duration::from_secs(20)).await.is_some_and(|s| s.success()), "a clean stop");
    let logs = server.stop_and_logs().await;
    assert!(logs.contains("connection open"), "debug logs were captured:\n{logs}");

    let b64 = base64::engine::general_purpose::STANDARD;
    let sealed_bytes: Vec<u8> =
        (0..SEALED.len()).step_by(2).map(|i| u8::from_str_radix(&SEALED[i..i + 2], 16).unwrap()).collect();
    let mut never: Vec<(&str, String)> = vec![
        ("the admin token", ADMIN.into()),
        ("a sign-in token", ann_token),
        ("a sign-in token", bo_token),
        ("the issuer's signing secret", SECRET.into()),
        ("the files secret", FILES_SECRET.into()),
        ("the sessions key", SESSIONS_KEY.into()),
        ("the relay secret", RELAY_SECRET.into()),
        ("a webhook secret", HOOK_SECRET.into()),
        ("a webhook secret set through the admin API", ADMIN_HOOK_SECRET.into()),
        ("a push token", PUSH_TOKEN.into()),
        ("a readable value", READABLE.into()),
        ("a private value", PRIVATE.into()),
        ("a sealed payload", SEALED.into()),
        ("a sealed payload", b64.encode(&sealed_bytes)),
        ("the account root key", hex(&root)),
        ("the account root key", b64.encode(root)),
    ];
    never.extend(session_tokens.into_iter().map(|t| ("a session token", t)));
    for (what, value) in &never {
        assert!(!logs.contains(value.as_str()), "{what} is in the logs");
    }

    if cfg!(feature = "otel") {
        assert!(
            common::eventually(|| sink.bodies("/v1/traces").iter().any(|b| contains(b, b"/v1/admin/spaces"))).await,
            "spans reached the collector"
        );
        for body in sink.bodies("/v1/traces") {
            for (what, value) in &never {
                assert!(!contains(&body, value.as_bytes()), "{what} is in a span sent to the collector");
            }
        }
    }
}
