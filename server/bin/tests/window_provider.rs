//! The window provider through the real binary (design §6.4): the app's backend ranks a feed when a device
//! subscribes. Every request is signed (checked with the reference Standard Webhooks library); the device reads the
//! ranked feed, sees a new ranking on pull to refresh, pages through it with the backend's own cursor, and a stream
//! the backend doesn't rank for it is an error it can show.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, Value, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
const SECRET: &str = "a-window-provider-secret";

/// The app's backend: ranks `home` from a list the test changes, pages it by offset (its own cursor: the offset as
/// text), and keeps every request it got.
#[derive(Default)]
struct Backend {
    space: Mutex<String>,
    ranking: Mutex<Vec<String>>,
    requests: Mutex<Vec<(HashMap<String, String>, String)>>,
}

impl Backend {
    async fn start() -> (Arc<Self>, String) {
        let me = Arc::new(Self::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let b = me.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                tokio::spawn(b.clone().serve(sock));
            }
        });
        (me, addr)
    }

    async fn serve(self: Arc<Self>, mut sock: tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let (head, start) = loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break (String::from_utf8_lossy(&buf[..i]).into_owned(), i + 4);
            }
        };
        let headers: HashMap<String, String> = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let len: usize = headers.get("content-length").unwrap().parse().unwrap();
        while buf.len() < start + len {
            let n = sock.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = String::from_utf8(buf[start..start + len].to_vec()).unwrap();
        self.requests.lock().unwrap().push((headers, body.clone()));
        let ask: serde_json::Value = serde_json::from_str(&body).unwrap();
        if ask["params"]["who"] == "slow" {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        if ask["params"]["who"].as_str().is_some_and(|w| w.starts_with("burst")) {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        let (status, answer) = if ask["params"]["who"] == "nobody" {
            (404, String::new())
        } else {
            let ranking = self.ranking.lock().unwrap().clone();
            let from: usize = ask["cursor"].as_str().map_or(0, |c| {
                use base64::Engine;
                String::from_utf8(base64::engine::general_purpose::STANDARD.decode(c).unwrap())
                    .unwrap()
                    .parse()
                    .unwrap()
            });
            let end = ask["limit"].as_u64().map_or(ranking.len(), |l| (from + l as usize).min(ranking.len()));
            let next = (end < ranking.len()).then(|| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(end.to_string())
            });
            let ids: Vec<serde_json::Value> =
                ranking[from..end].iter().map(|id| serde_json::json!({"collection": "post", "id": id})).collect();
            let space = self.space.lock().unwrap().clone();
            (200, serde_json::json!({"space": space, "ids": ids, "next_cursor": next}).to_string())
        };
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
            answer.len()
        );
        let _ = sock.write_all(reply.as_bytes()).await;
    }
}

/// Whether the reference Standard Webhooks library takes a request under the provider's secret.
fn signed(headers: &HashMap<String, String>, body: &str) -> bool {
    use base64::Engine;
    let secret = format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode(SECRET));
    let mut h = axum::http::HeaderMap::new();
    for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
        h.insert(name, headers.get(name).unwrap_or_else(|| panic!("no {name}")).parse().unwrap());
    }
    standardwebhooks::Webhook::new(&secret).unwrap().verify(body.as_bytes(), &h).is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_backend_ranks_a_feed_when_a_device_subscribes() {
    let (backend, backend_addr) = Backend::start().await;
    let extra = format!(
        "[window_provider]\nurl = \"http://{backend_addr}/rank\"\nstreams = [\"home\"]\nsecret = \"{SECRET}\"\n"
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"feed","mode":"server","members":[]}}"#);
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let ids: Vec<String> = (1..=4).map(|i| format!("0193a1b2-0000-7000-8000-0000000002a{i}")).collect();
    let creates: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            format!(r#"{{"op":"create","collection":"post","id":"{id}","fields":{{"body":"post {}"}}}}"#, i + 1)
        })
        .collect();
    let ops = format!(r#"{{"tenant":"{TENANT}","ops":[{}]}}"#, creates.join(","));
    assert_eq!(http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await.0, 201);
    *backend.space.lock().unwrap() = space.to_string();
    *backend.ranking.lock().unwrap() = vec![ids[2].clone(), ids[0].clone(), ids[1].clone()];

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let c = Client::open(
        Config::new(schema.clone()).path(server.dir.join("device.db")).token(token("user-3")),
        WsTransport::new(&url),
    )
    .unwrap();
    c.start();
    let me = BTreeMap::from([("who".to_owned(), Value::from("me"))]);
    let id = c.subscribe("home", &me).unwrap();
    let bodies = |c: &Client, id| -> Vec<Value> {
        c.window(id).unwrap().map(|w| w.rows.iter().map(|r| r.get("body")).collect()).unwrap_or_default()
    };
    let posts = |n: &[usize]| -> Vec<Value> { n.iter().map(|i| Value::from(format!("post {i}"))).collect() };
    assert!(eventually(|| bodies(&c, id) == posts(&[3, 1, 2])).await, "{:?}", c.window(id));
    {
        let requests = backend.requests.lock().unwrap();
        let (headers, body) = requests.last().unwrap();
        assert!(signed(headers, body), "signed with the provider's secret");
        let ask: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(ask["type"], "window.request");
        assert_eq!((ask["tenant"].as_str(), ask["stream"].as_str()), (Some(TENANT), Some("home")));
        assert_eq!(ask["params"], serde_json::json!({"who": "me"}));
        assert!(ask["limit"].is_null() && ask["cursor"].is_null() && ask["account"].is_string());
    }

    // The backend reranks; pull to refresh shows the new order.
    *backend.ranking.lock().unwrap() = vec![ids[3].clone(), ids[2].clone()];
    c.refresh(id);
    assert!(eventually(|| bodies(&c, id) == posts(&[4, 3])).await, "{:?}", c.window(id));

    // Pages of one, with the backend's own cursor.
    let mut cursor: Vec<u8> = Vec::new();
    let mut paged = Vec::new();
    loop {
        let page = c.subscribe_page("home", &me, 1, &cursor).unwrap();
        assert!(eventually(|| c.window(page).unwrap().is_some_and(|w| w.list_version > 0)).await);
        let w = c.window(page).unwrap().unwrap();
        paged.extend(w.rows.iter().map(|r| r.get("body")));
        match w.next_cursor {
            Some(next) => cursor = next,
            None => break,
        }
    }
    assert_eq!(paged, posts(&[4, 3]));

    // A subscriber the backend ranks nothing for sees the stream as missing.
    let nobody = c.subscribe("home", &BTreeMap::from([("who".to_owned(), Value::from("nobody"))])).unwrap();
    assert!(eventually(|| c.window(nobody).unwrap().is_some_and(|w| w.error.is_some())).await);

    // A slow backend holds only its own window: another feed on the same connection loads meanwhile.
    let slow = c.subscribe("home", &BTreeMap::from([("who".to_owned(), Value::from("slow"))])).unwrap();
    let other = c.subscribe("home", &BTreeMap::from([("who".to_owned(), Value::from("other"))])).unwrap();
    let started = std::time::Instant::now();
    assert!(eventually(|| bodies(&c, other) == posts(&[4, 3])).await);
    assert!(started.elapsed() < std::time::Duration::from_millis(1500), "not behind the slow one");
    assert!(c.window(slow).unwrap().unwrap().list_version == 0, "still loading");
    assert!(eventually(|| bodies(&c, slow) == posts(&[4, 3])).await);

    // More feeds at once than the backend is asked for at once (as a device asks for every subscription when it
    // connects, or when a partial `Welcome` says it left a space): those past the first few wait their turn, and
    // every one loads, none shows an error.
    let burst: Vec<u64> = (0..6)
        .map(|i| c.subscribe("home", &BTreeMap::from([("who".to_owned(), Value::from(format!("burst {i}")))])).unwrap())
        .collect();
    assert!(
        eventually(|| burst.iter().all(|&b| bodies(&c, b) == posts(&[4, 3]))).await,
        "{:?}",
        burst.iter().map(|&b| c.window(b).unwrap().and_then(|w| w.error)).collect::<Vec<_>>()
    );

    // The backend publishes the stream for everyone: it reaches the connected device live and comes first.
    let listed = format!(r#"{{"collection":"post","id":"{}"}}"#, ids[0]);
    let window = format!(r#"{{"tenant":"{TENANT}","space":"{space}","ids":[{listed}]}}"#);
    assert_eq!(http(&addr, "PUT", "/v1/admin/windows/home", ADMIN, &window).await.0, 200);
    assert!(eventually(|| bodies(&c, id) == posts(&[1])).await, "{:?}", c.window(id));
}
