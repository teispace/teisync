//! Webhooks end to end: a local HTTP receiver checks every post's signature, fails the first posts so the server
//! retries with backoff, sees each space's events in order, and a receiver that never takes its events turns them
//! into dead letters. A feed's secret rotates with an overlap: every post verifies with an off-the-shelf Standard
//! Webhooks library under the old secret and the new one until the old one's window ends.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const SECRET: &str = "a-webhook-secret-for-tests";

/// One post the receiver got.
#[derive(Clone, Debug)]
struct Post {
    path: String,
    headers: HashMap<String, String>,
    body: String,
    status: u16,
}

/// A local webhook receiver: `/good` fails its first two posts (503 with `Retry-After: 1`, then 500) and takes the
/// rest; `/bad` takes nothing.
#[derive(Default)]
struct Receiver {
    posts: Mutex<Vec<Post>>,
    good_failures: Mutex<u32>,
}

impl Receiver {
    async fn start() -> (Arc<Self>, String) {
        let me = Arc::new(Self::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let r = me.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                tokio::spawn(r.clone().serve(sock));
            }
        });
        (me, addr)
    }

    async fn serve(self: Arc<Self>, mut sock: tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let (head, body_start) = loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break (String::from_utf8_lossy(&buf[..i]).into_owned(), i + 4);
            }
        };
        let mut lines = head.lines();
        let path = lines.next().unwrap().split(' ').nth(1).unwrap().to_owned();
        let headers: HashMap<String, String> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let len: usize = headers.get("content-length").unwrap().parse().unwrap();
        while buf.len() < body_start + len {
            let n = sock.read(&mut chunk).await.unwrap();
            assert!(n > 0, "the post ended early");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = String::from_utf8(buf[body_start..body_start + len].to_vec()).unwrap();
        let (status, extra) = match path.as_str() {
            "/good" => {
                let mut f = self.good_failures.lock().unwrap();
                *f += 1;
                match *f {
                    1 => (503, "Retry-After: 1\r\n"),
                    2 => (500, ""),
                    _ => (200, ""),
                }
            }
            "/ce" | "/ces" | "/ceb" | "/rot" => (200, ""),
            _ => (500, ""),
        };
        self.posts.lock().unwrap().push(Post { path, headers, body, status });
        let reply = format!("HTTP/1.1 {status} X\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok");
        let _ = sock.write_all(reply.as_bytes()).await;
    }

    fn posts(&self, path: &str) -> Vec<Post> {
        self.posts.lock().unwrap().iter().filter(|p| p.path == path).cloned().collect()
    }
}

/// Checks a post's signature the way a backend would: HMAC-SHA256 of `"<t>.<body>"` with the shared secret, and a
/// recent `t`.
fn verify(post: &Post) {
    let header = post.headers.get("teisync-signature").unwrap();
    let (t, v1) = header.strip_prefix("t=").unwrap().split_once(",v1=").unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{t}.{}", post.body).as_bytes());
    let want = mac.finalize().into_bytes().iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    });
    assert_eq!(v1, want, "signature of {}", post.body);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(now.abs_diff(t.parse().unwrap()) < 300, "t={t}");
    let json = match post.path.as_str() {
        "/ce" => "application/cloudevents-batch+json",
        "/ces" => "application/cloudevents+json",
        _ => "application/json",
    };
    assert_eq!(post.headers.get("content-type").map(String::as_str), Some(json));
    verify_standard(post);
}

/// Checks the Standard Webhooks headers with the reference library, as a backend would with any off-the-shelf one:
/// a plain secret is given to it as `whsec_` and the secret in base64.
fn verify_standard(post: &Post) {
    use base64::Engine;
    let secret = format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode(SECRET));
    assert!(standard_ok(post, &secret));
    // Tampering with the body is caught.
    let tampered = Post { body: format!("{} ", post.body), ..post.clone() };
    assert!(!standard_ok(&tampered, &secret));
}

/// Whether the reference Standard Webhooks library takes the post under `secret` (a `whsec_` one, as the server
/// generates it).
fn standard_ok(post: &Post, secret: &str) -> bool {
    let mut headers = axum::http::HeaderMap::new();
    for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
        let value = post.headers.get(name).unwrap_or_else(|| panic!("no {name}"));
        headers.insert(name, value.parse().unwrap());
    }
    standardwebhooks::Webhook::new(secret).unwrap().verify(post.body.as_bytes(), &headers).is_ok()
}

fn events(post: &Post) -> Vec<Value> {
    let v: Value = serde_json::from_str(&post.body).unwrap();
    v["events"].as_array().unwrap().clone()
}

async fn create(addr: &str, kind: &str, member: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"{kind}","mode":"readable","members":[{{"subject":"{member}","role":1}}]}}"#
    );
    let (status, body) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

async fn metric(addr: &str, line: &str) -> Option<String> {
    let (_, body) = http(addr, "GET", "/metrics", "", "").await;
    body.lines().find(|l| l.starts_with(line)).map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: writes, retries, order, dead letters
async fn webhooks_are_signed_retried_in_order_and_dead_lettered() {
    let (receiver, hook) = Receiver::start().await;
    // On MySQL and Postgres the suites share one database, so the feeds and the dead-letter space kind are this
    // run's own.
    let run = uuid::Uuid::new_v4().simple().to_string();
    let (good, bad, dead_kind) = (format!("good-{}", &run[..8]), format!("bad-{}", &run[..8]), format!("dl-{run}"));
    let run8 = &run[..8];
    let extra = format!(
        r#"
[events]
poll_ms = 20
max_attempts = 3
max_backoff_secs = 1
[[events.feeds]]
name = "{good}"
url = "http://{hook}/good"
secret = "{SECRET}"
tenant = "{TENANT}"
kinds = ["record.*", "space.created"]
values = ["note"]
[[events.feeds]]
name = "{bad}"
url = "http://{hook}/bad"
secret_env = "TEISYNC_TEST_HOOK_SECRET"
kinds = ["space.created"]
space_kinds = ["{dead_kind}"]
[[events.feeds]]
name = "ce-{run8}"
url = "http://{hook}/ce"
secret = "{SECRET}"
kinds = ["space.created"]
format = "cloudevents"
[[events.feeds]]
name = "ces-{run8}"
url = "http://{hook}/ces"
secret = "{SECRET}"
kinds = ["space.created"]
format = "cloudevents_structured"
[[events.feeds]]
name = "ceb-{run8}"
url = "http://{hook}/ceb"
secret = "{SECRET}"
kinds = ["space.created"]
format = "cloudevents_binary"
"#
    );
    let env = [("TEISYNC_TEST_HOOK_SECRET", SECRET)];
    let server =
        common::start_with(SCHEMA, &common::Options { extra: &extra, env: &env, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let who = common::subject("hooks");
    let (a, b) = (create(&addr, "notes", &who).await, create(&addr, "notes", &who).await);

    // A device writes five notes in each space, in turns.
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let ws = format!("ws://{addr}/v1/sync");
    let c = Client::open(Config::new(schema).token(token(&who)), WsTransport::new(ws)).unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    for i in 0..5 {
        for space in [a, b] {
            c.write(space, |w| w.create("note", [("body", format!("note {i}").into())])).unwrap();
        }
    }
    assert!(common::eventually(|| [a, b].iter().all(|s| c.read(|r| r.pending(*s, 10)).unwrap().is_empty())).await);

    // Every record event of both spaces reaches the receiver, after two failed posts.
    let taken = |space: SpaceId| {
        let mut ids = HashSet::new();
        for p in receiver.posts("/good").iter().filter(|p| p.status == 200) {
            for e in events(p) {
                if e["space"] == space.to_string() && e["kind"] == "record.changed" {
                    ids.insert(e["id"].as_str().unwrap().to_owned());
                }
            }
        }
        ids.len()
    };
    let mut all = false;
    for _ in 0..300 {
        if taken(a) == 5 && taken(b) == 5 {
            all = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let posts = receiver.posts("/good");
    assert!(all, "not every event arrived: {posts:#?}");
    assert_eq!(posts.iter().filter(|p| p.status != 200).count(), 2);
    // After a failure the server sends one event at a time until one goes through.
    assert_eq!(events(&posts[1]).len(), 1, "{posts:#?}");

    // Per space: the seqs the receiver took, in the order it took them.
    let mut taken_seqs: HashMap<String, Vec<u64>> = HashMap::new();
    for p in &posts {
        verify(p);
        assert_eq!(p.headers.get("teisync-feed"), Some(&good));
        for e in events(p) {
            assert!(e["id"].as_str().is_some_and(|i| i.len() == 36), "{e}");
            assert_eq!(e["tenant"], TENANT);
            if e["kind"] != "record.changed" {
                continue;
            }
            let space = e["space"].as_str().unwrap().to_owned();
            assert_eq!(
                (e["space_kind"].as_str(), e["space_mode"].as_str(), e["collection"].as_str()),
                (Some("notes"), Some("readable"), Some("note"))
            );
            assert!(e["fields"]["body"].as_str().unwrap().starts_with("note "), "{e}");
            assert!(e["account"].is_string() && e["device"].is_string() && e["change"].is_string(), "{e}");
            assert_eq!(e["source"], "device");
            let seq = e["seq"].as_u64().unwrap();
            let taken = taken_seqs.entry(space.clone()).or_default();
            // Nothing is sent once a later event of its space was taken: a failed event goes again first.
            assert!(taken.last().is_none_or(|t| seq > *t), "{space}: {seq} after {taken:?}");
            if p.status == 200 {
                taken.push(seq);
            }
        }
    }
    for space in [a, b] {
        assert_eq!(taken_seqs[&space.to_string()], [1, 2, 3, 4, 5], "{space}");
    }
    // The space.created events of both spaces came too, from the admin API.
    let created: HashSet<String> = posts
        .iter()
        .filter(|p| p.status == 200)
        .flat_map(events)
        .filter(|e| e["kind"] == "space.created" && e["source"] == "admin")
        .map(|e| e["space"].as_str().unwrap().to_owned())
        .collect();
    assert!(created.contains(&a.to_string()) && created.contains(&b.to_string()), "{created:?}");

    // The CloudEvents feed got the same space.created events, each a CloudEvents 1.0 event wrapping the teisync one.
    let mut cloud = HashSet::new();
    assert!(
        common::eventually(|| {
            for p in receiver.posts("/ce") {
                verify(&p);
                for ce in serde_json::from_str::<Value>(&p.body).unwrap().as_array().unwrap() {
                    assert_eq!(ce["specversion"], "1.0");
                    assert_eq!(ce["type"], "teisync.space.created");
                    assert_eq!(ce["datacontenttype"], "application/json");
                    assert_eq!(ce["id"], ce["data"]["id"]);
                    assert_eq!(ce["subject"], ce["data"]["space"]);
                    assert!(ce["time"].as_str().unwrap().ends_with('Z'), "{ce}");
                    cloud.insert(ce["subject"].as_str().unwrap().to_owned());
                }
            }
            cloud.contains(&a.to_string()) && cloud.contains(&b.to_string())
        })
        .await,
        "{cloud:?}"
    );

    // One CloudEvent per post: structured (the event as the body) and binary (attributes as ce-* headers, the
    // teisync event as the body).
    let one_each = |path: &str, space: SpaceId| {
        receiver.posts(path).into_iter().find(|p| {
            let v: Value = serde_json::from_str(&p.body).unwrap();
            let data = if path == "/ces" { &v["data"] } else { &v };
            data["space"] == space.to_string()
        })
    };
    assert!(
        common::eventually(|| [a, b].iter().all(|s| one_each("/ces", *s).is_some() && one_each("/ceb", *s).is_some()))
            .await
    );
    for space in [a, b] {
        let post = one_each("/ces", space).unwrap();
        verify(&post);
        let ce: Value = serde_json::from_str(&post.body).unwrap();
        assert!(ce.is_object(), "one event, not a batch: {ce}");
        assert_eq!((ce["specversion"].as_str(), ce["type"].as_str()), (Some("1.0"), Some("teisync.space.created")));
        assert_eq!((&ce["id"], &ce["subject"]), (&ce["data"]["id"], &ce["data"]["space"]));

        let post = one_each("/ceb", space).unwrap();
        verify(&post);
        let data: Value = serde_json::from_str(&post.body).unwrap();
        let header = |k: &str| post.headers.get(k).map(String::as_str);
        assert_eq!((header("ce-specversion"), header("ce-type")), (Some("1.0"), Some("teisync.space.created")));
        assert_eq!((header("ce-id"), header("ce-subject")), (data["id"].as_str(), Some(space.to_string().as_str())));
        assert_eq!(header("ce-source"), Some(format!("/teisync/tenants/{TENANT}").as_str()));
        assert!(
            header("ce-time").is_some_and(|t| t.ends_with('Z')) && header("ce-datacontenttype").is_none(),
            "{:?}",
            post.headers
        );
        assert_eq!((data["kind"].as_str(), data["seq"].as_u64().is_some()), (Some("space.created"), true));
    }

    let delivered = format!("teisync_events_delivered_total{{feed=\"{good}\"}}");
    assert!(metric(&server.metrics, &delivered).await.is_some());
    let failures = format!("teisync_events_delivery_failures_total{{feed=\"{good}\"}}");
    assert!(metric(&server.metrics, &failures).await.is_some());

    // A receiver that never takes its event: three attempts, then a dead letter.
    let d = create(&addr, &dead_kind, &who).await;
    let dead = format!("teisync_events_dead{{feed=\"{bad}\"}} 1");
    let mut is_dead = false;
    for _ in 0..200 {
        if metric(&server.metrics, &dead).await.is_some() {
            is_dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let tries = receiver.posts("/bad");
    assert!(is_dead, "{tries:#?}");
    assert_eq!(tries.len(), 3, "{tries:#?}");
    for p in &tries {
        verify(p);
        let evs = events(p);
        assert_eq!((evs.len(), evs[0]["space"].as_str()), (1, Some(d.to_string().as_str())));
    }
    let lettered = format!("teisync_events_dead_lettered_total{{feed=\"{bad}\"}} 1");
    assert!(metric(&server.metrics, &lettered).await.is_some());

    rotation(&addr, &receiver, &hook, &who, &run).await;
}

/// The post to `/rot` about `space`, once it came.
async fn rot_post(receiver: &Receiver, space: SpaceId) -> Post {
    let mut found = None;
    let arrived = common::eventually(|| {
        found = receiver.posts("/rot").into_iter().find(|p| events(p).iter().any(|e| e["space"] == space.to_string()));
        found.is_some()
    })
    .await;
    assert!(arrived, "no post about {space}: {:#?}", receiver.posts("/rot"));
    found.unwrap()
}

/// A feed defined through the admin API gets a generated `whsec_` secret, which the library takes as it is; a
/// rotation keeps the old secret signing beside the new one for its window, then drops it; the older header can be
/// turned off.
async fn rotation(addr: &str, receiver: &Receiver, hook: &str, who: &str, run: &str) {
    let (feed, kind) = (format!("rot-{}", &run[..8]), format!("rot-{run}"));
    let path = format!("/v1/admin/events/feeds/{feed}");
    let def = |extra: &str| {
        format!(r#"{{"url":"http://{hook}/rot","kinds":["space.created"],"space_kinds":["{kind}"]{extra}}}"#)
    };
    let (status, body) = http(addr, "PUT", &path, ADMIN, &def("")).await;
    assert_eq!(status, 201, "{body}");
    let first = serde_json::from_str::<Value>(&body).unwrap()["secret"].as_str().unwrap().to_owned();
    assert!(first.starts_with("whsec_"), "{first}");

    let p = rot_post(receiver, create(addr, &kind, who).await).await;
    assert!(standard_ok(&p, &first));
    assert_eq!(p.headers["teisync-signature"].matches(",v1=").count(), 1);

    // Rotate, keeping the old secret for an hour: posts verify under either.
    let (status, body) = http(addr, "POST", &format!("{path}/rotate"), ADMIN, r#"{"keep_old_secs":3600}"#).await;
    assert_eq!(status, 200, "{body}");
    let shown: Value = serde_json::from_str(&body).unwrap();
    let second = shown["secret"].as_str().unwrap().to_owned();
    assert_ne!(first, second);
    assert!(shown["old_secrets"][0]["until_ms"].as_i64().is_some() && shown["old_secrets"][0].get("secret").is_none());
    let (_, list) = http(addr, "GET", "/v1/admin/events/feeds", ADMIN, "").await;
    assert!(!list.contains(&first) && !list.contains(&second), "a secret was shown: {list}");
    let p = rot_post(receiver, create(addr, &kind, who).await).await;
    assert!(standard_ok(&p, &first) && standard_ok(&p, &second), "{:?}", p.headers);

    // Changing the filters keeps the secrets and the rotation; the older header goes.
    let (status, body) = http(addr, "PUT", &path, ADMIN, &def(r#","teisync_signature":false"#)).await;
    assert_eq!(status, 200, "{body}");
    let p = rot_post(receiver, create(addr, &kind, who).await).await;
    assert!(standard_ok(&p, &first) && standard_ok(&p, &second));
    assert!(!p.headers.contains_key("teisync-signature"), "{:?}", p.headers);

    // The older header carries the current secret's signature only: its receivers expect one v1.
    let (status, body) = http(addr, "PUT", &path, ADMIN, &def("")).await;
    assert_eq!(status, 200, "{body}");
    let p = rot_post(receiver, create(addr, &kind, who).await).await;
    assert_eq!(p.headers["teisync-signature"].matches(",v1=").count(), 1);
    assert!(standard_ok(&p, &first) && standard_ok(&p, &second));

    // A rotation without a window is a clean cut: only the newest secret signs, every earlier window ends.
    let (status, body) = http(addr, "POST", &format!("{path}/rotate"), ADMIN, r#"{"keep_old_secs":0}"#).await;
    assert_eq!(status, 200, "{body}");
    let third = serde_json::from_str::<Value>(&body).unwrap()["secret"].as_str().unwrap().to_owned();
    let p = rot_post(receiver, create(addr, &kind, who).await).await;
    assert!(standard_ok(&p, &third));
    assert!(!standard_ok(&p, &first) && !standard_ok(&p, &second));
}
