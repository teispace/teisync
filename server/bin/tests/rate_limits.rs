//! Rate limits per account, address and device (#192, design §8.3): one account flooding the API is held to its
//! rate while the others on the node keep theirs and their latency; addresses come from `X-Forwarded-For` only
//! behind trusted proxies; a device's connects are judged at `Hello` and refused with a wait the engine honours.
//! Refusals are counted by scope and route.
#![allow(clippy::unwrap_used, clippy::panic, clippy::cast_precision_loss)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{ADMIN, Options, http_full, token};
use futures_util::{SinkExt, StreamExt};
use teisync_client::{Incoming, Outgoing};
use teisync_foundation::{DeviceId, ErrorKind};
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

fn pct(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

/// Requests `GET /v1/devices` as `user` every `every` until `until`: (latencies of answers, refusals).
async fn honest(addr: String, user: String, every: Duration, until: Instant) -> (Vec<Duration>, u64) {
    let auth = format!("Bearer {}", token(&user));
    let (mut took, mut refused) = (Vec::new(), 0);
    while Instant::now() < until {
        let start = Instant::now();
        let (status, _, body) = http_full(&addr, "GET", "/v1/devices", &[("Authorization", auth.as_str())], "").await;
        match status {
            200 => took.push(start.elapsed()),
            429 => refused += 1,
            s => panic!("{s}: {body}"),
        }
        tokio::time::sleep(every.saturating_sub(start.elapsed())).await;
    }
    (took, refused)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abusive_account_is_held_to_its_rate_while_the_others_keep_their_latency() {
    let extra = r"
[limits.http]
account = { per_sec = 20, burst = 40 }
tenant = { per_sec = 5000, burst = 10000 }
";
    let server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let users: Vec<String> = (0..8).map(|_| common::subject("honest")).collect();
    let every = Duration::from_millis(100);

    // Alone: the honest accounts' latency.
    let until = Instant::now() + Duration::from_secs(1);
    let alone =
        futures_util::future::join_all(users.iter().map(|u| honest(addr.clone(), u.clone(), every, until))).await;
    let mut before: Vec<Duration> = alone.iter().flat_map(|(t, _)| t.clone()).collect();
    before.sort();

    // Again, while one account floods the same route from eight connections at once.
    let abuser = format!("Bearer {}", token(&common::subject("abuser")));
    let (ok, refused) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let secs = 3;
    let start = Instant::now();
    let until = start + Duration::from_secs(secs);
    let flood: Vec<_> = (0..8)
        .map(|_| {
            let (addr, abuser, ok, refused) = (addr.clone(), abuser.clone(), ok.clone(), refused.clone());
            tokio::spawn(async move {
                while Instant::now() < until {
                    let (status, head, _) =
                        http_full(&addr, "GET", "/v1/devices", &[("Authorization", abuser.as_str())], "").await;
                    match status {
                        200 => ok.fetch_add(1, Ordering::Relaxed),
                        429 => {
                            assert!(head.to_ascii_lowercase().contains("retry-after: 1"), "{head}");
                            refused.fetch_add(1, Ordering::Relaxed)
                        }
                        s => panic!("abuser got {s}"),
                    };
                }
            })
        })
        .collect();
    let during =
        futures_util::future::join_all(users.iter().map(|u| honest(addr.clone(), u.clone(), every, until))).await;
    for f in flood {
        f.await.unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let mut after: Vec<Duration> = during.iter().flat_map(|(t, _)| t.clone()).collect();
    after.sort();
    let honest_refused: u64 = during.iter().map(|(_, r)| r).sum();
    let (ok, refused) = (ok.load(Ordering::Relaxed), refused.load(Ordering::Relaxed));
    eprintln!(
        "abuser: {ok} answered, {refused} refused in {elapsed:.1} s; honest p50/p95: alone {:?}/{:?}, during {:?}/{:?} \
         ({} requests)",
        pct(&before, 0.5),
        pct(&before, 0.95),
        pct(&after, 0.5),
        pct(&after, 0.95),
        after.len()
    );

    // The abuser got its burst and its rate, no more; the rest was refused.
    assert!(ok as f64 <= 40.0 + 20.0 * elapsed + 5.0, "{ok} answered in {elapsed:.1} s");
    assert!(refused > ok, "{refused} refused, {ok} answered");
    // Nobody else was refused, and each got about its share of answers, quickly.
    assert_eq!(honest_refused, 0);
    assert!(after.len() >= users.len() * 20, "{} answers", after.len());
    assert!(pct(&after, 0.95) < Duration::from_millis(500), "p95 {:?}", pct(&after, 0.95));
    assert!(pct(&after, 0.5) < pct(&before, 0.5) * 10 + Duration::from_millis(50), "p50 {:?}", pct(&after, 0.5));

    let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    let line = format!("teisync_rate_limited_total{{scope=\"account\",route=\"/v1/devices\"}} {refused}");
    assert!(text.contains(&line), "{line} missing:\n{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn addresses_come_from_trusted_proxies_only() {
    let extra = r#"
[limits]
trusted_proxies = ["127.0.0.0/8"]
[limits.http]
ip = { per_sec = 1, burst = 2 }
[limits.admin]
ip = { per_sec = 1, burst = 1 }
[limits.connect]
ip = { per_sec = 1, burst = 1 }
"#;
    let server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let get = |path: &'static str, client: &'static str| {
        let addr = addr.clone();
        async move {
            let (status, head, body) = http_full(&addr, "GET", path, &[("X-Forwarded-For", client)], "").await;
            (status, head, body)
        }
    };

    // Before sign-in, per address: the burst of two, then 429 with a wait; another address has its own.
    assert_eq!(get("/v1/devices", "203.0.113.1").await.0, 401);
    assert_eq!(get("/v1/devices", "203.0.113.1").await.0, 401);
    let (status, head, body) = get("/v1/devices", "198.51.100.7, 203.0.113.1").await;
    assert_eq!(status, 429, "what the client put first doesn't count: {body}");
    assert!(head.to_ascii_lowercase().contains("retry-after: 1"), "{head}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!((v["kind"].as_str(), v["error"].as_str().unwrap().contains("ip")), (Some("quota"), true), "{v}");
    assert_eq!(get("/v1/devices", "203.0.113.2").await.0, 401);
    // The probes aren't limited.
    for _ in 0..5 {
        assert_eq!(get("/healthz", "203.0.113.1").await.0, 200);
    }
    // The admin API and connects, per address too.
    let admin = format!("Bearer {ADMIN}");
    let admin_get = |client: &'static str| {
        let (addr, admin) = (addr.clone(), admin.clone());
        async move {
            let h = [("X-Forwarded-For", client), ("Authorization", admin.as_str())];
            http_full(&addr, "GET", "/v1/admin/spaces/0193a1b2-0000-7000-8000-00000000ffff", &h, "").await.0
        }
    };
    assert_ne!(admin_get("203.0.113.3").await, 429);
    assert_eq!(admin_get("203.0.113.3").await, 429);
    assert_ne!(get("/v1/sync", "203.0.113.4").await.0, 429, "not an upgrade, but judged first");
    assert_eq!(get("/v1/sync", "203.0.113.4").await.0, 429);

    let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    for want in [
        "teisync_rate_limited_total{scope=\"ip\",route=\"/v1/devices\"} 1",
        "teisync_rate_limited_total{scope=\"ip\",route=\"/v1/sync\"} 1",
        "teisync_limited_total{op=\"admin\",scope=\"ip\"} 1",
        "teisync_limited_total{op=\"connect\",scope=\"ip\"} 1",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
}

/// Connects and says `Hello` as `device`; the first answer.
async fn hello(addr: &str, user: &str, device: DeviceId) -> Incoming {
    let mut req = format!("ws://{addr}/v1/sync").into_client_request().unwrap();
    req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut tx, mut rx) = ws.split();
    let mut codec = ClientCodec::new(token(user), "teisync-test/1");
    let frame =
        encode_frame(&codec.encode(Outgoing::Hello { device, schema: 1, cursors: vec![], account: None }).unwrap());
    tx.send(Message::Binary(frame.into())).await.unwrap();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), rx.next()).await.unwrap().unwrap().unwrap();
        let Message::Binary(b) = msg else { continue };
        if let Ok(Some(incoming)) = codec.decode(decode_frame(&b).unwrap()) {
            return incoming;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_reconnecting_too_often_is_told_how_long_to_wait() {
    let extra = r"
[limits.connect]
device = { per_sec = 1, burst = 2 }
";
    let server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let user = common::subject("connects");
    let device = DeviceId::new_random();
    for _ in 0..2 {
        assert!(matches!(hello(&server.addr, &user, device).await, Incoming::Welcome { .. }));
    }
    let Incoming::Error { kind, retry_after_ms, message, .. } = hello(&server.addr, &user, device).await else {
        panic!("the third connect in a second went through");
    };
    assert_eq!(kind, ErrorKind::Quota, "{message}");
    assert!((1..=1000).contains(&retry_after_ms), "{retry_after_ms}");
    // Another device of the same account has its own bucket.
    assert!(matches!(hello(&server.addr, &user, DeviceId::new_random()).await, Incoming::Welcome { .. }));
    let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    assert!(text.contains("teisync_rate_limited_total{scope=\"device\",route=\"sync:connect\"} 1"), "{text}");
}
