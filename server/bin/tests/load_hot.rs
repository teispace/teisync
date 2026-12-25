//! The hot-space load test (#164): many devices like one post. Every like is a counter `add` on the same record in
//! the same space, so every push waits for that space's write lock (design §4.5). The test shows how long pushes
//! wait for it and how many likes a minute one space takes.
//!
//! Devices speak the sync protocol directly, as in `load_r1.rs`. Each device likes the post on a timer; a like that
//! comes while the device's previous push is still unanswered waits in its queue and goes with the next push, as the
//! SDK's outbox does. At the end the post's counter must equal the likes the server acknowledged.
//!
//! Ignored by default; run it with a release build:
//!
//! ```sh
//! cargo test -p teisync-server --release --test load_hot -- --ignored --nocapture
//! ```
//!
//! Knobs: `TEISYNC_HOT_DEVICES` (500), `TEISYNC_HOT_PER_MIN` (10000: likes a minute over all devices; 0 has each
//! device push again as soon as it is answered, to find the ceiling), `TEISYNC_HOT_SECS` (30), `TEISYNC_HOT_PULL`
//! (0: devices ignore pokes; 1: they pull the log after each, so fan-out reads load the server too),
//! `TEISYNC_HOT_GROUP` (1: group commit, the default; 0: each push commits alone), `TEISYNC_HOT_POOL` (the server's
//! storage pool), `TEISYNC_HOT_METRICS_OUT` (a file for the server's /metrics).
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, clippy::cast_precision_loss)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, token};
use futures_util::{SinkExt, StreamExt};
use teisync_client::{Envelope, Incoming, Outgoing, PushOutcome};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op};
use teisync_proto::{decode_frame, encode_frame};
use teisync_wire::ClientCodec;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
"#;
const POST: &str = "0193a1b2-0000-7000-8000-0000000000a1";

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() { 0 } else { sorted[((sorted.len() - 1) as f64 * p).round() as usize] }
}

#[derive(Default)]
struct Totals {
    liked: AtomicU64,
    acked: AtomicU64,
    refused: AtomicU64,
    pushes: AtomicU64,
    errors: AtomicU64,
}

struct Shared {
    url: String,
    space: SpaceId,
    post: RecordId,
    /// A device's interval between likes; `None`: push again as soon as answered.
    every: Option<Duration>,
    pull: bool,
    /// When devices stop liking; `None` before the active phase.
    stop_at: Mutex<Option<Instant>>,
    totals: Totals,
    /// Each acknowledged like's wait, from the tap to the server's answer (µs).
    waits: Mutex<Vec<u64>>,
    /// The first few errors devices were sent.
    error_messages: Mutex<Vec<String>>,
    ready: tokio::sync::mpsc::Sender<()>,
}

#[allow(clippy::too_many_lines)] // one device's loop
async fn device(sh: Arc<Shared>, subject: String) {
    let totals = &sh.totals;
    let mut req = sh.url.as_str().into_client_request().unwrap();
    req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
    let mut attempt = 0u64;
    let ws = loop {
        match tokio_tungstenite::connect_async(req.clone()).await {
            Ok((ws, _)) => break ws,
            Err(_) if attempt < 20 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
            }
            Err(e) => panic!("connect: {e}"),
        }
    };
    let (mut tx, mut rx) = ws.split();
    let mut codec = ClientCodec::new(token(&subject), "teisync-load-hot/1");
    let device = DeviceId::new_random();
    let space = sh.space;
    let send = |codec: &mut ClientCodec, m: Outgoing| Message::Binary(encode_frame(&codec.encode(m).unwrap()).into());
    let hello = Outgoing::Hello { device, schema: 1, cursors: vec![(space, Seq::ZERO)], account: None };
    tx.send(send(&mut codec, hello)).await.unwrap();
    let mut applied = Seq::ZERO;
    let mut pulling = false;
    let mut seq = 0u64;
    // Taps not yet pushed, and the taps of the push in flight.
    let mut queued: Vec<Instant> = Vec::new();
    let mut in_flight: Vec<Instant> = Vec::new();
    let every = sh.every.unwrap_or(Duration::from_millis(1));
    let first = every.mul_f64(rand_unit(&device));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + first, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut welcomed = false;
    loop {
        tokio::select! {
            msg = rx.next() => {
                let Some(Ok(msg)) = msg else { return };
                let Message::Binary(b) = msg else { continue };
                let Ok(Some(incoming)) = codec.decode(decode_frame(&b).unwrap()) else { continue };
                match incoming {
                    Incoming::Welcome { .. } if !welcomed => {
                        welcomed = true;
                        let _ = sh.ready.send(()).await;
                    }
                    Incoming::PushResult { results, .. } => {
                        let now = Instant::now();
                        let mut waits = Vec::with_capacity(results.len());
                        for ((_, outcome), tapped) in results.iter().zip(in_flight.drain(..)) {
                            match outcome {
                                PushOutcome::Accepted(_) | PushOutcome::Rewritten(..) | PushOutcome::Duplicate(_) => {
                                    totals.acked.fetch_add(1, Ordering::Relaxed);
                                    waits.push(now.duration_since(tapped).as_micros() as u64);
                                }
                                PushOutcome::Rejected { .. } => {
                                    totals.refused.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        sh.waits.lock().await.extend(waits);
                    }
                    Incoming::Changes { changes, .. } => {
                        pulling = false;
                        if let Some((last, _)) = changes.last() {
                            applied = applied.max(*last);
                        }
                    }
                    Incoming::Poke { seq: head, .. } if sh.pull && head > applied && !pulling => {
                        pulling = true;
                        tx.send(send(&mut codec, Outgoing::Pull { space, after: applied })).await.unwrap();
                    }
                    Incoming::Error { kind, message, .. } => {
                        totals.errors.fetch_add(1, Ordering::Relaxed);
                        let mut seen = sh.error_messages.lock().await;
                        if seen.len() < 5 {
                            seen.push(format!("{kind:?}: {message}"));
                        }
                    }
                    _ => {}
                }
            }
            _ = tick.tick(), if welcomed => {
                if sh.stop_at.lock().await.is_none_or(|s| Instant::now() >= s) {
                    continue;
                }
                // Closed loop: one like at a time, the next as soon as the last is answered.
                if sh.every.is_some() || (queued.is_empty() && in_flight.is_empty()) {
                    queued.push(Instant::now());
                    totals.liked.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if in_flight.is_empty() && !queued.is_empty() {
            let mut changes = Vec::with_capacity(queued.len());
            for _ in &queued {
                seq += 1;
                changes.push(Envelope::Plain(ChangeSet {
                    change_id: ChangeId::new_random(),
                    space_id: space,
                    device_id: device,
                    device_seq: DeviceSeq(seq),
                    base_seq: applied,
                    hlc: Hlc::new(now_ms(), 0),
                    schema: 1,
                    mutation: None,
                    ops: vec![Op::Add { coll: CollectionId(1), rec: sh.post, tag: FieldTag(2), delta: 1 }],
                }));
            }
            in_flight = std::mem::take(&mut queued);
            totals.pushes.fetch_add(1, Ordering::Relaxed);
            tx.send(send(&mut codec, Outgoing::Push { space, changes, again: 0 })).await.unwrap();
        }
    }
}

/// A number in [0, 1) from a device id, to spread start times without a random number generator.
fn rand_unit(d: &DeviceId) -> f64 {
    f64::from(u16::from_le_bytes([d.as_bytes()[14], d.as_bytes()[15]])) / 65536.0
}

/// `teisync_storage_seconds{op}`: the call count and the mean (ms), from the server's /metrics.
fn storage_op(metrics: &str, op: &str) -> (u64, f64) {
    let line = |suffix: &str| {
        metrics
            .lines()
            .find(|l| l.starts_with(&format!("teisync_storage_seconds_{suffix}{{op=\"{op}\"}}")))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    let (sum, count) = (line("sum"), line("count"));
    (count as u64, if count > 0.0 { sum * 1000.0 / count } else { 0.0 })
}

/// A metric's value (the first line that starts with `name`), 0 when missing.
fn metric(metrics: &str, name: &str) -> f64 {
    metrics
        .lines()
        .find(|l| l.starts_with(name))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load test: run it on purpose, with --release (see the file's docs)"]
#[allow(clippy::too_many_lines)] // one run, in order
async fn many_devices_like_one_post() {
    let n = env("TEISYNC_HOT_DEVICES", 500).max(1);
    let per_min = env("TEISYNC_HOT_PER_MIN", 10_000);
    let active = Duration::from_secs(env("TEISYNC_HOT_SECS", 30));
    let pull = env("TEISYNC_HOT_PULL", 0) == 1;
    let group = env("TEISYNC_HOT_GROUP", 1) == 1;
    let extra = format!(
        "[sync]\ngroup_commit = {group}\n\
         [limits.push]\ntenant = {{ per_sec = 50000, burst = 50000 }}\naccount = {{ per_sec = 50000, burst = 50000 }}\n\
         device = {{ per_sec = 50000, burst = 50000 }}\nconnection = {{ per_sec = 50000, burst = 50000 }}\n\
         [limits.pull]\ntenant = {{ per_sec = 50000, burst = 50000 }}\naccount = {{ per_sec = 50000, burst = 50000 }}\n\
         device = {{ per_sec = 50000, burst = 50000 }}\nconnection = {{ per_sec = 50000, burst = 50000 }}\n"
    );
    let extra = extra.as_str();
    let pool = std::env::var("TEISYNC_HOT_POOL").ok().and_then(|v| v.parse().ok());
    let server = common::start_with(SCHEMA, &common::Options { extra, pool, ..common::Options::default() }).await;
    let addr = server.addr.clone();

    // One readable space holding the post; every liker is a writer there.
    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let subjects: Vec<String> = (0..n).map(|i| format!("hot-{run}-{i}")).collect();
    let members: Vec<String> = subjects.iter().map(|s| format!(r#"{{"subject":"{s}","role":2}}"#)).collect();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"post","mode":"readable","members":[{}]}}"#, members.join(","));
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"post","id":"{POST}","fields":{{"body":"a post","likes":0}}}}]}}"#
    );
    let (status, out) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{out}");

    let every = (per_min > 0).then(|| Duration::from_secs_f64(60.0 * n as f64 / per_min as f64));
    let (ready, mut ready_rx) = tokio::sync::mpsc::channel(n as usize);
    let sh = Arc::new(Shared {
        url: format!("ws://{addr}/v1/sync"),
        space,
        post: POST.parse().unwrap(),
        every,
        pull,
        stop_at: Mutex::new(None),
        totals: Totals::default(),
        waits: Mutex::new(Vec::new()),
        error_messages: Mutex::new(Vec::new()),
        ready,
    });
    let mut tasks = Vec::with_capacity(n as usize);
    for (i, s) in subjects.iter().enumerate() {
        tasks.push(tokio::spawn(device(sh.clone(), s.clone())));
        if i % 100 == 99 {
            for _ in 0..100 {
                tokio::time::timeout(Duration::from_secs(60), ready_rx.recv()).await.unwrap().unwrap();
            }
        }
    }
    for _ in 0..(n % 100) {
        tokio::time::timeout(Duration::from_secs(60), ready_rx.recv()).await.unwrap().unwrap();
    }
    let (_, _, before) = common::http_full(&server.metrics, "GET", "/metrics", &[], "").await;

    *sh.stop_at.lock().await = Some(Instant::now() + active);
    tokio::time::sleep(active).await;
    // Let the last pushes land.
    let settle = Instant::now();
    while settle.elapsed() < Duration::from_secs(30) {
        let t = &sh.totals;
        if t.acked.load(Ordering::Relaxed) + t.refused.load(Ordering::Relaxed) >= t.liked.load(Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, _, after) = common::http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    if let Ok(path) = std::env::var("TEISYNC_HOT_METRICS_OUT") {
        std::fs::write(path, &after).unwrap();
    }

    let t = &sh.totals;
    let (liked, acked, refused) =
        (t.liked.load(Ordering::Relaxed), t.acked.load(Ordering::Relaxed), t.refused.load(Ordering::Relaxed));
    let pushes = t.pushes.load(Ordering::Relaxed);
    let mut w = sh.waits.lock().await.clone();
    w.sort_unstable();
    let ms = |us: u64| us as f64 / 1000.0;
    let delta = |op: &str| {
        let (c0, m0) = storage_op(&before, op);
        let (c1, m1) = storage_op(&after, op);
        let n = c1.saturating_sub(c0);
        let mean = if n > 0 { (m1 * c1 as f64 - m0 * c0 as f64) / n as f64 } else { 0.0 };
        (n, mean)
    };
    let (writes, lock_wait) = delta("begin_write");
    let (commits, commit) = delta("commit");
    println!(
        "hot: {n} devices like one post, target {}, for {active:?}{}, group commit {}",
        every.map_or_else(|| "as fast as answered".into(), |_| format!("{per_min} likes a minute")),
        if pull { ", pulling after pokes" } else { "" },
        if group { "on" } else { "off" }
    );
    println!(
        "  likes: {liked} tapped, {acked} acknowledged ({:.0} a minute), {refused} refused, in {pushes} pushes",
        acked as f64 * 60.0 / active.as_secs_f64()
    );
    println!(
        "  tap to answer: p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        ms(pct(&w, 0.5)),
        ms(pct(&w, 0.95)),
        ms(pct(&w, 0.99)),
        ms(pct(&w, 1.0))
    );
    println!("  space lock: {writes} takes, mean wait {lock_wait:.2} ms; {commits} commits, mean {commit:.2} ms");
    let pushes_in = |m: &str| (metric(m, "teisync_push_group_sum"), metric(m, "teisync_push_group_count"));
    let ((s0, c0), (s1, c1)) = (pushes_in(&before), pushes_in(&after));
    if c1 > c0 {
        println!("  pushes per commit, as each push saw it: mean {:.1}", (s1 - s0) / (c1 - c0));
    }

    // The counter holds exactly the acknowledged likes.
    let path = format!("/v1/admin/spaces/{space}/records/post?tenant={TENANT}");
    let (status, out) = http(&addr, "GET", &path, ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let page: serde_json::Value = serde_json::from_str(&out).unwrap();
    let counter = page["records"][0]["fields"]["likes"].as_i64().unwrap_or_else(|| panic!("no likes in {out}"));
    println!("  the post's counter: {counter}");
    assert_eq!(counter as u64, acked, "the counter counts every acknowledged like once");
    assert_eq!(t.errors.load(Ordering::Relaxed), 0, "{:?}", sh.error_messages.lock().await);
    assert_eq!(refused, 0);
    for t in tasks {
        t.abort();
    }
    drop(server);
}
