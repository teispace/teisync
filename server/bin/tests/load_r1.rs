//! The R1 load test (#45): about 10,000 devices on one server node, with a realistic mix. Most devices sit idle on
//! an open connection (a ping every 30 s, as the SDK does); a share of them write. Devices are in ride groups of
//! ten (one readable space each); a write fans out to the group's other nine connections.
//!
//! The devices speak the sync protocol directly (`teisync-wire` frames over WebSocket), without a local store, so
//! the client side stays light and the numbers are the server's. Ignored by default; run it with release builds and
//! enough file descriptors (each device is a socket on both sides):
//!
//! ```sh
//! ulimit -n 65536
//! cargo test -p teisync-server --release --test load_r1 -- --ignored --nocapture
//! # Postgres instead of SQLite (the server reads TEISYNC_DATABASE_URL):
//! TEISYNC_DATABASE_URL=postgres://… cargo test -p teisync-server --release --test load_r1 -- --ignored --nocapture
//! ```
//!
//! Knobs: `TEISYNC_R1_DEVICES` (10000), `TEISYNC_R1_GROUP` (10), `TEISYNC_R1_WRITERS` (1000),
//! `TEISYNC_R1_WRITE_MS` (5000: each writer's interval), `TEISYNC_R1_SECS` (60: the active phase),
//! `TEISYNC_R1_IDLE_SECS` (30: the idle phase), `TEISYNC_R1_POOL` (the server's storage pool), `TEISYNC_R1_METRICS_OUT` (a file for the server's /metrics at the
//! end). It prints the server's memory and CPU per connection idle and busy,
//! push round trips and fan-out delivery (`docs/benchmarks.md` has the numbers).
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, clippy::cast_precision_loss)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, token};
use futures_util::{SinkExt, StreamExt};
use teisync_client::{Envelope, Incoming, Outgoing};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, Op};
use teisync_proto::{decode_frame, encode_frame};
use teisync_wire::ClientCodec;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;
const PING_EVERY: Duration = Duration::from_secs(30);

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// The server process's resident memory (bytes) and CPU time so far (seconds), from `ps`.
fn usage(pid: u32) -> (u64, f64) {
    let out = std::process::Command::new("ps").args(["-o", "rss=,time=", "-p", &pid.to_string()]).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut parts = text.split_whitespace();
    let rss_kib: u64 = parts.next().unwrap().parse().unwrap();
    // [[dd-]hh:]mm:ss.cc
    let time = parts.next().unwrap();
    let (days, rest) = time.split_once('-').map_or((0.0, time), |(d, r)| (d.parse().unwrap(), r));
    let secs = rest.split(':').fold(0.0, |acc, p| acc * 60.0 + p.parse::<f64>().unwrap());
    (rss_kib * 1024, days * 86_400.0 + secs)
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() { 0 } else { sorted[((sorted.len() - 1) as f64 * p).round() as usize] }
}

#[derive(Default)]
struct Totals {
    pushed: AtomicU64,
    acked: AtomicU64,
    delivered: AtomicU64,
    pulls: AtomicU64,
    errors: AtomicU64,
    reconnects: AtomicU64,
}

/// One device: connects, says hello, then pings, writes when it is a writer, and follows its group's space.
/// What every device shares.
struct Shared {
    url: String,
    write_every: Duration,
    /// When writers stop; `None` before the active phase.
    stop_at: Mutex<Option<Instant>>,
    totals: Totals,
    rtts: Mutex<Vec<u64>>,
    ready: tokio::sync::mpsc::Sender<()>,
}

async fn device(sh: Arc<Shared>, subject: String, space: SpaceId, writer: bool) {
    let (totals, rtts, write_every) = (&sh.totals, &sh.rtts, sh.write_every);
    let mut req = sh.url.as_str().into_client_request().unwrap();
    req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
    // Like a device, try again after a refused or reset connect (the kernel's accept queue is short on macOS).
    let mut attempt = 0u64;
    let ws = loop {
        match tokio_tungstenite::connect_async(req.clone()).await {
            Ok((ws, _)) => break ws,
            Err(_) if attempt < 20 => {
                attempt += 1;
                sh.totals.reconnects.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
            }
            Err(e) => panic!("connect: {e}"),
        }
    };
    let (mut tx, mut rx) = ws.split();
    let mut codec = ClientCodec::new(token(&subject), "teisync-load/1");
    let device = DeviceId::new_random();
    let send = |codec: &mut ClientCodec, m: Outgoing| Message::Binary(encode_frame(&codec.encode(m).unwrap()).into());
    let hello = Outgoing::Hello { device, schema: 1, cursors: vec![(space, Seq::ZERO)], account: None };
    tx.send(send(&mut codec, hello)).await.unwrap();
    let mut applied = Seq::ZERO;
    let mut pulling = false;
    let mut seq = 0u64;
    let mut in_flight: Option<Instant> = None;
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_EVERY, PING_EVERY);
    // Writers start at a random point of their interval, so writes spread evenly.
    let first = write_every.mul_f64(rand_unit(&device));
    let mut write = tokio::time::interval_at(tokio::time::Instant::now() + first, write_every);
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
                    Incoming::PushResult { .. } => {
                        if let Some(t) = in_flight.take() {
                            rtts.lock().await.push(t.elapsed().as_micros() as u64);
                            totals.acked.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Incoming::Changes { changes, .. } => {
                        pulling = false;
                        if let Some((last, _)) = changes.last() {
                            applied = applied.max(*last);
                        }
                        totals.delivered.fetch_add(changes.len() as u64, Ordering::Relaxed);
                    }
                    Incoming::Poke { seq: head, .. } if head > applied && !pulling => {
                        pulling = true;
                        totals.pulls.fetch_add(1, Ordering::Relaxed);
                        tx.send(send(&mut codec, Outgoing::Pull { space, after: applied })).await.unwrap();
                    }
                    Incoming::Error { .. } => {
                        totals.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            _ = ping.tick() => {
                tx.send(send(&mut codec, Outgoing::Ping)).await.unwrap();
            }
            _ = write.tick(), if writer && in_flight.is_none() => {
                if sh.stop_at.lock().await.is_none_or(|s| Instant::now() >= s) {
                    continue;
                }
                seq += 1;
                let change = ChangeSet {
                    change_id: ChangeId::new_random(),
                    space_id: space,
                    device_id: device,
                    device_seq: DeviceSeq(seq),
                    base_seq: applied,
                    hlc: Hlc::new(now_ms(), 0),
                    schema: 1,
                    mutation: None,
                    ops: vec![Op::Create {
                        coll: CollectionId(1),
                        rec: RecordId::new_v7(now_ms()),
                        fields: vec![(FieldTag(1), Value::Text(format!("a ride note {seq}")))],
                    }],
                };
                in_flight = Some(Instant::now());
                totals.pushed.fetch_add(1, Ordering::Relaxed);
                tx.send(send(&mut codec, Outgoing::Push { space, changes: vec![Envelope::Plain(change)], again: 0 })).await.unwrap();
            }
        }
    }
}

/// A number in [0, 1) from a device id, to spread start times without a random number generator.
fn rand_unit(d: &DeviceId) -> f64 {
    f64::from(u16::from_le_bytes([d.as_bytes()[14], d.as_bytes()[15]])) / 65536.0
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load test: run it on purpose, with --release and ulimit -n 65536 (see the file's docs)"]
#[allow(clippy::too_many_lines)] // one run, in order
async fn ten_thousand_devices_at_r1_scale() {
    let n = env("TEISYNC_R1_DEVICES", 10_000);
    let group = env("TEISYNC_R1_GROUP", 10).max(2);
    let writers = env("TEISYNC_R1_WRITERS", 1000).min(n);
    let write_every = Duration::from_millis(env("TEISYNC_R1_WRITE_MS", 5000));
    let active = Duration::from_secs(env("TEISYNC_R1_SECS", 60));
    let idle = Duration::from_secs(env("TEISYNC_R1_IDLE_SECS", 30));
    // Every rate limit well above this mix, so the run measures the server, not its limits.
    let extra = "[limits.push]\ntenant = { per_sec = 50000, burst = 50000 }\n[limits.pull]\ntenant = { per_sec = 50000, burst = 50000 }\n";
    let pool = std::env::var("TEISYNC_R1_POOL").ok().and_then(|v| v.parse().ok());
    let server = common::start_with(SCHEMA, &common::Options { extra, pool, ..common::Options::default() }).await;
    let pid = server.pid();
    let addr = server.addr.clone();
    let url = format!("ws://{addr}/v1/sync");

    // Groups of `group` devices, one readable space each, one account per device.
    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let subjects: Vec<String> = (0..n).map(|i| format!("r1-{run}-{i}")).collect();
    let started = Instant::now();
    let mut spaces = Vec::new();
    for chunk in subjects.chunks(group as usize) {
        let members: Vec<String> = chunk.iter().map(|s| format!(r#"{{"subject":"{s}","role":2}}"#)).collect();
        let body =
            format!(r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{}]}}"#, members.join(","));
        let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
        assert_eq!(status, 201, "{out}");
        let id: serde_json::Value = serde_json::from_str(&out).unwrap();
        spaces.push(id["id"].as_str().unwrap().parse::<SpaceId>().unwrap());
    }
    println!("r1: {} spaces of {group} created in {:.1?}", spaces.len(), started.elapsed());
    let (base_rss, _) = usage(pid);

    // Connect everyone, a hundred at a time (the kernel's accept queue is short on macOS).
    let (ready, mut ready_rx) = tokio::sync::mpsc::channel(n as usize);
    let sh = Arc::new(Shared {
        url,
        write_every,
        stop_at: Mutex::new(None),
        totals: Totals::default(),
        rtts: Mutex::new(Vec::new()),
        ready,
    });
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(n as usize);
    // Writers are spread over the groups: every `n / writers`-th device.
    let stride = (n / writers.max(1)).max(1);
    for (i, s) in subjects.iter().enumerate() {
        let space = spaces[i / group as usize];
        let writer = writers > 0 && (i as u64).is_multiple_of(stride) && (i as u64) / stride < writers;
        tasks.push(tokio::spawn(device(sh.clone(), s.clone(), space, writer)));
        if i % 100 == 99 {
            for _ in 0..100 {
                tokio::time::timeout(Duration::from_secs(60), ready_rx.recv()).await.unwrap().unwrap();
            }
        }
    }
    for _ in 0..(n % 100) {
        tokio::time::timeout(Duration::from_secs(60), ready_rx.recv()).await.unwrap().unwrap();
    }
    let connect = started.elapsed();

    // Idle: every device connected, nothing written; only pings.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (rss_idle, cpu0) = usage(pid);
    tokio::time::sleep(idle).await;
    let (rss_settled, cpu1) = usage(pid);
    let idle_cpu = (cpu1 - cpu0) / idle.as_secs_f64();

    // Active: the writers write every `write_every` for `active`.
    *sh.stop_at.lock().await = Some(Instant::now() + active);
    let t = Instant::now();
    tokio::time::sleep(active).await;
    let (rss_busy, cpu2) = usage(pid);
    let busy_cpu = (cpu2 - cpu1) / t.elapsed().as_secs_f64();
    // Let the last pushes and deliveries land.
    tokio::time::sleep(Duration::from_secs(3)).await;
    if let Ok(path) = std::env::var("TEISYNC_R1_METRICS_OUT") {
        let (_, _, text) = common::http_full(&server.metrics, "GET", "/metrics", &[], "").await;
        std::fs::write(path, text).unwrap();
    }
    let mut r = sh.rtts.lock().await.clone();
    r.sort_unstable();
    let totals = &sh.totals;
    let pushed = totals.pushed.load(Ordering::Relaxed);
    let acked = totals.acked.load(Ordering::Relaxed);
    let delivered = totals.delivered.load(Ordering::Relaxed);
    let expected = acked * (group - 1);
    let alive = tasks.iter().filter(|t| !t.is_finished()).count();

    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    println!("r1: {n} devices over WebSocket on localhost, groups of {group}, {writers} writers every {write_every:?}");
    println!("  connect + hello, all devices:      {connect:.1?} ({:.0}/s)", n as f64 / connect.as_secs_f64());
    println!(
        "  server memory: {:.0} MiB before; {:.0} MiB connected ({:.1} KiB per connection), {:.0} MiB after the idle \
         phase ({:.1} KiB per connection); {:.0} MiB busy",
        mib(base_rss),
        mib(rss_idle),
        rss_idle.saturating_sub(base_rss) as f64 / 1024.0 / n as f64,
        mib(rss_settled),
        rss_settled.saturating_sub(base_rss) as f64 / 1024.0 / n as f64,
        mib(rss_busy)
    );
    println!(
        "  server CPU: idle {:.1}% of a core ({:.2} ms/s per 1k connections), busy {:.1}% of a core",
        idle_cpu * 100.0,
        idle_cpu * 1000.0 / (n as f64 / 1000.0),
        busy_cpu * 100.0
    );
    println!(
        "  pushes: {pushed} sent, {acked} acknowledged ({:.0}/s); round trip p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        acked as f64 / active.as_secs_f64(),
        pct(&r, 0.5) as f64 / 1000.0,
        pct(&r, 0.95) as f64 / 1000.0,
        pct(&r, 0.99) as f64 / 1000.0,
        pct(&r, 1.0) as f64 / 1000.0
    );
    println!(
        "  fan-out: {delivered} of {expected} deliveries ({:.0}/s), {} pulls after pokes, {} errors; {alive}/{n} connections open; {} connect retries",
        delivered as f64 / active.as_secs_f64(),
        totals.pulls.load(Ordering::Relaxed),
        totals.errors.load(Ordering::Relaxed),
        totals.reconnects.load(Ordering::Relaxed)
    );
    assert_eq!(alive as u64, n, "every connection stayed open");
    assert_eq!(totals.errors.load(Ordering::Relaxed), 0);
    assert!(acked + writers >= pushed, "pushes went unanswered: {pushed} sent, {acked} acknowledged");
    assert!(delivered >= expected * 99 / 100, "deliveries missing: {delivered} of {expected}");
    for t in tasks {
        t.abort();
    }
    drop(server);
}
