//! The rate-limit load test (#192): honest devices push at a steady pace while one account floods the node with
//! pushes from many connections at once, and with API requests. The flood is held to its account's rate (the
//! defaults of `[limits]`), and the honest devices' push round trips stay what they were before it.
//!
//! The devices speak the sync protocol directly, as in `load_r1.rs`. Ignored by default; run it with release builds:
//!
//! ```sh
//! ulimit -n 16384
//! cargo test -p teisync-server --release --test load_limits -- --ignored --nocapture
//! ```
//!
//! Knobs: `TEISYNC_LIM_HONEST` (500 devices, one account each, every one a writer), `TEISYNC_LIM_WRITE_MS` (1000:
//! each honest device's interval), `TEISYNC_LIM_FLOODERS` (50 connections of the one abusive account),
//! `TEISYNC_LIM_HTTP` (8 connections flooding the API as that account), `TEISYNC_LIM_SECS` (15: each phase).
//! It prints the honest round trips alone and during the flood, what the flood got through and the server's CPU
//! (`docs/benchmarks.md` has the numbers).
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, clippy::cast_precision_loss)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, http_full, token};
use futures_util::{SinkExt, StreamExt};
use teisync_client::{Envelope, Incoming, Outgoing};
use teisync_foundation::{
    ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, FieldTag, Hlc, RecordId, Seq, SpaceId, Value,
};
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

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// The server process's CPU time so far (seconds), from `ps`.
fn cpu(pid: u32) -> f64 {
    let out = std::process::Command::new("ps").args(["-o", "time=", "-p", &pid.to_string()]).output().unwrap();
    let time = String::from_utf8(out.stdout).unwrap();
    let time = time.trim();
    let (days, rest) = time.split_once('-').map_or((0.0, time), |(d, r)| (d.parse().unwrap(), r));
    days * 86_400.0 + rest.split(':').fold(0.0, |acc, p| acc * 60.0 + p.parse::<f64>().unwrap())
}

fn pct(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() { 0.0 } else { sorted[((sorted.len() - 1) as f64 * p).round() as usize] as f64 / 1000.0 }
}

#[derive(Default)]
struct Counts {
    acked: AtomicU64,
    refused: AtomicU64,
    errors: AtomicU64,
}

/// The phase honest round trips are recorded in: 0 alone, 1 during the flood, anything else not at all.
struct Shared {
    url: String,
    phase: AtomicU64,
    stop: AtomicBool,
    rtts: [Mutex<Vec<u64>>; 2],
    honest: Counts,
    flood: Counts,
}

fn push(space: SpaceId, device: DeviceId, seq: u64) -> Outgoing {
    let change = ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: device,
        device_seq: DeviceSeq(seq),
        base_seq: Seq::ZERO,
        hlc: Hlc::new(now_ms(), 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Create {
            coll: CollectionId(1),
            rec: RecordId::new_v7(now_ms()),
            fields: vec![(FieldTag(1), Value::Text(format!("note {seq}")))],
        }],
    };
    Outgoing::Push { space, changes: vec![Envelope::Plain(change)], again: 0 }
}

/// One connection: says hello, then pushes every `every` and waits for each answer (honest), or pushes without
/// waiting (`every` zero: the flood).
async fn device(
    sh: Arc<Shared>,
    subject: String,
    space: SpaceId,
    every: Duration,
    ready: tokio::sync::mpsc::Sender<()>,
) {
    let honest = !every.is_zero();
    let mut req = sh.url.as_str().into_client_request().unwrap();
    req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_static("teisync.v1"));
    let ws = loop {
        match tokio_tungstenite::connect_async(req.clone()).await {
            Ok((ws, _)) => break ws,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    let (mut tx, mut rx) = ws.split();
    let mut codec = ClientCodec::new(token(&subject), "teisync-load/1");
    let device = DeviceId::new_random();
    let frame = |codec: &mut ClientCodec, m: Outgoing| Message::Binary(encode_frame(&codec.encode(m).unwrap()).into());
    tx.send(frame(&mut codec, Outgoing::Hello { device, schema: 1, cursors: vec![], account: None })).await.unwrap();
    // Until Welcome.
    while let Some(Ok(msg)) = rx.next().await {
        let Message::Binary(b) = msg else { continue };
        if let Ok(Some(Incoming::Welcome { .. })) = codec.decode(decode_frame(&b).unwrap()) {
            break;
        }
    }
    let _ = ready.send(()).await;
    let counts = if honest { &sh.honest } else { &sh.flood };
    let mut seq = 0u64;
    let mut sent_at: Option<(Instant, u64)> = None;
    // Honest devices start at a point of their interval of their own, so writes spread evenly.
    let first = every.mul_f64(f64::from(device.as_bytes()[0]) / 256.0);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + first, every.max(Duration::from_millis(1)));
    loop {
        tokio::select! {
            msg = rx.next() => {
                let Some(Ok(Message::Binary(b))) = msg else {
                    if sh.stop.load(Ordering::Relaxed) { return }
                    continue;
                };
                match codec.decode(decode_frame(&b).unwrap()) {
                    Ok(Some(Incoming::PushResult { .. })) => {
                        counts.acked.fetch_add(1, Ordering::Relaxed);
                        if let Some((t, phase)) = sent_at.take()
                            && phase < 2
                        {
                            sh.rtts[phase as usize].lock().await.push(t.elapsed().as_micros() as u64);
                        }
                    }
                    Ok(Some(Incoming::Error { kind: ErrorKind::Quota, .. })) => {
                        counts.refused.fetch_add(1, Ordering::Relaxed);
                        sent_at = None;
                    }
                    Ok(Some(Incoming::Error { .. })) => {
                        counts.errors.fetch_add(1, Ordering::Relaxed);
                        sent_at = None;
                    }
                    _ => {}
                }
            }
            _ = tick.tick(), if !honest || sent_at.is_none() => {
                if sh.stop.load(Ordering::Relaxed) {
                    return;
                }
                if !honest && sh.phase.load(Ordering::Relaxed) != 1 {
                    continue;
                }
                seq += 1;
                if honest {
                    sent_at = Some((Instant::now(), sh.phase.load(Ordering::Relaxed)));
                }
                if tx.send(frame(&mut codec, push(space, device, seq))).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A readable space with these members.
async fn space(addr: &str, subjects: &[String]) -> SpaceId {
    let members: Vec<String> = subjects.iter().map(|s| format!(r#"{{"subject":"{s}","role":2}}"#)).collect();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{}]}}"#, members.join(","));
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let id: serde_json::Value = serde_json::from_str(&out).unwrap();
    id["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load test: run it with --release --ignored"]
#[allow(clippy::too_many_lines)] // one run, in order
async fn one_flooding_account_doesnt_slow_the_others() {
    let honest = env("TEISYNC_LIM_HONEST", 500);
    let every = Duration::from_millis(env("TEISYNC_LIM_WRITE_MS", 1000));
    let flooders = env("TEISYNC_LIM_FLOODERS", 50);
    let http_flooders = env("TEISYNC_LIM_HTTP", 8);
    let phase = Duration::from_secs(env("TEISYNC_LIM_SECS", 15));
    // The defaults of [limits], but for the honest accounts' tenant-wide pushes, which together pass 2000/s
    // only when TEISYNC_LIM_HONEST and the interval say so.
    let server = common::start(SCHEMA).await;
    let pid = server.pid();
    let addr = server.addr.clone();
    let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let subjects: Vec<String> = (0..honest).map(|i| format!("lim-{run}-{i}")).collect();
    let abuser = format!("lim-{run}-abuser");
    let mut spaces = Vec::new();
    for chunk in subjects.chunks(10) {
        spaces.push(space(&addr, chunk).await);
    }
    let abuser_space = space(&addr, std::slice::from_ref(&abuser)).await;

    let sh = Arc::new(Shared {
        url: format!("ws://{addr}/v1/sync"),
        phase: AtomicU64::new(2),
        stop: AtomicBool::new(false),
        rtts: [Mutex::new(Vec::new()), Mutex::new(Vec::new())],
        honest: Counts::default(),
        flood: Counts::default(),
    });
    let (ready, mut ready_rx) = tokio::sync::mpsc::channel(1024);
    let mut tasks = Vec::new();
    for (i, s) in subjects.iter().enumerate() {
        tasks.push(tokio::spawn(device(sh.clone(), s.clone(), spaces[i / 10], every, ready.clone())));
        if i % 100 == 99 {
            for _ in 0..100 {
                ready_rx.recv().await.unwrap();
            }
        }
    }
    for _ in 0..(honest % 100) {
        ready_rx.recv().await.unwrap();
    }
    // The abusive account's connections: its connects are limited too (account 10/s, burst 100), so they come in
    // at that pace, as a device that obeys the wait would.
    for _ in 0..flooders {
        tasks.push(tokio::spawn(device(sh.clone(), abuser.clone(), abuser_space, Duration::ZERO, ready.clone())));
    }

    // Alone.
    tokio::time::sleep(Duration::from_secs(2)).await;
    sh.phase.store(0, Ordering::Relaxed);
    let c0 = cpu(pid);
    tokio::time::sleep(phase).await;
    let c1 = cpu(pid);
    let honest_alone = sh.honest.acked.load(Ordering::Relaxed);

    // During the flood: pushes from every flooding connection without waiting, and API requests.
    let flood_connected = (0..flooders).filter(|_| ready_rx.try_recv().is_ok()).count();
    sh.phase.store(1, Ordering::Relaxed);
    let (http_ok, http_refused) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let auth = format!("Bearer {}", token(&abuser));
    let until = Instant::now() + phase;
    let api: Vec<_> = (0..http_flooders)
        .map(|_| {
            let (addr, auth, ok, refused) = (addr.clone(), auth.clone(), http_ok.clone(), http_refused.clone());
            tokio::spawn(async move {
                while Instant::now() < until {
                    match http_full(&addr, "GET", "/v1/devices", &[("Authorization", auth.as_str())], "").await.0 {
                        200 => ok.fetch_add(1, Ordering::Relaxed),
                        _ => refused.fetch_add(1, Ordering::Relaxed),
                    };
                }
            })
        })
        .collect();
    tokio::time::sleep(phase).await;
    let c2 = cpu(pid);
    sh.phase.store(2, Ordering::Relaxed);
    for a in api {
        a.await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    sh.stop.store(true, Ordering::Relaxed);
    let (_, _, metrics) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;

    let mut alone = sh.rtts[0].lock().await.clone();
    let mut during = sh.rtts[1].lock().await.clone();
    alone.sort_unstable();
    during.sort_unstable();
    let secs = phase.as_secs_f64();
    let (flood_acked, flood_refused) =
        (sh.flood.acked.load(Ordering::Relaxed), sh.flood.refused.load(Ordering::Relaxed));
    println!(
        "limits: {honest} honest devices pushing every {every:?}; one account flooding from {flooders} connections and {http_flooders} API loops"
    );
    for (name, r, c) in [("alone", &alone, c1 - c0), ("during the flood", &during, c2 - c1)] {
        println!(
            "  honest pushes {name}: {} answered ({:.0}/s), round trip p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms; server CPU {:.0}% of a core",
            r.len(),
            r.len() as f64 / secs,
            pct(r, 0.5),
            pct(r, 0.95),
            pct(r, 0.99),
            pct(r, 1.0),
            c / secs * 100.0
        );
    }
    println!(
        "  flood: {flood_connected}/{flooders} connections in at the start; pushes {flood_acked} answered ({:.0}/s), {flood_refused} refused; API {} answered, {} refused",
        flood_acked as f64 / secs,
        http_ok.load(Ordering::Relaxed),
        http_refused.load(Ordering::Relaxed)
    );
    for line in metrics
        .lines()
        .filter(|l| l.starts_with("teisync_rate_limited_total") || l.starts_with("teisync_limited_total"))
    {
        println!("  {line}");
    }
    assert_eq!(sh.honest.refused.load(Ordering::Relaxed), 0, "an honest device was refused");
    assert_eq!(sh.honest.errors.load(Ordering::Relaxed), 0);
    assert!(honest_alone > 0 && !during.is_empty());
    // The account's push rate (50/s, burst 200) held: a little slack for pushes answered around the phase's ends.
    assert!(flood_acked as f64 <= 200.0 + 50.0 * (secs + 4.0), "{flood_acked} flood pushes answered");
    assert!(
        pct(&during, 0.95) <= pct(&alone, 0.95) * 3.0 + 50.0,
        "honest p95 went from {} to {} ms",
        pct(&alone, 0.95),
        pct(&during, 0.95)
    );
    for t in tasks {
        t.abort();
    }
}
