//! A small load test of the real binary: N devices on WebSocket, one shared space, SQLite storage.
//!
//! Ignored by default (it takes seconds, not milliseconds). Run it with release builds:
//!
//! ```sh
//! cargo test -p teisync-server --release --test load -- --ignored --nocapture
//! TEISYNC_LOAD_DEVICES=64 TEISYNC_LOAD_WRITES=100 cargo test -p teisync-server --release --test load -- --ignored --nocapture
//! ```
//!
//! It measures two things and prints them (`docs/benchmarks.md` has the numbers):
//! - fan-out latency: one device writes a note; the time until every other device has it (p50, p95, max);
//! - throughput: every device writes `TEISYNC_LOAD_WRITES` notes, one per transaction, all at once; the time until
//!   every device holds every note.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn notes(c: &Client, space: SpaceId) -> usize {
    c.read(|s| s.list(space, "note", false)).unwrap().len()
}

/// Waits until every device holds `n` notes; panics after `limit`.
async fn converge(devices: &[Client], space: SpaceId, n: usize, limit: Duration) {
    let start = Instant::now();
    while !devices.iter().all(|c| notes(c, space) >= n) {
        assert!(start.elapsed() < limit, "devices didn't converge on {n} notes within {limit:?}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load test: run it on purpose, with --release (see the file's docs)"]
async fn devices_push_and_pull_under_load() {
    let (n_devices, writes, rounds) =
        (env("TEISYNC_LOAD_DEVICES", 32), env("TEISYNC_LOAD_WRITES", 50), env("TEISYNC_LOAD_ROUNDS", 50));
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();

    // One rider per device, all members of one space.
    let riders: Vec<String> = (0..n_devices).map(|i| format!("load-{i}-{}", uuid::Uuid::new_v4())).collect();
    let members: Vec<String> = riders.iter().map(|r| format!(r#"{{"subject":"{r}","role":1}}"#)).collect();
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{}]}}"#, members.join(","));
    let (status, reply) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{reply}");
    let id: serde_json::Value = serde_json::from_str(&reply).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let started = Instant::now();
    let devices: Vec<Client> = riders
        .iter()
        .map(|r| Client::open(Config::new(schema.clone()).token(token(r)), WsTransport::new(&url)).unwrap())
        .collect();
    for c in &devices {
        c.start();
    }
    for c in &devices {
        tokio::time::timeout(Duration::from_secs(30), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let connect = started.elapsed();

    // Fan-out latency: one write at a time, round robin over the devices.
    let mut lat = Vec::with_capacity(rounds);
    for i in 0..rounds {
        let t = Instant::now();
        devices[i % n_devices].write(space, |w| w.create("note", [("body", format!("round {i}").into())])).unwrap();
        converge(&devices, space, i + 1, Duration::from_secs(30)).await;
        lat.push(t.elapsed());
    }
    lat.sort();

    // Throughput: every device writes at once.
    let t = Instant::now();
    std::thread::scope(|s| {
        for (d, c) in devices.iter().enumerate() {
            s.spawn(move || {
                for i in 0..writes {
                    c.write(space, |w| w.create("note", [("body", format!("device {d} note {i}").into())])).unwrap();
                }
            });
        }
    });
    let written = t.elapsed();
    let total = rounds + n_devices * writes;
    converge(&devices, space, total, Duration::from_secs(300)).await;
    let all = t.elapsed();
    let changes = n_devices * writes;

    println!("load: {n_devices} devices, one space, SQLite, WebSocket on localhost");
    println!("  connect + handshake, all devices:       {connect:.2?}");
    println!(
        "  fan-out of one write to every device:   p50 {:.2?}, p95 {:.2?}, max {:.2?} ({rounds} rounds)",
        pct(&lat, 0.5),
        pct(&lat, 0.95),
        pct(&lat, 1.0)
    );
    println!("  {changes} writes ({writes} per device), local commit: {written:.2?}");
    println!(
        "  every device holds every note after:    {all:.2?} ({:.0} changes/s accepted, {:.0} change deliveries/s)",
        changes as f64 / all.as_secs_f64(),
        (changes * n_devices) as f64 / all.as_secs_f64()
    );
    drop(devices);
    drop(server);
}
