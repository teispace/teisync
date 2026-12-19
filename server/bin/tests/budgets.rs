//! The live budget (design §1: a change on one online device visible on another in under 1 s p95), for the
//! budgets gate (docs/benchmarks.md, "Budgets"): two SDK clients with stores on files, on WebSocket to the real
//! binary on SQLite on localhost. One writes a note; the time until the other holds it.
//!
//! Ignored by default. The gate runs it with release builds and collects what it writes:
//!
//! ```sh
//! TEISYNC_BUDGETS_OUT=target/budgets cargo test -p teisync-server --release --test budgets -- --ignored --nocapture
//! ```
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{ADMIN, Options, TENANT, http, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// The trips push back to back, far faster than a device writes, and the default push rate (20 a second per
/// connection after a burst of 100) would hold one in every ~20 back for its retry-after (~1 s). What is measured is
/// how long a change takes to arrive, so this test lifts the push rates.
const NO_PUSH_LIMITS: &str = "
[limits.push]
connection = { per_sec = 1000000, burst = 1000000 }
device = { per_sec = 1000000, burst = 1000000 }
account = { per_sec = 1000000, burst = 1000000 }
";

/// Rounds; the gate judges the median of their p95s.
const ROUNDS: usize = 5;
/// Round trips per round (after 20 untimed ones).
const TRIPS: usize = 100;

/// The `p` quantile of `xs`, nearest rank (as `teisync_bench::budgets::quantile`).
fn quantile(xs: &[f64], p: f64) -> f64 {
    let mut v = xs.to_vec();
    v.sort_by(f64::total_cmp);
    v[((p * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

/// Where this ran, as `teisync_bench::budgets::source` says it (this crate doesn't depend on the bench crate).
fn source() -> String {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    match (env("GITHUB_RUN_ID"), env("GITHUB_SHA")) {
        (Some(run), Some(sha)) => format!(
            "CI {} {} (run {run}, {})",
            env("RUNNER_OS").unwrap_or_default(),
            env("RUNNER_ARCH").unwrap_or_default(),
            sha.get(..8).unwrap_or(&sha)
        ),
        _ => format!("local {}-{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

/// One note from `from` until `to` holds it, in ms.
async fn trip(from: &Client, to: &Client, space: SpaceId, i: usize) -> f64 {
    let mut changed = to.changes();
    let t = Instant::now();
    let (id, _) = from.write(space, |w| w.create("note", [("body", format!("trip {i}").into())])).unwrap();
    let arrived = async {
        while to.read(|s| s.get(space, "note", id)).unwrap().is_none() {
            match changed.recv().await {
                // A change (maybe to something else), or so many that some were dropped: look again.
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("the receiving client closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), arrived)
        .await
        .unwrap_or_else(|_| panic!("trip {i} didn't arrive within 10 s"));
    t.elapsed().as_secs_f64() * 1000.0
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement for the budgets gate: run it with --release (see the file's docs)"]
async fn live_latency_p95() {
    let server = common::start_with(SCHEMA, &Options { extra: NO_PUSH_LIMITS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let users = [common::subject("budget-a"), common::subject("budget-b")];
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{}","role":1}},{{"subject":"{}","role":1}}]}}"#,
        users[0], users[1]
    );
    let (status, reply) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{reply}");
    let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
    let space: SpaceId = reply["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let devices: Vec<Client> = users
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let config = Config::new(schema.clone()).path(server.dir.join(format!("device-{i}.db"))).token(token(u));
            Client::open(config, WsTransport::new(&url)).unwrap()
        })
        .collect();
    for c in &devices {
        c.start();
        tokio::time::timeout(Duration::from_secs(30), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let (a, b) = (&devices[0], &devices[1]);

    for i in 0..20 {
        trip(a, b, space, i).await;
    }
    let mut rounds = Vec::with_capacity(ROUNDS);
    for r in 0..ROUNDS {
        let mut times = Vec::with_capacity(TRIPS);
        for i in 0..TRIPS {
            times.push(trip(a, b, space, (r + 1) * 1000 + i).await);
        }
        rounds.push(quantile(&times, 0.95));
        println!(
            "live round {r}: p50 {:.2} ms, p95 {:.2} ms, max {:.2} ms",
            quantile(&times, 0.5),
            quantile(&times, 0.95),
            quantile(&times, 1.0)
        );
    }
    let median = quantile(&rounds, 0.5);
    println!("live_p95: {median:.3} ms (rounds {rounds:.3?})");

    // The budgets gate reads every results file in this directory (`teisync_bench::budgets::Measured` per metric);
    // a relative path is from the repository root.
    if let Some(dir) = std::env::var_os("TEISYNC_BUDGETS_OUT") {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = serde_json::json!({ "live_p95": { "value": median, "rounds": rounds, "source": source() } });
        std::fs::write(dir.join("live.json"), serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    }
    drop(devices);
    drop(server);
}
