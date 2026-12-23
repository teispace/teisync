//! How long a new device takes to bring down a large readable space (#164: is a server-built SQLite file worth
//! serving instead?). The backend writes `TEISYNC_BOOT_RECORDS` notes into one readable space, `TEISYNC_BOOT_BATCH`
//! a change; then a new device with a file database signs in as the space's member and syncs until it holds them
//! all. It prints the time, the rate, the pulls it took and the device database's size.
//!
//! Ignored by default; run it with a release build:
//!
//! ```sh
//! cargo test -p teisync-server --release --test load_bootstrap -- --ignored --nocapture
//! ```
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout, clippy::cast_precision_loss)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, Schema, SpaceId, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text" }, body = { tag = 2, type = "text" }, stars = { tag = 3, type = "i64", merge = "counter" } }
"#;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// `name`'s value in the server's /metrics, 0 when missing.
fn metric(metrics: &str, name: &str) -> f64 {
    metrics
        .lines()
        .find(|l| l.starts_with(name))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.0)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load test: run it on purpose, with --release (see the file's docs)"]
async fn a_new_device_brings_down_a_large_space() {
    let n = env("TEISYNC_BOOT_RECORDS", 20_000);
    let batch = env("TEISYNC_BOOT_BATCH", 10).max(1);
    let extra = "[limits.admin]\ntenant = { per_sec = 100000, burst = 100000 }\n\
                 [limits.pull]\ntenant = { per_sec = 100000, burst = 100000 }\n\
                 account = { per_sec = 100000, burst = 100000 }\ndevice = { per_sec = 100000, burst = 100000 }\n\
                 connection = { per_sec = 100000, burst = 100000 }\n";
    let server = common::start_with(SCHEMA, &common::Options { extra, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let member = "boot-member";
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"team","mode":"readable","members":[{{"subject":"{member}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let started = Instant::now();
    let body_text = "a note's body, about two hundred bytes long once it is repeated a few times. ".repeat(3);
    let mut written = 0;
    while written < n {
        let ops: Vec<String> = (written..(written + batch).min(n))
            .map(|i| {
                let id = uuid::Uuid::now_v7();
                format!(
                    r#"{{"op":"create","collection":"note","id":"{id}","fields":{{"title":"note {i}","body":"{body_text}","stars":{}}}}}"#,
                    i % 5
                )
            })
            .collect();
        written += ops.len() as u64;
        let req = format!(r#"{{"tenant":"{TENANT}","ops":[{}]}}"#, ops.join(","));
        let (status, out) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &req).await;
        assert_eq!(status, 201, "{out}");
    }
    let wrote = started.elapsed();
    let (_, _, before) = common::http_full(&server.metrics, "GET", "/metrics", &[], "").await;

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let db = server.dir.join("device.db");
    let url = format!("ws://{addr}/v1/sync");
    let c = Client::open(Config::new(schema).path(&db).token(token(member)), WsTransport::new(&url)).unwrap();
    let count = |c: &Client| -> u64 {
        match c.read(|s| s.query("SELECT count(*) FROM c_note", &[])).unwrap().first().and_then(|r| r.first()) {
            Some(Value::I64(k)) => *k as u64,
            _ => 0,
        }
    };
    let started = Instant::now();
    c.start();
    while count(&c) < n {
        assert!(started.elapsed() < Duration::from_secs(1800), "{} of {n} after 30 min", count(&c));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = started.elapsed();
    c.stop();
    let (_, _, after) = common::http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    let pulls = metric(&after, "teisync_requests_total{op=\"pull\",outcome=\"ok\"}")
        - metric(&before, "teisync_requests_total{op=\"pull\",outcome=\"ok\"}");
    let pages = metric(&after, "teisync_snapshot_pages_total") - metric(&before, "teisync_snapshot_pages_total");
    // The live database, its pages in use (WAL frames not yet written back included), not the WAL's high-water mark.
    let sql = "SELECT (p.page_count - f.freelist_count) * s.page_size FROM pragma_page_count() AS p, \
               pragma_freelist_count() AS f, pragma_page_size() AS s";
    let size = match c.read(|s| s.query(sql, &[])).unwrap().first().and_then(|r| r.first()) {
        Some(Value::I64(b)) => *b as u64,
        other => panic!("database size: {other:?}"),
    };
    println!(
        "bootstrap: {n} notes in one readable space, {batch} a change ({} changes), written in {wrote:.1?}",
        n.div_ceil(batch)
    );
    println!(
        "  new device: all {n} in {took:.1?} ({:.0} records/s), {pulls:.0} pulls, {pages:.0} snapshot pages; device database {:.1} MiB",
        n as f64 / took.as_secs_f64(),
        size as f64 / (1024.0 * 1024.0)
    );
}
