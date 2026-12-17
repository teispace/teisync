//! Operating the binary: health and readiness probes, Prometheus metrics on their own listener, request ids, and
//! JSON logs whose lines carry the connection's span.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, Options, TENANT, http, http_full, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn get(addr: &str, path: &str) -> (u16, String, String) {
    http_full(addr, "GET", path, &[], "").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: probes, a sync, metrics, logs
async fn probes_metrics_request_ids_and_json_logs() {
    let opts = Options {
        extra: "[log]\nformat = \"json\"\n",
        rust_log: "warn,teisync_gateway=debug",
        logs: true,
        env: &[],
        pool: None,
    };
    let server = common::start_with(SCHEMA, &opts).await;
    let (addr, metrics) = (server.addr.clone(), server.metrics.clone());

    // Probes on both listeners; metrics only on their own.
    for a in [&addr, &metrics] {
        assert_eq!(get(a, "/healthz").await.0, 200);
        let (status, _, body) = get(a, "/readyz").await;
        assert_eq!((status, body.as_str()), (200, "ready"));
    }
    assert_eq!(get(&addr, "/metrics").await.0, 404, "metrics stay off the public listener");

    // Request ids: a sane one is kept, anything else is replaced.
    let (_, head, _) = http_full(&addr, "GET", "/healthz", &[("x-request-id", "probe-1")], "").await;
    assert!(head.to_ascii_lowercase().contains("x-request-id: probe-1"), "{head}");
    let (_, head, _) = http_full(&addr, "GET", "/healthz", &[("x-request-id", "no spaces allowed")], "").await;
    let id = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("x-request-id: ").map(str::to_owned));
    assert!(id.is_some_and(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit())), "{head}");

    // A device syncs one note.
    let user = common::subject("ops");
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let user_token = token(&user);
    let c =
        Client::open(Config::new(schema).token(user_token.clone()), WsTransport::new(format!("ws://{addr}/v1/sync")))
            .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    c.write(space, |w| w.create("note", [("body", "counted".into())])).unwrap();
    assert!(common::eventually(|| c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);

    let (status, head, text) = get(&metrics, "/metrics").await;
    assert_eq!(status, 200);
    assert!(head.contains("application/openmetrics-text"), "{head}");
    for want in [
        "teisync_connections_open 1",
        "teisync_connections_opened_total 1",
        "teisync_requests_total{op=\"hello\",outcome=\"ok\"} 1",
        "teisync_requests_total{op=\"push\",outcome=\"ok\"}",
        "teisync_push_changes_total{outcome=\"accepted\"} 1",
        "teisync_frames_total{direction=\"in\"}",
        "teisync_frame_bytes_total{direction=\"out\"}",
        "teisync_storage_seconds_count{op=\"commit\"}",
        "teisync_http_requests_total{route=\"/v1/admin/spaces\",method=\"POST\",status=\"201\"} 1",
        "teisync_http_request_seconds_count{route=\"/healthz\"}",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    assert!(!text.contains(&space.to_string()), "ids never become labels");
    // The database's size, sampled when the server starts.
    assert!(
        common::eventually_async(|| async {
            let text = get(&metrics, "/metrics").await.2;
            text.lines().any(|l| l.starts_with("teisync_storage_database_bytes ") && !l.ends_with(" 0"))
                && ["changes", "records", "outbox"].iter().all(|t| {
                    text.contains(&format!("teisync_storage_table_bytes{{table=\"{t}\"}}"))
                        && text.contains(&format!("teisync_storage_table_rows{{table=\"{t}\"}}"))
                })
        })
        .await,
        "storage size sampled"
    );

    // The device leaves: the connection is counted closed.
    drop(c);
    assert!(
        common::eventually_async(|| async {
            get(&metrics, "/metrics").await.2.contains("teisync_connections_closed_total{reason=\"client\"} 1")
        })
        .await,
        "closed by the client"
    );

    // JSON logs: one object per line, the connection's events inside its `conn` span, no tokens.
    let logs = server.stop_and_logs().await;
    let lines: Vec<serde_json::Value> =
        logs.lines().filter(|l| !l.is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let open = lines.iter().find(|v| v["fields"]["message"] == "connection open").expect("logged");
    assert_eq!(open["span"]["name"], "conn");
    assert!(open["span"]["id"].is_u64(), "{open}");
    assert!(lines.iter().any(|v| v["fields"]["message"] == "connection closed" && v["fields"]["reason"] == "client"));
    assert!(!logs.contains(&user_token), "tokens are never logged");
}

/// `teisync-server probe`, the image's health check: 0 when the server answers ready, 1 when nothing listens.
#[tokio::test]
async fn the_probe_subcommand_reports_readiness() {
    let server = common::start(SCHEMA).await;
    let probe = |addr: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server")).args(["probe", addr]).status().unwrap()
    };
    assert!(probe(&server.metrics).success());
    assert!(probe(&server.addr).success(), "the main listener answers /readyz too");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    assert!(!probe(&closed).success());
}
