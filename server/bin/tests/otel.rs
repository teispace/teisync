//! With `[otel]`, the server's spans reach an OpenTelemetry collector over OTLP/HTTP, and what's queued is flushed
//! when the server stops.
#![cfg(all(feature = "otel", unix))]
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// A collector that answers 200 to everything and reports each request line.
async fn collector() -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1 << 16];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let _ = tx.send(head.lines().next().unwrap_or_default().to_owned());
                // Drain the rest of the body before answering, so the client sees a clean exchange.
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            });
        }
    });
    (format!("http://{addr}"), rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spans_reach_the_collector_and_are_flushed_on_stop() {
    let (endpoint, mut requests) = collector().await;
    let extra = format!("[otel]\nendpoint = \"{endpoint}\"\nsample_ratio = 1.0\n");
    let opts = common::Options { extra: &extra, rust_log: "info", ..Default::default() };
    let mut server = common::start_with(SCHEMA, &opts).await;

    // A few requests, so there are spans to export.
    for _ in 0..3 {
        let (status, _) = common::http(&server.addr, "GET", "/v1/admin/spaces?tenant=x", common::ADMIN, "").await;
        assert!(status < 500, "{status}");
    }
    // Stopping flushes the batch even before its timer fires.
    assert!(server.terminate(Duration::from_secs(20)).await.is_some_and(|s| s.success()), "a clean stop");

    let line = tokio::time::timeout(Duration::from_secs(10), requests.recv()).await.unwrap().unwrap();
    assert!(line.starts_with("POST /v1/traces "), "{line}");
}
