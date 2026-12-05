//! Graceful shutdown on SIGTERM: not ready first, then devices are sent elsewhere and the process exits cleanly
//! within the drain deadline.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Options, http_full, token};
use teisync::{Client, Config, Schema, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_and_exits() {
    let extra = "[shutdown]\ndelay_secs = 1\ndrain_secs = 5\n";
    let mut server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).token(token(&common::subject("shutdown"))),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    assert_eq!(http_full(&addr, "GET", "/readyz", &[], "").await.0, 200);

    // SIGTERM in the background; meanwhile the delay keeps accepting but reports not ready.
    let probe = tokio::spawn({
        let addr = addr.clone();
        async move {
            for _ in 0..50 {
                let (status, _, body) = http_full(&addr, "GET", "/readyz", &[], "").await;
                if status == 503 {
                    return body;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("never reported not ready");
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let exit = server.terminate(Duration::from_secs(10));
    let (exit, body) = tokio::join!(exit, probe);
    assert!(body.unwrap().contains("draining"));
    assert!(exit.expect("exited within the deadline").success());
    assert_ne!(*status.borrow_and_update(), SyncStatus::Live, "the device was sent elsewhere");
    assert!(tokio::net::TcpStream::connect(&addr).await.is_err(), "no longer listening");
}
