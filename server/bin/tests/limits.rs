//! Limits from `[limits]`: a push rate per connection, an HTTP rate per account, the change size, the JSON body
//! size and the spaces an account may create. Refusals carry the `quota` kind and how long to wait.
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

const LIMITS: &str = r"
[limits]
max_change_bytes = 2048
max_body_bytes = 8192
max_spaces_per_account = 1
[limits.push]
connection = { per_sec = 1, burst = 1 }
[limits.http]
account = { per_sec = 1, burst = 3 }
";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_refuse_with_a_kind_and_a_wait() {
    let server = common::start_with(SCHEMA, &Options { extra: LIMITS, ..Options::default() }).await;
    let addr = server.addr.clone();
    let users: Vec<String> = (0..3).map(|_| common::subject("limits")).collect();

    // Spaces per account: one; a retry of the same create still answers.
    let user = token(&users[0]);
    let auth = format!("Bearer {user}");
    let hdr = [("Authorization", auth.as_str())];
    let (a, b) = (SpaceId::new_v7(1), SpaceId::new_v7(1));
    let create = |s: SpaceId| format!(r#"{{"id":"{s}","kind":"notes"}}"#);
    assert_eq!(http_full(&addr, "POST", "/v1/spaces", &hdr, &create(a)).await.0, 201);
    let (status, _, body) = http_full(&addr, "POST", "/v1/spaces", &hdr, &create(b)).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains(r#""kind":"quota""#), "{body}");
    assert_eq!(http_full(&addr, "POST", "/v1/spaces", &hdr, &create(a)).await.0, 200);

    // The account's HTTP rate (burst 3) is spent: 429, Retry-After in seconds, the wait in the body.
    let (status, head, body) = http_full(&addr, "POST", "/v1/spaces", &hdr, &create(a)).await;
    assert_eq!(status, 429, "{body}");
    assert!(head.to_ascii_lowercase().contains("retry-after: 1"), "{head}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["kind"], "quota");
    assert!((1..=1000).contains(&v["retry_after_ms"].as_u64().unwrap()), "{v}");
    // Another account has its own bucket.
    let other = format!("Bearer {}", token(&users[1]));
    let c = SpaceId::new_v7(1);
    assert_eq!(http_full(&addr, "POST", "/v1/spaces", &[("Authorization", other.as_str())], &create(c)).await.0, 201);

    // A readable space for syncing.
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{}","role":1}}]}}"#,
        users[2]
    );
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = v["id"].as_str().unwrap().parse().unwrap();

    // A JSON body over max_body_bytes is refused before it is read whole.
    let ops = format!(r#"[{{"op":"create","collection":"note","fields":{{"body":"{}"}}}}]"#, "x".repeat(10_000));
    let huge = format!(r#"{{"tenant":"{TENANT}","ops":{ops}}}"#);
    let (status, body) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &huge).await;
    assert_eq!(status, 413, "{body}");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let client =
        Client::open(Config::new(schema).token(token(&users[2])), WsTransport::new(format!("ws://{addr}/v1/sync")))
            .unwrap();
    client.start();
    tokio::time::timeout(Duration::from_secs(5), client.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // Too large a change is refused for good; the device's other changes go on.
    let big = "x".repeat(4096);
    client.write(space, |w| w.create("note", [("body", big.as_str().into())])).unwrap();
    assert!(common::eventually(|| client.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);
    let refused = client.read(teisync::Store::couldnt_sync).unwrap();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(format!("{refused:?}").contains("too_large"), "{refused:?}");

    // One push a second per connection: the next push is refused with a wait, the device comes back after it
    // and its change goes through.
    client.write(space, |w| w.create("note", [("body", "later".into())])).unwrap();
    let synced = async {
        while !client.read(|s| s.pending(space, 10)).unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(10), synced).await.is_err() {
        let st = *client.status().borrow();
        let pending = client.read(|s| s.pending(space, 10)).unwrap();
        let refused = client.read(teisync::Store::couldnt_sync).unwrap();
        let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
        let counters: Vec<&str> = text
            .lines()
            .filter(|l| {
                l.starts_with("teisync_limited")
                    || l.starts_with("teisync_push")
                    || l.starts_with("teisync_errors")
                    || l.starts_with("teisync_connections")
            })
            .collect();
        panic!(
            "the change didn't sync in 10 s: status {st:?}, {} pending, {} refused\n{}",
            pending.len(),
            refused.len(),
            counters.join(
                "
"
            )
        );
    }
    let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    for want in [
        "teisync_limited_total{op=\"push\",scope=\"connection\"}",
        "teisync_limited_total{op=\"http\",scope=\"account\"} 1",
        "teisync_errors_total{kind=\"quota\"}",
        "teisync_push_changes_total{outcome=\"rejected\"} 1",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
}
