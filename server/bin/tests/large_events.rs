//! Large events, read and leased through the admin API. In a file of its own: on MySQL and Postgres the tests of one
//! file share a database at the same time, and each test's server delivers every feed's events, so this one would take
//! those `event_feeds.rs` counts.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, TENANT, http};
use serde_json::{Value, json};
use teisync::SpaceId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn call(addr: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let text = if body.is_null() { String::new() } else { body.to_string() };
    let (status, out) = http(addr, method, path, ADMIN, &text).await;
    // Axum's own refusals (a body that doesn't parse) are plain text.
    (status, if out.is_empty() { Value::Null } else { serde_json::from_str(&out).unwrap_or(Value::String(out)) })
}

async fn create(addr: &str, kind: &str, member: &str) -> SpaceId {
    let body =
        json!({ "tenant": TENANT, "kind": kind, "mode": "readable", "members": [{ "subject": member, "role": 1 }] });
    let (status, out) = call(addr, "POST", "/v1/admin/spaces", &body).await;
    assert_eq!(status, 201, "{out}");
    out["id"].as_str().unwrap().parse().unwrap()
}

/// Large events come a few MiB a page: `next` goes on until the last one, and leases until none is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_events_are_read_and_leased_to_the_last() {
    // 60 KiB each: an event carries 64 KiB of values at most.
    const EVENTS: usize = 160;
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let space = create(&addr, "notes", &common::subject("large")).await;
    let feed = format!("large-{}", uuid::Uuid::new_v4().simple());
    let spec = json!({ "kind": "pull", "tenant": TENANT, "kinds": ["record.*"], "values": ["note"], "spaces": [space.to_string()] });
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), &spec).await;
    assert_eq!(status, 201, "{out}");
    for from in (0..EVENTS).step_by(10) {
        let ops: Vec<_> = (from..from + 10)
            .map(|n| {
                json!({ "op": "create", "collection": "note", "id": teisync::RecordId::new_v7(n as u64 + 1).to_string(),
                    "fields": { "body": "x".repeat(60 << 10) } })
            })
            .collect();
        let body = json!({ "tenant": TENANT, "ops": ops });
        let (status, out) = call(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), &body).await;
        assert_eq!(status, 201, "{out}");
    }

    let (mut after, mut pages) = (0, Vec::new());
    loop {
        let path = format!("/v1/admin/events/{feed}?limit=1000&after={after}");
        let (status, out) = call(&addr, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200);
        pages.push(out["events"].as_array().unwrap().len());
        let Some(next) = out["next"].as_u64() else { break };
        after = next;
    }
    assert_eq!((pages.iter().sum::<usize>(), pages.len()), (EVENTS, 2), "{pages:?}");

    let mut leased = Vec::new();
    loop {
        let (status, out) =
            call(&addr, "POST", &format!("/v1/admin/events/{feed}/lease"), &json!({ "limit": 1000 })).await;
        assert_eq!(status, 200);
        let events: Vec<_> = out["events"].as_array().unwrap().iter().map(|e| e["pos"].clone()).collect();
        if events.is_empty() {
            break;
        }
        leased.push(events.len());
        let ack = json!({ "events": events });
        assert_eq!(call(&addr, "POST", &format!("/v1/admin/events/{feed}/ack"), &ack).await.0, 200);
    }
    assert_eq!((leased.iter().sum::<usize>(), leased.len()), (EVENTS, 2), "{leased:?}");
}
