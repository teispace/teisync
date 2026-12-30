//! Event feeds through the admin API end to end: define feeds (secrets never shown again), pull a feed's events a
//! page at a time, lease and acknowledge them (unacknowledged ones come again), replay them from a cursor, filter a
//! feed by space, list, redeliver and discard dead letters, leave configuration feeds alone, and find every change
//! in the audit log.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use serde_json::{Value, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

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

async fn create(addr: &str, tenant: &str, kind: &str, member: &str) -> SpaceId {
    let body =
        json!({ "tenant": tenant, "kind": kind, "mode": "readable", "members": [{ "subject": member, "role": 1 }] });
    let (status, out) = call(addr, "POST", "/v1/admin/spaces", &body).await;
    assert_eq!(status, 201, "{out}");
    out["id"].as_str().unwrap().parse().unwrap()
}

/// Every audit entry (all tenants), a page at a time.
async fn audit(addr: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut path = "/v1/admin/audit?limit=1000".to_owned();
    loop {
        let (status, page) = call(addr, "GET", &path, &Value::Null).await;
        assert_eq!(status, 200, "{page}");
        out.extend(page["entries"].as_array().unwrap().iter().cloned());
        match page["next"].as_str() {
            Some(n) => path = format!("/v1/admin/audit?limit=1000&after={n}"),
            None => return out,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story, in the order a backend would go
async fn feeds_are_defined_pulled_acknowledged_and_redelivered() {
    // On MySQL and Postgres the suites share one database: names are this run's own.
    let run = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let (pull, hook, config, dead_kind) =
        (format!("pull-{run}"), format!("hook-{run}"), format!("cfg-{run}"), format!("dl-{run}"));
    let extra = format!(
        "[events]\npoll_ms = 20\nmax_attempts = 1\nmax_backoff_secs = 1\n[[events.feeds]]\nname = \"{config}\"\nkind = \"pull\"\nkinds = [\"device.*\"]\n"
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..common::Options::default() }).await;
    let addr = server.addr.clone();

    // The admin token is required.
    assert_eq!(http(&addr, "GET", "/v1/admin/events/feeds", "nope", "").await.0, 401);

    // A pull feed of this tenant's record events, with the notes' values.
    let spec = json!({ "kind": "pull", "tenant": TENANT, "kinds": ["record.*"], "values": ["note"] });
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{pull}"), &spec).await;
    assert_eq!(status, 201, "{out}");
    assert!(out.get("secret").is_none(), "{out}");

    // A webhook without a secret gets one, shown this once; replacing it keeps it.
    // Nothing listens on port 1, so its one attempt fails and the event is a dead letter.
    let wh = json!({ "url": "http://127.0.0.1:1/hook", "kinds": ["space.created"], "space_kinds": [dead_kind] });
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{hook}"), &wh).await;
    assert_eq!(status, 201, "{out}");
    let secret = out["secret"].as_str().unwrap().to_owned();
    // A Standard Webhooks secret: whsec_ and 32 bytes in base64.
    assert!(secret.starts_with("whsec_") && secret.len() == 50, "{secret}");
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{hook}"), &wh).await;
    assert_eq!(status, 200, "{out}");
    assert!(out.get("secret").is_none() && out["has_secret"] == true, "{out}");

    // Bad definitions and names, and configuration feeds, are refused.
    for (name, body) in [
        (hook.as_str(), json!({ "url": "ftp://x" })),
        (hook.as_str(), json!({ "url": "https://x", "secret": "short" })),
        (pull.as_str(), json!({ "kind": "pull", "url": "https://x" })),
        (pull.as_str(), json!({ "kind": "pull", "nope": 1 })),
        ("bad name", json!({ "kind": "pull" })),
    ] {
        let path = format!("/v1/admin/events/feeds/{}", name.replace(' ', "%20"));
        let (status, out) = call(&addr, "PUT", &path, &body).await;
        assert!(status == 400 || status == 422, "{name} {body}: {status} {out}");
    }
    let path = format!("/v1/admin/events/feeds/{config}");
    assert_eq!(call(&addr, "PUT", &path, &json!({ "kind": "pull" })).await.0, 409);
    assert_eq!(call(&addr, "DELETE", &path, &Value::Null).await.0, 409);
    // Only an admin webhook's secret rotates here, within 30 days of overlap.
    assert_eq!(call(&addr, "POST", &format!("{path}/rotate"), &Value::Null).await.0, 409);
    let rotate = |name: &str| format!("/v1/admin/events/feeds/{name}/rotate");
    assert_eq!(call(&addr, "POST", &rotate(&pull), &Value::Null).await.0, 409);
    assert_eq!(call(&addr, "POST", &rotate("nothing-here"), &Value::Null).await.0, 404);
    assert_eq!(call(&addr, "POST", &rotate(&hook), &json!({ "keep_old_secs": 2_592_001 })).await.0, 400);
    assert_eq!(call(&addr, "POST", &rotate(&hook), &json!({ "secret": secret })).await.0, 400);

    // The list shows every feed, never a secret.
    let (status, out) = call(&addr, "GET", "/v1/admin/events/feeds", &Value::Null).await;
    assert_eq!(status, 200);
    let feeds = out["feeds"].as_array().unwrap();
    let find = |n: &str| feeds.iter().find(|f| f["name"] == n).unwrap().clone();
    assert_eq!((find(&pull)["kind"].as_str(), find(&pull)["pending"].as_u64()), (Some("pull"), Some(0)));
    assert_eq!((find(&hook)["has_secret"].as_bool(), find(&hook).get("secret")), (Some(true), None));
    assert_eq!(find(&config)["origin"], "config");
    assert!(!out.to_string().contains(&secret));

    // A device writes three notes.
    let who = common::subject("feeds");
    let space = create(&addr, TENANT, "notes", &who).await;
    // Feeds of one space: this one, and another.
    let (one, elsewhere) = (format!("one-{run}"), format!("else-{run}"));
    let only = |s: String| json!({ "kind": "pull", "kinds": ["record.*"], "tenant": TENANT, "spaces": [s] });
    assert_eq!(call(&addr, "PUT", &format!("/v1/admin/events/feeds/{one}"), &only(space.to_string())).await.0, 201);
    let other = create(&addr, TENANT, "notes", &who).await;
    assert_eq!(
        call(&addr, "PUT", &format!("/v1/admin/events/feeds/{elsewhere}"), &only(other.to_string())).await.0,
        201
    );
    let bad = json!({ "kind": "pull", "tenant": TENANT, "spaces": ["nope"] });
    assert_eq!(call(&addr, "PUT", &format!("/v1/admin/events/feeds/{one}"), &bad).await.0, 400);
    // Space ids are per tenant: a feed of spaces names theirs.
    let any_tenant = json!({ "kind": "pull", "spaces": [space.to_string()] });
    assert_eq!(call(&addr, "PUT", &format!("/v1/admin/events/feeds/{one}"), &any_tenant).await.0, 400);
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let ws = format!("ws://{addr}/v1/sync");
    let c = Client::open(Config::new(schema).token(token(&who)), WsTransport::new(ws)).unwrap();
    c.start();
    let mut status = c.status();
    tokio::time::timeout(Duration::from_secs(5), status.wait_for(|s| *s == SyncStatus::Live)).await.unwrap().unwrap();
    for i in 0..3 {
        c.write(space, |w| w.create("note", [("body", format!("note {i}").into())])).unwrap();
    }
    assert!(common::eventually(|| c.read(|r| r.pending(space, 10)).unwrap().is_empty()).await);

    // Pending events, a page at a time, in order.
    let ours = |events: &Value| -> Vec<Value> {
        events.as_array().unwrap().iter().filter(|e| e["space"] == space.to_string()).cloned().collect()
    };
    let (status, page) = call(&addr, "GET", &format!("/v1/admin/events/{pull}?limit=2"), &Value::Null).await;
    assert_eq!(status, 200, "{page}");
    let first = ours(&page["events"]);
    assert_eq!(first.len(), 2, "{page}");
    assert_eq!((first[0]["seq"].as_u64(), first[1]["seq"].as_u64()), (Some(1), Some(2)));
    assert_eq!((first[0]["kind"].as_str(), first[0]["state"].as_str()), (Some("record.changed"), Some("pending")));
    assert_eq!(first[0]["fields"]["body"], "note 0");
    let next = page["next"].as_u64().unwrap();
    let (_, page) = call(&addr, "GET", &format!("/v1/admin/events/{pull}?after={next}"), &Value::Null).await;
    assert_eq!(ours(&page["events"]).len(), 1, "{page}");
    assert_eq!(page["next"], Value::Null);

    // Leased events are this consumer's until acknowledged or the lease ends.
    let lease = |secs: u64| json!({ "limit": 10, "lease_secs": secs });
    let (status, out) = call(&addr, "POST", &format!("/v1/admin/events/{pull}/lease"), &lease(1)).await;
    assert_eq!(status, 200, "{out}");
    let leased = ours(&out["events"]);
    assert_eq!(leased.len(), 3, "{out}");
    let (_, again) = call(&addr, "POST", &format!("/v1/admin/events/{pull}/lease"), &lease(1)).await;
    assert!(ours(&again["events"]).is_empty(), "{again}");
    let pos: Vec<u64> = leased.iter().map(|e| e["pos"].as_u64().unwrap()).collect();
    let ack = json!({ "events": &pos[..2] });
    let (status, out) = call(&addr, "POST", &format!("/v1/admin/events/{pull}/ack"), &ack).await;
    assert_eq!((status, out["acked"].as_u64()), (200, Some(2)), "{out}");
    // The third wasn't acknowledged: after its lease it comes again, its second attempt.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (_, out) = call(&addr, "POST", &format!("/v1/admin/events/{pull}/lease"), &lease(60)).await;
    let back = ours(&out["events"]);
    assert_eq!((back.len(), back[0]["pos"].as_u64(), back[0]["attempts"].as_u64()), (1, Some(pos[2]), Some(2)));
    let ack = json!({ "events": [pos[2]] });
    assert_eq!(call(&addr, "POST", &format!("/v1/admin/events/{pull}/ack"), &ack).await.1["acked"], 1);
    let (_, out) = call(&addr, "GET", &format!("/v1/admin/events/{pull}"), &Value::Null).await;
    assert!(ours(&out["events"]).is_empty(), "{out}");
    let (_, out) = call(&addr, "GET", &format!("/v1/admin/events/{pull}?state=delivered"), &Value::Null).await;
    assert_eq!(ours(&out["events"]).len(), 3, "{out}");

    // The feed of this space has its three events, and only those; the other space's feed none.
    let (_, out) = call(&addr, "GET", &format!("/v1/admin/events/{one}"), &Value::Null).await;
    let events = out["events"].as_array().unwrap();
    assert!(events.len() == 3 && events.iter().all(|e| e["space"] == space.to_string()), "{out}");
    let (_, out) = call(&addr, "GET", &format!("/v1/admin/events/{elsewhere}"), &Value::Null).await;
    assert_eq!(out["events"], json!([]), "{out}");

    // A replay from a cursor: delivered events after the first, up to the third, pending again, a page at a time.
    let replay = format!("/v1/admin/events/{pull}/replay");
    let (status, out) = call(&addr, "POST", &replay, &json!({ "after": pos[0], "until": pos[2], "limit": 1 })).await;
    assert_eq!((status, out["requeued"].as_u64()), (200, Some(1)), "{out}");
    let next = out["next"].as_u64().unwrap();
    let (status, out) = call(&addr, "POST", &replay, &json!({ "after": next, "until": pos[2] })).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["next"], Value::Null, "{out}");
    let (_, out) = call(&addr, "GET", &format!("/v1/admin/events/{pull}"), &Value::Null).await;
    let replayed = ours(&out["events"]);
    let seqs: Vec<u64> = replayed.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [2, 3], "{out}");
    assert!(replayed.iter().all(|e| e["attempts"] == 0 && e["state"] == "pending"), "{out}");
    let ack = json!({ "events": &pos[1..] });
    assert_eq!(call(&addr, "POST", &format!("/v1/admin/events/{pull}/ack"), &ack).await.1["acked"], 2);
    assert_eq!(call(&addr, "POST", &replay, &json!({ "after": 5, "until": 5 })).await.0, 400);
    assert_eq!(call(&addr, "POST", &replay, &json!({ "from": 1 })).await.0, 400);

    // Webhook feeds are the server's to deliver; unknown feeds aren't there.
    assert_eq!(call(&addr, "POST", &format!("/v1/admin/events/{hook}/ack"), &json!({ "events": [1] })).await.0, 409);
    assert_eq!(call(&addr, "POST", "/v1/admin/events/nope/lease", &lease(1)).await.0, 404);
    assert_eq!(call(&addr, "GET", &format!("/v1/admin/events/{pull}?state=odd"), &Value::Null).await.0, 400);

    // The webhook's one event becomes a dead letter, listed with its error, and can be sent again.
    let d = create(&addr, TENANT, &dead_kind, &who).await;
    let dead_path = format!("/v1/admin/events/{hook}?state=dead");
    let mut dead = Vec::new();
    for _ in 0..200 {
        dead = call(&addr, "GET", &dead_path, &Value::Null).await.1["events"].as_array().unwrap().clone();
        if !dead.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(dead.len(), 1, "{dead:?}");
    assert_eq!((dead[0]["space"].as_str(), dead[0]["state"].as_str()), (Some(d.to_string().as_str()), Some("dead")));
    assert!(dead[0]["last_error"].as_str().is_some_and(|e| !e.is_empty()), "{dead:?}");
    let redeliver = format!("/v1/admin/events/{hook}/redeliver");
    let (status, out) = call(&addr, "POST", &redeliver, &json!({ "events": [u64::MAX >> 2] })).await;
    assert_eq!((status, out["requeued"].as_u64()), (200, Some(0)), "only the listed ones: {out}");
    let (status, out) = call(&addr, "POST", &redeliver, &Value::Null).await;
    assert_eq!((status, out["requeued"].as_u64()), (200, Some(1)), "{out}");

    // Sent again, it fails again; then it is discarded, named (discarding takes names, or all).
    let dead_pos = dead[0]["pos"].as_u64().unwrap();
    let dead_again = common::eventually_async(|| {
        let (addr, path) = (addr.clone(), dead_path.clone());
        async move {
            let (_, out) = call(&addr, "GET", &path, &Value::Null).await;
            out["events"].as_array().unwrap().iter().any(|e| e["pos"] == dead_pos && e["attempts"] == 1)
        }
    })
    .await;
    assert!(dead_again);
    let discard = format!("/v1/admin/events/{hook}/discard");
    assert_eq!(call(&addr, "POST", &discard, &Value::Null).await.0, 400);
    assert_eq!(call(&addr, "POST", &discard, &json!({ "events": [dead_pos], "all": true })).await.0, 400);
    let (status, out) = call(&addr, "POST", &discard, &json!({ "events": [dead_pos] })).await;
    assert_eq!((status, out["discarded"].as_u64()), (200, Some(1)), "{out}");
    assert_eq!(call(&addr, "GET", &dead_path, &Value::Null).await.1["events"], json!([]));
    assert_eq!(call(&addr, "POST", &discard, &json!({ "all": true })).await.1["discarded"], 0);

    // Deleting a feed deletes its events.
    let (status, out) = call(&addr, "DELETE", &format!("/v1/admin/events/feeds/{pull}"), &Value::Null).await;
    assert_eq!((status, out["deleted"].as_bool()), (200, Some(true)), "{out}");
    assert_eq!(call(&addr, "GET", &format!("/v1/admin/events/{pull}"), &Value::Null).await.0, 404);
    assert_eq!(call(&addr, "DELETE", &format!("/v1/admin/events/feeds/{pull}"), &Value::Null).await.0, 404);

    // Every feed change is in the audit log, without the secret.
    let log = audit(&addr).await;
    let actions: Vec<(String, String)> = log
        .iter()
        .filter(|e| e["target"] == pull || e["target"] == hook)
        .map(|e| (e["action"].as_str().unwrap().to_owned(), e["target"].as_str().unwrap().to_owned()))
        .collect();
    for want in [
        ("event_feed.put", &pull),
        ("event_feed.put", &hook),
        ("event_feed.redeliver", &hook),
        ("event_feed.discard", &hook),
        ("event_feed.replay", &pull),
        ("event_feed.delete", &pull),
    ] {
        assert!(actions.iter().any(|(a, t)| a == want.0 && t == want.1), "{want:?} in {actions:?}");
    }
    assert!(!serde_json::to_string(&log).unwrap().contains(&secret));
}

/// Large events come a few MiB a page: `next` goes on until the last one, and leases until none is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_events_are_read_and_leased_to_the_last() {
    // 60 KiB each: an event carries 64 KiB of values at most.
    const EVENTS: usize = 160;
    // Its own tenant: the other test pages through a feed of every space of `TENANT`, and they may share a database.
    let tenant = uuid::Uuid::new_v4().to_string();
    let extra = format!(
        "[[tenants]]\nid = \"{tenant}\"\nissuer = \"https://large.test\"\naudiences = [\"teisync\"]\nhs256_dev_secret = \"0123456789abcdef0123456789abcdef\"\n"
    );
    let server = common::start_with(SCHEMA, &common::Options { extra: &extra, ..common::Options::default() }).await;
    let addr = server.addr.clone();
    let space = create(&addr, &tenant, "notes", &common::subject("large")).await;
    let feed = format!("large-{}", uuid::Uuid::new_v4().simple());
    let spec = json!({ "kind": "pull", "tenant": tenant, "kinds": ["record.*"], "values": ["note"], "spaces": [space.to_string()] });
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), &spec).await;
    assert_eq!(status, 201, "{out}");
    for from in (0..EVENTS).step_by(10) {
        let ops: Vec<_> = (from..from + 10)
            .map(|n| {
                json!({ "op": "create", "collection": "note", "id": teisync::RecordId::new_v7(n as u64 + 1).to_string(),
                    "fields": { "body": "x".repeat(60 << 10) } })
            })
            .collect();
        let body = json!({ "tenant": tenant, "ops": ops });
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
