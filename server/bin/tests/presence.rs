//! Ephemeral channels through the real binary: presence and live location reach the space's members, are never
//! stored, keep to the channel's rate, and disappear the moment a device disconnects.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[channels.location]
max_bytes = 64
per_second = 2
ttl_ms = 60000
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_reaches_members_and_leaves_with_the_device() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"group","mode":"readable","members":[{{"subject":"ana","role":2}},{{"subject":"ben","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let group: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(server.dir.join(format!("{sub}.db"))).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (ana, ben, cara) = (open("ana"), open("ben"), open("cara"));
    for c in [&ana, &ben, &cara] {
        c.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();
    }
    let mut heard = ben.ephemeral();

    // Ana shares where she is; Ben sees it, stamped with her device and account.
    ana.send(group, "location", Value::from("27.70,85.32"), 0);
    let first = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.unwrap().unwrap();
    assert_eq!(
        (first.space, first.channel.as_str(), first.value.clone()),
        (group, "location", Some(Value::from("27.70,85.32")))
    );
    assert_eq!(ben.presence(group, "location").len(), 1);
    assert!(ana.presence(group, "location").is_empty(), "a device doesn't hear itself");

    // The channel's rate: a burst of 20 gets through at most the bucket (2 × 2 per second).
    for i in 0..20 {
        ana.send(group, "location", Value::from(format!("27.7{i},85.3")), 0);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut burst = 0;
    while heard.try_recv().is_ok() {
        burst += 1;
    }
    assert!((1..=5).contains(&burst), "{burst} of 20 got through");

    // Mistakes fail that message only: an undeclared channel, a payload over the channel's size, a non-member.
    ana.send(group, "typing", Value::from(true), 0);
    ana.send(group, "location", Value::from("x".repeat(200)), 0);
    cara.send(group, "location", Value::from("not invited"), 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    while heard.try_recv().is_ok() {}
    assert_eq!(*ana.status().borrow(), SyncStatus::Live);
    assert_eq!(*cara.status().borrow(), SyncStatus::Live);
    ana.send(group, "location", Value::from("27.80,85.40"), 0);
    let next = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.unwrap().unwrap();
    assert_eq!(next.value, Some(Value::from("27.80,85.40")));
    assert!(ben.presence(group, "location").iter().all(|e| e.account == next.account), "nothing from cara");

    // Ana's app closes: Ben's presence drops her at once, long before the minute-long TTL.
    drop(ana);
    assert!(eventually(|| ben.presence(group, "location").is_empty()).await, "ana left");
}
