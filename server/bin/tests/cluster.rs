//! Several nodes sharing one database and one Valkey bus: a device on each node, and every write reaches all of
//! them live, whichever node accepted it.
//!
//! `TEISYNC_CLUSTER_ADDRS=host:port,host:port,…` runs it against nodes that are already up, configured like
//! `common::start` (its tenant, dev secret and admin token): the Kubernetes smoke test in
//! `.github/workflows/kubernetes.yml` points it at two pods and the Service in front of them. Without it the test
//! does nothing.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// How long a write may take to reach a device on another node: far more than the bus needs, far less than a
/// device's next ping (30 s), so a write that only arrived by a later pull fails the test.
const LIVE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_nodes_share_writes() {
    let Ok(addrs) = std::env::var("TEISYNC_CLUSTER_ADDRS") else { return };
    let addrs: Vec<String> = addrs.split(',').map(str::trim).filter(|a| !a.is_empty()).map(str::to_owned).collect();
    assert!(addrs.len() >= 2, "TEISYNC_CLUSTER_ADDRS names at least two nodes");
    writes_reach_every_node(&addrs).await;
}

/// A space made through the first node's admin API; a device of one account on each node; each device writes, and
/// the backend writes through the last node: every device sees every write, live.
async fn writes_reach_every_node(addrs: &[String]) {
    let user = common::subject("cluster");
    let space_json = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable","members":[{{"subject":"{user}","role":1}}]}}"#
    );
    let (status, body) = http(&addrs[0], "POST", "/v1/admin/spaces", ADMIN, &space_json).await;
    assert_eq!(status, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let devices: Vec<Client> = addrs
        .iter()
        .map(|a| {
            Client::open(Config::new(schema.clone()).token(token(&user)), WsTransport::new(format!("ws://{a}/v1/sync")))
                .unwrap()
        })
        .collect();
    for d in &devices {
        d.start();
    }
    for (i, d) in devices.iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(30), d.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap_or_else(|_| panic!("the device on {} went live", addrs[i]))
            .unwrap();
    }

    let mut notes: Vec<(RecordId, String)> = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        let body = format!("from the device on node {i}");
        let (note, _) = d.write(space, |w| w.create("note", [("body", body.clone().into())])).unwrap();
        notes.push((note, body));
    }
    let rec = uuid::Uuid::now_v7().to_string();
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"note","id":"{rec}","fields":{{"body":"from the backend"}}}}]}}"#
    );
    let last = &addrs[addrs.len() - 1];
    let (status, body) = http(last, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{body}");
    notes.push((rec.parse().unwrap(), "from the backend".to_owned()));

    for (i, d) in devices.iter().enumerate() {
        for (note, body) in &notes {
            let want = Value::from(body.as_str());
            let seen = within(LIVE, || {
                d.read(|s| s.get(space, "note", *note)).unwrap().is_some_and(|r| r.get("body") == want)
            })
            .await;
            assert!(seen, "the device on {} saw \"{body}\"", addrs[i]);
        }
    }
}

/// Polls `f` until it holds or `limit` passes.
async fn within(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
