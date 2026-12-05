//! Sync rules through the real binary (design §6.3): two members of a space that syncs by rules each hold only the
//! tasks a stream selects for them. Records move in and out live, a device that was offline resumes from its
//! positions, and a member who is removed drops what it held.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[spaces.team]
sync = "rules"

[collections.task]
id = 1
[collections.task.fields]
owner  = { tag = 1, type = "uuid" }
status = { tag = 2, type = "text" }
title  = { tag = 3, type = "text" }

[streams.my_open_tasks]
collection = "task"
where = { status = "open" }
by = { owner = "account" }
"#;

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn tasks(c: &Client, space: SpaceId) -> BTreeSet<RecordId> {
    c.read(|s| s.list(space, "task", false)).unwrap().into_iter().map(|r| r.id).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_member_holds_only_what_its_streams_select() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (one, two) = (common::subject("rules"), common::subject("rules"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"team","mode":"readable",
            "members":[{{"subject":"{one}","role":2}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let db = server.dir.join("one.db");
    let open_one =
        || Client::open(Config::new(schema.clone()).path(&db).token(token(&one)), WsTransport::new(&url)).unwrap();
    let a = open_one();
    let b = Client::open(Config::new(schema.clone()).token(token(&two)), WsTransport::new(&url)).unwrap();
    a.start();
    b.start();
    live(&a).await;
    live(&b).await;
    let (ida, idb) = (a.account().unwrap().unwrap(), b.account().unwrap().unwrap());
    let mine = a.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();
    b.subscribe("my_open_tasks", &BTreeMap::new()).unwrap();

    // Each writes a task; B also writes one for A.
    let open_task = |owner: teisync::AccountId, title: &str| {
        vec![("owner", Value::Uuid(*owner.as_bytes())), ("status", "open".into()), ("title", title.into())]
    };
    let (a1, _) = a.write(space, |w| w.create("task", open_task(ida, "a's"))).unwrap();
    let (b1, _) = b.write(space, |w| w.create("task", open_task(idb, "b's"))).unwrap();
    let (for_a, _) = b.write(space, |w| w.create("task", open_task(ida, "for a"))).unwrap();
    assert!(eventually(|| tasks(&a, space) == [a1, for_a].into()).await, "{:?}", tasks(&a, space));
    assert!(eventually(|| tasks(&b, space).contains(&b1)).await);
    assert!(!tasks(&b, space).contains(&a1), "b never gets a's task");

    // The backend closes a1: it leaves A's device live.
    let set = |id: RecordId, field: &str, value: &str| {
        format!(
            r#"{{"tenant":"{TENANT}","ops":[{{"op":"set","collection":"task","id":"{id}","field":"{field}","value":"{value}"}}]}}"#
        )
    };
    let path = format!("/v1/admin/spaces/{space}/changes");
    assert_eq!(http(&addr, "POST", &path, ADMIN, &set(a1, "status", "done")).await.0, 201);
    assert!(eventually(|| tasks(&a, space) == [for_a].into()).await, "{:?}", tasks(&a, space));

    // A goes offline; meanwhile b1 is handed to A. Back online, A resumes from its positions and gets it, and B
    // drops it.
    a.stop();
    drop(a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(http(&addr, "POST", &path, ADMIN, &set(b1, "owner", &ida.to_string())).await.0, 201);
    let a = open_one();
    assert_eq!(tasks(&a, space), [for_a].into(), "offline, the device still has what it held");
    let positions = a.read(|s| s.rule_positions(mine)).unwrap();
    assert_eq!(positions.len(), 1);
    assert!(!positions[0].2.is_start(), "it resumes, not starts over");
    a.start();
    assert!(eventually(|| tasks(&a, space) == [for_a, b1].into()).await, "{:?}", tasks(&a, space));
    assert!(eventually(|| !tasks(&b, space).contains(&b1)).await, "b1 left b's bucket");

    // A is removed from the space: its subscription no longer reads it, and the device drops what it held.
    let members = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{one}","role":2,"removed":true}}]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{space}/members"), ADMIN, &members).await.0, 204);
    assert!(eventually(|| tasks(&a, space).is_empty()).await, "{:?}", tasks(&a, space));
}
