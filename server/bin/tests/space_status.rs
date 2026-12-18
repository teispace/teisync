//! A space's status (design §14.1, G9): set through the admin API, told to members on their open connections, and
//! enforced: a space that isn't active takes no changes or files, and what devices wrote meanwhile waits and goes up
//! once it is active again. Its members can still change.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, SpaceStatus, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn status_of(c: &Client, space: SpaceId) -> Option<SpaceStatus> {
    c.spaces().unwrap().into_iter().find(|g| g.space == space).map(|g| g.status)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_is_not_active_holds_its_writes() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let feed = common::subject("status");
    let spec = format!(r#"{{"kind":"pull","tenant":"{TENANT}","kinds":["space.*"]}}"#);
    let (code, body) = http(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), ADMIN, &spec).await;
    assert_eq!(code, 201, "{body}");
    let (one, two) = (common::subject("status"), common::subject("status"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"notes","mode":"readable",
            "members":[{{"subject":"{one}","role":1}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (code, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(code, 201, "{body}");
    let id: serde_json::Value = serde_json::from_str(&body).unwrap();
    let space: SpaceId = id["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&one), open(&two));
    for c in [&a, &b] {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let mut a_status = a.status();
    a_status.borrow_and_update();
    assert_eq!(status_of(&a, space), Some(SpaceStatus::Active));

    let path = format!("/v1/admin/spaces/{space}/status");
    let set = |status: &str| {
        let body = format!(r#"{{"tenant":"{TENANT}","status":"{status}"}}"#);
        let (addr, path) = (addr.clone(), path.clone());
        async move { http(&addr, "PUT", &path, ADMIN, &body).await.0 }
    };
    assert_eq!(set("melted").await, 400);
    let unknown = format!(r#"{{"tenant":"{TENANT}","status":"frozen"}}"#);
    let nowhere = format!("/v1/admin/spaces/{}/status", SpaceId::new_v7(1));
    assert_eq!(http(&addr, "PUT", &nowhere, ADMIN, &unknown).await.0, 404);
    assert_eq!(http(&addr, "PUT", &path, "wrong", &unknown).await.0, 401);

    for (name, status) in [
        ("read_only", SpaceStatus::ReadOnly),
        ("archived", SpaceStatus::Archived),
        ("deleting", SpaceStatus::Deleting),
        ("frozen", SpaceStatus::Frozen),
    ] {
        assert_eq!(set(name).await, 204);
        assert!(eventually(|| status_of(&a, space) == Some(status)).await, "{name} reaches the open connection");
    }
    // Written while the space is frozen: it waits on the device, and isn't given up on.
    let (note, _) = a.write(space, |w| w.create("note", [("body", "later".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(a.read(|s| s.pending(space, 10)).unwrap().len(), 1);
    assert!(a.read(teisync::Store::couldnt_sync).unwrap().is_empty(), "held, not refused");
    assert!(b.read(|s| s.get(space, "note", note)).unwrap().is_none());

    // A file is turned away for now (the device tries again), and one can still be released.
    let blob = "0123456789abcdef0123456789abcdef";
    let upload = format!(
        r#"{{"operation":"upload","space":"{space}","blob":"{blob}",
            "objects":[{{"kind":"d","name":"","size":4}}]}}"#
    );
    let (code, body) = http(&addr, "POST", "/v1/files/batch", &token(&one), &upload).await;
    assert_eq!(code, 503, "{body}");
    let release = format!(r#"{{"space":"{space}","blob":"{blob}"}}"#);
    assert_eq!(http(&addr, "POST", "/v1/files/release", &token(&one), &release).await.0, 204);

    // The space's members still change while it is frozen.
    let members = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{two}","role":3}}]}}"#);
    let at = format!("/v1/admin/spaces/{space}/members");
    assert_eq!(http(&addr, "PUT", &at, ADMIN, &members).await.0, 204);
    let role = || b.spaces().unwrap().into_iter().find(|g| g.space == space).map(|g| g.role);
    assert!(eventually(|| role() == Some(3)).await, "a new role reaches the open connection");

    assert_eq!(set("active").await, 204);
    let got = || b.read(|s| s.get(space, "note", note)).unwrap().is_some_and(|r| r.get("body") != Value::Null);
    assert!(eventually(got).await, "the waiting note goes up once the space is active again");
    assert!(!a_status.has_changed().unwrap(), "all on one connection");

    // The backend hears of each change once; setting the status a space has says nothing.
    assert_eq!(set("active").await, 204);
    let (code, body) = http(&addr, "GET", &format!("/v1/admin/events/{feed}?limit=50"), ADMIN, "").await;
    assert_eq!(code, 200, "{body}");
    let events: serde_json::Value = serde_json::from_str(&body).unwrap();
    let seen: Vec<(String, String)> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "space.status" && e["space"] == space.to_string())
        .map(|e| (e["before"].as_str().unwrap().into(), e["status"].as_str().unwrap().into()))
        .collect();
    let want = [("active", "read_only"), ("read_only", "archived"), ("archived", "deleting"), ("deleting", "frozen")];
    let want: Vec<(String, String)> =
        want.into_iter().chain([("frozen", "active")]).map(|(a, b)| (a.into(), b.into())).collect();
    assert_eq!(seen, want, "{body}");
    drop((a, b));
    drop(server);
}
