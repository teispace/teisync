//! Which window a device shows when a stream's windows have versions of their own (design §6.4, #469): the account's
//! before everyone's, whichever was published more often, and the restored server's after a restore.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// A server space with a post for each of `bodies`; returns it and the posts' ids.
async fn posts(addr: &str, bodies: &[&str]) -> (SpaceId, Vec<String>) {
    let body = format!(r#"{{"tenant":"{TENANT}","kind":"feed","mode":"server","members":[]}}"#);
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let ids: Vec<String> = bodies.iter().map(|_| teisync::RecordId::new_v7(now_ms()).to_string()).collect();
    let ops: Vec<serde_json::Value> = ids
        .iter()
        .zip(bodies)
        .map(|(id, b)| serde_json::json!({"op": "create", "collection": "post", "id": id, "fields": {"body": b}}))
        .collect();
    let ops = serde_json::json!({ "tenant": TENANT, "ops": ops }).to_string();
    let (status, out) = http(addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{out}");
    (space, ids)
}

fn now_ms() -> u64 {
    u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// Publishes the window of `stream` for `subject` (`None`: everyone).
async fn publish(addr: &str, stream: &str, subject: Option<&str>, space: SpaceId, ids: &[&String]) {
    let ids: Vec<_> = ids.iter().map(|id| serde_json::json!({"collection": "post", "id": id})).collect();
    let mut body = serde_json::json!({ "tenant": TENANT, "space": space.to_string(), "ids": ids });
    if let Some(s) = subject {
        body["subject"] = s.into();
    }
    let (status, out) = http(addr, "PUT", &format!("/v1/admin/windows/{stream}"), ADMIN, &body.to_string()).await;
    assert_eq!(status, 200, "{out}");
}

/// Opens `subject`'s device on the database `file` of the server's directory.
fn open(server: &common::Running, subject: &str, file: &str) -> Client {
    let c = Client::open(
        Config::new(Arc::new(Schema::from_toml(SCHEMA).unwrap())).path(server.dir.join(file)).token(token(subject)),
        WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
    )
    .unwrap();
    c.start();
    c
}

fn shown(c: &Client, id: u64) -> Vec<Value> {
    c.window(id).unwrap().map(|w| w.rows.iter().map(|r| r.get("body")).collect()).unwrap_or_default()
}

/// A feed published for everyone five times, then once for the account: its devices show their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accounts_first_window_replaces_everyones() {
    let server = common::start(SCHEMA).await;
    let (me, stream) = (common::subject("reader"), common::subject("feed"));
    let (space, ids) = posts(&server.addr, &["for all", "for me"]).await;
    for _ in 0..5 {
        publish(&server.addr, &stream, None, space, &[&ids[0]]).await;
    }
    let c = open(&server, &me, "device.db");
    let id = c.subscribe(&stream, &BTreeMap::new()).unwrap();
    assert!(eventually(|| shown(&c, id) == [Value::from("for all")]).await, "{:?}", c.window(id));

    publish(&server.addr, &stream, Some(&me), space, &[&ids[1]]).await;
    // A device that held nothing shows what the server answers with.
    let fresh = open(&server, &me, "fresh.db");
    let new = fresh.subscribe(&stream, &BTreeMap::new()).unwrap();
    assert!(eventually(|| shown(&fresh, new) == [Value::from("for me")]).await, "{:?}", fresh.window(new));
    c.refresh(id);
    assert!(eventually(|| shown(&c, id) == [Value::from("for me")]).await, "{:?}", c.window(id));
}

/// The account's own feed goes with the space its posts are in: its devices show everyone's again, though that was
/// published less often.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everyones_window_comes_back_when_the_accounts_goes() {
    let server = common::start(SCHEMA).await;
    let (me, stream) = (common::subject("reader"), common::subject("feed"));
    let (space, ids) = posts(&server.addr, &["for all"]).await;
    let (own, own_ids) = posts(&server.addr, &["for me"]).await;
    publish(&server.addr, &stream, None, space, &[&ids[0]]).await;
    for _ in 0..5 {
        publish(&server.addr, &stream, Some(&me), own, &[&own_ids[0]]).await;
    }
    let c = open(&server, &me, "device.db");
    let id = c.subscribe(&stream, &BTreeMap::new()).unwrap();
    assert!(eventually(|| shown(&c, id) == [Value::from("for me")]).await, "{:?}", c.window(id));

    let path = format!("/v1/admin/spaces/{own}?tenant={TENANT}");
    assert_eq!(http(&server.addr, "DELETE", &path, ADMIN, "").await.0, 200);
    let fresh = open(&server, &me, "fresh.db");
    let new = fresh.subscribe(&stream, &BTreeMap::new()).unwrap();
    assert!(eventually(|| shown(&fresh, new) == [Value::from("for all")]).await, "{:?}", fresh.window(new));
    c.refresh(id);
    assert!(eventually(|| shown(&c, id) == [Value::from("for all")]).await, "{:?}", c.window(id));
}

/// A server restored to before a feed's last publishes: its devices show the restored feed, and the next one it
/// publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_servers_next_window_shows() {
    after_a_restore(true).await;
}

/// The same when nobody ran `new-epoch` after the restore: the device doesn't take the restored feed, which is older
/// than its own as far as it can tell, but does take the next one published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_servers_next_window_shows_without_a_new_epoch() {
    after_a_restore(false).await;
}

async fn after_a_restore(new_epoch: bool) {
    // On SQLite even in the MySQL and Postgres jobs: the restore copies the database file.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let me = common::subject("reader");
    let (space, ids) = posts(&server.addr, &["before", "lost", "after"]).await;
    publish(&server.addr, "feed", None, space, &[&ids[0]]).await;
    let backup = server.dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::copy_db(&server.dir.join("data.db"), &backup);
    server.restart(&sqlite).await;
    for _ in 0..5 {
        publish(&server.addr, "feed", None, space, &[&ids[1]]).await;
    }
    let c = open(&server, &me, "device.db");
    let id = c.subscribe("feed", &BTreeMap::new()).unwrap();
    assert!(eventually(|| shown(&c, id) == [Value::from("lost")]).await, "{:?}", c.window(id));
    drop(c);

    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    if new_epoch {
        common::restore_db(&server.dir, &backup);
    } else {
        common::copy_db(&backup, &server.dir.join("data.db"));
    }
    server.restart(&sqlite).await;
    let c = open(&server, &me, "device.db");
    if new_epoch {
        // The restored feed first, though the device had a later one.
        assert!(eventually(|| shown(&c, id) == [Value::from("before")]).await, "{:?}", c.window(id));
    }
    publish(&server.addr, "feed", None, space, &[&ids[2]]).await;
    assert!(eventually(|| shown(&c, id) == [Value::from("after")]).await, "{:?}", c.window(id));
}
