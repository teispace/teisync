//! A refusal fails one request, not the connection. A rider removed from one space while connected keeps syncing the
//! others, and a write into a space that doesn't exist (deleted, or never made) waits in "Couldn't sync" with the
//! reason instead of making the device reconnect and push it again for ever.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, SpaceMode, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn space(addr: &str, subject: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"club","mode":"readable","members":[{{"subject":"{subject}","role":2}}]}}"#
    );
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_fails_one_request_not_the_connection() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    // A subject of its own: the database may hold earlier runs' spaces, and the test counts this account's.
    let rider = common::subject("rider");
    let (kept, left) = (space(&addr, &rider).await, space(&addr, &rider).await);

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).path(server.dir.join("device.db")).token(token(&rider)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    c.status().wait_for(|s| *s == SyncStatus::Live).await.unwrap();

    // The handshake told the device its account and its spaces, readable offline.
    let mut granted: Vec<_> = c.spaces().unwrap().into_iter().map(|g| (g.space, g.kind, g.mode, g.role)).collect();
    granted.sort_by_key(|g| g.0);
    let mut want = vec![(kept, "club".into(), SpaceMode::Readable, 2), (left, "club".into(), SpaceMode::Readable, 2)];
    want.sort_by_key(|g| g.0);
    assert_eq!(granted, want);
    assert!(c.account().unwrap().is_some());

    // Removed from one space while connected.
    let removal = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{rider}","role":2,"removed":true}}]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{left}/members"), ADMIN, &removal).await.0, 204);

    let (refused, _) = c.write(left, |w| w.create("note", [("body", "too late".into())])).unwrap();
    let (fine, _) = c.write(kept, |w| w.create("note", [("body", "still here".into())])).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(kept, 10)).unwrap().is_empty()).await, "the other space syncs");
    assert!(
        eventually(|| c
            .read(teisync::Store::couldnt_sync)
            .unwrap()
            .iter()
            .any(|(cs, code, _)| cs.space_id == left && code == "forbidden"))
        .await,
        "{:?}",
        c.read(teisync::Store::couldnt_sync).unwrap()
    );
    assert_eq!(*c.status().borrow(), SyncStatus::Live, "the connection stayed up");

    // And it keeps working afterwards.
    let (later, _) = c.write(kept, |w| w.create("note", [("body", "after".into())])).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(kept, 10)).unwrap().is_empty()).await);

    // A space the server doesn't know: the push is refused once, the device stays connected.
    let nowhere = SpaceId::new_v7(1);
    c.write(nowhere, |w| w.create("note", [("body", "lost?".into())])).unwrap();
    assert!(
        eventually(|| c
            .read(teisync::Store::couldnt_sync)
            .unwrap()
            .iter()
            .any(|(cs, code, _)| cs.space_id == nowhere && code == "not_found"))
        .await,
        "{:?}",
        c.read(teisync::Store::couldnt_sync).unwrap()
    );
    let (last, _) = c.write(kept, |w| w.create("note", [("body", "last".into())])).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(kept, 10)).unwrap().is_empty()).await);
    assert_eq!(*c.status().borrow(), SyncStatus::Live);
    let _ = (refused, fine, later, last, Value::Null);
}
