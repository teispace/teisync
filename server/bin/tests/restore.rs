//! A server restored to an earlier point (#184, design §6.5): the database is put back as a backup had it,
//! `teisync-server new-epoch` gives it a new epoch, and the devices that synced past the backup read their spaces
//! again and push what it lost. Nothing acknowledged is lost, nothing deleted comes back, and every device writes
//! and reads on afterwards: a device that wrote after the backup isn't stuck on its device sequence, and one that
//! only read past it still gets what lands at the seqs the restore freed.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, Store, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, stars = { tag = 2, type = "i64", merge = "counter" } }
"#;

fn bodies(c: &Client, space: SpaceId) -> Vec<String> {
    let mut out: Vec<String> = c
        .read(|s| s.list(space, "note", false))
        .unwrap()
        .into_iter()
        .filter_map(|r| match r.get("body") {
            Value::Text(t) => Some(t),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

/// The server's SQLite files, copied from `from` to `to` (the server is down).
fn copy_db(from: &Path, to: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let (f, t) = (format!("{}{suffix}", from.display()), format!("{}{suffix}", to.display()));
        let _ = std::fs::remove_file(&t);
        if Path::new(&f).exists() {
            std::fs::copy(&f, &t).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_push_again_what_a_restore_lost_and_sync_on() {
    let mut server = common::start(SCHEMA).await;
    let (one, two, three) = (common::subject("restore"), common::subject("restore"), common::subject("restore"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"team","mode":"readable","members":[{{"subject":"{one}","role":1}},
            {{"subject":"{two}","role":2}},{{"subject":"{three}","role":2}}]}}"#
    );
    let (status, out) = http(&server.addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let dir = server.dir.clone();
    let open = |sub: &str, name: &str, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone()).path(dir.join(name)).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    // `a` and `b` write; `r` only reads.
    let (a, b, r) =
        (open(&one, "a.db", &server.addr), open(&two, "b.db", &server.addr), open(&three, "r.db", &server.addr));
    live(&a).await;
    live(&b).await;
    live(&r).await;
    let mut kept = Vec::new();
    for body in ["first", "second", "third"] {
        kept.push(a.write(space, |w| w.create("note", [("body", body.into())])).unwrap().0);
    }
    let synced = |c: &Client, want: &[&str]| bodies(c, space) == want;
    assert!(eventually(|| [&a, &b, &r].iter().all(|c| synced(c, &["first", "second", "third"]))).await);

    // The backup: the server stopped, its database copied, started again.
    let backup = dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&dir.join("data.db"), &backup);
    server.restart(&common::Options::default()).await;
    let (a, b, r) = {
        drop((a, b, r));
        (open(&one, "a.db", &server.addr), open(&two, "b.db", &server.addr), open(&three, "r.db", &server.addr))
    };
    live(&a).await;
    live(&b).await;

    // After the backup, all acknowledged: a writes, deletes "second" and adds stars; b writes and adds stars.
    let (after_a, _) = a.write(space, |w| w.create("note", [("body", "after a".into())])).unwrap();
    a.write(space, |w| w.delete("note", kept[1])).unwrap();
    a.write(space, |w| w.add("note", kept[0], "stars", 2)).unwrap();
    b.write(space, |w| w.create("note", [("body", "after b".into())])).unwrap();
    b.write(space, |w| w.add("note", kept[0], "stars", 3)).unwrap();
    let after = ["after a", "after b", "first", "third"];
    assert!(eventually(|| [&a, &b, &r].iter().all(|c| synced(c, &after))).await, "{:?}", bodies(&r, space));
    for c in [&a, &b] {
        assert!(eventually(|| c.read(Store::pending_spaces).unwrap().is_empty()).await, "acknowledged");
    }
    let stars = |c: &Client| c.read(|s| s.get(space, "note", kept[0])).unwrap().map(|n| n.get("stars"));
    assert!(eventually(|| [&a, &b, &r].iter().all(|c| stars(c) == Some(Value::I64(5)))).await);

    // The server goes down; a writes offline meanwhile.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    a.write(space, |w| w.create("note", [("body", "offline".into())])).unwrap();

    // The restore: the backup put back, a new epoch, the server started again.
    copy_db(&backup, &dir.join("data.db"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg("new-epoch")
        .arg(dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed["backend_epoch"].as_str().unwrap().len(), 32, "{printed}");
    server.restart(&common::Options::default()).await;
    let (a, b, r) = {
        drop((a, b, r));
        (open(&one, "a.db", &server.addr), open(&two, "b.db", &server.addr), open(&three, "r.db", &server.addr))
    };

    // Every device syncs on: what was acknowledged after the backup is pushed again and reaches every device, the
    // offline write goes up behind it, the delete holds, and the counter counts each add once.
    let all = ["after a", "after b", "first", "offline", "third"];
    assert!(eventually(|| [&a, &b, &r].iter().all(|c| synced(c, &all))).await, "{:?}", bodies(&r, space));
    assert!(eventually(|| [&a, &b, &r].iter().all(|c| stars(c) == Some(Value::I64(5)))).await, "{:?}", stars(&r));
    // The push queue, re-pushes included: a re-push leaves it on its answer, which can come after the stream has
    // brought the change back and the outbox emptied.
    for c in [&a, &b] {
        assert!(eventually(|| c.read(Store::push_spaces).unwrap().is_empty()).await, "nothing stuck");
        assert_eq!(c.read(Store::repush_count).unwrap(), 0, "the kept changes all went");
        assert_eq!(c.read(Store::pending_spaces).unwrap(), vec![]);
        assert_eq!(c.read(Store::couldnt_sync).unwrap().len(), 0);
    }

    // A device new to the space reads it from the server alone: the server has it all back, "second" stays deleted.
    let fresh = Client::open(
        Config::new(schema.clone()).token(token(&three)),
        WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
    )
    .unwrap();
    fresh.start();
    assert!(eventually(|| synced(&fresh, &all)).await, "{:?}", bodies(&fresh, space));
    let deleted = |c: &Client| c.read(|s| s.list(space, "note", true)).unwrap().iter().any(|n| n.id == kept[1]);
    assert!(eventually(|| deleted(&fresh)).await, "the delete went again: \"second\" is in Trash");

    // Writes after the restore go both ways, from devices and from the backend, and reach the device that only
    // read before.
    let (late, _) = b.write(space, |w| w.create("note", [("body", "late b".into())])).unwrap();
    let note = RecordId::new_v7(7);
    let ops = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"note","id":"{note}","fields":{{"body":"backend"}}}}]}}"#
    );
    let (status, out) = http(&server.addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{out}");
    let has = |c: &Client, id: RecordId| c.read(|s| s.get(space, "note", id)).unwrap().is_some();
    for c in [&a, &r, &fresh] {
        assert!(eventually(|| has(c, late) && has(c, note) && has(c, after_a)).await, "{:?}", bodies(c, space));
    }
    drop((a, b, r, fresh));
    drop(server);
}
