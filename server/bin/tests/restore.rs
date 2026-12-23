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

/// The ledger's lines in the file store, read whole.
fn ledger(dir: &Path) -> String {
    let mut out = String::new();
    let mut todo = vec![dir.join("objects").join("ledger")];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.file_type().unwrap().is_dir() {
                todo.push(e.path());
            } else if e.path().extension().is_some_and(|x| x == "jsonl") {
                out.push_str(&std::fs::read_to_string(e.path()).unwrap());
            }
        }
    }
    out
}

/// Waits until the ledger's feed holds no event still to write: the server stops then with no lease held, whose
/// end the next start would wait out before it writes that space's later events.
async fn ledger_drained(addr: &str) {
    for _ in 0..600 {
        let (status, body) = http(addr, "GET", "/v1/admin/events/feeds", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let feeds: serde_json::Value = serde_json::from_str(&body).unwrap();
        let ledger = feeds["feeds"].as_array().unwrap().iter().find(|f| f["name"] == "teisync.ledger").cloned();
        if ledger.is_some_and(|f| f["pending"] == 0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the ledger drained");
}

/// The deletion ledger (#184 part 2): what the app's backend deleted or removed after the backup, which no device
/// pushes again, comes back as deleted after a restore: a record, a member, an erased account and its own space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ledger_applies_again_what_a_restore_brought_back() {
    // On SQLite even in the MySQL and Postgres jobs: the restore copies the database file, and on a shared database
    // every test's server takes `teisync.ledger` events, this test's among them, into a ledger under its own
    // directory, and the feed's pending count is everyone's.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let dir = server.dir.clone();
    let (one, two, gone) = (common::subject("ledger"), common::subject("ledger"), common::subject("ledger"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"team","mode":"readable","members":[{{"subject":"{one}","role":1}},
            {{"subject":"{two}","role":2}},{{"subject":"{gone}","role":2}}]}}"#
    );
    let (status, out) = http(&server.addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    // `gone` has a space of its own too, which goes with its erasure.
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"team","mode":"readable","members":[{{"subject":"{gone}","role":1}}]}}"#
    );
    let (status, out) = http(&server.addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let own: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone()).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let (a, b) = (open(&one, &server.addr), open(&two, &server.addr));
    live(&a).await;
    live(&b).await;
    let two_account = b.account().unwrap().unwrap();
    let (doomed, _) = a.write(space, |w| w.create("note", [("body", "doomed".into())])).unwrap();
    a.write(space, |w| w.create("note", [("body", "kept".into())])).unwrap();
    assert!(eventually(|| bodies(&b, space) == ["doomed", "kept"]).await);
    drop((a, b));

    // The backup.
    let backup = dir.join("backup.db");
    ledger_drained(&server.addr).await;
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&dir.join("data.db"), &backup);
    server.restart(&sqlite).await;

    // After it, the backend deletes the note, removes `two` and erases `gone`; the ledger takes each.
    let ops = format!(r#"{{"tenant":"{TENANT}","ops":[{{"op":"delete","collection":"note","id":"{doomed}"}}]}}"#);
    let (status, out) = http(&server.addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &ops).await;
    assert_eq!(status, 201, "{out}");
    let members = format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{two}","role":2,"state":"removed"}}]}}"#);
    let path = format!("/v1/admin/spaces/{space}/members");
    assert_eq!(http(&server.addr, "PUT", &path, ADMIN, &members).await.0, 204);
    let erase = format!("/v1/admin/accounts/{gone}?tenant={TENANT}");
    assert_eq!(http(&server.addr, "DELETE", &erase, ADMIN, "").await.0, 204);
    let kinds = ["\"record.deleted\"", "\"member.changed\"", "\"account.erased\"", "\"space.deleted\""];
    let written = || {
        let l = ledger(&dir);
        kinds.iter().all(|k| l.contains(k)) && l.contains(&doomed.to_string())
    };
    ledger_drained(&server.addr).await;
    assert!(written(), "the ledger has them: {}", ledger(&dir));

    // The restore: the backup put back with a new epoch. Everything above is back in the database until the
    // server applies the ledger again at start.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&backup, &dir.join("data.db"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg("new-epoch")
        .arg(dir.join("teisync.toml"))
        .env_remove("TEISYNC_DATABASE_URL")
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    server.restart(&sqlite).await;

    // The note stays deleted, `two` stays removed, `gone` stays erased and its own space deleted.
    let (status, page) = http(
        &server.addr,
        "GET",
        &format!("/v1/admin/spaces/{space}/records/note?tenant={TENANT}&deleted=true"),
        ADMIN,
        "",
    )
    .await;
    assert_eq!(status, 200, "{page}");
    let page: serde_json::Value = serde_json::from_str(&page).unwrap();
    let doomed_row = page["records"].as_array().unwrap().iter().find(|r| r["id"] == doomed.to_string()).cloned();
    assert_eq!(doomed_row.map(|r| r["deleted"].clone()), Some(serde_json::Value::Bool(true)), "{page}");
    let (_, page) =
        http(&server.addr, "GET", &format!("/v1/admin/spaces/{space}/members?tenant={TENANT}"), ADMIN, "").await;
    let page: serde_json::Value = serde_json::from_str(&page).unwrap();
    let state = |account: String| {
        page["members"].as_array().unwrap().iter().find(|m| m["account"] == account).map(|m| m["state"].clone())
    };
    assert_eq!(state(two_account.to_string()), Some("removed".into()), "{page}");
    assert_eq!(http(&server.addr, "DELETE", &erase, ADMIN, "").await.0, 404, "erased already");
    let (status, list) =
        http(&server.addr, "GET", &format!("/v1/admin/spaces?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert_eq!(status, 200, "{list}");
    assert!(list.contains(&space.to_string()) && !list.contains(&own.to_string()), "its own space is gone again");

    // A fresh device of `one` reads the space: no doomed note.
    let fresh = open(&one, &server.addr);
    assert!(eventually(|| bodies(&fresh, space) == ["kept"]).await, "{:?}", bodies(&fresh, space));
    // Applied once: a restart doesn't apply it again.
    server.restart(&sqlite).await;
    drop(fresh);
    drop(server);
}
