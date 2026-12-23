//! A private space's key log across a server restore to an earlier point (#184, design §6.5 and §7.3): the admin
//! added a member and removed another after the backup, then the database was put back and given a new epoch. The
//! admin's device posts its lost entries again as they were, with the new epoch's key wrapped to every member: the
//! server has them back, a new device of the added member opens the space, and the removed member stays out.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{TENANT, token};
use teisync::keys::{AccountKeys, ROLE_WRITER, Secret};
use teisync::{Client, Config, ErrorKind, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn body(c: &Client, space: SpaceId, note: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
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
async fn a_restored_private_space_gets_its_key_log_back() {
    let mut server = common::start(SCHEMA).await;
    let dir = server.dir.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let (alice, bob, carol) = (common::subject("alice"), common::subject("bob"), common::subject("carol"));
    let account = |sub: &str| teisync_auth::account_id(tenant, "https://auth.test", sub);
    let roots: Vec<[u8; 32]> = (0..3).map(|_| *AccountKeys::generate().unwrap().root().expose()).collect();
    let keys = |i: usize| Arc::new(AccountKeys::from_root(Secret::from_bytes(roots[i])));
    let open = |sub: &str, i: usize, name: &str, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(dir.join(name))
                .token(token(sub))
                .account(keys(i))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let all = |addr: &str| (open(&alice, 0, "a.db", addr), open(&bob, 1, "b.db", addr), open(&carol, 2, "c.db", addr));
    let (a, b, c) = all(&server.addr);
    for d in [&a, &b, &c] {
        live(d).await;
    }
    // Every account registers its card when it starts; adding one waits for it.
    let add = |a: &Client, space: SpaceId, who: teisync::AccountId| {
        let a = a.clone();
        async move {
            for _ in 0..200 {
                match a.add_account(space, who, ROLE_WRITER).await {
                    Err(e) if e.kind() == ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
                    r => return r.unwrap(),
                }
            }
            panic!("no card for {who}");
        }
    };

    // Before the backup: Alice's space, Bob in it, a note both read.
    let space = a.create_private_space("notes").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    add(&a, space, account(&bob)).await;
    let (first, _) = a.write(space, |w| w.create("note", [("body", "before".into())])).unwrap();
    eventually("bob reads the first note", || body(&b, space, first) == Some(Value::from("before"))).await;

    // The backup.
    let backup = dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&dir.join("data.db"), &backup);
    server.restart(&common::Options::default()).await;
    drop((a, b, c));
    let (a, b, c) = all(&server.addr);
    for d in [&a, &b, &c] {
        live(d).await;
    }

    // After it: Carol joins (with the history), Bob is removed (a new epoch without him), and Alice writes under it.
    add(&a, space, account(&carol)).await;
    a.remove_account(space, account(&bob)).await.unwrap();
    let mut second = None;
    eventually("alice writes under the new epoch", || {
        if second.is_none() {
            second = Some(a.write(space, |w| w.create("note", [("body", "after".into())])).unwrap().0);
        }
        a.read(|s| s.pending(space, 10)).unwrap().is_empty()
    })
    .await;
    let second = second.unwrap();
    eventually("carol reads both notes", || {
        body(&c, space, first) == Some(Value::from("before")) && body(&c, space, second) == Some(Value::from("after"))
    })
    .await;
    assert_eq!(body(&b, space, second), None, "bob can't read the new epoch");

    // The restore: the backup put back, a new epoch, the server started again. The space's log on the server is
    // back to Alice and Bob.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    copy_db(&backup, &dir.join("data.db"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_teisync-server"))
        .arg("new-epoch")
        .arg(dir.join("teisync.toml"))
        .env("TEISYNC_ALLOW_DEV_SECRETS", "1")
        .env("RUST_LOG", "warn")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    server.restart(&common::Options::default()).await;
    drop((a, b, c));
    let (a, b, c) = all(&server.addr);
    for d in [&a, &b, &c] {
        live(d).await;
    }

    // Alice's device puts its entries back: the server's log has Carol in and Bob out again, Alice seals again
    // (under the epoch Bob doesn't hold), and Carol reads what she writes.
    let (third, _) = a.write(space, |w| w.create("note", [("body", "after the restore".into())])).unwrap();
    eventually("alice's note after the restore is stored", || a.read(|s| s.pending(space, 10)).unwrap().is_empty())
        .await;
    eventually("carol reads it", || body(&c, space, third) == Some(Value::from("after the restore"))).await;
    let names = |d: &Client| d.members(space).unwrap().len();
    assert_eq!(names(&a), 2, "alice and carol");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&b, space, third), None, "bob stays out");

    // A new device of Carol's reads the space from the server alone: the entries and her keys are back there.
    let fresh = open(&carol, 2, "c2.db", &server.addr);
    live(&fresh).await;
    eventually("carol's new device reads every note", || {
        [(first, "before"), (second, "after"), (third, "after the restore")]
            .iter()
            .all(|(n, t)| body(&fresh, space, *n) == Some(Value::from(*t)))
    })
    .await;
    // Bob's writes are refused: the server's membership has him removed again.
    let (late, _) = b.write(space, |w| w.create("note", [("body", "still here?".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(body(&a, space, late), None, "the server refuses a removed member's writes");
    drop((a, b, c, fresh));
    drop(server);
}
