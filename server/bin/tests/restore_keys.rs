//! A private space's key log across a server restore to an earlier point (#184, design §6.5 and §7.3): the admin
//! removed a member after the backup (a new epoch without him), then the database was put back and given a new
//! epoch. The admin's device stays away; another member's device posts the admin's lost entries back (a relay), then
//! the key it was given: the server has them again, it seals again, a new device of its account opens the space, and
//! the removed member stays out.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TENANT, token};
use teisync::keys::{AccountKeys, GroupKeysPolicy, ROLE_WRITER, Secret};
use teisync::{Client, Config, ErrorKind, RecordId, Schema, SpaceId, Store, SyncStatus, Value, WsTransport};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_private_space_gets_its_key_log_back() {
    // On SQLite even in the MySQL and Postgres jobs: the restore copies the database file.
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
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

    // Before the backup: Alice's space, Bob and Carol in it, a note everyone reads.
    let space = a.create_private_space("notes").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    add(&a, space, account(&bob)).await;
    add(&a, space, account(&carol)).await;
    let (first, _) = a.write(space, |w| w.create("note", [("body", "before".into())])).unwrap();
    eventually("bob and carol read the first note", || {
        body(&b, space, first) == Some(Value::from("before")) && body(&c, space, first) == Some(Value::from("before"))
    })
    .await;

    // The backup.
    let backup = dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::copy_db(&dir.join("data.db"), &backup);
    server.restart(&sqlite).await;
    drop((a, b, c));
    let (a, b, c) = all(&server.addr);
    for d in [&a, &b, &c] {
        live(d).await;
    }

    // After it: Alice removes Bob (a new epoch without him) and writes under it; Carol reads it.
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
    eventually("carol reads it", || body(&c, space, second) == Some(Value::from("after"))).await;
    assert_eq!(body(&b, space, second), None, "bob can't read the new epoch");

    // The restore: the backup put back, a new epoch, the server started again: its log has Bob in. Alice's device
    // stays away; Bob's and Carol's come back.
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::restore_db(&dir, &backup);
    server.restart(&sqlite).await;
    drop((a, b, c));
    let (b, c) = (open(&bob, 1, "b.db", &server.addr), open(&carol, 2, "c.db", &server.addr));
    live(&b).await;
    live(&c).await;

    // Carol's device posts Alice's removal back, then its key; it seals again, under the epoch Bob doesn't hold.
    let (third, _) = c.write(space, |w| w.create("note", [("body", "after the restore".into())])).unwrap();
    eventually("carol's note after the restore is stored", || c.read(|s| s.pending(space, 10)).unwrap().is_empty())
        .await;
    let names = |d: &Client| d.members(space).unwrap().len();
    assert_eq!(names(&c), 2, "alice and carol");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&b, space, third), None, "bob stays out");

    // A new device of Carol's reads the space from the server alone: the entries and her key are back there.
    let fresh = open(&carol, 2, "c2.db", &server.addr);
    live(&fresh).await;
    let reads =
        |d: &Client, notes: &[(RecordId, &str)]| notes.iter().all(|(n, t)| body(d, space, *n) == Some(Value::from(*t)));
    eventually("carol's new device reads the first note", || reads(&fresh, &[(first, "before")])).await;
    eventually("carol's new device reads the note after the restore", || {
        reads(&fresh, &[(third, "after the restore")])
    })
    .await;
    // Bob's writes are refused: the server's membership has him removed again.
    let (late, _) = b.write(space, |w| w.create("note", [("body", "still here?".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(body(&c, space, late), None, "the server refuses a removed member's writes");

    // Alice comes back: her log is the server's again, she reads Carol's note, and her own note from after the backup
    // (which only her device held) goes back too, so Carol's new device reads every note.
    let a = open(&alice, 0, "a.db", &server.addr);
    live(&a).await;
    eventually("alice reads carol's note", || body(&a, space, third) == Some(Value::from("after the restore"))).await;
    eventually("carol's new device reads every note", || {
        reads(&fresh, &[(first, "before"), (second, "after"), (third, "after the restore")])
    })
    .await;
    assert_eq!(body(&b, space, second), None, "bob still can't");
    drop((a, b, c, fresh));
    drop(server);
}

/// Alice added Bob after the backup, so the restored server doesn't know him until a member's device posts that entry
/// back. Bob's device is the first one back, and connects a few times meanwhile: it keeps the space, what he wrote in it
/// that the server lost, and what he writes while he waits. All of it goes up once Alice's device was here. Carol was
/// removed before the backup, which her device hears only now: it drops the space with the next list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_the_restore_lost_keeps_the_space_until_it_is_let_back_in() {
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let dir = server.dir.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let subs = [common::subject("alice"), common::subject("bob"), common::subject("carol")];
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &subs[i]);
    let roots: Vec<[u8; 32]> = (0..3).map(|_| *AccountKeys::generate().unwrap().root().expose()).collect();
    let open = |i: usize, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(dir.join(format!("{i}.db")))
                .token(token(&subs[i]))
                .account(Arc::new(AccountKeys::from_root(Secret::from_bytes(roots[i]))))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let note = |c: &Client, space: SpaceId, text: &str| {
        c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
    };
    let synced = |c: &Client, space: SpaceId| c.read(|s| s.pending(space, 10)).unwrap().is_empty();
    let dropped = |c: &Client| c.read(|s| Ok((s.left_spaces()?.len(), s.couldnt_sync()?.len()))).unwrap();
    let (a, b, c) = (open(0, &server.addr), open(1, &server.addr), open(2, &server.addr));
    for d in [&a, &b, &c] {
        live(d).await;
    }
    let add = |a: &Client, space: SpaceId, i: usize| {
        let (a, who) = (a.clone(), account(i));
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
    let space = a.create_private_space("notes").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    add(&a, space, 2).await;
    let first = note(&a, space, "first");
    eventually("carol reads it", || body(&c, space, first).is_some()).await;
    // A handshake lists the space to her device, as to Bob's below.
    drop(c);
    let c = open(2, &server.addr);
    live(&c).await;
    assert_eq!(c.read(Store::grants).unwrap().len(), 1);
    drop(c);
    a.remove_account(space, account(2)).await.unwrap();
    eventually("the removal is here", || a.members(space).unwrap().len() == 1).await;

    let backup = dir.join("backup.db");
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::copy_db(&dir.join("data.db"), &backup);
    server.restart(&sqlite).await;
    drop((a, b));
    let (a, b) = (open(0, &server.addr), open(1, &server.addr));
    live(&a).await;
    live(&b).await;
    add(&a, space, 1).await;
    eventually("bob reads the first note", || body(&b, space, first).is_some()).await;
    let lost = note(&b, space, "lost by the restore");
    eventually("the server took bob's note", || synced(&b, space)).await;
    drop(b);
    let b = open(1, &server.addr);
    live(&b).await;
    assert_eq!(b.read(Store::grants).unwrap().len(), 1);

    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    common::restore_db(&dir, &backup);
    server.restart(&sqlite).await;
    drop((a, b));
    let mut waiting = Vec::new();
    for i in 0..3 {
        let b = open(1, &server.addr);
        live(&b).await;
        waiting.push(note(&b, space, &format!("waiting {i}")));
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(dropped(&b), (0, 0), "connection {i}");
        assert!(body(&b, space, lost).is_some() && body(&b, space, first).is_some(), "connection {i}");
    }
    let c = open(2, &server.addr);
    live(&c).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    drop(c);
    let c = open(2, &server.addr);
    eventually("carol's device drops the space", || dropped(&c).0 == 1).await;
    assert_eq!(body(&c, space, first), None);

    let (a, b) = (open(0, &server.addr), open(1, &server.addr));
    live(&a).await;
    live(&b).await;
    waiting.push(lost);
    eventually("alice reads all of bob's notes", || waiting.iter().all(|n| body(&a, space, *n).is_some())).await;
    assert_eq!(dropped(&b), (0, 0));
    drop((a, b, c));
    drop(server);
}

/// Bob was taken out of a family, and so out of its bike. The server gets a new epoch and lost nothing. What Bob writes
/// in either space from then on goes to "Couldn't sync" with the next connection; let back in, Bob reads and writes both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_in_a_space_the_account_left_before_a_restore_is_listed() {
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let dir = server.dir.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let subs = [common::subject("alice"), common::subject("bob")];
    let bob = teisync_auth::account_id(tenant, "https://auth.test", &subs[1]);
    let roots = [(); 2].map(|()| *AccountKeys::generate().unwrap().root().expose());
    let open = |i: usize, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(dir.join(format!("{i}.db")))
                .token(token(&subs[i]))
                .account(Arc::new(AccountKeys::from_root(Secret::from_bytes(roots[i]))))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let write = |c: &Client, space: SpaceId, text: &str| {
        c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
    };
    let add = async |a: &Client, space: SpaceId| {
        for _ in 0..200 {
            match a.add_account(space, bob, ROLE_WRITER).await {
                Err(e) if e.kind() == ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
                r => return r.unwrap(),
            }
        }
        panic!("no card for bob");
    };
    let (a, b) = (open(0, &server.addr), open(1, &server.addr));
    live(&a).await;
    live(&b).await;
    let (family, bike) =
        (a.create_private_space("family").await.unwrap(), a.create_private_space("bike").await.unwrap());
    let old = write(&a, bike, "bought used");
    eventually("alice holds the bike's key", || a.has_key(bike).unwrap()).await;
    a.attach_space(bike, family).await.unwrap();
    add(&a, family).await;
    eventually("bob reads the bike", || body(&b, bike, old).is_some()).await;
    eventually("bob's list has both", || b.spaces().unwrap().len() == 2).await;
    a.remove_account(family, bob).await.unwrap();
    eventually("bob is out of both", || b.spaces().unwrap().is_empty()).await;

    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    drop((a, b));
    let backup = dir.join("backup.db");
    common::copy_db(&dir.join("data.db"), &backup);
    common::restore_db(&dir, &backup);
    server.restart(&sqlite).await;
    let (a, b) = (open(0, &server.addr), open(1, &server.addr));
    live(&a).await;
    live(&b).await;
    let late = [bike, family].map(|space| (space, write(&b, space, "too late")));
    drop(b);
    let b = open(1, &server.addr);
    live(&b).await;
    eventually("both are listed", || b.read(|s| Ok(s.couldnt_sync()?.len())).unwrap() == 2).await;
    for (space, note) in late {
        assert_eq!(body(&b, space, note), None, "and undone");
    }
    assert!(b.unsynced().unwrap().is_empty());

    add(&a, family).await;
    eventually("bob reads the bike again", || body(&b, bike, old).is_some()).await;
    for space in [bike, family] {
        let back = write(&b, space, "back again");
        eventually("alice reads bob", || body(&a, space, back).is_some()).await;
    }
    drop((a, b));
    drop(server);
}

/// A restore lost the start of an epoch, or of a private space with a fixed id (the account's personal space), after
/// one of Alice's devices sealed with its key. Her other device starts it again, with another key. The first one takes
/// that key when it is back, and what it had written goes up again under it: every device reads every note.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_started_again_after_a_restore_reads_everywhere() {
    for personal in [false, true] {
        let opts = common::Options {
            sqlite: true,
            extra: if personal { "[personal_space]\nmode = \"private\"" } else { "" },
            ..common::Options::default()
        };
        let mut server = common::start_with(SCHEMA, &opts).await;
        let dir = server.dir.clone();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let tenant: TenantId = TENANT.parse().unwrap();
        let subs = [common::subject("alice"), common::subject("bob"), common::subject("carol")];
        let ids = [0, 1, 2].map(|i| teisync_auth::account_id(tenant, "https://auth.test", &subs[i]));
        let roots = [(); 3].map(|()| *AccountKeys::generate().unwrap().root().expose());
        let open = |i: usize, name: &str, addr: &str| {
            let c = Client::open(
                Config::new(schema.clone())
                    .path(dir.join(name))
                    .token(token(&subs[i]))
                    .account(Arc::new(AccountKeys::from_root(Secret::from_bytes(roots[i]))))
                    .server(format!("http://{addr}")),
                WsTransport::new(format!("ws://{addr}/v1/sync")),
            )
            .unwrap();
            c.start();
            c
        };
        let write = |c: &Client, space: SpaceId, text: &str| {
            c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
        };
        let sent = async |c: &Client, space: SpaceId| {
            eventually("its notes are stored", || c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
        };

        // Before the backup: a space with Bob and Carol in it, or none yet.
        let mut notes = Vec::new();
        let space = if personal {
            SpaceId::personal(tenant, ids[0])
        } else {
            let all = [open(0, "phone.db", &server.addr), open(1, "b.db", &server.addr), open(2, "c.db", &server.addr)];
            for d in &all {
                live(d).await;
            }
            let space = all[0].create_private_space("notes").await.unwrap();
            eventually("alice holds the key", || all[0].has_key(space).unwrap()).await;
            for who in &ids[1..] {
                for _ in 0..200 {
                    match all[0].add_account(space, *who, ROLE_WRITER).await {
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                        r => {
                            r.unwrap();
                            break;
                        }
                    }
                }
            }
            notes.push(write(&all[0], space, "before"));
            let laptop = open(0, "laptop.db", &server.addr);
            eventually("all read it", || all.iter().chain([&laptop]).all(|d| body(d, space, notes[0]).is_some())).await;
            space
        };
        assert!(server.terminate(Duration::from_secs(10)).await.is_some());
        let backup = dir.join("backup.db");
        common::copy_db(&dir.join("data.db"), &backup);
        server.restart(&opts).await;

        // Alice's phone starts an epoch (it removes Bob), or the space, and writes.
        let start = async |d: &Client| {
            live(d).await;
            if personal {
                d.open_private_space(space).unwrap();
            } else {
                d.remove_account(space, ids[1]).await.unwrap();
            }
        };
        let phone = open(0, "phone.db", &server.addr);
        start(&phone).await;
        notes.push(write(&phone, space, "lost by the restore"));
        sent(&phone, space).await;
        assert!(server.terminate(Duration::from_secs(10)).await.is_some());
        drop(phone);
        common::restore_db(&dir, &backup);
        server.restart(&opts).await;

        // Her laptop starts it again while the phone is away.
        let laptop = open(0, "laptop.db", &server.addr);
        start(&laptop).await;
        notes.push(write(&laptop, space, "from the laptop"));
        sent(&laptop, space).await;

        let phone = open(0, "phone.db", &server.addr);
        live(&phone).await;
        notes.push(write(&phone, space, "from the phone, back"));
        let fresh = open(0, "new.db", &server.addr);
        let mut all = vec![("phone", phone), ("laptop", laptop), ("new device", fresh)];
        if !personal {
            all.push(("carol", open(2, "c.db", &server.addr)));
        }
        for (name, d) in &all {
            eventually(&format!("{name} reads every note (personal: {personal})"), || {
                notes.iter().all(|n| body(d, space, *n).is_some())
            })
            .await;
            assert!(d.read(teisync::Store::quarantined).unwrap().is_empty(), "{name} holds nothing back");
        }
        drop(all);
        drop(server);
    }
}

/// Whether the device with the store at `path` is in an MLS group (it keeps the group's state).
fn in_group(path: &std::path::Path) -> bool {
    let db = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.query_row("SELECT count(*) FROM _ts_key_mls WHERE kind = 1", [], |r| r.get::<_, i64>(0)).unwrap() > 0
}

/// In a space with an MLS group, Alice's phone removes Bob, and a restore loses that. Her laptop starts an epoch before
/// the phone is back (it removes Dave). The phone removes Bob again on the server's log; what anyone writes from then on
/// arrives on every device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_made_again_after_a_restore_keeps_an_mls_space_writing() {
    let sqlite = common::Options { sqlite: true, ..common::Options::default() };
    let mut server = common::start_with(SCHEMA, &sqlite).await;
    let dir = server.dir.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = TENANT.parse().unwrap();
    let subs = ["alice", "bob", "carol", "dave"].map(common::subject);
    let ids = [0, 1, 2, 3].map(|i| teisync_auth::account_id(tenant, "https://auth.test", &subs[i]));
    let roots = [(); 4].map(|()| *AccountKeys::generate().unwrap().root().expose());
    let open = |i: usize, name: &str, addr: &str| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(dir.join(name))
                .token(token(&subs[i]))
                .account(Arc::new(AccountKeys::from_root(Secret::from_bytes(roots[i]))))
                // The group starts once all four accounts are in.
                .group_keys(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(3))
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let write = |c: &Client, space: SpaceId, text: &str| {
        c.write(space, |w| w.create("note", [("body", text.into())])).unwrap().0
    };
    // The space's log moves on by itself meanwhile (devices join its group): tried again then.
    let remove = async |c: &Client, space: SpaceId, who: usize| {
        for _ in 0..100 {
            match c.remove_account(space, ids[who]).await {
                Ok(()) => return,
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        panic!("account {who} isn't removed");
    };

    let names = ["phone.db", "bob.db", "carol.db", "dave.db", "laptop.db"];
    let all = [0, 1, 2, 3, 0].into_iter().zip(names).map(|(i, name)| open(i, name, &server.addr)).collect::<Vec<_>>();
    for d in &all {
        live(d).await;
    }
    let space = all[0].create_private_space("notes").await.unwrap();
    eventually("alice holds the key", || all[0].has_key(space).unwrap()).await;
    for who in &ids[1..] {
        let mut added = false;
        for _ in 0..200 {
            added = all[0].add_account(space, *who, ROLE_WRITER).await.is_ok();
            if added {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(added);
    }
    let first = write(&all[0], space, "before");
    eventually("all read it", || all.iter().all(|d| body(d, space, first).is_some())).await;
    eventually("all are in the group", || names.iter().all(|n| in_group(&dir.join(n)))).await;
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    drop(all);
    let backup = dir.join("backup.db");
    common::copy_db(&dir.join("data.db"), &backup);
    server.restart(&sqlite).await;

    let phone = open(0, "phone.db", &server.addr);
    live(&phone).await;
    remove(&phone, space, 1).await;
    let lost = write(&phone, space, "under the lost epoch");
    eventually("it is stored", || phone.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    assert!(server.terminate(Duration::from_secs(10)).await.is_some());
    drop(phone);
    common::restore_db(&dir, &backup);
    server.restart(&sqlite).await;

    let (laptop, carol) = (open(0, "laptop.db", &server.addr), open(2, "carol.db", &server.addr));
    live(&laptop).await;
    live(&carol).await;
    remove(&laptop, space, 3).await;
    let between = write(&laptop, space, "under the epoch started again");
    eventually("carol reads it", || body(&carol, space, between).is_some()).await;

    let phone = open(0, "phone.db", &server.addr);
    live(&phone).await;
    eventually("the phone's lost note goes up again", || body(&carol, space, lost).is_some()).await;
    let devices = [("phone", phone), ("laptop", laptop), ("carol", carol)];
    for (writer, d) in &devices {
        let later = write(d, space, "later");
        for (reader, r) in &devices {
            eventually(&format!("{reader} reads what {writer} writes later"), || body(r, space, later).is_some()).await;
        }
    }
    drop(devices);
    drop(server);
}
