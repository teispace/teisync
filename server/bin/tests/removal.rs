//! What a removal leaves behind (#188), through the real binary: when a member is removed while another member's
//! device is offline with writes queued, the new epoch's key goes to the remaining members only, the queued writes
//! are sealed under the new epoch when the device comes back (never under the key the removed member holds), the
//! remaining members read them, and the removed member reads nothing written after.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{ChangeId, Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_crypto::sealed::SealedChange;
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

fn body(c: &Client, space: SpaceId, note: teisync::RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "note", note)).unwrap().map(|r| r.get("body"))
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

/// Retries while the account's card isn't on the server yet (it registers when its client starts).
async fn add(a: &Client, space: SpaceId, who: teisync::AccountId, role: u16) {
    for _ in 0..100 {
        match a.add_account(space, who, role).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r.unwrap(),
        }
    }
    panic!("the account never registered its card");
}

/// The key epoch of every change the server stored in `space`, by change id, from the admin export (which carries
/// the stored, sealed bytes).
async fn stored_epochs(addr: &str, space: SpaceId) -> BTreeMap<ChangeId, u32> {
    let path = format!("/v1/admin/spaces/{space}/export?tenant={}", common::TENANT);
    let (status, out) = common::http(addr, "GET", &path, common::ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let mut epochs = BTreeMap::new();
    for line in out.lines().filter(|l| l.starts_with('{')) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["type"] != "change" {
            continue;
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        // Stored as postcard of the sealed change (then any server stamps).
        let (sealed, _) = postcard::take_from_bytes::<SealedChange>(&bytes).unwrap();
        epochs.insert(sealed.header.change_id, sealed.header.epoch);
    }
    epochs
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, go offline, remove, come back, check what was stored
async fn writes_queued_offline_are_sealed_under_the_epoch_after_a_removal() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob", "carol"].map(common::subject);
    let keys: Vec<Arc<AccountKeys>> = names.iter().map(|_| Arc::new(AccountKeys::generate().unwrap())).collect();
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}.db", names[i])))
                .token(common::token(&names[i]))
                .account(keys[i].clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let (a, b, c) = (open(0), open(1), open(2));
    for x in [&a, &b, &c] {
        live(x).await;
    }

    // Alice shares a space with Bob and Carol; everyone reads the first note.
    let space = a.create_private_space("group").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    add(&a, space, account(1), ROLE_WRITER).await;
    add(&a, space, account(2), ROLE_WRITER).await;
    let (first, first_id) = a.write(space, |w| w.create("note", [("body", "first".into())])).unwrap();
    for x in [&b, &c] {
        eventually("the members read the first note", || body(x, space, first) == Some(Value::from("first"))).await;
    }
    let (from_carol, _) = c.write(space, |w| w.create("note", [("body", "carol was here".into())])).unwrap();
    eventually("bob reads carol's note", || body(&b, space, from_carol) == Some(Value::from("carol was here"))).await;
    let before = stored_epochs(&addr, space).await;
    let old_epoch = before[&first_id.unwrap()];
    assert!(before.values().all(|e| *e == old_epoch), "one epoch so far: {before:?}");

    // Bob's phone goes offline and he keeps writing; meanwhile Alice removes Carol, which starts a new epoch.
    b.stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let queued: Vec<_> = (0..3)
        .map(|i| b.write(space, |w| w.create("note", [("body", format!("queued {i}").into())])).unwrap())
        .collect();
    a.remove_account(space, account(2)).await.unwrap();
    let (after, after_id) = a.write(space, |w| w.create("note", [("body", "after carol".into())])).unwrap();
    eventually("alice's note after the removal is stored", || a.read(|s| s.pending(space, 10)).unwrap().is_empty())
        .await;
    let new_epoch = stored_epochs(&addr, space).await[&after_id.unwrap()];
    assert!(new_epoch > old_epoch, "the removal started a new epoch ({old_epoch} -> {new_epoch})");

    // Bob comes back: what he wrote offline goes up sealed under the new epoch, never under the key Carol holds.
    b.start();
    live(&b).await;
    eventually("bob's queued notes are stored", || b.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    assert!(b.read(teisync::Store::couldnt_sync).unwrap().is_empty(), "none of bob's notes was refused for good");
    let stored = stored_epochs(&addr, space).await;
    for (_, id) in &queued {
        let epoch = stored[&id.unwrap()];
        assert_eq!(epoch, new_epoch, "a note bob queued offline was stored under epoch {epoch}, Carol's key");
    }
    // Nothing the server took after the removal is under the old epoch.
    let late: Vec<_> = stored.iter().filter(|(id, _)| !before.contains_key(id)).collect();
    assert!(late.iter().all(|(_, e)| **e >= new_epoch), "sealed under the old epoch after the removal: {late:?}");

    // Alice reads Bob's queued notes and Bob reads Alice's; Carol reads none of them.
    for (i, (note, _)) in queued.iter().enumerate() {
        let want = Value::from(format!("queued {i}"));
        eventually("alice reads what bob queued", || body(&a, space, *note) == Some(want.clone())).await;
    }
    eventually("bob reads alice's note", || body(&b, space, after) == Some(Value::from("after carol"))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&c, space, after), None, "carol reads nothing written after her removal");
    for (note, _) in &queued {
        assert_eq!(body(&c, space, *note), None, "carol reads nothing bob queued");
    }

    drop((a, b, c));
}

/// The app's backend bans a member of a private space (#188): delivery to it ends at once, members seal nothing new
/// while the signed log still names it, and an admin's device removes it when it next syncs, which starts a new epoch.
/// A write made meanwhile goes up sealed under that epoch; the banned member reads none of it, and stays banned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, ban while the admin is away, admin comes back
async fn a_backend_ban_starts_a_new_epoch_from_an_admin_device() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob", "carol"].map(common::subject);
    let keys: Vec<Arc<AccountKeys>> = names.iter().map(|_| Arc::new(AccountKeys::generate().unwrap())).collect();
    let open = |i: usize| {
        let c = Client::open(
            Config::new(schema.clone())
                .path(server.dir.join(format!("{}.db", names[i])))
                .token(common::token(&names[i]))
                .account(keys[i].clone())
                .server(format!("http://{addr}")),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
    let (a, b, c) = (open(0), open(1), open(2));
    for x in [&a, &b, &c] {
        live(x).await;
    }
    let space = a.create_private_space("group").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    add(&a, space, account(1), ROLE_WRITER).await;
    add(&a, space, account(2), ROLE_WRITER).await;
    let (first, first_id) = a.write(space, |w| w.create("note", [("body", "first".into())])).unwrap();
    for x in [&b, &c] {
        eventually("the members read the first note", || body(x, space, first) == Some(Value::from("first"))).await;
    }
    let old_epoch = stored_epochs(&addr, space).await[&first_id.unwrap()];

    // Alice, the only admin, is away when the backend bans Carol.
    a.stop();
    let ban = serde_json::json!({ "tenant": common::TENANT,
        "members": [{ "subject": names[2], "role": ROLE_WRITER, "state": "banned" }] });
    let path = format!("/v1/admin/spaces/{space}/members");
    let (status, out) = common::http(&addr, "PUT", &path, common::ADMIN, &ban.to_string()).await;
    assert_eq!(status, 204, "{out}");

    // Bob writes meanwhile: nothing goes up under the key Carol holds.
    let (note, note_id) = b.write(space, |w| w.create("note", [("body", "after the ban".into())])).unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let stored = stored_epochs(&addr, space).await;
    assert!(
        !stored.contains_key(&note_id.unwrap()),
        "bob's note was stored under epoch {:?} while the log still named carol",
        stored.get(&note_id.unwrap())
    );
    assert!(stored.values().all(|e| *e == old_epoch), "{stored:?}");

    // Alice comes back: her device removes Carol, a new epoch starts, and Bob's note goes up under it.
    a.start();
    live(&a).await;
    eventually("bob's note is stored", || b.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    let epoch = stored_epochs(&addr, space).await[&note_id.unwrap()];
    assert!(epoch > old_epoch, "under the new epoch ({old_epoch} -> {epoch})");
    eventually("alice reads bob's note", || body(&a, space, note) == Some(Value::from("after the ban"))).await;
    eventually("carol is out of the log", || a.members(space).unwrap().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&c, space, note), None, "carol reads nothing written after the ban");

    // The backend's ban stays: the signed removal didn't turn it into a plain removal.
    let list = format!("/v1/admin/spaces/{space}/members?tenant={}", common::TENANT);
    let (status, out) = common::http(&addr, "GET", &list, common::ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    let carol = account(2).to_string();
    let members: serde_json::Value = serde_json::from_str(&out).unwrap();
    let state =
        members["members"].as_array().unwrap().iter().find(|m| m["account"] == carol.as_str()).unwrap()["state"]
            .clone();
    assert_eq!(state, "banned", "{out}");

    drop((a, b, c));
}
