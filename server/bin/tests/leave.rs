//! Leaving a private space, handing the admin role over and deleting it, through the real binary (issue #127): a
//! member leaves on its own and a remaining member's device starts the next epoch without anyone asking (also when
//! the others were offline at the time), the leaver reads nothing new, the last admin hands over before leaving,
//! and an admin's delete erases the space on the server.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_ADMIN, ROLE_WRITER};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};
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

fn member_count(c: &Client, space: SpaceId) -> usize {
    c.members(space).unwrap().len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: share, rotate, leave offline, hand over, delete
async fn members_leave_hand_over_and_delete() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob", "carol", "dave"].map(common::subject);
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
    let (a, b, c, d) = (open(0), open(1), open(2), open(3));
    for x in [&a, &b, &c, &d] {
        live(x).await;
    }

    // The backend follows the kind's membership on a pull feed (issue #132).
    let feed = format!("group-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let spec = serde_json::json!({ "kind": "pull", "tenant": common::TENANT, "space_kinds": ["group"],
        "kinds": ["member.changed", "space.deleted"] })
    .to_string();
    let put = common::http(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), common::ADMIN, &spec).await;
    assert_eq!(put.0, 201, "{}", put.1);

    // Alice shares a space with Bob, Carol and Dave, then removes Dave: the space is past its first epoch.
    let space = a.create_private_space("group").await.unwrap();
    eventually("alice holds the key", || a.has_key(space).unwrap()).await;
    for i in 1..=3 {
        add(&a, space, account(i), ROLE_WRITER).await;
    }
    eventually("dave holds the key", || d.has_key(space).unwrap()).await;
    a.remove_account(space, account(3)).await.unwrap();
    let (old, _) = a.write(space, |w| w.create("note", [("body", "before".into())])).unwrap();
    eventually("bob reads the old note", || body(&b, space, old) == Some(Value::from("before"))).await;
    eventually("carol reads it too", || body(&c, space, old) == Some(Value::from("before"))).await;

    // A writer can't hand roles out, and the only admin can't leave while others remain.
    assert!(c.set_account_role(space, account(1), ROLE_ADMIN).await.is_err());
    assert!(a.leave(space).await.is_err(), "alice is the only admin");

    // Alice and Carol are offline when Bob leaves. Carol comes back first: her device starts the next epoch.
    a.stop();
    c.stop();
    b.leave(space).await.unwrap();
    c.start();
    live(&c).await;
    eventually("carol sees bob leave", || member_count(&c, space) == 2).await;
    eventually("carol's device moved the space on", || c.has_key(space).unwrap()).await;
    let (after, _) = c.write(space, |w| w.create("note", [("body", "after bob".into())])).unwrap();
    a.start();
    live(&a).await;
    eventually("alice reads carol's note in the new epoch", || {
        body(&a, space, after) == Some(Value::from("after bob"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(body(&b, space, after), None, "bob reads nothing written after he left");
    // His device dropped what it had of the space once the server's list of his spaces no longer had it (#304).
    eventually("bob's device dropped the space", || body(&b, space, old).is_none()).await;
    assert!(b.left_spaces().unwrap().iter().any(|l| l.space == space));
    assert!(b.leave(space).await.is_err(), "he left already");

    // Alice hands the admin role to Carol and leaves; Carol's device moves the space on again.
    a.set_account_role(space, account(2), ROLE_ADMIN).await.unwrap();
    eventually("carol is an admin", || {
        c.members(space).unwrap().iter().any(|(k, m)| *k == keys[2].identity_public() && m.role == ROLE_ADMIN)
    })
    .await;
    a.leave(space).await.unwrap();
    eventually("carol is alone", || member_count(&c, space) == 1).await;
    eventually("carol holds a key again", || c.has_key(space).unwrap()).await;
    let (last, _) = c.write(space, |w| w.create("note", [("body", "alone".into())])).unwrap();
    eventually("carol's last note is stored", || c.read(|s| s.pending(space, 10)).unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(body(&a, space, last), None, "alice reads nothing after she left");
    assert!(c.leave(space).await.is_err(), "the last member deletes instead");

    // Every membership change reached the feed in order, each naming who made it beside the member.
    let pending = || async {
        let (status, out) =
            common::http(&addr, "GET", &format!("/v1/admin/events/{feed}?limit=1000"), common::ADMIN, "").await;
        assert_eq!(status, 200, "{out}");
        let page: serde_json::Value = serde_json::from_str(&out).unwrap();
        page["events"].as_array().unwrap().clone()
    };
    let events = pending().await;
    assert!(events.iter().all(|e| e["kind"] == "member.changed" && e["space"] == space.to_string().as_str()));
    let changes: Vec<(String, String, String, u64)> = events
        .iter()
        .map(|e| {
            let member = &e["member"];
            let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
            (text(&e["by"]), text(&member["account"]), text(&member["state"]), member["role"].as_u64().unwrap())
        })
        .collect();
    let id = |i: usize| account(i).to_string();
    let expect = [
        (id(0), id(0), "active", u64::from(ROLE_ADMIN)),
        (id(0), id(3), "removed", u64::from(ROLE_WRITER)),
        (id(1), id(1), "left", u64::from(ROLE_WRITER)),
        (id(0), id(2), "active", u64::from(ROLE_ADMIN)),
        (id(0), id(0), "left", u64::from(ROLE_ADMIN)),
    ];
    let mut at = 0;
    for want in &expect {
        let found =
            changes[at..].iter().position(|c| (&c.0, &c.1, c.2.as_str(), c.3) == (&want.0, &want.1, want.2, want.3));
        at += found.unwrap_or_else(|| panic!("{want:?} in order in {changes:?}")) + 1;
    }
    let positions: Vec<u64> = events.iter().map(|e| e["pos"].as_u64().unwrap()).collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "in order");
    let ack = serde_json::json!({ "events": positions }).to_string();
    assert_eq!(common::http(&addr, "POST", &format!("/v1/admin/events/{feed}/ack"), common::ADMIN, &ack).await.0, 200);

    // Carol deletes it: the server erases it, and the feed hears who did.
    let members = format!("/v1/admin/spaces/{space}/members?tenant={}", common::TENANT);
    assert_eq!(common::http(&addr, "GET", &members, common::ADMIN, "").await.0, 200);
    c.delete_private_space(space).await.unwrap();
    assert_eq!(common::http(&addr, "GET", &members, common::ADMIN, "").await.0, 404, "erased on the server");
    assert!(c.delete_private_space(space).await.is_err(), "gone");
    let events = pending().await;
    assert_eq!(events.len(), 1, "{events:?}");
    let gone = &events[0];
    assert_eq!(
        (gone["kind"].as_str(), gone["space"].as_str()),
        (Some("space.deleted"), Some(space.to_string().as_str()))
    );
    assert_eq!((gone["cause"].as_str(), gone["by"].as_str()), (Some("member"), Some(id(2).as_str())));
    assert_eq!(gone["space_kind"], "group");

    drop((a, b, c, d));
}
