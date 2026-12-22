//! Leaving a space with one's own records, through the real binary (#156): the records a member created move to
//! another space with their values as merged, others' records stay, and a private space is left once the server
//! has every move.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use teisync::keys::{AccountKeys, ROLE_WRITER};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};
use teisync_foundation::TenantId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" } }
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

fn note(c: &Client, space: SpaceId, id: RecordId) -> Option<(bool, Value, Value)> {
    c.read(|s| s.get(space, "note", id)).unwrap().map(|r| (r.deleted, r.get("body"), r.get("likes")))
}

fn live_notes(c: &Client, space: SpaceId) -> Vec<RecordId> {
    let mut ids: Vec<RecordId> = c.read(|s| s.list(space, "note", false)).unwrap().iter().map(|r| r.id).collect();
    ids.sort();
    ids
}

async fn readable(addr: &str, members: &[&str]) -> SpaceId {
    let members: Vec<_> = members.iter().map(|s| serde_json::json!({ "subject": s, "role": ROLE_WRITER })).collect();
    let body = serde_json::json!({ "tenant": common::TENANT, "kind": "notes", "mode": "readable", "members": members });
    let (status, out) = common::http(addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: a readable space, then a private one
async fn a_member_leaves_with_the_records_it_created() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let tenant: TenantId = common::TENANT.parse().unwrap();
    let names = ["alice", "bob"].map(common::subject);
    let account = |i: usize| teisync_auth::account_id(tenant, "https://auth.test", &names[i]);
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
    let team = readable(&addr, &[&names[0], &names[1]]).await;
    let mine = readable(&addr, &[&names[0]]).await;
    let (a, b) = (open(0), open(1));
    for c in [&a, &b] {
        live(c).await;
    }

    // Alice writes three notes in the team space; Bob writes one and likes one of hers.
    let hers: Vec<RecordId> = (0..3)
        .map(|i| {
            a.write(team, |w| w.create("note", [("body", format!("alice {i}").into()), ("likes", 1.into())])).unwrap().0
        })
        .collect();
    let (his, _) = b.write(team, |w| w.create("note", [("body", "bob".into())])).unwrap();
    eventually("bob has her notes", || hers.iter().all(|n| note(&b, team, *n).is_some())).await;
    b.write(team, |w| w.add("note", hers[0], "likes", 2)).unwrap();
    eventually("alice has his note and like", || {
        note(&a, team, his).is_some() && note(&a, team, hers[0]).is_some_and(|n| n.2 == Value::I64(3))
    })
    .await;

    // She leaves with hers: they move to her own space, his stays. A readable space's membership is the backend's.
    let out = a.leave_with(team, mine, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.left), (3, 0, false));
    assert_eq!(live_notes(&a, mine), {
        let mut h = hers.clone();
        h.sort();
        h
    });
    assert_eq!(note(&a, mine, hers[0]), Some((false, Value::from("alice 0"), Value::I64(3))), "his like came along");
    eventually("bob's team space keeps only his note", || live_notes(&b, team) == vec![his]).await;
    assert_eq!(note(&b, mine, hers[0]), None, "bob isn't in her space");
    let read =
        common::http(&addr, "GET", &format!("/v1/spaces/{mine}/records/note"), &common::token(&names[0]), "").await;
    let page: serde_json::Value = serde_json::from_str(&read.1).unwrap();
    assert_eq!(page["records"].as_array().unwrap().len(), 3);
    assert!(page["records"].as_array().unwrap().iter().all(|r| r["created_by"] == account(0).to_string().as_str()));
    let again = a.leave_with(team, mine, Duration::from_secs(1)).await.unwrap();
    assert_eq!((again.moved, again.pending), (0, 0), "nothing moves twice");

    // A private group: she leaves it with hers into a private space of her own, and is out once the moves landed.
    let group = a.create_private_space("notes").await.unwrap();
    let own = a.create_private_space("notes").await.unwrap();
    eventually("alice holds both keys", || a.has_key(group).unwrap() && a.has_key(own).unwrap()).await;
    for _ in 0..100 {
        match a.add_account(group, account(1), ROLE_WRITER).await {
            Err(e) if e.kind() == teisync::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(50)).await,
            r => {
                r.unwrap();
                break;
            }
        }
    }
    eventually("bob holds the group's key", || b.has_key(group).unwrap()).await;
    // Bob becomes an admin so the group keeps one when she goes.
    a.set_account_role(group, account(1), teisync::keys::ROLE_ADMIN).await.unwrap();
    let (sealed, _) = a.write(group, |w| w.create("note", [("body", "her secret".into())])).unwrap();
    let (kept, _) = b.write(group, |w| w.create("note", [("body", "his secret".into())])).unwrap();
    eventually("both see both", || note(&a, group, kept).is_some() && note(&b, group, sealed).is_some()).await;
    let out = a.leave_with(group, own, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (1, 0, 0, true));
    assert_eq!(note(&a, own, sealed).map(|n| n.1), Some(Value::from("her secret")));
    eventually("bob sees her note moved out and her gone", || {
        note(&b, group, sealed).is_some_and(|n| n.0) && b.members(group).unwrap().len() == 1
    })
    .await;
    assert_eq!(note(&b, group, kept).map(|n| n.1), Some(Value::from("his secret")));

    // A move the server refuses (she only reads the target) stops before the source lets go, and she stays.
    let other = a.create_private_space("notes").await.unwrap();
    eventually("alice holds its key", || a.has_key(other).unwrap()).await;
    let reads = {
        let members = serde_json::json!([{ "subject": names[0], "role": teisync::keys::ROLE_READER }]);
        let body =
            serde_json::json!({ "tenant": common::TENANT, "kind": "notes", "mode": "readable", "members": members });
        let (status, out) = common::http(&addr, "POST", "/v1/admin/spaces", common::ADMIN, &body.to_string()).await;
        assert_eq!(status, 201, "{out}");
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse::<SpaceId>().unwrap()
    };
    eventually("alice is granted it", || a.spaces().unwrap().iter().any(|g| g.space == reads)).await;
    let (stays, _) = a.write(other, |w| w.create("note", [("body", "stays".into())])).unwrap();
    let out = a.leave_with(other, reads, Duration::from_secs(10)).await.unwrap();
    assert_eq!((out.moved, out.pending, out.refused, out.left), (0, 0, 1, false));
    assert!(a.has_key(other).unwrap(), "she is still in it");
    assert_eq!(note(&a, other, stays).map(|n| n.0), Some(false), "and so is her note: the copies came first");
}
