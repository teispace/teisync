//! Redirects through the real binary (design §4.3): two devices create one bike offline under different ids, and one
//! redirects the larger id to the smaller. Both devices and the server's materialised records converge on the
//! smaller, a ride's reference to the loser resolves to the winner (through a chain too), and a redirect to a larger
//! id is refused.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.bike]
id = 1
fields = { name = { tag = 1, type = "text" }, km = { tag = 2, type = "i64", merge = "counter" } }
[collections.ride]
id = 2
fields = { bike = { tag = 1, type = "ref<bike>", strict = true } }
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

fn id(b: u8) -> RecordId {
    let mut bytes = [b; 16];
    // A UUIDv7 shape, though any 16 bytes do.
    bytes[6] = 0x70;
    RecordId::from_bytes(bytes)
}

async fn backend_ops(addr: &str, space: SpaceId, ops: serde_json::Value) -> (u16, String) {
    let body = serde_json::json!({ "tenant": TENANT, "ops": ops }).to_string();
    http(addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &body).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_duplicates_converge_through_a_redirect() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let url = format!("ws://{addr}/v1/sync");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (alice, bob) = (common::subject("redirect-a"), common::subject("redirect-b"));
    let body = serde_json::json!({
        "tenant": TENANT, "kind": "home", "mode": "readable",
        "members": [{ "subject": alice, "role": 1 }, { "subject": bob, "role": 1 }],
    })
    .to_string();
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId = json(&body)["id"].as_str().unwrap().parse().unwrap();

    // Offline, each makes the same bike under its own id, and Bob logs a ride on his.
    let (small, big, third) = (id(1), id(2), id(3));
    let open = |who: &str| Client::open(Config::new(schema.clone()).token(token(who)), WsTransport::new(&url)).unwrap();
    let (a, b) = (open(&alice), open(&bob));
    a.write(space, |w| w.create_with_id("bike", small, [("name", "trek".into()), ("km", 10i64.into())])).unwrap();
    b.write(space, |w| w.create_with_id("bike", big, [("name", "trek 2".into()), ("km", 5i64.into())])).unwrap();
    let (ride, _) = b.write(space, |w| w.create("ride", [("bike", Value::Uuid(*big.as_bytes()))])).unwrap();
    // Alice sees both once synced, and redirects the larger to the smaller (the other way is refused).
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let holds = |c: &Client, i: RecordId| c.read(|s| s.get_raw(space, "bike", i)).unwrap().is_some();
    assert!(common::eventually(|| holds(&a, big)).await, "Alice gets Bob's bike");
    assert!(a.write(space, |w| w.redirect("bike", small, big)).is_err(), "a redirect points to a smaller id");
    a.write(space, |w| w.redirect("bike", big, small)).unwrap();
    // A third duplicate, made by the backend, chains to the loser.
    let ops = serde_json::json!([
        { "op": "create", "collection": "bike", "id": third.to_string(), "fields": { "name": "trek 3" } },
        { "op": "redirect", "collection": "bike", "id": third.to_string(), "to": big.to_string() },
    ]);
    let (status, body) = backend_ops(&addr, space, ops).await;
    assert_eq!(status, 201, "{body}");

    let shown = |c: &Client| -> Vec<(RecordId, Option<Value>)> {
        [small, big, third]
            .iter()
            .map(|&i| {
                let to = c.resolve(space, "bike", i).unwrap();
                (to, c.read(|s| s.get(space, "bike", i)).unwrap().map(|r| r.get("name")))
            })
            .collect()
    };
    let want = vec![(small, Some(Value::from("trek"))); 3];
    let both = common::eventually(|| shown(&a) == want && shown(&b) == want).await;
    assert!(both, "both devices resolve every duplicate to the smaller id: {:?} / {:?}", shown(&a), shown(&b));
    for c in [&a, &b] {
        let listed: Vec<RecordId> =
            c.read(|s| s.list(space, "bike", false)).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(listed, vec![small], "losers are left out");
        let row = c.read(|s| s.get(space, "ride", ride)).unwrap().unwrap();
        let Value::Uuid(r) = row.get("bike") else { panic!("{row:?}") };
        assert_eq!(c.resolve(space, "bike", RecordId::from_bytes(r)).unwrap(), small, "the ride's bike resolves");
    }

    // The server materialised the same: the read API lists only the winner.
    let path = format!("/v1/admin/spaces/{space}/records/bike?tenant={TENANT}");
    let (status, body) = http(&addr, "GET", &path, ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let page = json(&body);
    let ids: Vec<&str> = page["records"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![small.to_string()], "{body}");

    // A strict ref to a loser counts while the record it resolves to is live, even with the loser in Trash.
    let (status, body) = backend_ops(
        &addr,
        space,
        serde_json::json!([{ "op": "delete", "collection": "bike", "id": third.to_string() }]),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let ride_to = |bike: RecordId| {
        serde_json::json!([{
            "op": "create", "collection": "ride", "id": RecordId::new_v7(1).to_string(),
            "fields": { "bike": bike.to_string() },
        }])
    };
    let (status, body) = backend_ops(&addr, space, ride_to(third)).await;
    assert_eq!(status, 201, "a ref to a deleted loser whose winner is live: {body}");
    let (status, body) = backend_ops(
        &addr,
        space,
        serde_json::json!([{ "op": "delete", "collection": "bike", "id": small.to_string() }]),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = backend_ops(&addr, space, ride_to(big)).await;
    assert!(body.contains("missing_ref"), "the winner is in Trash now: {status} {body}");

    // A redirect to a larger id is refused.
    let up =
        serde_json::json!([{ "op": "redirect", "collection": "bike", "id": small.to_string(), "to": big.to_string() }]);
    let (status, body) = backend_ops(&addr, space, up).await;
    assert!(status >= 400 && body.contains("smaller id"), "{status} {body}");
    let same =
        serde_json::json!([{ "op": "redirect", "collection": "bike", "id": big.to_string(), "to": big.to_string() }]);
    let (status, body) = backend_ops(&addr, space, same).await;
    assert!(status >= 400, "{status} {body}");
}

/// A redirect hides its record for good, so it needs both the `update` and the `delete` permit (owner decision on
/// #415): a role that may update but not delete is refused, and its device takes the redirect back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_needs_update_and_delete() {
    const GUARDED: &str = r#"
version = 1
[collections.bike]
id = 1
access = { update = [1, 2], delete = [1] }
fields = { name = { tag = 1, type = "text" } }
"#;
    let server = common::start(GUARDED).await;
    let addr = server.addr.clone();
    let url = format!("ws://{addr}/v1/sync");
    let schema = Arc::new(Schema::from_toml(GUARDED).unwrap());
    let (alice, bob) = (common::subject("redirect-admin"), common::subject("redirect-writer"));
    let body = serde_json::json!({
        "tenant": TENANT, "kind": "home", "mode": "readable",
        "members": [{ "subject": alice, "role": 1 }, { "subject": bob, "role": 2 }],
    })
    .to_string();
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId = json(&body)["id"].as_str().unwrap().parse().unwrap();
    let open = |who: &str| Client::open(Config::new(schema.clone()).token(token(who)), WsTransport::new(&url)).unwrap();
    let (a, b) = (open(&alice), open(&bob));
    let (small, big, other) = (id(1), id(2), id(3));
    for (i, n) in [(small, "a"), (big, "b"), (other, "c")] {
        b.write(space, |w| w.create_with_id("bike", i, [("name", n.into())])).unwrap();
    }
    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    assert!(common::eventually(|| a.read(|s| s.get_raw(space, "bike", other)).unwrap().is_some()).await);

    // Bob may update but not delete: the server refuses his redirect, and his device shows the bike again.
    b.write(space, |w| w.redirect("bike", big, small)).unwrap();
    let refused = common::eventually(|| {
        b.read(teisync::Store::couldnt_sync).unwrap().iter().any(|(cs, code, _)| {
            code == teisync::ErrorKind::Forbidden.code()
                && cs.ops.iter().any(|op| matches!(op, teisync_merge::Op::Redirect { .. }))
        })
    })
    .await;
    assert!(refused, "{:?}", b.read(teisync::Store::couldnt_sync).unwrap());
    assert!(common::eventually(|| b.resolve(space, "bike", big).unwrap() == big).await, "taken back");

    // Alice holds both: her redirect goes through, to every device.
    a.write(space, |w| w.redirect("bike", other, small)).unwrap();
    let both = common::eventually(|| {
        [&a, &b].iter().all(|c| c.resolve(space, "bike", other).unwrap() == small)
            && b.resolve(space, "bike", big).unwrap() == big
    })
    .await;
    assert!(both, "the admin's redirect reaches every device; the refused one stays undone");
}
