//! Parent spaces (design §14.1, G9/G22) on the server: the members of a family are members of its bikes, on the
//! connections they have open. Joining or leaving the family, and moving a bike, take effect at once.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

async fn create(addr: &str, kind: &str, mode: &str, parent: Option<SpaceId>, members: &[(&str, u8)]) -> (u16, String) {
    let members: Vec<_> = members.iter().map(|(s, r)| serde_json::json!({ "subject": s, "role": r })).collect();
    let body = serde_json::json!({
        "tenant": TENANT, "kind": kind, "mode": mode, "members": members, "parent": parent.map(|p| p.to_string()),
    });
    http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await
}

fn id(made: &(u16, String)) -> SpaceId {
    assert_eq!(made.0, 201, "{}", made.1);
    let v: serde_json::Value = serde_json::from_str(&made.1).unwrap();
    v["id"].as_str().unwrap().parse().unwrap()
}

async fn put(addr: &str, space: SpaceId, what: &str, mut body: serde_json::Value) -> (u16, String) {
    body["tenant"] = TENANT.into();
    http(addr, "PUT", &format!("/v1/admin/spaces/{space}/{what}"), ADMIN, &body.to_string()).await
}

/// The role the device was last told it has in the space, and the space's parent.
fn listed(c: &Client, space: SpaceId) -> Option<(u32, Option<SpaceId>)> {
    c.spaces().unwrap().into_iter().find(|g| g.space == space).map(|g| (g.role, g.parent))
}

fn has(c: &Client, space: SpaceId, note: RecordId) -> bool {
    c.read(|s| s.get(space, "note", note)).unwrap().is_some_and(|r| r.get("body") != Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_familys_members_are_in_its_bikes() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let [ana, ben, dee] = [(); 3].map(|()| common::subject("parent"));
    let family = id(&create(&addr, "family", "readable", None, &[(&ana, 1)]).await);
    let bikes = [
        id(&create(&addr, "bike", "readable", Some(family), &[]).await),
        id(&create(&addr, "bike", "readable", Some(family), &[(&dee, 2)]).await),
    ];

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let open = |sub: &str| {
        let c = Client::open(
            Config::new(schema.clone()).token(token(sub)),
            WsTransport::new(format!("ws://{addr}/v1/sync")),
        )
        .unwrap();
        c.start();
        c
    };
    let clients = [open(&ana), open(&ben), open(&dee)];
    for c in &clients {
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let [a, b, d] = &clients;
    let mut steady = [a.status(), b.status(), d.status()];
    for s in &mut steady {
        s.borrow_and_update();
    }
    assert_eq!(listed(a, bikes[0]), Some((1, Some(family))), "in the bike through the family, with her role there");
    assert_eq!((listed(d, bikes[1]), listed(d, family)), (Some((2, Some(family))), None), "a child's own member");
    let notes = bikes.map(|bike| a.write(bike, |w| w.create("note", [("body", "oil".into())])).unwrap().0);

    // Ben joins the family: one membership, and both bikes open on his connection.
    let join = |removed: bool| serde_json::json!({ "members": [{ "subject": ben, "role": 2, "removed": removed }] });
    assert_eq!(put(&addr, family, "members", join(false)).await.0, 204);
    assert!(eventually(|| bikes.iter().zip(notes).all(|(bike, n)| has(b, *bike, n))).await, "ben reads every bike");
    assert!(eventually(|| bikes.iter().all(|bike| listed(b, *bike) == Some((2, Some(family))))).await);
    let (from_ben, _) = b.write(bikes[0], |w| w.create("note", [("body", "chain".into())])).unwrap();
    assert!(eventually(|| has(a, bikes[0], from_ben)).await, "and writes them");

    // The second bike is sold: it leaves the family, and only its own members are left.
    assert_eq!(put(&addr, bikes[1], "parent", serde_json::json!({ "parent": null })).await.0, 204);
    assert!(eventually(|| listed(a, bikes[1]).is_none() && listed(b, bikes[1]).is_none()).await);
    assert!(eventually(|| listed(d, bikes[1]) == Some((2, None))).await, "its own member stays");
    let (sold, _) = d.write(bikes[1], |w| w.create("note", [("body", "new owner".into())])).unwrap();
    let (kept, _) = a.write(bikes[0], |w| w.create("note", [("body", "still ours".into())])).unwrap();
    assert!(eventually(|| has(b, bikes[0], kept)).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!has(a, bikes[1], sold) && !has(b, bikes[1], sold), "the family gets nothing more of it");

    // Ben leaves the family, and its bikes with it.
    assert_eq!(put(&addr, family, "members", join(true)).await.0, 204);
    assert!(eventually(|| b.spaces().unwrap().is_empty()).await);
    let (after, _) = a.write(bikes[0], |w| w.create("note", [("body", "after ben".into())])).unwrap();
    assert!(eventually(|| a.read(|s| s.pending(bikes[0], 10)).unwrap().is_empty()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!has(b, bikes[0], after));
    assert!(steady.iter().all(|s| !s.has_changed().unwrap()), "nobody reconnected");

    // What can't be: two levels, no such parent, and a private space through the admin API.
    let attach = |p: SpaceId| serde_json::json!({ "parent": p.to_string() });
    assert_eq!(put(&addr, bikes[1], "parent", attach(bikes[0])).await.0, 400, "a bike's bike");
    assert_eq!(put(&addr, bikes[1], "parent", attach(SpaceId::new_v7(1))).await.0, 400);
    assert_eq!(create(&addr, "bike", "private", Some(family), &[(&ana, 1)]).await.0, 400);
    let private = id(&create(&addr, "bike", "private", None, &[(&ana, 1)]).await);
    assert_eq!(put(&addr, private, "parent", attach(family)).await.0, 400);

    let code = put(&addr, bikes[0], "parent", serde_json::json!({})).await.0;
    assert!((400..500).contains(&code), "a parent left out isn't none: {code}");

    // Erasing the only account of a family takes the bikes nobody else is in, and leaves the others their own members.
    let eve = common::subject("parent");
    let alone = id(&create(&addr, "family", "readable", None, &[(&eve, 1)]).await);
    let hers = id(&create(&addr, "bike", "readable", Some(alone), &[]).await);
    let shared = id(&create(&addr, "bike", "readable", Some(alone), &[(&dee, 2)]).await);
    let erase = format!("/v1/admin/accounts/{eve}?tenant={TENANT}&issuer=https://auth.test");
    assert_eq!(http(&addr, "DELETE", &erase, ADMIN, "").await.0, 204);
    for (space, want) in [(alone, 404), (hers, 404), (shared, 204)] {
        let body = serde_json::json!({ "status": "active" });
        assert_eq!(put(&addr, space, "status", body).await.0, want, "{space}");
    }

    // Deleting the family leaves the bike to its own members: it has none.
    let path = format!("/v1/admin/spaces/{family}?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, ADMIN, "").await.0, 200);
    assert!(eventually(|| listed(a, family).is_none() && listed(a, bikes[0]).is_none()).await);
    drop(clients);
    drop(server);
}
