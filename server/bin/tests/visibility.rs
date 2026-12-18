//! Visibility through the real binary (design §6.3.2): members subscribed to the visibility streams hold only the
//! records their role and subjects allow. A record handed to another buyer moves between their devices live, and
//! a role change reaches open connections at once: the widened member gets the records, the narrowed one drops them.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, RecordId, Schema, SpaceId, Store, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[spaces.shop]
sync = "rules"

[collections.order]
id = 1
visibility = "subject:buyer"
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }
total  = { tag = 2, type = "i64" }
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }

[collections.ledger]
id = 2
visibility = "roles:[1]"
[collections.ledger.fields]
amount = { tag = 1, type = "i64" }
"#;

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

fn held(c: &Client, space: SpaceId, coll: &str) -> BTreeSet<RecordId> {
    c.read(|s| s.list(space, coll, false)).unwrap().into_iter().map(|r| r.id).collect()
}

fn margin(c: &Client, space: SpaceId, id: RecordId) -> Option<Value> {
    c.read(|s| s.get(space, "order", id)).unwrap().map(|r| r.get("margin"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_hold_what_they_may_see_and_follow_role_changes_live() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (one, two) = (common::subject("vis"), common::subject("vis"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"shop","mode":"readable",
            "members":[{{"subject":"{one}","role":2}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let a = Client::open(Config::new(schema.clone()).token(token(&one)), WsTransport::new(&url)).unwrap();
    let b = Client::open(Config::new(schema.clone()).token(token(&two)), WsTransport::new(&url)).unwrap();
    a.start();
    b.start();
    live(&a).await;
    live(&b).await;
    let (ida, idb) = (a.account().unwrap().unwrap(), b.account().unwrap().unwrap());
    for c in [&a, &b] {
        c.subscribe("@visible/order", &BTreeMap::new()).unwrap();
        c.subscribe("@visible/ledger", &BTreeMap::new()).unwrap();
    }

    // The backend writes an order for each and a ledger entry.
    let path = format!("/v1/admin/spaces/{space}/changes");
    let create = |coll: &str, id: RecordId, fields: &str| {
        format!(
            r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"{coll}","id":"{id}","fields":{fields}}}]}}"#
        )
    };
    let (oa, ob, l1) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    for (coll, id, fields) in [
        ("order", oa, format!(r#"{{"buyer":"{ida}","total":100,"margin":25}}"#)),
        ("order", ob, format!(r#"{{"buyer":"{idb}","total":200,"margin":50}}"#)),
        ("ledger", l1, r#"{"amount":7}"#.to_owned()),
    ] {
        let (status, out) = http(&addr, "POST", &path, ADMIN, &create(coll, id, &fields)).await;
        assert_eq!(status, 201, "{out}");
    }
    assert!(eventually(|| held(&a, space, "order") == [oa].into()).await, "{:?}", held(&a, space, "order"));
    assert!(eventually(|| held(&b, space, "order") == [ob].into()).await, "{:?}", held(&b, space, "order"));
    assert_eq!(margin(&a, space, oa), Some(Value::Null), "a writer never gets the margin");
    assert!(held(&a, space, "ledger").is_empty() && held(&b, space, "ledger").is_empty());

    // The order is handed to B: it leaves A's device and arrives on B's, live.
    let set = format!(
        r#"{{"tenant":"{TENANT}","ops":[{{"op":"set","collection":"order","id":"{oa}","field":"buyer","value":"{idb}"}}]}}"#
    );
    assert_eq!(http(&addr, "POST", &path, ADMIN, &set).await.0, 201);
    assert!(eventually(|| held(&a, space, "order").is_empty()).await, "{:?}", held(&a, space, "order"));
    assert!(eventually(|| held(&b, space, "order") == [oa, ob].into()).await, "{:?}", held(&b, space, "order"));

    // B becomes an admin: the ledger and the margins reach its open connection.
    let members = format!("/v1/admin/spaces/{space}/members");
    let role = |r: u16| format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{two}","role":{r}}}]}}"#);
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &role(1)).await.0, 204);
    assert!(eventually(|| held(&b, space, "ledger") == [l1].into()).await, "{:?}", held(&b, space, "ledger"));
    assert!(eventually(|| margin(&b, space, ob) == Some(Value::I64(50))).await);
    assert!(held(&a, space, "ledger").is_empty(), "a's role didn't change");

    // And back: the ledger and the margins go.
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &role(2)).await.0, 204);
    assert!(eventually(|| held(&b, space, "ledger").is_empty()).await, "{:?}", held(&b, space, "ledger"));
    assert!(eventually(|| margin(&b, space, ob) == Some(Value::Null)).await);
    assert_eq!(held(&b, space, "order"), [oa, ob].into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_a_space_synced_in_full_devices_read_visibility_on_their_own() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (one, two) = (common::subject("vis"), common::subject("vis"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"family","mode":"readable",
            "members":[{{"subject":"{one}","role":2}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (status, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let a = Client::open(Config::new(schema.clone()).token(token(&one)), WsTransport::new(&url)).unwrap();
    let b = Client::open(Config::new(schema.clone()).token(token(&two)), WsTransport::new(&url)).unwrap();
    a.start();
    b.start();
    live(&a).await;
    live(&b).await;
    let (ida, idb) = (a.account().unwrap().unwrap(), b.account().unwrap().unwrap());

    // No subscription by the app: A writes an order for itself and one for B.
    let order = |buyer: teisync::AccountId| vec![("buyer", Value::Uuid(*buyer.as_bytes())), ("total", Value::I64(3))];
    let (mine, _) = a.write(space, |w| w.create("order", order(ida))).unwrap();
    let (theirs, _) = a.write(space, |w| w.create("order", order(idb))).unwrap();
    assert!(eventually(|| held(&b, space, "order") == [theirs].into()).await, "{:?}", held(&b, space, "order"));
    // A's order for B leaves A's device once the server has it: A may not see it.
    assert!(eventually(|| held(&a, space, "order") == [mine].into()).await, "{:?}", held(&a, space, "order"));
    assert_eq!(margin(&b, space, theirs), Some(Value::Null));
}

/// Before: orders only to their buyer, ledger margins only to admins. After: both lifted. The key-value collection
/// keeps retention off: the server has never cut this log, and sends the snapshot all the same.
const RESTRICTED: &str = r#"
version = 1
[collections.order]
id = 1
visibility = "subject:buyer"
[collections.order.fields]
buyer = { tag = 1, type = "uuid" }
total = { tag = 2, type = "i64" }

[collections.ledger]
id = 2
[collections.ledger.fields]
amount = { tag = 1, type = "i64" }
margin = { tag = 2, type = "i64", visibility = "roles:[1]" }

[collections.note]
id = 3
[collections.note.fields]
title = { tag = 1, type = "text" }

[collections.prefs]
id = 4
kind = "kv"
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lifted_restriction_brings_older_records_to_devices_that_read_the_log_without_them() {
    let mut server = common::start(RESTRICTED).await;
    let (one, two) = (common::subject("vis"), common::subject("vis"));
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"family","mode":"readable",
            "members":[{{"subject":"{one}","role":2}},{{"subject":"{two}","role":2}}]}}"#
    );
    let (status, out) = http(&server.addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let db = server.dir.join("two.db");
    let open = |schema: &str, addr: &str| {
        let schema = Arc::new(Schema::from_toml(schema).unwrap());
        let url = format!("ws://{addr}/v1/sync");
        Client::open(Config::new(schema).path(&db).token(token(&two)), WsTransport::new(&url)).unwrap()
    };
    let b = open(RESTRICTED, &server.addr);
    b.start();
    live(&b).await;

    // The backend writes an order for the other member, a ledger entry with a margin, then a note. B's device
    // reads the space's log past all three: the order and the margin aren't in it.
    let one_id = {
        let a = Client::open(
            Config::new(Arc::new(Schema::from_toml(RESTRICTED).unwrap())).token(token(&one)),
            WsTransport::new(format!("ws://{}/v1/sync", server.addr)),
        )
        .unwrap();
        a.start();
        live(&a).await;
        a.account().unwrap().unwrap()
    };
    let path = format!("/v1/admin/spaces/{space}/changes");
    let (order, entry, note) = (RecordId::new_v7(1), RecordId::new_v7(2), RecordId::new_v7(3));
    for (coll, id, fields) in [
        ("order", order, format!(r#"{{"buyer":"{one_id}","total":100}}"#)),
        ("ledger", entry, r#"{"amount":7,"margin":3}"#.to_owned()),
        ("note", note, r#"{"title":"milk"}"#.to_owned()),
    ] {
        let create = format!(
            r#"{{"tenant":"{TENANT}","ops":[{{"op":"create","collection":"{coll}","id":"{id}","fields":{fields}}}]}}"#
        );
        let (status, out) = http(&server.addr, "POST", &path, ADMIN, &create).await;
        assert_eq!(status, 201, "{out}");
    }
    assert!(eventually(|| held(&b, space, "note") == [note].into()).await, "{:?}", held(&b, space, "note"));
    assert!(eventually(|| held(&b, space, "ledger") == [entry].into()).await, "{:?}", held(&b, space, "ledger"));
    let ledger = |c: &Client| c.read(|s| s.get(space, "ledger", entry)).unwrap().map(|r| r.get("margin"));
    assert_eq!(ledger(&b), Some(Value::Null), "a writer doesn't get the margin");
    assert!(held(&b, space, "order").is_empty(), "nor the other member's order");
    b.write(space, |w| w.kv_put("prefs", b"lang", "ne", None)).unwrap();
    let lang = |c: &Client| c.read(|s| s.kv_get(space, "prefs", b"lang")).unwrap();
    assert!(eventually(|| b.read(Store::pending_spaces).unwrap().is_empty()).await, "the server took it");
    b.stop();
    drop(b);

    // The app's next version lifts both restrictions, on the server and on the device.
    let lifted = RESTRICTED
        .replace("version = 1", "version = 2")
        .replace("visibility = \"subject:buyer\"\n", "")
        .replace(", visibility = \"roles:[1]\"", "");
    std::fs::write(server.dir.join("schema.toml"), &lifted).unwrap();
    server.restart(&common::Options::default()).await;
    let b = open(&lifted, &server.addr);
    b.start();
    assert!(eventually(|| held(&b, space, "order") == [order].into()).await, "{:?}", held(&b, space, "order"));
    assert!(eventually(|| ledger(&b) == Some(Value::I64(3))).await, "{:?}", ledger(&b));
    // The pages come one a request: the last one settles it.
    assert!(eventually(|| b.read(Store::due_snapshots).unwrap().is_empty()).await, "the snapshot settled it");
    assert_eq!(held(&b, space, "note"), [note].into());
    assert_eq!(lang(&b), Some(Value::from("ne")), "the snapshot leaves what only the log carries");
}
