//! Async intents and the kill switch through the real binary (design §6.4): an order placed offline is queued, the
//! app's backend learns of it from its event feed, finishes it through the admin API, and the device shows the
//! outcome; then the operator turns the mutation off, for good and for now.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use serde_json::{Value as Json, json};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.order]
id = 1
fields = { item = { tag = 1, type = "text" }, status = { tag = 2, type = "text" } }
"#;

const EXTRA: &str = r#"
[events]
poll_ms = 20
[intents]
reload_ms = 200
[[intents.queued]]
name = "order.place"
version = 1
creates = ["order"]
fields = ["order.item"]
"#;

async fn call(addr: &str, method: &str, path: &str, body: &Json) -> (u16, Json) {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    let (status, text) = http(addr, method, path, ADMIN, &body).await;
    (status, serde_json::from_str(&text).unwrap_or(Json::Null))
}

/// Polls `f` for up to 15 s (a call refused for now waits behind the device's growing pause).
async fn within(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..750 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: offline order, backend, device, kill switch
async fn an_order_placed_offline_is_queued_finished_by_the_backend_and_shown() {
    let opts = common::Options { extra: EXTRA, ..common::Options::default() };
    let server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();
    let user = common::subject("shopper");
    // The suites share a database on Postgres and MySQL: a switch an earlier run left goes first.
    let switch = "/v1/admin/mutations/order.place";
    let _ = call(&addr, "DELETE", &format!("{switch}?tenant={TENANT}&version=1"), &Json::Null).await;

    // A server space the shopper reads; devices write into it only through calls.
    let body =
        json!({ "tenant": TENANT, "kind": "shop", "mode": "server", "members": [{ "subject": user, "role": 3 }] });
    let (status, created) = call(&addr, "POST", "/v1/admin/spaces", &body).await;
    assert_eq!(status, 201, "{created}");
    let space: SpaceId = created["id"].as_str().unwrap().parse().unwrap();
    // The backend's queue: a pull feed of this space's intents.
    let feed = format!("intents-{}", uuid::Uuid::new_v4().simple());
    let spec = json!({ "kind": "pull", "tenant": TENANT, "kinds": ["intent.*"], "spaces": [space.to_string()] });
    let (status, out) = call(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), &spec).await;
    assert_eq!(status, 201, "{out}");
    let events = || async {
        let (status, page) = call(&addr, "GET", &format!("/v1/admin/events/{feed}?limit=100"), &Json::Null).await;
        assert_eq!(status, 200, "{page}");
        page["events"].as_array().unwrap().clone()
    };

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let url = format!("ws://{addr}/v1/sync");
    let a = Client::open(Config::new(schema).token(token(&user)), WsTransport::new(&url)).unwrap();
    a.start();
    tokio::time::timeout(Duration::from_secs(5), a.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // Offline: the order shows at once (no status yet: the app shows it as queued), with the call that asks the
    // backend to place it. The call may set only the item; the status is the backend's.
    a.stop();
    let (order, intent) = a
        .write(space, |w| {
            let order = w.create("order", [("item", "tea".into())])?;
            w.mutation("order.place", 1, Value::Text(order.to_string()));
            Ok(order)
        })
        .unwrap();
    let intent = intent.unwrap();
    let status_of = |c: &Client| c.read(|s| s.get(space, "order", order)).unwrap().map(|r| r.get("status"));
    assert_eq!(status_of(&a), Some(Value::Null));
    assert!(!a.read(|s| s.pending(space, 10)).unwrap().is_empty(), "waiting to go up");

    // Online: the server accepts the call as queued; the device's order stays.
    a.start();
    assert!(within(|| a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await, "accepted");
    assert_eq!(status_of(&a), Some(Value::Null));
    assert_eq!(a.read(teisync::Store::couldnt_sync).unwrap().len(), 0);

    // The backend reads its queue: the intent, with its arguments.
    let mut queued = None;
    for _ in 0..250 {
        queued = events().await.into_iter().find(|e| e["kind"] == "intent.queued");
        if queued.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let queued = queued.expect("intent.queued");
    assert_eq!(queued["intent"], intent.to_string());
    assert_eq!((queued["name"].as_str(), queued["version"].as_u64()), (Some("order.place"), Some(1)));
    assert_eq!(queued["args"], order.to_string());
    assert_eq!(queued["space"], space.to_string());
    assert!(queued["seq"].as_u64().is_some(), "{queued}");

    // It charges, then finishes the intent; finishing again (a retry) writes nothing.
    let finish = format!("/v1/admin/spaces/{space}/intents/{intent}");
    let paid = json!({ "tenant": TENANT, "ops": [
        { "op": "set", "collection": "order", "id": order.to_string(), "field": "status", "value": "paid" }
    ] });
    let (status, done) = call(&addr, "POST", &finish, &paid).await;
    assert_eq!((status, done["again"].as_bool()), (200, Some(false)), "{done}");
    let (status, again) = call(&addr, "POST", &finish, &paid).await;
    assert_eq!((status, again["again"].as_bool(), &again["seq"]), (200, Some(true), &done["seq"]), "{again}");
    let unknown = format!("/v1/admin/spaces/{space}/intents/{}", uuid::Uuid::now_v7());
    assert_eq!(call(&addr, "POST", &unknown, &paid).await.0, 404);

    // The device shows the outcome; the backend's feed says it was done.
    assert!(within(|| status_of(&a) == Some(Value::from("paid"))).await, "the device shows the paid order");
    let mut finished = false;
    for _ in 0..250 {
        finished = events().await.iter().any(|e| e["kind"] == "intent.done" && e["intent"] == intent.to_string());
        if finished {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(finished, "intent.done");

    // The kill switch, for good: the next order goes to "Couldn't sync" with the operator's message.
    let off = json!({ "tenant": TENANT, "version": 1, "retryable": false, "message": "Ordering is off" });
    let (status, set) = call(&addr, "PUT", switch, &off).await;
    assert_eq!((status, set["origin"].as_str()), (200, Some("admin")), "{set}");
    let (_, list) = call(&addr, "GET", "/v1/admin/mutations", &Json::Null).await;
    assert!(list["switches"].as_array().unwrap().iter().any(|s| s["name"] == "order.place"), "{list}");
    let place = |c: &Client, item: &str| {
        c.write(space, |w| {
            let order = w.create("order", [("item", item.into())])?;
            w.mutation("order.place", 1, Value::Text(order.to_string()));
            Ok(())
        })
        .unwrap();
    };
    place(&a, "milk");
    let refused = || {
        a.read(teisync::Store::couldnt_sync)
            .unwrap()
            .into_iter()
            .any(|(_, code, message)| code == "unsupported" && message.ends_with("order.place@1: Ordering is off"))
    };
    assert!(within(refused).await, "refused for good: {:?}", a.read(teisync::Store::couldnt_sync));
    assert_eq!(a.read(|s| s.pending(space, 10)).unwrap(), vec![], "nothing left to push");

    // For now: the call waits on the device until the mutation is back on.
    let paused = json!({ "tenant": TENANT, "version": 1, "retryable": true, "message": "Back soon" });
    assert_eq!(call(&addr, "PUT", switch, &paused).await.0, 200);
    place(&a, "bread");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(!a.read(|s| s.pending(space, 10)).unwrap().is_empty(), "paused: still waiting");
    let clear = format!("{switch}?tenant={TENANT}&version=1");
    assert_eq!(call(&addr, "DELETE", &clear, &Json::Null).await.0, 204);
    assert_eq!(call(&addr, "DELETE", &clear, &Json::Null).await.0, 404);
    assert!(within(|| a.read(|s| s.pending(space, 10)).unwrap().is_empty()).await, "back on: accepted");
}
