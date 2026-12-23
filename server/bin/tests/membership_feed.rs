//! The external membership feed (design §14.1 G9): an organisation's identity service sets who is in its spaces, in
//! order and once per event, and nobody else can.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use serde_json::{Value, json};
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[spaces.org]
members = "external"
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_service_sets_who_is_in() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (ana, ben) = (common::subject("feed"), common::subject("feed"));
    let source = format!("https://identity.test/{}", common::subject("org"));
    let body = json!({ "tenant": TENANT, "kind": "org", "mode": "readable" }).to_string();
    let (code, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(code, 201, "{out}");
    let org: SpaceId = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let with =
        json!({ "tenant": TENANT, "kind": "org", "mode": "readable", "members": [{ "subject": ana, "role": 1 }] });
    assert_eq!(
        http(&addr, "POST", "/v1/admin/spaces", ADMIN, &with.to_string()).await.0,
        400,
        "no members but the feed's"
    );

    let event = |seq: Value, who: &str, state: &str, space: SpaceId| {
        json!({
            "specversion": "1.0", "id": format!("{source}-{seq}-{who}"), "source": source, "type": "teisync.member.set",
            "subject": space.to_string(), "sequence": seq,
            "data": { "tenant": TENANT, "subject": who, "role": 2, "state": state },
        })
    };
    let post = |events: Value| {
        let addr = addr.clone();
        async move {
            let (code, out) = http(&addr, "POST", "/v1/admin/membership/events", ADMIN, &events.to_string()).await;
            assert_eq!(code, 200, "{out}");
            let v: Value = serde_json::from_str(&out).unwrap();
            v["results"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["status"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let a = Client::open(
        Config::new(schema).token(token(&ana)).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    a.start();
    tokio::time::timeout(Duration::from_secs(5), a.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    let listed = || a.spaces().unwrap().iter().any(|g| g.space == org);

    // In order: Ana joins, Ben joins; the same batch again changes nothing.
    let first = json!([event(json!("1"), &ana, "active", org), event(json!(2), &ben, "active", org)]);
    assert_eq!(post(first.clone()).await, ["applied", "applied"]);
    assert!(eventually(listed).await, "ana's open connection follows the org at once");
    assert_eq!(post(first).await, ["duplicate", "duplicate"]);
    // A gap waits for what is missing; a bad event is refused alone.
    let late = json!([event(json!(4), &ana, "removed", org), event(json!(3), &ben, "banned", org)]);
    assert_eq!(post(late).await, ["out_of_order", "applied"]);
    let mut bad = event(json!(5), &ana, "active", org);
    bad["type"] = "member.add".into();
    assert_eq!(post(json!([bad])).await, ["refused"]);
    assert_eq!(post(event(json!(4), &ana, "removed", org)).await, ["applied"], "a single event is a batch too");
    // One that can't apply in its place is refused and takes it: the stream goes on.
    let mut odd = event(json!(5), &ana, "active", org);
    odd["data"]["role"] = 9.into();
    assert_eq!(post(json!([odd, event(json!(6), &ben, "banned", org)])).await, ["refused", "applied"]);
    assert!(eventually(|| !listed()).await, "and the removal reaches her connection");

    // Nobody but the feed changes the org's members: not the admin API, not a request.
    let members = format!("/v1/admin/spaces/{org}/members");
    let set = json!({ "tenant": TENANT, "members": [{ "subject": ana, "role": 1 }] }).to_string();
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set).await.0, 409);
    assert_eq!(a.ask_to_join(org).await.unwrap_err().kind(), ErrorKind::Forbidden);
    // A space of another kind doesn't take the feed.
    let other = json!({ "tenant": TENANT, "kind": "team", "mode": "readable" }).to_string();
    let (_, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &other).await;
    let team: SpaceId = serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(post(event(json!(1), &ana, "active", team)).await, ["refused"]);
    let parent = json!({ "tenant": TENANT, "parent": team.to_string() }).to_string();
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/spaces/{org}/parent"), ADMIN, &parent).await.0, 409);
    let private = json!({ "tenant": TENANT, "kind": "org", "mode": "private" }).to_string();
    assert_eq!(http(&addr, "POST", "/v1/admin/spaces", ADMIN, &private).await.0, 400);

    let (code, out) = http(&addr, "GET", &format!("{members}?tenant={TENANT}"), ADMIN, "").await;
    assert_eq!(code, 200);
    let states: Vec<String> = serde_json::from_str::<Value>(&out).unwrap()["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["state"].as_str().unwrap().to_owned())
        .collect();
    let mut want = vec!["banned".to_owned(), "removed".to_owned()];
    let mut got = states;
    want.sort();
    got.sort();
    assert_eq!(got, want);
    drop(a);
    drop(server);
}
