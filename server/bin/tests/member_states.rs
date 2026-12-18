//! Member states and expiry (design §14.1, G9): an account asks to join, the backend lets it in for a while, the
//! membership ends on its own, and a banned account can't ask again.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, ErrorKind, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

fn listed(c: &Client, space: SpaceId) -> bool {
    c.spaces().unwrap().iter().any(|g| g.space == space)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_asks_is_let_in_for_a_while_and_can_be_banned() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (owner, guest) = (common::subject("states"), common::subject("states"));
    let feed = common::subject("states");
    let spec = format!(r#"{{"kind":"pull","tenant":"{TENANT}","kinds":["member.changed"]}}"#);
    assert_eq!(http(&addr, "PUT", &format!("/v1/admin/events/feeds/{feed}"), ADMIN, &spec).await.0, 201);
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"club","mode":"readable","members":[{{"subject":"{owner}","role":1}}]}}"#
    );
    let (code, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(code, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let g = Client::open(
        Config::new(schema).token(token(&guest)).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    g.start();
    tokio::time::timeout(Duration::from_secs(5), g.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // The guest asks: stored once, and nothing to read yet.
    assert!(g.ask_to_join(space).await.unwrap());
    assert!(g.ask_to_join(space).await.unwrap(), "asking again is the same request");
    let members = format!("/v1/admin/spaces/{space}/members");
    let list = || async {
        let (code, out) = http(&addr, "GET", &format!("{members}?tenant={TENANT}"), ADMIN, "").await;
        assert_eq!(code, 200, "{out}");
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["members"].as_array().unwrap().clone()
    };
    assert!(list().await.iter().any(|m| m["state"] == "requested"));
    assert!(!listed(&g, space));

    // The backend lets the guest in for three seconds: in at once, out on its own.
    let until = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() + 3_000;
    let set = |extra: &str| format!(r#"{{"tenant":"{TENANT}","members":[{{"subject":"{guest}","role":2{extra}}}]}}"#);
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set(&format!(r#","expires_ms":{until}"#))).await.0, 204);
    assert!(eventually(|| listed(&g, space)).await, "let in");
    assert!(list().await.iter().any(|m| m["state"] == "active" && m["expires_ms"].as_u64().is_some()));
    assert!(!g.ask_to_join(space).await.unwrap(), "a member has nothing to ask");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(eventually(|| !listed(&g, space)).await, "the membership ended on its own");
    assert!(list().await.iter().any(|m| m["state"] == "removed"));

    // Banned: it can't ask any more.
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set(r#","state":"banned""#)).await.0, 204);
    assert_eq!(g.ask_to_join(space).await.unwrap_err().kind(), ErrorKind::Forbidden);
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &set(r#","state":"gone""#)).await.0, 400);
    let ends_banned = set(&format!(r#","state":"banned","expires_ms":{until}"#));
    assert_eq!(http(&addr, "PUT", &members, ADMIN, &ends_banned).await.0, 400, "only an active membership ends");

    // The backend heard each step, and why the membership ended.
    let (code, out) = http(&addr, "GET", &format!("/v1/admin/events/{feed}?limit=100"), ADMIN, "").await;
    assert_eq!(code, 200, "{out}");
    let events: serde_json::Value = serde_json::from_str(&out).unwrap();
    let steps: Vec<(String, Option<String>)> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["space"] == space.to_string() && e["member"]["role"] != 1)
        .map(|e| (e["member"]["state"].as_str().unwrap().into(), e["cause"].as_str().map(Into::into)))
        .collect();
    let want = [("requested", None), ("active", None), ("removed", Some("expired")), ("banned", None)];
    let want: Vec<(String, Option<String>)> = want.into_iter().map(|(s, c)| (s.into(), c.map(Into::into))).collect();
    assert_eq!(steps, want, "{out}");
    drop(g);
    drop(server);
}
