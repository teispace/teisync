//! Derived record ids through the real binary (design §14.1): two devices that make the one record for a key while
//! offline end up with one record, on both devices and in a readable space's materialised records; in a server
//! space, where only the server writes, two backend creates of the derived id make one record too.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, http, token};
use teisync::{Client, CollectionId, Config, RecordId, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.settings]
id = 1
fields = { theme = { tag = 1, type = "text" }, opens = { tag = 2, type = "i64", merge = "counter" } }
"#;

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_ensures_of_one_key_converge_in_a_readable_space() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let url = format!("ws://{addr}/v1/sync");
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let (alice, bob) = (common::subject("derived-a"), common::subject("derived-b"));
    let body = serde_json::json!({
        "tenant": TENANT, "kind": "home", "mode": "readable",
        "members": [{ "subject": alice, "role": 1 }, { "subject": bob, "role": 1 }],
    })
    .to_string();
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId = json(&body)["id"].as_str().unwrap().parse().unwrap();

    // Both write before they ever connect.
    let open = |who: &str| Client::open(Config::new(schema.clone()).token(token(who)), WsTransport::new(&url)).unwrap();
    let (a, b) = (open(&alice), open(&bob));
    let ensure = |c: &Client, theme: &str, opens: i64| {
        c.write(space, |w| w.ensure("settings", b"home", [("theme", theme.into()), ("opens", opens.into())])).unwrap().0
    };
    let id = ensure(&a, "dark", 1);
    assert_eq!(ensure(&b, "light", 2), id, "every device derives the same id");
    assert_eq!(id, RecordId::derived(space, CollectionId(1), b"home"));
    assert_eq!(a.record_id(space, "settings", b"home").unwrap(), id);

    for c in [&a, &b] {
        c.start();
        tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
            .await
            .unwrap()
            .unwrap();
    }
    let row = |c: &Client| c.read(|s| s.get(space, "settings", id)).unwrap();
    let both = common::eventually(|| {
        let (ra, rb) = (row(&a), row(&b));
        ra.as_ref().is_some_and(|r| r.get("opens") == Value::I64(3)) && ra.map(|r| r.fields) == rb.map(|r| r.fields)
    })
    .await;
    assert!(both, "both devices hold one merged record: {:?} / {:?}", row(&a), row(&b));
    assert_eq!(a.read(|s| s.list(space, "settings", false)).unwrap().len(), 1, "one record");
    let theme = row(&a).unwrap().get("theme");

    // The server materialised the same one record.
    let path = format!("/v1/admin/spaces/{space}/records/settings?tenant={TENANT}");
    let (status, body) = http(&addr, "GET", &path, ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let page = json(&body);
    let records = page["records"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{body}");
    assert_eq!(records[0]["id"], id.to_string());
    assert_eq!(records[0]["fields"]["opens"], 3);
    assert_eq!(Value::from(records[0]["fields"]["theme"].as_str().unwrap()), theme);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backend_creates_of_a_derived_id_make_one_record_in_a_server_space() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    // Only the server writes a server space: the backend derives the same id and creates it twice, and one record
    // holds both.
    let body = serde_json::json!({ "tenant": TENANT, "kind": "home", "mode": "server", "members": [] }).to_string();
    let (status, body) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{body}");
    let space: SpaceId = json(&body)["id"].as_str().unwrap().parse().unwrap();
    let id = RecordId::derived(space, CollectionId(1), b"home");
    for (theme, opens) in [("dark", 1), ("light", 2)] {
        let op = serde_json::json!({
            "op": "create", "collection": "settings", "id": id.to_string(),
            "fields": { "theme": theme, "opens": opens },
        });
        let body = serde_json::json!({ "tenant": TENANT, "ops": [op] }).to_string();
        let (status, body) = http(&addr, "POST", &format!("/v1/admin/spaces/{space}/changes"), ADMIN, &body).await;
        assert_eq!(status, 201, "{body}");
    }
    let path = format!("/v1/admin/spaces/{space}/records/settings?tenant={TENANT}");
    let (status, body) = http(&addr, "GET", &path, ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let page = json(&body);
    assert_eq!(page["records"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(page["records"][0]["id"], id.to_string());
    assert_eq!(page["records"][0]["fields"], serde_json::json!({ "theme": "light", "opens": 3 }));
}
