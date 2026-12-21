//! Roles per space kind and who may create, update and delete (design §14.1 Rules), end to end: the admin API takes
//! a kind's own roles, a mechanic appends a signed service entry that reaches the learner, and the learner's own
//! entry, an unsigned one (the collection's expression) and an edit go to "Couldn't sync" (`forbidden`).
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, Value, WsTransport};

const SCHEMA: &str = r#"
version = 1
[spaces.workshop]
write_roles = ["admin", "mechanic", "learner"]
roles = { mechanic = 4, learner = 5 }

[collections.service]
id = 1
access = { create = ["mechanic"], update = [], delete = [], create_if = "has(new.signature) && size(new.signature) == 64" }
[collections.service.fields]
work      = { tag = 1, type = "text" }
signature = { tag = 2, type = "bytes" }
"#;

async fn client(addr: &str, subject: &str) -> Client {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).token(token(subject)).server(format!("http://{addr}")),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(5), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mechanic_appends_service_entries_and_a_learner_cannot() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let (mechanic, learner) = (common::subject("roles"), common::subject("roles"));
    let space_with = |kind: &str, members: &str| {
        format!(r#"{{"tenant":"{TENANT}","kind":"{kind}","mode":"readable","members":[{members}]}}"#)
    };
    let member = |s: &str, role: u16| format!(r#"{{"subject":"{s}","role":{role}}}"#);

    // A kind takes 1-3 and its own roles; another kind only 1-3.
    let (code, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_with("notes", &member(&mechanic, 4))).await;
    assert_eq!(code, 400, "{out}");
    let members = format!("{},{}", member(&mechanic, 4), member(&learner, 5));
    let (code, out) = http(&addr, "POST", "/v1/admin/spaces", ADMIN, &space_with("workshop", &members)).await;
    assert_eq!(code, 201, "{out}");
    let space: SpaceId =
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap();
    let set = format!(r#"{{"tenant":"{TENANT}","members":[{}]}}"#, member(&learner, 6));
    let (code, out) = http(&addr, "PUT", &format!("/v1/admin/spaces/{space}/members"), ADMIN, &set).await;
    assert_eq!(code, 400, "{out}");

    let (m, l) = (client(&addr, &mechanic).await, client(&addr, &learner).await);
    assert!(eventually(|| m.spaces().unwrap().iter().any(|g| g.space == space && g.role == 4)).await);

    // The mechanic's signed entry syncs and reaches the learner.
    let entry = [("work", Value::from("new chain")), ("signature", Value::Bytes(vec![7; 64]))];
    let (id, _) = m.write(space, |w| w.create("service", entry.clone())).unwrap();
    assert!(eventually(|| m.read(|s| s.pending(space, 10)).unwrap().is_empty()).await);
    assert!(eventually(|| l.read(|s| s.get(space, "service", id)).unwrap().is_some()).await);

    // The learner's entry is refused on its own device, as the server would: "Couldn't sync", never pushed.
    assert!(eventually(|| l.spaces().unwrap().iter().any(|g| g.space == space && g.role == 5)).await);
    let (_, change) = l.write(space, |w| w.create("service", entry.clone())).unwrap();
    let refused = |c: &Client| {
        c.read(teisync::Store::couldnt_sync).unwrap().into_iter().any(|(cs, code, why)| {
            Some(cs.change_id) == change && code == "forbidden" && why == "this role can't create in service"
        })
    };
    assert!(eventually(|| refused(&l)).await, "{:?}", l.read(teisync::Store::couldnt_sync).unwrap());
    // An unsigned entry fails the collection's expression on the server.
    let (_, unsigned) = m.write(space, |w| w.create("service", [("work", Value::from("no signature"))])).unwrap();
    let refused_by = |c: &Client, change| {
        c.read(teisync::Store::couldnt_sync).unwrap().into_iter().any(|(cs, code, why)| {
            Some(cs.change_id) == change && code == "forbidden" && why.contains("refused by `has(new.signature)")
        })
    };
    assert!(eventually(|| refused_by(&m, unsigned)).await, "{:?}", m.read(teisync::Store::couldnt_sync).unwrap());
    // Nobody changes an entry, the mechanic included.
    let ((), change) = m.write(space, |w| w.set("service", id, "work", "edited")).unwrap();
    let edited = |c: &Client| {
        c.read(teisync::Store::couldnt_sync)
            .unwrap()
            .into_iter()
            .any(|(cs, code, _)| Some(cs.change_id) == change && code == "forbidden")
    };
    assert!(eventually(|| edited(&m)).await);
    assert_eq!(l.read(|s| s.get(space, "service", id)).unwrap().unwrap().get("work"), Value::from("new chain"));
}
