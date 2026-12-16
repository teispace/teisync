//! Space limits set by the app's backend (design §8.3): a readable space's plan caps a collection's live records,
//! and its bytes. A record past the cap is refused for good with `quota` (`limit_reached`) while the space's other
//! collections sync on; deleting a record makes room again. Changes past the bytes wait on the device.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
[collections.reminder]
id = 2
fields = { title = { tag = 1, type = "text" } }
[collections.prefs]
id = 3
kind = "kv"
"#;

async fn space(addr: &str, subject: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"plan","mode":"readable","members":[{{"subject":"{subject}","role":2}}]}}"#
    );
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

async fn limits(addr: &str, space: SpaceId) -> serde_json::Value {
    let (status, out) = http(addr, "GET", &format!("/v1/admin/spaces/{space}/limits?tenant={TENANT}"), ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    serde_json::from_str(&out).unwrap()
}

async fn set_limits(addr: &str, space: SpaceId, body: &str) -> (u16, String) {
    let body = format!(r#"{{"tenant":"{TENANT}",{body}}}"#);
    http(addr, "PUT", &format!("/v1/admin/spaces/{space}/limits"), ADMIN, &body).await
}

/// Text that doesn't compress, so a note costs about its length.
fn noise(seed: u64, len: usize) -> String {
    let mut x = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            char::from(b'!' + u8::try_from((x >> 33) % 94).unwrap())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plan_caps_records_and_bytes() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let user = common::subject("plan");
    let (capped, small) = (space(&addr, &user).await, space(&addr, &user).await);

    // The admin API takes table collections by name, and says what it set.
    assert_eq!(set_limits(&addr, capped, r#""records":{"nope":1}"#).await.0, 400);
    assert_eq!(set_limits(&addr, capped, r#""records":{"prefs":1}"#).await.0, 400, "not a table");
    assert_eq!(set_limits(&addr, SpaceId::new_v7(1), r#""bytes":1"#).await.0, 404);
    let (status, out) = set_limits(&addr, capped, r#""records":{"reminder":2}"#).await;
    assert_eq!(status, 204, "{out}");
    let got = limits(&addr, capped).await;
    assert_eq!(got["records"], serde_json::json!({ "reminder": 2 }));
    assert_eq!(got["bytes"], serde_json::Value::Null);
    let (status, out) = set_limits(&addr, small, r#""bytes":2000"#).await;
    assert_eq!(status, 204, "{out}");

    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    let c = Client::open(
        Config::new(schema).path(server.dir.join("device.db")).token(token(&user)),
        WsTransport::new(format!("ws://{addr}/v1/sync")),
    )
    .unwrap();
    c.start();
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();

    // Two reminders fit; the third is refused for good, and notes aren't limited.
    let mut kept = Vec::new();
    for title in ["one", "two"] {
        kept.push(c.write(capped, |w| w.create("reminder", [("title", title.into())])).unwrap().0);
    }
    c.write(capped, |w| w.create("reminder", [("title", "three".into())])).unwrap();
    c.write(capped, |w| w.create("note", [("body", "free".into())])).unwrap();
    let refused = |c: &Client| {
        c.read(teisync::Store::couldnt_sync)
            .unwrap()
            .into_iter()
            .filter(|(cs, code, why)| {
                cs.space_id == capped && code == "quota" && why.starts_with("limit_reached: reminder")
            })
            .count()
    };
    assert!(eventually(|| refused(&c) == 1).await, "{:?}", c.read(teisync::Store::couldnt_sync).unwrap());
    assert!(eventually(|| c.read(|s| s.pending(capped, 10)).unwrap().is_empty()).await, "the note syncs");

    // Deleting one makes room for another.
    c.write(capped, |w| w.delete("reminder", kept[0])).unwrap();
    c.write(capped, |w| w.create("reminder", [("title", "four".into())])).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(capped, 10)).unwrap().is_empty()).await, "the fourth fits");
    assert_eq!(refused(&c), 1);

    // About 800 bytes a note against 2000: two go up, the third waits on the device, not refused.
    for i in 0..3 {
        c.write(small, |w| w.create("note", [("body", noise(i, 800).into())])).unwrap();
    }
    assert!(eventually(|| c.read(|s| s.pending(small, 10)).unwrap().len() == 1).await, "one note waits");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.read(|s| s.pending(small, 10)).unwrap().len(), 1, "still waiting");
    assert!(limits(&addr, small).await["stored_bytes"].as_u64().unwrap() <= 2000);
    assert!(c.read(teisync::Store::couldnt_sync).unwrap().iter().all(|(cs, _, _)| cs.space_id != small));

    // Raising the plan lets it through; clearing the limits removes them.
    assert_eq!(set_limits(&addr, small, r#""bytes":100000"#).await.0, 204);
    let (status, _) = set_limits(&addr, capped, r#""records":{}"#).await;
    assert_eq!(status, 204);
    assert_eq!(limits(&addr, capped).await["records"], serde_json::json!({}));
    c.write(small, |w| w.create("note", [("body", "nudge".into())])).unwrap();
    assert!(
        eventually(|| c.read(|s| s.pending(small, 10)).unwrap().is_empty()).await,
        "the waiting note goes up after its pause"
    );
    drop(c);
}
