//! Account limits set by the app's backend (design §8.3): caps summed across the spaces that count toward an
//! account. A record past the account's cap is refused for good with `quota` (`limit_reached`) whichever of its
//! spaces it goes to; moving a space to another account makes room. A device's space past the `spaces` cap isn't
//! made, and changes past the bytes wait on the device. Refusals show in `teisync_plan_limited_total`.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{ADMIN, TENANT, eventually, http, http_full, token};
use teisync::{Client, Config, Schema, SpaceId, SyncStatus, WsTransport};
use teisync_foundation::TenantId;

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

async fn space(addr: &str, subject: &str, account: &str) -> SpaceId {
    let body = format!(
        r#"{{"tenant":"{TENANT}","kind":"plan","mode":"readable","account":"{account}",
            "members":[{{"subject":"{subject}","role":2}}]}}"#
    );
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

async fn limits(addr: &str, account: &str) -> serde_json::Value {
    let path = format!("/v1/admin/accounts/{account}/limits?tenant={TENANT}");
    let (status, out) = http(addr, "GET", &path, ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    serde_json::from_str(&out).unwrap()
}

async fn set_limits(addr: &str, account: &str, body: &str) -> (u16, String) {
    let body = format!(r#"{{"tenant":"{TENANT}",{body}}}"#);
    http(addr, "PUT", &format!("/v1/admin/accounts/{account}/limits"), ADMIN, &body).await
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
async fn an_account_plan_caps_its_spaces_together() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let user = common::subject("account-plan");
    let tenant: TenantId = TENANT.parse().unwrap();
    let account = teisync_auth::account_id(tenant, "https://auth.test", &user).to_string();
    let (a, b) = (space(&addr, &user, &account).await, space(&addr, &user, &account).await);
    let (status, out) = http(&addr, "GET", &format!("/v1/admin/spaces?tenant={TENANT}"), ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    assert!(out.contains(&format!(r#""account":"{account}""#)), "spaces show their account: {out}");

    // The admin API takes table collections by name, and says what it set and what the spaces hold.
    assert_eq!(set_limits(&addr, &account, r#""records":{"nope":1}"#).await.0, 400);
    assert_eq!(set_limits(&addr, &account, r#""records":{"prefs":1}"#).await.0, 400, "not a table");
    assert_eq!(set_limits(&addr, "nope", r#""bytes":1"#).await.0, 400);
    let (status, out) = set_limits(&addr, &account, r#""records":{"reminder":3},"spaces":3"#).await;
    assert_eq!(status, 204, "{out}");
    let got = limits(&addr, &account).await;
    assert_eq!(got["records"], serde_json::json!({ "reminder": 3 }));
    assert_eq!((got["spaces"].as_u64(), got["bytes"].as_u64()), (Some(3), None));
    assert_eq!(got["used"]["spaces"], 2);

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

    // Two reminders in one space and two in the other: the fourth is refused, whichever space it is in.
    for title in ["one", "two"] {
        c.write(a, |w| w.create("reminder", [("title", title.into())])).unwrap();
    }
    assert!(eventually(|| c.read(|s| s.pending(a, 10)).unwrap().is_empty()).await);
    let three = c.write(b, |w| w.create("reminder", [("title", "three".into())])).unwrap().0;
    c.write(b, |w| w.create("reminder", [("title", "four".into())])).unwrap();
    c.write(b, |w| w.create("note", [("body", "free".into())])).unwrap();
    let refused = |c: &Client| {
        c.read(teisync::Store::couldnt_sync)
            .unwrap()
            .into_iter()
            .filter(|(cs, code, why)| {
                cs.space_id == b
                    && code == "quota"
                    && why.starts_with("limit_reached: the account's spaces hold 3 of 3")
            })
            .count()
    };
    assert!(eventually(|| refused(&c) == 1).await, "{:?}", c.read(teisync::Store::couldnt_sync).unwrap());
    assert!(eventually(|| c.read(|s| s.pending(b, 10)).unwrap().is_empty()).await, "the note syncs");
    assert_eq!(limits(&addr, &account).await["used"]["records"], serde_json::json!({ "note": 1, "reminder": 3 }));

    // A device's third space fits, its fourth doesn't; a retry of one it made still answers.
    let auth = format!("Bearer {}", token(&user));
    let hdr = [("Authorization", auth.as_str())];
    let create = |s: SpaceId| format!(r#"{{"id":"{s}","kind":"notes"}}"#);
    let (mine, more) = (SpaceId::new_v7(1), SpaceId::new_v7(1));
    assert_eq!(http_full(&addr, "POST", "/v1/spaces", &hdr, &create(mine)).await.0, 201);
    let (status, _, body) = http_full(&addr, "POST", "/v1/spaces", &hdr, &create(more)).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains(r#""kind":"quota""#) && body.contains("limit_reached"), "{body}");
    assert_eq!(http_full(&addr, "POST", "/v1/spaces", &hdr, &create(mine)).await.0, 200);
    assert_eq!(limits(&addr, &account).await["used"]["spaces"], 3);

    // Moving a space to nobody takes its reminder off the account: one more fits in the other space.
    let move_to = |to: &str| format!(r#"{{"tenant":"{TENANT}","account":{to}}}"#);
    let (status, out) = http(&addr, "PUT", &format!("/v1/admin/spaces/{b}/account"), ADMIN, &move_to("null")).await;
    assert_eq!(status, 200, "{out}");
    assert!(out.contains(&account), "{out}");
    assert_eq!(
        limits(&addr, &account).await["used"]["records"],
        serde_json::json!({ "reminder": 2 }),
        "the note moved with its space"
    );
    c.write(a, |w| w.create("reminder", [("title", "five".into())])).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(a, 10)).unwrap().is_empty()).await, "the fifth fits");
    // Deleting one in the moved space doesn't touch the account.
    c.write(b, |w| w.delete("reminder", three)).unwrap();
    assert!(eventually(|| c.read(|s| s.pending(b, 10)).unwrap().is_empty()).await);
    let held = limits(&addr, &account).await["used"].clone();
    assert_eq!(held["records"], serde_json::json!({ "reminder": 3 }));

    // A rebuild counts the same.
    let rebuild = format!(r#"{{"tenant":"{TENANT}"}}"#);
    let path = format!("/v1/admin/accounts/{account}/usage/rebuild");
    let (status, out) = http(&addr, "POST", &path, ADMIN, &rebuild).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap(), held);

    // Bytes: about 800 a note against what the account stores now plus 2000: two go up, the third waits.
    let room = held["bytes"].as_u64().unwrap() + 2000;
    assert_eq!(set_limits(&addr, &account, &format!(r#""bytes":{room}"#)).await.0, 204);
    for i in 0..3 {
        c.write(a, |w| w.create("note", [("body", noise(i, 800).into())])).unwrap();
    }
    assert!(eventually(|| c.read(|s| s.pending(a, 10)).unwrap().len() == 1).await, "one note waits");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.read(|s| s.pending(a, 10)).unwrap().len(), 1, "still waiting");
    assert!(limits(&addr, &account).await["used"]["bytes"].as_u64().unwrap() <= room);
    assert!(c.read(teisync::Store::couldnt_sync).unwrap().iter().all(|(cs, _, _)| cs.space_id != a));
    // Clearing the limits lets it through.
    assert_eq!(set_limits(&addr, &account, r#""records":{}"#).await.0, 204);
    assert_eq!(limits(&addr, &account).await["bytes"], serde_json::Value::Null);
    c.write(a, |w| w.create("note", [("body", "nudge".into())])).unwrap();
    assert!(
        eventually(|| c.read(|s| s.pending(a, 10)).unwrap().is_empty()).await,
        "the waiting note goes up after its pause"
    );

    let (_, _, text) = http_full(&server.metrics, "GET", "/metrics", &[], "").await;
    for line in [
        "teisync_plan_limited_total{scope=\"account\",limit=\"records\"} 1",
        "teisync_plan_limited_total{scope=\"account\",limit=\"spaces\"} 1",
        "teisync_plan_limited_total{scope=\"account\",limit=\"bytes\"}",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
    drop(c);
}
