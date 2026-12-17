//! Share links (#173): a space admin stores a sealed snapshot. Anyone with the link opens it without an account,
//! within its expiry, its opens and its PIN tries. Revoking a link stops the next open, and so does demoting the
//! admin who made it. The server only stores and returns the bytes it was given.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{ADMIN, TENANT, http, http_full, subject, token};
use serde_json::{Value, json};
use teisync::SpaceId;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

/// The sealed body the tests post, as the server sees it: opaque bytes (base64 of "sealed-bytes").
const SEALED_B64: &str = "c2VhbGVkLWJ5dGVz";
const SEALED: &str = "sealed-bytes";

async fn space(addr: &str, admin: &str, writer: &str) -> SpaceId {
    let body = json!({ "tenant": TENANT, "kind": "ride", "mode": "readable",
        "members": [{ "subject": admin, "role": 1 }, { "subject": writer, "role": 2 }] });
    let (status, out) = http(addr, "POST", "/v1/admin/spaces", ADMIN, &body.to_string()).await;
    assert_eq!(status, 201, "{out}");
    serde_json::from_str::<Value>(&out).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

/// Link ids for one test run: random, since the suites share one database and tenant on MySQL and Postgres.
fn ids() -> impl Fn(u8) -> String + Clone {
    let run = uuid::Uuid::new_v4().simple().to_string();
    move |n| format!("{}{n:02x}", &run[..30])
}

/// A public request: no `Authorization` header. Returns (status, headers, body).
async fn public(addr: &str, method: &str, path: &str, body: &str) -> (u16, String, String) {
    http_full(addr, method, path, &[], body).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_links_open_count_lock_and_revoke() {
    let server = common::start(SCHEMA).await;
    let addr = server.addr.clone();
    let id = ids();
    let (alice, bob) = (subject("share-admin"), subject("share-writer"));
    let s = space(&addr, &alice, &bob).await;
    let (at, bt) = (token(&alice), token(&bob));
    let shares = format!("/v1/spaces/{s}/shares");
    let create = |tok: String, body: Value| {
        let (addr, path) = (addr.clone(), shares.clone());
        async move { http(&addr, "POST", &path, &tok, &body.to_string()).await }
    };
    let status = |n: u8| {
        let (addr, id) = (addr.clone(), id.clone());
        async move { public(&addr, "GET", &format!("/v1/shares/{TENANT}/{}", id(n)), "").await }
    };
    let open = |n: u8, body: &'static str| {
        let (addr, id) = (addr.clone(), id.clone());
        async move { public(&addr, "POST", &format!("/v1/shares/{TENANT}/{}/open", id(n)), body).await }
    };

    // Only the space's admins make links, and only well-formed ones.
    let first = json!({ "id": id(1), "body": SEALED_B64, "ttl_ms": 60_000, "max_opens": 2 });
    assert_eq!(create(bt.clone(), first.clone()).await.0, 403, "a writer isn't an admin");
    assert_eq!(create(at.clone(), json!({ "id": id(9), "body": SEALED_B64, "ttl_ms": 10 })).await.0, 400);
    assert_eq!(create(at.clone(), json!({ "id": id(9), "body": "%%", "ttl_ms": 60_000 })).await.0, 400);
    assert_eq!(
        create(at.clone(), json!({ "id": id(9), "body": SEALED_B64, "ttl_ms": 60_000, "max_opens": 0 })).await.0,
        400
    );
    let (code, out) = create(at.clone(), first.clone()).await;
    assert_eq!(code, 201, "{out}");
    assert!(serde_json::from_str::<Value>(&out).unwrap()["expires_ms"].is_i64());
    assert_eq!(create(at.clone(), first).await.0, 409, "an id is used once");

    // Anyone reads it without an account: never cached, from any origin. Status counts nothing.
    let (code, head, out) = status(1).await;
    assert_eq!(code, 200, "{out}");
    let head = head.to_ascii_lowercase();
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(head.contains("access-control-allow-origin: *"), "{head}");
    let st: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((st["pin"].as_bool(), st["opens_left"].as_u64()), (Some(false), Some(2)));
    let (code, head, _) = public(&addr, "OPTIONS", &format!("/v1/shares/{TENANT}/{}/open", id(1)), "").await;
    assert_eq!(code, 204);
    assert!(head.to_ascii_lowercase().contains("access-control-allow-methods: get, post, options"), "{head}");

    // Each open counts; after the last, the link is gone.
    let (code, head, out) = open(1, "").await;
    assert_eq!((code, out.as_str()), (200, SEALED));
    assert!(head.to_ascii_lowercase().contains("content-type: application/octet-stream"), "{head}");
    assert_eq!(open(1, "{}").await.2, SEALED);
    assert_eq!(open(1, "").await.0, 404, "no opens left");
    assert_eq!(status(1).await.0, 404);
    assert_eq!(open(99, "").await.0, 404, "never made");
    assert_eq!(public(&addr, "GET", "/v1/shares/not-a-tenant/xyz", "").await.0, 404);

    // A PIN: the reader sends the check; five wrong ones lock the link.
    let good = "11".repeat(32);
    let pinned = json!({ "id": id(2), "body": SEALED_B64, "ttl_ms": 60_000, "pin_check": good });
    assert_eq!(create(at.clone(), pinned).await.0, 201);
    assert_eq!(serde_json::from_str::<Value>(&status(2).await.2).unwrap()["pin"], true);
    assert_eq!(open(2, "").await.0, 401, "needs its PIN");
    let wrong = r#"{"pin_check":"2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let right = r#"{"pin_check":"1111111111111111111111111111111111111111111111111111111111111111"}"#;
    assert_eq!(open(2, right).await.2, SEALED);
    for _ in 0..5 {
        assert_eq!(open(2, wrong).await.0, 403);
    }
    assert_eq!(open(2, right).await.0, 404, "locked after five wrong PINs");

    // Listed for admins (never the PIN check); a revoke stops the very next open.
    assert_eq!(create(at.clone(), json!({ "id": id(3), "body": SEALED_B64, "ttl_ms": 60_000 })).await.0, 201);
    let (code, out) = http(&addr, "GET", &shares, &at, "").await;
    assert_eq!(code, 200, "{out}");
    let listed: Value = serde_json::from_str(&out).unwrap();
    let listed = listed["shares"].as_array().unwrap();
    assert_eq!(listed.len(), 3, "spent and locked links stay listed until they lapse");
    assert!(listed.iter().all(|l| l.get("pin_check").is_none()), "{listed:?}");
    let locked = listed.iter().find(|l| l["id"] == id(2)).unwrap();
    assert_eq!((locked["pin"].as_bool(), locked["locked"].as_bool()), (Some(true), Some(true)));
    assert_eq!(http(&addr, "GET", &shares, &bt, "").await.0, 403);
    assert_eq!(open(3, "").await.2, SEALED);
    let one = format!("{shares}/{}", id(3));
    assert_eq!(http(&addr, "DELETE", &one, &bt, "").await.0, 403);
    assert_eq!(http(&addr, "DELETE", &one, &at, "").await.0, 204);
    assert_eq!(open(3, "").await.0, 404, "revoked at once");
    assert_eq!(http(&addr, "DELETE", &one, &at, "").await.0, 404);

    // The app's backend lists and revokes too, audited.
    assert_eq!(create(at.clone(), json!({ "id": id(4), "body": SEALED_B64, "ttl_ms": 60_000 })).await.0, 201);
    let admin_list = format!("/v1/admin/spaces/{s}/shares?tenant={TENANT}");
    let (code, out) = http(&addr, "GET", &admin_list, ADMIN, "").await;
    assert_eq!(code, 200, "{out}");
    assert!(out.contains(&id(4)), "{out}");
    assert_eq!(http(&addr, "GET", &admin_list, &at, "").await.0, 401, "the admin token only");
    let admin_one = format!("/v1/admin/spaces/{s}/shares/{}?tenant={TENANT}", id(4));
    assert_eq!(http(&addr, "DELETE", &admin_one, ADMIN, "").await.0, 204);
    assert_eq!(open(4, "").await.0, 404);
    let (_, audit) = http(&addr, "GET", &format!("/v1/admin/audit?tenant={TENANT}&limit=1000"), ADMIN, "").await;
    assert!(audit.contains("share.revoke"), "{audit}");

    // A link stops opening once its maker is no longer an admin.
    assert_eq!(create(at.clone(), json!({ "id": id(5), "body": SEALED_B64, "ttl_ms": 60_000 })).await.0, 201);
    assert_eq!(status(5).await.0, 200);
    let demote = json!({ "tenant": TENANT, "members": [{ "subject": alice, "role": 2 }] });
    let (code, out) = http(&addr, "PUT", &format!("/v1/admin/spaces/{s}/members"), ADMIN, &demote.to_string()).await;
    assert!(code == 200 || code == 204, "{code} {out}");
    assert_eq!(open(5, "").await.0, 404, "its maker was demoted");
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_link_reads_are_rate_limited_per_link_and_tenant() {
    let opts = common::Options {
        extra: "[limits.share]\naccount = { per_sec = 1, burst = 3 }\ntenant = { per_sec = 1, burst = 5 }\n",
        ..Default::default()
    };
    let server = common::start_with(SCHEMA, &opts).await;
    let addr = server.addr.clone();
    let id = ids();
    let (alice, bob) = (subject("share-rate"), subject("share-rate-w"));
    let s = space(&addr, &alice, &bob).await;
    for n in [1u8, 2] {
        let body = json!({ "id": id(n), "body": SEALED_B64, "ttl_ms": 60_000 });
        assert_eq!(
            http(&addr, "POST", &format!("/v1/spaces/{s}/shares"), &token(&alice), &body.to_string()).await.0,
            201
        );
    }
    let path = |n: u8| format!("/v1/shares/{TENANT}/{}", id(n));
    for _ in 0..3 {
        assert_eq!(public(&addr, "GET", &path(1), "").await.0, 200);
    }
    let (code, head, _) = public(&addr, "GET", &path(1), "").await;
    assert_eq!(code, 429);
    assert!(head.to_ascii_lowercase().contains("retry-after"), "{head}");
    assert_eq!(public(&addr, "GET", &path(2), "").await.0, 200, "each link has its own bucket");
    // Made-up ids don't use up the tenant's reads: only reads of links that exist count there.
    for n in 10..40 {
        assert_eq!(public(&addr, "GET", &path(n), "").await.0, 404);
    }
    assert_eq!(public(&addr, "GET", &path(2), "").await.0, 200);
    drop(server);
}
