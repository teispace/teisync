//! Server-issued sessions: a device signs in with any trusted issuer, exchanges the ID token once, then lives on
//! short access tokens and a rotating refresh token. A tenant trusts two issuers here (think Apple and Google).
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{Options, TENANT, http, http_full, subject, token};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::Value;

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

const OTHER_SECRET: &str = "another dev-only secret, also thirty-two bytes long";

/// A token from the tenant's second issuer.
fn other_token(sub: &str) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let claims =
        serde_json::json!({ "iss": "https://other.test", "sub": sub, "aud": "app", "exp": now + 600, "iat": now });
    encode(&Header::default(), &claims, &EncodingKey::from_secret(OTHER_SECRET.as_bytes()).unwrap()).unwrap()
}

async fn post(addr: &str, path: &str, body: &Value) -> (u16, String, Value) {
    let (status, head, body) = http_full(addr, "POST", path, &[], &body.to_string()).await;
    (status, head, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// 404 (no envelope) when the token is accepted, 401 when it isn't.
async fn signed_in(addr: &str, access: &str) -> bool {
    match http(addr, "GET", "/v1/recovery/code", access, "").await.0 {
        404 => true,
        401 => false,
        other => panic!("unexpected {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exchange_refresh_rotate_and_sign_out() {
    let extra = format!(
        r#"
[[tenants]]
id = "{TENANT}"
issuer = "https://other.test"
audiences = ["app"]
hs256_dev_secret = "{OTHER_SECRET}"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
"#
    );
    let server = common::start_with(SCHEMA, &Options { extra: &extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let device = uuid::Uuid::new_v4().to_string();

    // Exchange an ID token from the first issuer.
    let (status, head, s1) =
        post(&addr, "/v1/auth/exchange", &serde_json::json!({ "id_token": token(&subject("ana")), "device": device }))
            .await;
    assert_eq!(status, 200, "{s1}");
    assert!(head.to_ascii_lowercase().contains("cache-control: no-store"));
    assert_eq!(s1["expires_in"], 600);
    assert_eq!(s1["refresh_expires_in"], 86400);
    let access = s1["access_token"].as_str().unwrap();
    assert!(signed_in(&addr, access).await);

    // Refresh: a new pair; the old refresh token is spent.
    let r1 = s1["refresh_token"].clone();
    let (status, _, s2) = post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r1 })).await;
    assert_eq!(status, 200, "{s2}");
    assert_ne!(s2["refresh_token"], r1);
    assert!(signed_in(&addr, s2["access_token"].as_str().unwrap()).await);

    // The device lost that answer and sends the spent token again at once: the very same pair, nothing new.
    let (status, _, again) = post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r1 })).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!((&again["refresh_token"], &again["access_token"]), (&s2["refresh_token"], &s2["access_token"]));

    // The new token works and moves on.
    let r2 = s2["refresh_token"].clone();
    let (status, _, s3) = post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r2 })).await;
    assert_eq!(status, 200, "{s3}");

    // Reusing a token whose successor was used means someone has a copy: the whole sign-in ends, the newest too.
    assert_eq!(post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r1 })).await.0, 401);
    let r3 = s3["refresh_token"].clone();
    assert_eq!(post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r3 })).await.0, 401);

    // The tenant's second issuer works too; sign-out ends that sign-in.
    let (status, _, s4) =
        post(&addr, "/v1/auth/exchange", &serde_json::json!({ "id_token": other_token(&subject("ben")) })).await;
    assert_eq!(status, 200, "{s4}");
    assert!(signed_in(&addr, s4["access_token"].as_str().unwrap()).await);
    let r4 = s4["refresh_token"].clone();
    assert_eq!(post(&addr, "/v1/auth/logout", &serde_json::json!({ "refresh_token": r4 })).await.0, 204);
    assert_eq!(post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": r4 })).await.0, 401);
    assert_eq!(post(&addr, "/v1/auth/logout", &serde_json::json!({ "refresh_token": r4 })).await.0, 204, "again");

    // Refused: a session for a session, a forged ID token, a bad device, garbage refresh tokens.
    let (status, _, _) = post(&addr, "/v1/auth/exchange", &serde_json::json!({ "id_token": access })).await;
    assert_eq!(status, 400);
    let forged = {
        let mut t = token("mallory");
        t.push('x');
        t
    };
    assert_eq!(post(&addr, "/v1/auth/exchange", &serde_json::json!({ "id_token": forged })).await.0, 401);
    let bad_device = serde_json::json!({ "id_token": token("ana"), "device": "phone" });
    assert_eq!(post(&addr, "/v1/auth/exchange", &bad_device).await.0, 400);
    for junk in ["", "x", &format!("{TENANT}.AAAA"), &format!("{TENANT}.{}", "A".repeat(43))] {
        assert_eq!(
            post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": junk })).await.0,
            401,
            "{junk}"
        );
    }
    // A session token signed by another server's key isn't accepted.
    assert!(!signed_in(&addr, &format!("{access}x")).await);
}

/// Ending sign-ins (#188): removing a device ends the account's sessions bound to it and those bound to no device;
/// the person signs out everywhere, and so does the admin API; and a sign-in ends after its whole lifetime however
/// often it is refreshed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_ins_end_with_a_device_everywhere_and_after_their_lifetime() {
    let extra = r#"
[sessions]
issuer = "https://sync.test"
key = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
access_ttl_secs = 600
refresh_ttl_secs = 86400
max_family_secs = 3
"#;
    let server = common::start_with(SCHEMA, &Options { extra, ..Options::default() }).await;
    let addr = server.addr.clone();
    let (ana, bo) = (subject("ana"), subject("bo"));
    let exchange = |sub: &str, device: Option<String>| {
        let (addr, sub) = (addr.clone(), sub.to_owned());
        async move {
            let mut body = serde_json::json!({ "id_token": token(&sub) });
            if let Some(d) = device {
                body["device"] = d.into();
            }
            let (status, _, s) = post(&addr, "/v1/auth/exchange", &body).await;
            assert_eq!(status, 200, "{s}");
            s["refresh_token"].as_str().unwrap().to_owned()
        }
    };
    // The refresh token's next one, or `None` when the sign-in ended.
    let refresh = |token: String| {
        let addr = addr.clone();
        async move {
            let (status, _, s) = post(&addr, "/v1/auth/refresh", &serde_json::json!({ "refresh_token": token })).await;
            match status {
                200 => Some(s["refresh_token"].as_str().unwrap().to_owned()),
                401 => None,
                other => panic!("refresh answered {other}: {s}"),
            }
        }
    };

    // Ana's phone signs in bound to its id, and another sign-in of hers names no device; Bo signs in too.
    let phone = uuid::Uuid::new_v4().to_string();
    let bound = exchange(&ana, Some(phone.clone())).await;
    let free = exchange(&ana, None).await;
    let bos = exchange(&bo, None).await;
    // The backend removes the phone: its session ends, and so does Ana's session that names no device.
    let path = format!("/v1/admin/accounts/{ana}/devices/{phone}?tenant={TENANT}");
    assert_eq!(http(&addr, "DELETE", &path, common::ADMIN, "").await.0, 204);
    assert_eq!(refresh(bound).await, None, "the phone's session ended");
    assert_eq!(refresh(free).await, None, "the unbound session ended with it");
    let bos = refresh(bos).await.expect("another account's session stays");

    // Ana signs out everywhere with her own sign-in.
    let (one, two) = (exchange(&ana, Some(uuid::Uuid::new_v4().to_string())).await, exchange(&ana, None).await);
    let (status, _, out) =
        http_full(&addr, "POST", "/v1/auth/logout-all", &[("Authorization", &format!("Bearer {}", token(&ana)))], "")
            .await;
    assert_eq!(status, 204, "{out}");
    assert_eq!((refresh(one).await, refresh(two).await), (None, None), "every sign-in of hers ended");
    let (status, _, _) = http_full(&addr, "POST", "/v1/auth/logout-all", &[], "").await;
    assert_eq!(status, 401, "it takes a sign-in");

    // The backend signs Bo out everywhere.
    let path = format!("/v1/admin/accounts/{bo}/sessions?tenant={TENANT}");
    let (status, out) = http(&addr, "DELETE", &path, common::ADMIN, "").await;
    assert_eq!(status, 200, "{out}");
    assert!(serde_json::from_str::<Value>(&out).unwrap()["ended"].as_u64().unwrap() >= 1, "{out}");
    assert_eq!(refresh(bos).await, None);
    assert_eq!(http(&addr, "DELETE", &path, "not-the-admin-token-not-the-admin-token", "").await.0, 401);

    // A sign-in lasts 3 seconds in all here: refreshed at once it goes on, past that it ends.
    let late = exchange(&ana, None).await;
    let late = refresh(late).await.expect("within its lifetime");
    tokio::time::sleep(std::time::Duration::from_millis(3_200)).await;
    assert_eq!(refresh(late).await, None, "past its whole lifetime");
}
