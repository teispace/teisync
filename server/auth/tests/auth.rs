//! Static-key and JWKS authentication: valid tokens, every refusal, tenant selection, account ids, key rotation and
//! fetch failures (against a tiny in-test HTTP server).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use teisync_auth::{
    AuthError, Authenticator, JWKS_DEFAULT_MAX_STALE_SECS, JWKS_MAX_KEYS, KeySource, StaticKey, TenantAuthenticator,
    TenantConfig, USER_AGENT, account_id,
};
use teisync_foundation::{DeviceId, ErrorKind, TenantId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NOW_MS: u64 = 1_800_000_000_000;
const NOW: u64 = NOW_MS / 1000;
const ISS: &str = "https://issuer.example";
const AUD: &str = "teisync-test";
const HS_SECRET: &[u8] = b"dev-only-secret-that-is-at-least-32-bytes";

fn tenant(n: u8) -> TenantId {
    TenantId::from_bytes([n; 16])
}

fn ed_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// PKCS#8 v1 DER of an Ed25519 private key, as `EncodingKey::from_ed_der` expects.
fn ed_encoding(k: &SigningKey) -> EncodingKey {
    let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    der.extend_from_slice(&k.to_bytes());
    EncodingKey::from_ed_der(&der)
}

fn hs(secret: &[u8]) -> EncodingKey {
    EncodingKey::from_secret(secret).unwrap()
}

fn sign(alg: Algorithm, kid: Option<&str>, key: &EncodingKey, claims: &Value) -> String {
    let mut h = Header::new(alg);
    h.kid = kid.map(str::to_owned);
    jsonwebtoken::encode(&h, claims, key).unwrap()
}

fn ed_token(k: &SigningKey, kid: Option<&str>, claims: &Value) -> String {
    sign(Algorithm::EdDSA, kid, &ed_encoding(k), claims)
}

fn claims() -> Value {
    json!({ "iss": ISS, "aud": AUD, "sub": "user-1", "iat": NOW - 10, "exp": NOW + 600 })
}

fn with(mut base: Value, extra: &Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            base.as_object_mut().unwrap().remove(k);
        } else {
            base[k] = v.clone();
        }
    }
    base
}

fn static_auth(keys: Vec<StaticKey>) -> TenantAuthenticator {
    let mut cfg = TenantConfig::new(tenant(1), ISS, vec![AUD.into()], KeySource::Static(keys));
    cfg.device_claim = Some("did".into());
    TenantAuthenticator::new(vec![cfg]).unwrap()
}

fn ed_static(k: &SigningKey) -> StaticKey {
    StaticKey::Ed25519 { kid: Some("ed1".into()), public_key: k.verifying_key().to_bytes() }
}

async fn refused(a: &TenantAuthenticator, token: &str, now_ms: u64) -> AuthError {
    match a.authenticate(token, now_ms).await {
        Ok(p) => panic!("accepted: {p:?}"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn ed25519_static_token_maps_to_principal() {
    let k = ed_key(1);
    let a = static_auth(vec![ed_static(&k)]);
    let device = DeviceId::from_bytes([9; 16]);
    let c = with(claims(), &json!({ "did": device.to_string(), "scope": "sync:read sync:write" }));
    let p = a.authenticate(&ed_token(&k, Some("ed1"), &c), NOW_MS).await.unwrap();
    assert_eq!(p.tenant, tenant(1));
    assert_eq!(p.account, account_id(tenant(1), ISS, "user-1"));
    assert_eq!(p.subject, "user-1");
    assert_eq!(p.device, Some(device));
    assert_eq!(p.expires_at_ms, (NOW + 600) * 1000);
    assert_eq!(p.scopes, vec!["sync:read", "sync:write"]);

    // A token without a kid still finds the key; `scp` lists are read too; a bad device claim is refused.
    let c = with(claims(), &json!({ "scp": ["a", "b"] }));
    let p = a.authenticate(&ed_token(&k, None, &c), NOW_MS).await.unwrap();
    assert_eq!((p.device, p.scopes), (None, vec!["a".to_owned(), "b".to_owned()]));
    let c = with(claims(), &json!({ "did": "not-a-uuid" }));
    assert_eq!(refused(&a, &ed_token(&k, None, &c), NOW_MS).await, AuthError::InvalidClaim("device"));
}

#[tokio::test]
async fn hs256_dev_secret_works_and_short_secrets_are_refused() {
    let a = static_auth(vec![StaticKey::Hs256DevOnly { kid: None, secret: HS_SECRET.to_vec() }]);
    let t = sign(Algorithm::HS256, None, &hs(HS_SECRET), &claims());
    assert_eq!(a.authenticate(&t, NOW_MS).await.unwrap().subject, "user-1");
    let t = sign(Algorithm::HS256, None, &hs(b"another-secret-that-is-32-bytes-long"), &claims());
    assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::BadSignature);

    let cfg = TenantConfig::new(
        tenant(1),
        ISS,
        vec![AUD.into()],
        KeySource::Static(vec![StaticKey::Hs256DevOnly { kid: None, secret: b"short".to_vec() }]),
    );
    let e = TenantAuthenticator::new(vec![cfg]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Invalid);
    assert!(!format!("{:?}", StaticKey::Hs256DevOnly { kid: None, secret: HS_SECRET.to_vec() }).contains("dev-only"));
}

#[tokio::test]
async fn times_are_checked_with_leeway() {
    let k = ed_key(1);
    let a = static_auth(vec![ed_static(&k)]);
    let t = |extra: Value| ed_token(&k, Some("ed1"), &with(claims(), &extra));

    // Default leeway is 60 s.
    assert!(a.authenticate(&t(json!({ "exp": NOW - 30 })), NOW_MS).await.is_ok());
    let e = refused(&a, &t(json!({ "exp": NOW - 120 })), NOW_MS).await;
    assert_eq!((e.clone(), e.kind()), (AuthError::Expired, ErrorKind::Unauthorized));
    assert_eq!(refused(&a, &t(json!({ "exp": null })), NOW_MS).await, AuthError::MissingClaim("exp"));
    let e = refused(&a, &t(json!({ "exp": "soon" })), NOW_MS).await;
    assert!(matches!(e, AuthError::MissingClaim("exp") | AuthError::InvalidClaim("exp")), "{e:?}");

    assert!(a.authenticate(&t(json!({ "nbf": NOW + 30 })), NOW_MS).await.is_ok());
    assert_eq!(refused(&a, &t(json!({ "nbf": NOW + 120 })), NOW_MS).await, AuthError::NotYetValid);
    assert_eq!(refused(&a, &t(json!({ "iat": NOW + 120 })), NOW_MS).await, AuthError::NotYetValid);
}

#[tokio::test]
async fn audience_issuer_and_subject_are_checked() {
    let k = ed_key(1);
    let a = static_auth(vec![ed_static(&k)]);
    let t = |extra: Value| ed_token(&k, Some("ed1"), &with(claims(), &extra));

    assert!(a.authenticate(&t(json!({ "aud": ["other", AUD] })), NOW_MS).await.is_ok());
    assert_eq!(refused(&a, &t(json!({ "aud": "other" })), NOW_MS).await, AuthError::WrongAudience);
    assert_eq!(refused(&a, &t(json!({ "aud": null })), NOW_MS).await, AuthError::MissingClaim("aud"));
    assert_eq!(refused(&a, &t(json!({ "iss": "https://evil.example" })), NOW_MS).await, AuthError::UnknownIssuer);
    assert_eq!(refused(&a, &t(json!({ "iss": null })), NOW_MS).await, AuthError::MissingClaim("iss"));
    assert_eq!(refused(&a, &t(json!({ "sub": null })), NOW_MS).await, AuthError::MissingClaim("sub"));
    assert_eq!(refused(&a, &t(json!({ "sub": "" })), NOW_MS).await, AuthError::InvalidClaim("sub"));
}

#[tokio::test]
async fn signatures_and_algorithms_are_enforced() {
    let k = ed_key(1);
    let a = static_auth(vec![ed_static(&k)]);

    // Signed by another key.
    assert_eq!(refused(&a, &ed_token(&ed_key(2), Some("ed1"), &claims()), NOW_MS).await, AuthError::BadSignature);
    // Unknown kid.
    assert_eq!(refused(&a, &ed_token(&k, Some("nope"), &claims()), NOW_MS).await, AuthError::UnknownKey);
    // Algorithm confusion: HS256 "signed" with the public key bytes as the secret.
    let pk = k.verifying_key().to_bytes();
    let t = sign(Algorithm::HS256, Some("ed1"), &hs(&pk), &claims());
    assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::DisallowedAlgorithm);
    // alg: none, with and without a signature.
    let body = URL_SAFE_NO_PAD.encode(claims().to_string());
    let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    for t in [format!("{none}.{body}."), format!("{none}.{body}.c2ln")] {
        let e = refused(&a, &t, NOW_MS).await;
        assert_eq!((e.clone(), e.kind()), (AuthError::Malformed, ErrorKind::Unauthorized));
    }
    // A tampered payload.
    let good = ed_token(&k, Some("ed1"), &claims());
    let mut parts: Vec<&str> = good.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(with(claims(), &json!({ "sub": "admin" })).to_string());
    parts[1] = &forged;
    assert_eq!(refused(&a, &parts.join("."), NOW_MS).await, AuthError::BadSignature);
    // Garbage and oversized input.
    assert_eq!(refused(&a, "", NOW_MS).await, AuthError::Malformed);
    assert_eq!(refused(&a, "a.b.c", NOW_MS).await, AuthError::Malformed);
    assert_eq!(refused(&a, &"x".repeat(20_000), NOW_MS).await, AuthError::Malformed);
}

#[tokio::test]
async fn errors_never_echo_the_token() {
    let k = ed_key(1);
    let a = static_auth(vec![ed_static(&k)]);
    let c = with(claims(), &json!({ "sub": "secret-subject-xyz", "aud": "secret-aud-xyz" }));
    let token = ed_token(&k, Some("ed1"), &c);
    let e = refused(&a, &token, NOW_MS).await;
    for text in [e.to_string(), format!("{e:?}")] {
        assert!(!text.contains("xyz") && !text.contains(&token[..20]), "{text}");
    }
}

#[test]
fn account_ids_are_stable_and_separated() {
    let a = account_id(tenant(1), ISS, "user-1");
    assert_eq!(a, account_id(tenant(1), ISS, "user-1"));
    assert_ne!(a, account_id(tenant(2), ISS, "user-1"));
    assert_ne!(a, account_id(tenant(1), "https://other.example", "user-1"));
    assert_ne!(a, account_id(tenant(1), ISS, "user-2"));
    // The NUL separator keeps issuer and subject apart.
    assert_ne!(account_id(tenant(1), "ab", "c"), account_id(tenant(1), "a", "bc"));
}

#[tokio::test]
async fn tenants_sharing_an_issuer_are_picked_by_claim() {
    let k = ed_key(1);
    let cfg = |n: u8| {
        let mut c = TenantConfig::new(tenant(n), ISS, vec![AUD.into()], KeySource::Static(vec![ed_static(&k)]));
        c.tenant_claim = Some("tid".into());
        c
    };
    let a = TenantAuthenticator::new(vec![cfg(1), cfg(2)]).unwrap();
    for n in [1, 2] {
        let c = with(claims(), &json!({ "tid": tenant(n).to_string() }));
        let p = a.authenticate(&ed_token(&k, None, &c), NOW_MS).await.unwrap();
        assert_eq!(p.tenant, tenant(n));
        assert_eq!(p.account, account_id(tenant(n), ISS, "user-1"));
    }
    let c = with(claims(), &json!({ "tid": tenant(3).to_string() }));
    assert_eq!(refused(&a, &ed_token(&k, None, &c), NOW_MS).await, AuthError::UnknownIssuer);
    assert_eq!(refused(&a, &ed_token(&k, None, &claims()), NOW_MS).await, AuthError::UnknownIssuer);

    // Sharing an issuer without a tenant claim is a configuration error, as are a duplicate tenant and no audience.
    let mut plain = cfg(2);
    plain.tenant_claim = None;
    assert!(matches!(TenantAuthenticator::new(vec![cfg(1), plain]), Err(AuthError::Config(_))));
    assert!(matches!(TenantAuthenticator::new(vec![cfg(1), cfg(1)]), Err(AuthError::Config(_))));
    let mut no_aud = cfg(1);
    no_aud.audiences.clear();
    assert!(matches!(TenantAuthenticator::new(vec![no_aud]), Err(AuthError::Config(_))));
}

// ---- JWKS ----

#[derive(Default)]
struct Served {
    status: u16,
    body: String,
    cache_control: Option<String>,
    hits: usize,
    user_agent: Option<String>,
}

/// A one-route HTTP/1.1 server answering every request with the current `Served` state.
async fn jwks_server() -> (String, Arc<Mutex<Served>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/jwks.json", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(Served { status: 200, ..Served::default() }));
    let shared = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let resp = {
                let mut s = shared.lock().unwrap();
                s.hits += 1;
                let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                s.user_agent = text.lines().find_map(|l| l.strip_prefix("user-agent: ").map(str::to_owned));
                let cc = s.cache_control.as_ref().map(|c| format!("cache-control: {c}\r\n")).unwrap_or_default();
                format!(
                    "HTTP/1.1 {} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{cc}connection: close\r\n\r\n{}",
                    s.status,
                    s.body.len(),
                    s.body
                )
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.ok();
        }
    });
    (url, state)
}

fn jwk(k: &SigningKey, kid: &str) -> Value {
    json!({ "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(k.verifying_key().to_bytes()) })
}

fn serve(state: &Mutex<Served>, status: u16, keys: &[Value], cache_control: Option<&str>) {
    let mut s = state.lock().unwrap();
    s.status = status;
    s.body = json!({ "keys": keys }).to_string();
    s.cache_control = cache_control.map(str::to_owned);
}

fn hits(state: &Mutex<Served>) -> usize {
    state.lock().unwrap().hits
}

fn jwks_cfg(url: &str, max_stale_secs: u64) -> TenantConfig {
    let keys = KeySource::Jwks { url: url.to_owned(), refresh_secs: 300, max_stale_secs };
    TenantConfig::new(tenant(1), ISS, vec![AUD.into()], keys)
}

fn jwks_auth(url: &str) -> TenantAuthenticator {
    TenantAuthenticator::new(vec![jwks_cfg(url, JWKS_DEFAULT_MAX_STALE_SECS)]).unwrap()
}

/// Waits (briefly, in real time) for a background refresh to reach the issuer `n` times in all.
async fn wait_hits(state: &Mutex<Served>, n: usize) {
    for _ in 0..200 {
        if hits(state) >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("expected {n} fetches, saw {}", hits(state));
}

#[tokio::test]
async fn jwks_keys_are_cached_and_rotated() {
    let (url, state) = jwks_server().await;
    let (ka, kb) = (ed_key(1), ed_key(2));
    serve(&state, 200, &[jwk(&ka, "a")], Some("public, max-age=600"));
    let a = jwks_auth(&url);
    let ms = |secs: u64| NOW_MS + secs * 1000;
    let claims_at = |secs: u64| with(claims(), &json!({ "iat": NOW + secs, "exp": NOW + secs + 600 }));

    let p = a.authenticate(&ed_token(&ka, Some("a"), &claims()), NOW_MS).await.unwrap();
    assert_eq!(p.account, account_id(tenant(1), ISS, "user-1"));
    assert_eq!(hits(&state), 1);
    assert_eq!(state.lock().unwrap().user_agent.as_deref(), Some(USER_AGENT));
    a.authenticate(&ed_token(&ka, Some("a"), &claims()), ms(5)).await.unwrap();
    assert_eq!(hits(&state), 1, "served from the cache");

    // Rotation: the issuer now signs with key b. The unknown kid triggers one refetch.
    serve(&state, 200, &[jwk(&ka, "a"), jwk(&kb, "b")], None);
    a.authenticate(&ed_token(&kb, Some("b"), &claims_at(31)), ms(31)).await.unwrap();
    assert_eq!(hits(&state), 2);

    // Another unknown kid within 30 s of the last fetch is refused without hitting the issuer.
    let e = refused(&a, &ed_token(&kb, Some("c"), &claims_at(40)), ms(40)).await;
    assert_eq!((e, hits(&state)), (AuthError::UnknownKey, 2));
    // After 30 s it may fetch again (and the kid is still unknown).
    assert_eq!(refused(&a, &ed_token(&kb, Some("c"), &claims_at(62)), ms(62)).await, AuthError::UnknownKey);
    assert_eq!(hits(&state), 3);

    // No max-age on the last response: refresh_secs (300 s) applies from the fetch at +62 s.
    a.authenticate(&ed_token(&kb, Some("b"), &claims_at(300)), ms(300)).await.unwrap();
    assert_eq!(hits(&state), 3);
    // Stale: answered from memory at once while one refresh runs in the background.
    a.authenticate(&ed_token(&kb, Some("b"), &claims_at(400)), ms(400)).await.unwrap();
    wait_hits(&state, 4).await;
}

#[tokio::test]
async fn jwks_max_age_is_clamped_up_to_a_minute() {
    let (url, state) = jwks_server().await;
    let k = ed_key(1);
    serve(&state, 200, &[jwk(&k, "a")], Some("max-age=5"));
    let a = jwks_auth(&url);
    let at = |secs: u64| {
        let c = with(claims(), &json!({ "iat": NOW + secs, "exp": NOW + secs + 600 }));
        (ed_token(&k, Some("a"), &c), NOW_MS + secs * 1000)
    };
    let (t, now) = at(0);
    a.authenticate(&t, now).await.unwrap();
    let (t, now) = at(59);
    a.authenticate(&t, now).await.unwrap();
    assert_eq!(hits(&state), 1);
    let (t, now) = at(61);
    a.authenticate(&t, now).await.unwrap();
    wait_hits(&state, 2).await;
}

#[tokio::test]
async fn jwks_failure_keeps_the_last_good_set() {
    let (url, state) = jwks_server().await;
    let key = ed_key(1);
    let auth = jwks_auth(&url);

    // Nothing cached and the issuer is down: retry later.
    serve(&state, 503, &[], None);
    let err = refused(&auth, &ed_token(&key, Some("a"), &claims()), NOW_MS).await;
    assert_eq!((err.clone(), err.kind()), (AuthError::KeysUnavailable, ErrorKind::Retry));

    // The issuer recovers (after the 30 s rate limit).
    serve(&state, 200, &[jwk(&key, "a")], Some("max-age=60"));
    let later = NOW_MS + 31_000;
    auth.authenticate(&ed_token(&key, Some("a"), &claims()), later).await.unwrap();
    let before = hits(&state);

    // It fails again after the cache expired: the stale set keeps serving known kids.
    serve(&state, 500, &[], None);
    let much_later = later + 3_600_000;
    let cl = with(claims(), &json!({ "iat": much_later / 1000, "exp": much_later / 1000 + 600 }));
    auth.authenticate(&ed_token(&key, Some("a"), &cl), much_later).await.unwrap();
    wait_hits(&state, before + 1).await;

    // A garbage body or a set with no usable key also counts as a failure.
    {
        let mut s = state.lock().unwrap();
        s.status = 200;
        s.body = "not json".into();
    }
    let t = much_later + 31_000;
    let cl = with(claims(), &json!({ "iat": t / 1000, "exp": t / 1000 + 600 }));
    auth.authenticate(&ed_token(&key, Some("a"), &cl), t).await.unwrap();
    // An unknown kid while the issuer is broken is a temporary failure, not a bad token.
    let t = t + 31_000;
    let cl = with(claims(), &json!({ "iat": t / 1000, "exp": t / 1000 + 600 }));
    let err = refused(&auth, &ed_token(&ed_key(2), Some("new"), &cl), t).await;
    assert_eq!(err.kind(), ErrorKind::Retry);
}

#[tokio::test]
async fn jwks_never_trusts_symmetric_keys() {
    let (url, state) = jwks_server().await;
    let oct = json!({ "kty": "oct", "kid": "h", "k": URL_SAFE_NO_PAD.encode(HS_SECRET) });
    serve(&state, 200, &[oct, jwk(&ed_key(1), "a")], None);
    let a = jwks_auth(&url);
    let t = sign(Algorithm::HS256, Some("h"), &hs(HS_SECRET), &claims());
    assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::UnknownKey);
    // HS256 naming the Ed25519 key's kid is refused as algorithm confusion.
    let t = sign(Algorithm::HS256, Some("a"), &hs(HS_SECRET), &claims());
    assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::DisallowedAlgorithm);
}

#[tokio::test]
async fn jwks_fails_closed_past_the_stale_bound() {
    let (url, state) = jwks_server().await;
    let key = ed_key(1);
    serve(&state, 200, &[jwk(&key, "a")], Some("max-age=60"));
    let auth = TenantAuthenticator::new(vec![jwks_cfg(&url, 600)]).unwrap();
    let at = |ms: u64| {
        let c = with(claims(), &json!({ "iat": ms / 1000, "exp": ms / 1000 + 600 }));
        ed_token(&key, Some("a"), &c)
    };
    auth.authenticate(&at(NOW_MS), NOW_MS).await.unwrap();
    serve(&state, 503, &[], None);
    // Stale but within 60 s + 600 s: still served.
    let t = NOW_MS + 300_000;
    auth.authenticate(&at(t), t).await.unwrap();
    wait_hits(&state, 2).await;
    // Past the bound with the issuer still down: refused as temporary.
    let t = NOW_MS + 700_000;
    let e = refused(&auth, &at(t), t).await;
    assert_eq!((e.clone(), e.kind()), (AuthError::KeysUnavailable, ErrorKind::Retry));
    // Within the refetch limit too.
    let t = t + 1_000;
    assert_eq!(refused(&auth, &at(t), t).await, AuthError::KeysUnavailable);
    // The issuer recovers: served again.
    serve(&state, 200, &[jwk(&key, "a")], None);
    let t = t + 31_000;
    auth.authenticate(&at(t), t).await.unwrap();
}

#[tokio::test]
async fn jwks_with_too_many_keys_is_refused() {
    let (url, state) = jwks_server().await;
    let key = ed_key(1);
    let mut keys: Vec<Value> = (0..JWKS_MAX_KEYS).map(|i| jwk(&ed_key(100), &format!("k{i}"))).collect();
    keys.push(jwk(&key, "a"));
    serve(&state, 200, &keys, None);
    let auth = jwks_auth(&url);
    assert_eq!(refused(&auth, &ed_token(&key, Some("a"), &claims()), NOW_MS).await, AuthError::KeysUnavailable);
}

#[tokio::test]
async fn header_rules_pin_algorithm_kid_and_type() {
    let key = ed_key(1);
    let mut cfg = TenantConfig::new(tenant(1), ISS, vec![AUD.into()], KeySource::Static(vec![ed_static(&key)]));
    cfg.algorithms = vec![Algorithm::EdDSA];
    cfg.require_kid = true;
    cfg.token_types = vec!["at+jwt".into()];
    cfg.required_claims = vec!["tid".into()];
    let a = TenantAuthenticator::new(vec![cfg]).unwrap();
    let typed = |typ: Option<&str>, kid: Option<&str>, body: &Value| {
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = kid.map(str::to_owned);
        h.typ = typ.map(str::to_owned);
        jsonwebtoken::encode(&h, body, &ed_encoding(&key)).unwrap()
    };
    let good = with(claims(), &json!({ "tid": tenant(1).to_string() }));
    a.authenticate(&typed(Some("at+jwt"), Some("ed1"), &good), NOW_MS).await.unwrap();
    a.authenticate(&typed(Some("application/AT+JWT"), Some("ed1"), &good), NOW_MS).await.unwrap();
    assert_eq!(refused(&a, &typed(Some("JWT"), Some("ed1"), &good), NOW_MS).await, AuthError::InvalidClaim("typ"));
    assert_eq!(refused(&a, &typed(None, Some("ed1"), &good), NOW_MS).await, AuthError::MissingClaim("typ"));
    assert_eq!(refused(&a, &typed(Some("at+jwt"), None, &good), NOW_MS).await, AuthError::MissingClaim("kid"));
    assert_eq!(
        refused(&a, &typed(Some("at+jwt"), Some("ed1"), &claims()), NOW_MS).await,
        AuthError::MissingClaim("required")
    );
    let null_tid = with(claims(), &json!({ "tid": Value::Null }));
    assert_eq!(
        refused(&a, &typed(Some("at+jwt"), Some("ed1"), &null_tid), NOW_MS).await,
        AuthError::MissingClaim("required")
    );
    // A pinned algorithm list refuses others before any key is tried.
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("ed1".into());
    h.typ = Some("at+jwt".into());
    let t = jsonwebtoken::encode(&h, &good, &hs(HS_SECRET)).unwrap();
    assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::DisallowedAlgorithm);
}

type HeaderEdit<'a> = &'a dyn Fn(&mut Header);

#[tokio::test]
async fn headers_that_carry_or_point_to_keys_are_refused() {
    let key = ed_key(1);
    let a = static_auth(vec![ed_static(&key)]);
    let with_header = |edit: &dyn Fn(&mut Header)| {
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some("ed1".into());
        edit(&mut h);
        jsonwebtoken::encode(&h, &claims(), &ed_encoding(&key)).unwrap()
    };
    a.authenticate(&with_header(&|_| {}), NOW_MS).await.unwrap();
    let own_key: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk(&key, "ed1")).unwrap();
    let cases: [(&str, HeaderEdit); 5] = [
        ("jku", &|h| h.jku = Some("https://attacker.example/jwks".into())),
        ("jwk", &|h| h.jwk = Some(own_key.clone())),
        ("x5u", &|h| h.x5u = Some("https://attacker.example/cert".into())),
        ("x5c", &|h| h.x5c = Some(vec!["MIIB".into()])),
        ("crit", &|h| h.crit = Some(vec!["exp".into()])),
    ];
    for (name, edit) in cases {
        // Even when the carried key is the right one: keys come only from configuration.
        assert_eq!(refused(&a, &with_header(edit), NOW_MS).await, AuthError::InvalidClaim(name), "{name}");
    }
}

#[tokio::test]
async fn an_audience_claim_stands_in_for_aud() {
    let key = ed_key(1);
    let mut cfg = TenantConfig::new(tenant(1), ISS, vec!["client-1".into()], KeySource::Static(vec![ed_static(&key)]));
    cfg.audience_claim = Some("client_id".into());
    let a = TenantAuthenticator::new(vec![cfg]).unwrap();
    let token = |extra: &Value| ed_token(&key, Some("ed1"), &with(claims(), extra));
    // Cognito's access tokens: `client_id`, no `aud`.
    a.authenticate(&token(&json!({ "aud": null, "client_id": "client-1" })), NOW_MS).await.unwrap();
    a.authenticate(&token(&json!({ "aud": null, "client_id": ["x", "client-1"] })), NOW_MS).await.unwrap();
    // `aud`, when present anyway, must name the tenant's audience too.
    a.authenticate(&token(&json!({ "aud": "client-1", "client_id": "client-1" })), NOW_MS).await.unwrap();
    let cases = [
        (json!({ "aud": null, "client_id": "client-2" }), AuthError::WrongAudience),
        (json!({ "aud": "other", "client_id": "client-1" }), AuthError::WrongAudience),
        (json!({ "aud": null }), AuthError::MissingClaim("aud")),
        (json!({ "aud": null, "client_id": 7 }), AuthError::InvalidClaim("aud")),
        (json!({ "aud": null, "client_id": ["client-1", 7] }), AuthError::InvalidClaim("aud")),
    ];
    for (extra, want) in cases {
        assert_eq!(refused(&a, &token(&extra), NOW_MS).await, want, "{extra}");
    }
}

#[tokio::test]
async fn claim_values_and_roles_are_mapped() {
    let key = ed_key(1);
    let mut cfg = TenantConfig::new(tenant(1), ISS, vec![AUD.into()], KeySource::Static(vec![ed_static(&key)]));
    cfg.claim_values = vec![("token_use".into(), "access".into()), ("groups".into(), "staff".into())];
    cfg.roles_claim = Some("/realm_access/roles".into());
    let a = TenantAuthenticator::new(vec![cfg.clone()]).unwrap();
    let token = |extra: &Value| ed_token(&key, Some("ed1"), &with(claims(), extra));
    let ok = json!({ "token_use": "access", "groups": ["x", "staff"], "realm_access": { "roles": ["admin", "user"] } });
    let p = a.authenticate(&token(&ok), NOW_MS).await.unwrap();
    assert_eq!(p.roles, vec!["admin", "user"]);
    for extra in [
        json!({ "token_use": "id", "groups": "staff" }),
        json!({ "groups": "staff" }),
        json!({ "token_use": ["access"], "groups": [] }),
        json!({ "token_use": "access", "groups": { "staff": true } }),
    ] {
        assert_eq!(refused(&a, &token(&extra), NOW_MS).await, AuthError::WrongClaimValue, "{extra}");
    }
    let no_roles = json!({ "token_use": "access", "groups": "staff" });
    assert_eq!(a.authenticate(&token(&no_roles), NOW_MS).await.unwrap().roles, Vec::<String>::new());
    // Roles are informational: an odd shape gives what strings it has, never a refusal.
    let odd = json!({ "token_use": "access", "groups": "staff", "realm_access": { "roles": [1, "viewer"] } });
    assert_eq!(a.authenticate(&token(&odd), NOW_MS).await.unwrap().roles, vec!["viewer"]);
    let odd = json!({ "token_use": "access", "groups": "staff", "realm_access": { "roles": { "admin": true } } });
    assert_eq!(a.authenticate(&token(&odd), NOW_MS).await.unwrap().roles, Vec::<String>::new());

    // A plain name, and a pointer through a key with `/` and `~` in it (Auth0's namespaced claims).
    let mut by_name = cfg.clone();
    by_name.claim_values.clear();
    by_name.roles_claim = Some("cognito:groups".into());
    let a = TenantAuthenticator::new(vec![by_name.clone()]).unwrap();
    let p = a.authenticate(&token(&json!({ "cognito:groups": "admins" })), NOW_MS).await.unwrap();
    assert_eq!(p.roles, vec!["admins"]);
    by_name.roles_claim = Some("/https:~1~1example.com~1roles~0x/0".into());
    let a = TenantAuthenticator::new(vec![by_name.clone()]).unwrap();
    let p = a.authenticate(&token(&json!({ "https://example.com/roles~x": [["editor"]] })), NOW_MS).await.unwrap();
    assert_eq!(p.roles, vec!["editor"]);

    by_name.roles_claim = Some(" ".into());
    assert!(TenantAuthenticator::new(vec![by_name]).is_err(), "an empty claim name");
}
