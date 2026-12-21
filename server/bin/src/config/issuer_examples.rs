//! The provider examples in `examples/auth/` against mock issuers of each provider's shape (#191).
//!
//! Each example's `[[tenants]]` entry is read as the server reads it, with its URLs pointed at a local server that
//! publishes keys the way that provider does (a JWKS at its own path, OpenID Connect discovery, Google's X.509
//! certificate map). The entry must accept a token shaped like the provider's and refuse a wrong audience or
//! issuer, an expired token, `alg: none`, HMAC signed with the public key, another key's signature and the
//! provider's other kinds of token; issuers with a key endpoint must pick up a rotated key.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use teisync_auth::{AuthError, Authenticator, TenantAuthenticator};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::Tenant;

const NOW_MS: u64 = 1_800_000_000_000;
const NOW: u64 = NOW_MS / 1000;
/// Past the 30 s a JWKS waits between refetches, so a new key id is fetched.
const LATER_MS: u64 = NOW_MS + 31_000;

const PUBLIC_JWKS: &str = include_str!("../../tests/issuers/public-jwks.json");
const EC1_PUBLIC_PEM: &str = include_str!("../../tests/issuers/ec1.pub.pem");

/// A test key: its private PEM, its X.509 certificate (RSA only) and its name in `public-jwks.json`.
#[derive(Clone, Copy)]
struct Key {
    name: &'static str,
    private_pem: &'static str,
    cert_pem: &'static str,
}

const RSA1: Key = Key {
    name: "rsa1",
    private_pem: include_str!("../../tests/issuers/rsa1.key.pem"),
    cert_pem: include_str!("../../tests/issuers/rsa1.cert.pem"),
};
const RSA2: Key = Key {
    name: "rsa2",
    private_pem: include_str!("../../tests/issuers/rsa2.key.pem"),
    cert_pem: include_str!("../../tests/issuers/rsa2.cert.pem"),
};
const EC1: Key = Key { name: "ec1", private_pem: include_str!("../../tests/issuers/ec1.key.pem"), cert_pem: "" };
const EC2: Key = Key { name: "ec2", private_pem: include_str!("../../tests/issuers/ec2.key.pem"), cert_pem: "" };

impl Key {
    fn encoding(self) -> EncodingKey {
        if self.name.starts_with("rsa") {
            EncodingKey::from_rsa_pem(self.private_pem.as_bytes()).unwrap()
        } else {
            EncodingKey::from_ec_pem(self.private_pem.as_bytes()).unwrap()
        }
    }

    /// The public JWK as the provider publishes it.
    fn jwk(self, kid: &str, alg: Algorithm, key_use: &str) -> Value {
        let mut jwk = serde_json::from_str::<Value>(PUBLIC_JWKS).unwrap()[self.name].clone();
        jwk["kid"] = json!(kid);
        jwk["use"] = json!(key_use);
        jwk["alg"] = serde_json::to_value(alg).unwrap();
        jwk
    }
}

/// A provider's shape: its example and what its tokens look like.
struct Shape {
    example: &'static str,
    alg: Algorithm,
    /// The `typ` header of its access tokens.
    typ: Option<&'static str>,
    keys: (Key, Key),
    /// Where its discovery document points for the JWKS, relative to the issuer (discovery examples only).
    discovered_jwks: &'static str,
    /// Claims besides `iss`, `sub`, `iat` and `exp`.
    claims: Value,
    roles: &'static [&'static str],
    /// Another kind of token from the same issuer (changed claims, its `typ`), which the example must refuse.
    other_kind: (Value, Option<&'static str>, AuthError),
}

#[allow(clippy::too_many_lines)] // A table, one entry per provider.
fn shapes() -> Vec<(&'static str, Shape)> {
    vec![
        (
            "auth0",
            Shape {
                example: include_str!("../../../../examples/auth/auth0.toml"),
                alg: Algorithm::RS256,
                typ: Some("at+jwt"),
                keys: (RSA1, RSA2),
                discovered_jwks: "",
                claims: json!({
                    "sub": "auth0|64f1c2a9e1b2c3d4e5f60718",
                    "aud": ["https://sync.example.com", "https://example-tenant.eu.auth0.com/userinfo"],
                    "azp": "Yx0aBcDeFgHiJkLmNoPqRsTuVwXyZ012", "scope": "openid profile",
                    "client_id": "Yx0aBcDeFgHiJkLmNoPqRsTuVwXyZ012", "jti": "a1b2c3",
                    "https://example.com/roles": ["editor"],
                }),
                roles: &["editor"],
                // Its ID token: audience the client id, `typ` JWT.
                other_kind: (
                    json!({ "aud": "Yx0aBcDeFgHiJkLmNoPqRsTuVwXyZ012" }),
                    Some("JWT"),
                    AuthError::InvalidClaim("typ"),
                ),
            },
        ),
        (
            "clerk",
            Shape {
                example: include_str!("../../../../examples/auth/clerk.toml"),
                alg: Algorithm::RS256,
                typ: Some("JWT"),
                keys: (RSA1, RSA2),
                discovered_jwks: "",
                claims: json!({
                    "sub": "user_2abcDEFghiJKLmnoPQRstuVWxyz", "aud": "teisync", "azp": "https://app.example.com",
                    "nbf": NOW - 10, "jti": "9f8e7d6c5b4a", "roles": "org:admin",
                }),
                roles: &["org:admin"],
                // Its default session token: no `aud`.
                other_kind: (
                    json!({ "aud": null, "sid": "sess_2abc", "v": 2 }),
                    Some("JWT"),
                    AuthError::MissingClaim("aud"),
                ),
            },
        ),
        (
            "keycloak",
            Shape {
                example: include_str!("../../../../examples/auth/keycloak.toml"),
                alg: Algorithm::RS256,
                typ: Some("JWT"),
                keys: (RSA1, RSA2),
                discovered_jwks: "/protocol/openid-connect/certs",
                claims: json!({
                    "sub": "5f3c9b2e-8a41-4d6f-b0e2-7c1d9a8e6f40", "aud": ["teisync", "account"], "typ": "Bearer",
                    "azp": "teisync-app", "sid": "c0ffee00-1234", "scope": "openid email profile",
                    "realm_access": { "roles": ["default-roles-example", "offline_access", "admin"] },
                    "resource_access": { "account": { "roles": ["manage-account"] } },
                    "preferred_username": "ada",
                }),
                roles: &["default-roles-example", "offline_access", "admin"],
                other_kind: (json!({ "typ": "ID" }), Some("JWT"), AuthError::WrongClaimValue),
            },
        ),
        (
            "firebase",
            Shape {
                example: include_str!("../../../../examples/auth/firebase.toml"),
                alg: Algorithm::RS256,
                typ: Some("JWT"),
                keys: (RSA1, RSA2),
                discovered_jwks: "",
                claims: json!({
                    "sub": "kZ3pQ9xYw1MbN2cV4tR6uS8oP0a1", "user_id": "kZ3pQ9xYw1MbN2cV4tR6uS8oP0a1",
                    "aud": "example-project", "auth_time": NOW - 300, "email": "ada@example.com",
                    "firebase": { "identities": { "email": ["ada@example.com"] }, "sign_in_provider": "password" },
                }),
                roles: &[],
                // A token for another Firebase project, from the same issuer host.
                other_kind: (json!({ "aud": "other-project" }), Some("JWT"), AuthError::WrongAudience),
            },
        ),
        (
            "supabase",
            Shape {
                example: include_str!("../../../../examples/auth/supabase.toml"),
                alg: Algorithm::ES256,
                typ: Some("JWT"),
                keys: (EC1, EC2),
                discovered_jwks: "",
                claims: json!({
                    "sub": "8d0fa1c7-3b2e-4f59-9a6d-1e2c3b4a5d6f", "aud": "authenticated", "role": "authenticated",
                    "aal": "aal1", "amr": [{ "method": "password", "timestamp": NOW - 60 }],
                    "session_id": "4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8", "is_anonymous": false,
                    "email": "ada@example.com", "user_role": "moderator",
                }),
                roles: &["moderator"],
                // The anon key is a JWT too (it has no `sub` either, which is refused first when it lacks one).
                other_kind: (json!({ "role": "anon" }), Some("JWT"), AuthError::WrongClaimValue),
            },
        ),
        (
            "cognito",
            Shape {
                example: include_str!("../../../../examples/auth/cognito.toml"),
                alg: Algorithm::RS256,
                typ: None,
                keys: (RSA1, RSA2),
                discovered_jwks: "/.well-known/jwks.json",
                claims: json!({
                    "sub": "a1b2c3d4-0000-4000-8000-123456789abc", "token_use": "access",
                    "client_id": "1example23456789abcdefghij", "scope": "aws.cognito.signin.user.admin",
                    "auth_time": NOW - 60, "jti": "j-1", "origin_jti": "o-1", "username": "ada",
                    "cognito:groups": ["admins", "staff"], "version": 2, "event_id": "e-1",
                }),
                roles: &["admins", "staff"],
                // Its ID token: `aud` is the client id, `token_use` is "id".
                other_kind: (
                    json!({ "token_use": "id", "aud": "1example23456789abcdefghij", "client_id": null }),
                    None,
                    AuthError::MissingClaim("aud"),
                ),
            },
        ),
        (
            "own-jwt",
            Shape {
                example: include_str!("../../../../examples/auth/own-jwt.toml"),
                alg: Algorithm::ES256,
                typ: Some("at+jwt"),
                keys: (EC1, EC2),
                discovered_jwks: "",
                claims: json!({ "sub": "user-42", "aud": "teisync", "did": "0193a1b2-0000-7000-8000-0000000000d1" }),
                roles: &[],
                // Its ID token.
                other_kind: (json!({}), Some("JWT"), AuthError::InvalidClaim("typ")),
            },
        ),
    ]
}

/// The one `[[tenants]]` entry of an example.
fn example(text: &str) -> Tenant {
    #[derive(serde::Deserialize)]
    struct Example {
        tenants: Vec<Tenant>,
    }
    let mut e: Example = toml::from_str(text).unwrap();
    assert_eq!(e.tenants.len(), 1);
    e.tenants.remove(0)
}

/// A local HTTP server answering `GET <path>` from a table, 404 otherwise.
struct Issuer {
    base: String,
    routes: Arc<Mutex<HashMap<String, String>>>,
}

impl Issuer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes: Arc<Mutex<HashMap<String, String>>> = Arc::default();
        let table = Arc::clone(&routes);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let path = text.split(' ').nth(1).unwrap_or("").to_owned();
                let body = table.lock().unwrap().get(&path).cloned();
                let (status, body) = body.map_or((404, String::new()), |b| (200, b));
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.ok();
                sock.shutdown().await.ok();
            }
        });
        Self { base, routes }
    }

    /// `https://host/path` as served here: `http://127.0.0.1:<port>/host/path`.
    fn local(&self, url: &str) -> String {
        format!("{}/{}", self.base, url.strip_prefix("https://").unwrap())
    }

    /// Serves `body` at a URL [`Issuer::local`] gave.
    fn serve(&self, local_url: &str, body: &Value) {
        let path = local_url.strip_prefix(&self.base).unwrap().to_owned();
        self.routes.lock().unwrap().insert(path, body.to_string());
    }
}

/// Points the example at `issuer` and publishes `keys` (kid, key) where the example looks for them. Static keys
/// are replaced by the first key's public half.
fn publish(issuer: &Issuer, t: &mut Tenant, shape: &Shape, keys: &[(&str, Key)]) {
    let mut jwks: Vec<Value> = keys.iter().map(|(kid, k)| k.jwk(kid, shape.alg, "sig")).collect();
    // An encryption key next to the signing keys, as Keycloak publishes: never used to verify.
    jwks.push(RSA2.jwk("enc-1", Algorithm::RS256, "enc"));
    let jwks = json!({ "keys": jwks });
    if t.issuer.starts_with("https://") {
        t.issuer = issuer.local(&t.issuer);
    }
    if let Some(url) = t.jwks_url.as_mut() {
        if url.starts_with("https://") {
            *url = issuer.local(url);
        }
        issuer.serve(url, &jwks);
    }
    if let Some(url) = t.x509_certs_url.as_mut() {
        if url.starts_with("https://") {
            *url = issuer.local(url);
        }
        let certs: serde_json::Map<String, Value> =
            keys.iter().map(|(kid, k)| ((*kid).to_owned(), json!(k.cert_pem))).collect();
        issuer.serve(url, &Value::Object(certs));
    }
    if t.discovery {
        let jwks_uri = format!("{}{}", t.issuer.trim_end_matches('/'), shape.discovered_jwks);
        let doc = json!({
            "issuer": t.issuer, "jwks_uri": jwks_uri, "id_token_signing_alg_values_supported": ["RS256"],
            "authorization_endpoint": format!("{}/authorize", t.issuer),
        });
        issuer.serve(&format!("{}/.well-known/openid-configuration", t.issuer.trim_end_matches('/')), &doc);
        issuer.serve(&jwks_uri, &jwks);
    }
    if !t.es256_pem.is_empty() {
        t.es256_pem = vec![EC1_PUBLIC_PEM.to_owned()];
    }
}

fn sign(alg: Algorithm, typ: Option<&str>, kid: Option<&str>, key: &EncodingKey, claims: &Value) -> String {
    let mut h = Header::new(alg);
    h.typ = typ.map(str::to_owned);
    h.kid = kid.map(str::to_owned);
    jsonwebtoken::encode(&h, claims, key).unwrap()
}

/// `base` with `changes` applied (`null` removes a claim).
fn with(mut base: Value, changes: &Value) -> Value {
    for (k, v) in changes.as_object().unwrap() {
        if v.is_null() {
            base.as_object_mut().unwrap().remove(k);
        } else {
            base[k] = v.clone();
        }
    }
    base
}

async fn refused(a: &TenantAuthenticator, token: &str, now_ms: u64) -> AuthError {
    match a.authenticate(token, now_ms).await {
        Ok(p) => panic!("accepted: {p:?}"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn every_provider_example_accepts_its_tokens_and_refuses_forgeries() {
    for (name, shape) in shapes() {
        let issuer = Issuer::start().await;
        let mut t = example(shape.example);
        let (key_a, key_b) = shape.keys;
        let fetched = t.jwks_url.is_some() || t.discovery || t.x509_certs_url.is_some();
        // Static keys have no kid to pick by; fetched keys always do.
        let kid = fetched.then_some("k1");
        publish(&issuer, &mut t, &shape, &[("k1", key_a)]);
        let a = TenantAuthenticator::new(vec![t.auth().unwrap()]).unwrap();
        let claims = with(json!({ "iss": t.issuer, "iat": NOW - 5, "exp": NOW + 3600 }), &shape.claims);
        let token = |claims: &Value| sign(shape.alg, shape.typ, kid, &key_a.encoding(), claims);

        let p = a.authenticate(&token(&claims), NOW_MS).await.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(p.subject, claims["sub"].as_str().unwrap(), "{name}");
        assert_eq!(p.account, teisync_auth::account_id(t.tenant_id().unwrap(), &t.issuer, &p.subject), "{name}");
        assert_eq!(p.roles, shape.roles, "{name}");

        let mut wrong_audience = serde_json::Map::new();
        wrong_audience.insert(t.audience_claim.clone().unwrap_or_else(|| "aud".into()), json!("someone-else"));
        let wrong_issuer = format!("{}x", t.issuer);
        let cases = [
            ("wrong audience", with(claims.clone(), &Value::Object(wrong_audience)), AuthError::WrongAudience),
            ("wrong issuer", with(claims.clone(), &json!({ "iss": wrong_issuer })), AuthError::UnknownIssuer),
            ("expired", with(claims.clone(), &json!({ "iat": NOW - 7200, "exp": NOW - 3600 })), AuthError::Expired),
        ];
        for (case, c, want) in cases {
            assert_eq!(refused(&a, &token(&c), NOW_MS).await, want, "{name}: {case}");
        }
        let (changes, typ, want) = &shape.other_kind;
        let other = sign(shape.alg, *typ, kid, &key_a.encoding(), &with(claims.clone(), changes));
        assert_eq!(refused(&a, &other, NOW_MS).await, *want, "{name}: another kind of token");

        // alg: none, with and without a signature.
        let body = URL_SAFE_NO_PAD.encode(claims.to_string());
        let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
        for t in [format!("{none}.{body}."), format!("{none}.{body}.c2ln")] {
            assert_eq!(refused(&a, &t, NOW_MS).await, AuthError::Malformed, "{name}: alg none");
        }
        // Key confusion: HMAC "signed" with the public key's own published text as the secret.
        let public = key_a.jwk("k1", shape.alg, "sig").to_string();
        let hs = EncodingKey::from_secret(public.as_bytes()).unwrap();
        let confused = sign(Algorithm::HS256, shape.typ, kid, &hs, &claims);
        assert_eq!(refused(&a, &confused, NOW_MS).await, AuthError::DisallowedAlgorithm, "{name}: key confusion");
        // Another key signing under the published key's id.
        let forged = sign(shape.alg, shape.typ, kid, &key_b.encoding(), &claims);
        assert_eq!(refused(&a, &forged, NOW_MS).await, AuthError::BadSignature, "{name}: another key");

        if fetched {
            // Rotation: a token under a new key id waits for the issuer's new set, then passes.
            let rotated = sign(shape.alg, shape.typ, Some("k2"), &key_b.encoding(), &claims);
            assert_eq!(refused(&a, &rotated, LATER_MS).await, AuthError::UnknownKey, "{name}: before rotation");
            publish(&issuer, &mut t, &shape, &[("k1", key_a), ("k2", key_b)]);
            let later = LATER_MS + 31_000;
            a.authenticate(&rotated, later).await.unwrap_or_else(|e| panic!("{name}: after rotation: {e}"));
        }
    }
}

#[tokio::test]
async fn discovery_needs_the_document_to_name_the_issuer() {
    let (_, shape) = shapes().into_iter().find(|(n, _)| *n == "keycloak").unwrap();
    let issuer = Issuer::start().await;
    let mut t = example(shape.example);
    publish(&issuer, &mut t, &shape, &[("k1", RSA1)]);
    // An impostor document at the issuer's discovery URL, naming another issuer.
    let doc = format!("{}/.well-known/openid-configuration", t.issuer);
    let jwks_uri = format!("{}{}", t.issuer, shape.discovered_jwks);
    issuer.serve(&doc, &json!({ "issuer": "https://elsewhere.example", "jwks_uri": jwks_uri }));
    let a = TenantAuthenticator::new(vec![t.auth().unwrap()]).unwrap();
    let claims = with(json!({ "iss": t.issuer, "iat": NOW - 5, "exp": NOW + 3600 }), &shape.claims);
    let token = sign(shape.alg, shape.typ, Some("k1"), &RSA1.encoding(), &claims);
    assert_eq!(refused(&a, &token, NOW_MS).await, AuthError::KeysUnavailable);
    // The right document: the same token passes (after the refetch interval).
    issuer.serve(&doc, &json!({ "issuer": t.issuer, "jwks_uri": jwks_uri }));
    a.authenticate(&token, LATER_MS).await.unwrap();
}

#[test]
fn an_example_sets_one_key_source() {
    let (_, shape) = shapes().into_iter().find(|(n, _)| *n == "keycloak").unwrap();
    let mut t = example(shape.example);
    assert!(t.auth().is_ok());
    t.jwks_url = Some("https://id.example.com/jwks".into());
    assert!(t.auth().is_err(), "discovery and a JWKS URL");
    t.discovery = false;
    t.es256_pem = vec![EC1_PUBLIC_PEM.to_owned()];
    assert!(t.auth().is_err(), "a JWKS URL and static keys");
}
