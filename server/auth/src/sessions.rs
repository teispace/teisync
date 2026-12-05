//! Sessions issued by the server itself, so an app needs no auth backend of its own.
//!
//! A device signs in with any trusted issuer (Sign in with Apple, Google, an OIDC provider) and exchanges that ID
//! token once for:
//! - a short-lived **access token**, a JWT the server signs (EdDSA) and accepts like any other token;
//! - a long-lived, opaque **refresh token** that rotates on every use.
//!
//! The access token's `sub` is the account the ID token maps to. The same person therefore has the same account,
//! whether they connect with the ID token or a session.
//!
//! Refresh tokens are `<tenant uuid>.<43 base64url characters>`, 32 random bytes. The server stores only the
//! SHA-256 of the random part. Reusing a rotated refresh token ends its whole family, which signs out every token
//! derived from that sign-in: someone copied it.
//!
//! A rotated token's successor is not random: it is an HMAC of the old token under a key derived from the session
//! key ([`Sessions::successor`]). A device that lost the answer to a refresh can therefore send the old token again
//! within a short grace window and get the very same pair back, while the server still stores only hashes.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use teisync_foundation::{AccountId, DeviceId, TenantId};

use crate::config::{KeySource, StaticKey, TenantConfig};
use crate::error::AuthError;

/// The claim naming the tenant in session tokens (several tenants share the session issuer).
pub const SESSION_TENANT_CLAIM: &str = "tid";
/// The claim naming the device a session belongs to, when the device gave its id at sign-in.
pub const SESSION_DEVICE_CLAIM: &str = "did";
/// The key id session tokens carry.
const SESSION_KID: &str = "teisync-session";
/// PKCS#8 v1 prefix of an Ed25519 private key (RFC 8410), followed by the 32-byte seed.
const ED25519_PKCS8_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// Signs session access tokens and makes refresh tokens.
pub struct Sessions {
    issuer: String,
    key: EncodingKey,
    public_key: [u8; 32],
    /// Derives a rotated refresh token's successor; never leaves the server.
    successor_key: [u8; 32],
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sessions")
            .field("issuer", &self.issuer)
            .field("access_ttl_secs", &self.access_ttl_secs)
            .field("refresh_ttl_secs", &self.refresh_ttl_secs)
            .finish_non_exhaustive()
    }
}

/// A new access token.
#[derive(Clone, Debug)]
pub struct AccessToken {
    /// The JWT.
    pub token: String,
    /// When it expires (Unix milliseconds).
    pub expires_at_ms: u64,
}

/// A new refresh token: what the device keeps, and what the server stores.
#[derive(Clone)]
pub struct RefreshToken {
    /// The text the device keeps. Never log it.
    pub token: String,
    /// What the server stores and looks it up by: SHA-256 of the random part.
    pub hash: [u8; 32],
    /// When it expires (Unix milliseconds).
    pub expires_at_ms: u64,
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshToken").field("expires_at_ms", &self.expires_at_ms).finish_non_exhaustive()
    }
}

impl Sessions {
    /// Sessions signed with the Ed25519 key whose 32-byte seed is `seed`, as `issuer`. The issuer must differ from
    /// every configured tenant's issuer; TTLs must be positive, and the refresh TTL at least the access TTL.
    pub fn new(
        issuer: impl Into<String>,
        seed: [u8; 32],
        access_ttl_secs: u64,
        refresh_ttl_secs: u64,
    ) -> Result<Self, AuthError> {
        let issuer = issuer.into();
        if issuer.is_empty() || issuer.contains('\0') {
            return Err(AuthError::Config("the session issuer is empty or has a NUL".into()));
        }
        if access_ttl_secs == 0 || refresh_ttl_secs < access_ttl_secs {
            return Err(AuthError::Config("session TTLs must be positive, refresh at least access".into()));
        }
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&ED25519_PKCS8_PREFIX);
        der.extend_from_slice(&seed);
        let successor_key = hmac_sha256(&seed, &[b"teisync/v1/refresh-successor"]);
        Ok(Self {
            issuer,
            key: EncodingKey::from_ed_der(&der),
            public_key: signing.verifying_key().to_bytes(),
            successor_key,
            access_ttl_secs,
            refresh_ttl_secs,
        })
    }

    /// The issuer session tokens carry.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The configurations that make [`crate::TenantAuthenticator`] accept session tokens for `tenants`; add them
    /// to the configured tenants.
    pub fn tenant_configs(&self, tenants: impl IntoIterator<Item = TenantId>) -> Vec<TenantConfig> {
        let key = StaticKey::Ed25519 { kid: Some(SESSION_KID.into()), public_key: self.public_key };
        let mut seen = std::collections::HashSet::new();
        tenants
            .into_iter()
            .filter(|t| seen.insert(*t))
            .map(|t| {
                let mut c =
                    TenantConfig::new(t, &self.issuer, vec![self.issuer.clone()], KeySource::Static(vec![key.clone()]));
                c.tenant_claim = Some(SESSION_TENANT_CLAIM.into());
                c.device_claim = Some(SESSION_DEVICE_CLAIM.into());
                c.subject_is_account = true;
                c
            })
            .collect()
    }

    /// Whether `token` claims to be one of this server's session tokens (unverified: only to refuse exchanging a
    /// session for a session).
    pub fn is_session_token(&self, token: &str) -> bool {
        jsonwebtoken::dangerous::insecure_decode_claims::<serde_json::Map<String, Value>>(token)
            .ok()
            .and_then(|c| c.get("iss").and_then(Value::as_str).map(|i| i == self.issuer))
            .unwrap_or(false)
    }

    /// A signed access token for `account`.
    pub fn access(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: Option<DeviceId>,
        now_ms: u64,
    ) -> Result<AccessToken, AuthError> {
        let now = now_ms / 1000;
        let exp = now.saturating_add(self.access_ttl_secs);
        let mut claims = json!({
            "iss": self.issuer,
            "aud": self.issuer,
            "sub": account.to_string(),
            "iat": now,
            "exp": exp,
            SESSION_TENANT_CLAIM: tenant.to_string(),
        });
        if let Some(d) = device {
            claims[SESSION_DEVICE_CLAIM] = Value::String(d.to_string());
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(SESSION_KID.into());
        let token = jsonwebtoken::encode(&header, &claims, &self.key)
            .map_err(|_| AuthError::Config("the session key can't sign".into()))?;
        Ok(AccessToken { token, expires_at_ms: exp.saturating_mul(1000) })
    }

    /// A fresh refresh token for `tenant`.
    pub fn refresh(&self, tenant: TenantId, now_ms: u64) -> Result<RefreshToken, AuthError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| AuthError::Config("no randomness".into()))?;
        Ok(RefreshToken {
            token: format!("{tenant}.{}", URL_SAFE_NO_PAD.encode(raw)),
            hash: Sha256::digest(raw).into(),
            expires_at_ms: now_ms.saturating_add(self.refresh_ttl_secs.saturating_mul(1000)),
        })
    }

    /// The successor of the refresh token `token`: its tenant, its stored hash, and the token that replaces it,
    /// expiring a refresh TTL after `now_ms`. The same token always has the same successor (under this session
    /// key), so a retried refresh finds the pair it missed. `None` when `token` isn't a refresh token.
    pub fn successor(&self, token: &str, now_ms: u64) -> Option<(TenantId, [u8; 32], RefreshToken)> {
        let (tenant, raw) = split_refresh(token)?;
        let next = hmac_sha256(&self.successor_key, &[tenant.as_bytes(), &raw]);
        let refresh = RefreshToken {
            token: format!("{tenant}.{}", URL_SAFE_NO_PAD.encode(next)),
            hash: Sha256::digest(next).into(),
            expires_at_ms: now_ms.saturating_add(self.refresh_ttl_secs.saturating_mul(1000)),
        };
        Some((tenant, Sha256::digest(raw).into(), refresh))
    }

    /// The tenant and stored hash of a refresh token the device sent; `None` when it isn't one.
    pub fn parse_refresh(token: &str) -> Option<(TenantId, [u8; 32])> {
        split_refresh(token).map(|(tenant, raw)| (tenant, Sha256::digest(raw).into()))
    }

    /// How long access tokens last (seconds).
    pub fn access_ttl_secs(&self) -> u64 {
        self.access_ttl_secs
    }

    /// How long refresh tokens last (seconds).
    pub fn refresh_ttl_secs(&self) -> u64 {
        self.refresh_ttl_secs
    }
}

/// A refresh token's tenant and its 32 random bytes.
fn split_refresh(token: &str) -> Option<(TenantId, [u8; 32])> {
    let (tenant, rest) = token.split_once('.')?;
    let tenant = tenant.parse().ok()?;
    let raw = URL_SAFE_NO_PAD.decode(rest).ok()?;
    Some((tenant, raw.try_into().ok()?))
}

/// HMAC-SHA256 of the concatenated `parts` under `key`.
fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    // A 32-byte key always fits HMAC-SHA256.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Authenticator, TenantAuthenticator, account_id};

    const NOW: u64 = 1_800_000_000_000;

    fn sessions() -> Sessions {
        Sessions::new("https://sync.example", [9; 32], 900, 86_400).unwrap()
    }

    #[tokio::test]
    async fn an_access_token_is_accepted_for_its_account() {
        let s = sessions();
        let (t1, t2) = (TenantId::from_bytes([1; 16]), TenantId::from_bytes([2; 16]));
        let auth = TenantAuthenticator::new(s.tenant_configs([t1, t2, t1])).unwrap();
        let account = account_id(t2, "https://accounts.example", "user-1");
        let device = DeviceId::from_bytes([5; 16]);
        let a = s.access(t2, account, Some(device), NOW).unwrap();
        assert!(s.is_session_token(&a.token));
        let p = auth.authenticate(&a.token, NOW).await.unwrap();
        assert_eq!((p.tenant, p.account, p.device), (t2, account, Some(device)));
        assert_eq!(p.expires_at_ms, a.expires_at_ms);
        assert!(matches!(auth.authenticate(&a.token, NOW + 2_000_000).await, Err(AuthError::Expired)));
        // Another server's sessions (another key) aren't accepted.
        let other = Sessions::new("https://sync.example", [8; 32], 900, 86_400).unwrap();
        let forged = other.access(t2, account, None, NOW).unwrap();
        assert!(auth.authenticate(&forged.token, NOW).await.is_err());
    }

    #[test]
    fn refresh_tokens_round_trip_and_differ() {
        let s = sessions();
        let t = TenantId::from_bytes([3; 16]);
        let a = s.refresh(t, NOW).unwrap();
        let b = s.refresh(t, NOW).unwrap();
        assert_ne!(a.hash, b.hash);
        assert_eq!(Sessions::parse_refresh(&a.token), Some((t, a.hash)));
        assert_eq!(a.expires_at_ms, NOW + 86_400_000);
        for bad in ["", "x", "not-a-uuid.AAAA", &format!("{t}.short"), &format!("{t}")] {
            assert_eq!(Sessions::parse_refresh(bad), None, "{bad}");
        }
        assert!(!format!("{a:?}").contains(&a.token));
    }

    #[test]
    fn a_successor_is_the_same_for_the_same_token_and_key() {
        let s = sessions();
        let t = TenantId::from_bytes([3; 16]);
        let a = s.refresh(t, NOW).unwrap();
        let (tenant, old, next) = s.successor(&a.token, NOW).unwrap();
        assert_eq!((tenant, old), (t, a.hash), "the old token's tenant and stored hash");
        assert_eq!(Sessions::parse_refresh(&next.token), Some((t, next.hash)), "a refresh token like any other");
        assert_eq!(next.expires_at_ms, NOW + 86_400_000);
        let (_, _, again) = s.successor(&a.token, NOW + 5_000).unwrap();
        assert_eq!((again.token, again.hash), (next.token.clone(), next.hash), "a retry gets the same successor");
        let (_, _, chained) = s.successor(&next.token, NOW).unwrap();
        assert_ne!(chained.hash, next.hash, "each rotation moves on");
        let b = s.refresh(t, NOW).unwrap();
        assert_ne!(s.successor(&b.token, NOW).unwrap().2.hash, next.hash, "another token, another successor");
        let other = Sessions::new("https://sync.example", [8; 32], 900, 86_400).unwrap();
        assert_ne!(other.successor(&a.token, NOW).unwrap().2.hash, next.hash, "another key, another successor");
        assert!(s.successor("not a token", NOW).is_none());
        assert!(!format!("{s:?}").contains("successor_key"), "the key never shows");
    }

    #[test]
    fn access_tokens_are_the_same_for_the_same_moment() {
        let s = sessions();
        let (t, a) = (TenantId::from_bytes([1; 16]), AccountId::from_bytes([2; 16]));
        let one = s.access(t, a, None, NOW).unwrap();
        assert_eq!(one.token, s.access(t, a, None, NOW).unwrap().token, "a retried refresh can answer the same");
        assert_ne!(one.token, s.access(t, a, None, NOW + 1000).unwrap().token);
    }

    #[tokio::test]
    async fn a_tenant_trusts_several_issuers_as_separate_accounts() {
        let t = TenantId::from_bytes([4; 16]);
        let secret = |b: u8| vec![b; 32];
        let cfg = |iss: &str, b: u8| {
            let key = StaticKey::Hs256DevOnly { kid: None, secret: secret(b) };
            TenantConfig::new(t, iss, vec!["app".into()], KeySource::Static(vec![key]))
        };
        let auth = TenantAuthenticator::new(vec![cfg("https://a.example", 1), cfg("https://b.example", 2)]).unwrap();
        let sign = |iss: &str, b: u8| {
            let claims = json!({ "iss": iss, "sub": "same", "aud": "app", "exp": NOW / 1000 + 60 });
            jsonwebtoken::encode(&Header::default(), &claims, &EncodingKey::from_secret(&secret(b)).unwrap()).unwrap()
        };
        let a = auth.authenticate(&sign("https://a.example", 1), NOW).await.unwrap();
        let b = auth.authenticate(&sign("https://b.example", 2), NOW).await.unwrap();
        assert_eq!((a.tenant, b.tenant), (t, t));
        assert_ne!(a.account, b.account, "the same subject at two issuers is two accounts");
        assert!(auth.authenticate(&sign("https://b.example", 1), NOW).await.is_err(), "each issuer has its keys");
        assert!(TenantAuthenticator::new(vec![cfg("https://a.example", 1), cfg("https://a.example", 2)]).is_err());
    }

    #[test]
    fn bad_settings_are_refused() {
        assert!(Sessions::new("", [0; 32], 1, 1).is_err());
        assert!(Sessions::new("i", [0; 32], 0, 1).is_err());
        assert!(Sessions::new("i", [0; 32], 10, 5).is_err());
    }
}
