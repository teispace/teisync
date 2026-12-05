//! An issuer's JWKS, fetched over HTTPS and cached by key id.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use jsonwebtoken::jwk::Jwk;
use reqwest::header::CACHE_CONTROL;

use crate::config::{JWKS_MAX_CACHE_SECS, JWKS_MIN_CACHE_SECS, JWKS_MIN_REFETCH_SECS};
use crate::error::AuthError;
use crate::keys::VerifyKey;

/// A JWKS response larger than this is refused.
const MAX_JWKS_BYTES: usize = 256 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The keys from one successful fetch.
#[derive(Debug, Default)]
pub(crate) struct KeySet {
    pub(crate) keys: Vec<VerifyKey>,
    /// When the set should be refreshed (Unix ms). Zero for the empty set before the first fetch.
    expires_at_ms: u64,
}

impl KeySet {
    fn loaded(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Whether the set can answer for `kid` without a refresh.
    fn knows(&self, kid: Option<&str>) -> bool {
        match kid {
            Some(kid) => self.keys.iter().any(|k| k.kid.as_deref() == Some(kid)),
            None => self.loaded(),
        }
    }

    fn fresh_for(&self, kid: Option<&str>, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms && self.knows(kid)
    }
}

#[derive(Debug, Default)]
struct FetchState {
    last_attempt_ms: Option<u64>,
}

/// One issuer's JWKS cache.
#[derive(Debug)]
pub(crate) struct Jwks {
    url: reqwest::Url,
    default_ttl_secs: u64,
    client: reqwest::Client,
    current: RwLock<Arc<KeySet>>,
    /// Held while fetching, so concurrent requests share one fetch.
    fetch: tokio::sync::Mutex<FetchState>,
}

impl Jwks {
    pub(crate) fn new(url: &str, refresh_secs: u64) -> Result<Self, AuthError> {
        let url = reqwest::Url::parse(url).map_err(|_| AuthError::Config("the JWKS URL is invalid".into()))?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(AuthError::Config("the JWKS URL must use https".into()));
        }
        let client = reqwest::Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(FETCH_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| AuthError::Config("the HTTP client could not be built".into()))?;
        Ok(Self {
            url,
            default_ttl_secs: refresh_secs,
            client,
            current: RwLock::new(Arc::new(KeySet::default())),
            fetch: tokio::sync::Mutex::new(FetchState::default()),
        })
    }

    fn snapshot(&self) -> Arc<KeySet> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The keys to check a token with key id `kid`, refreshing when the cache is stale or doesn't know `kid`.
    ///
    /// A refresh is attempted at most once per [`JWKS_MIN_REFETCH_SECS`]. When it fails, the last good set keeps
    /// serving; [`AuthError::KeysUnavailable`] only when nothing usable is cached.
    pub(crate) async fn keys_for(&self, kid: Option<&str>, now_ms: u64) -> Result<Arc<KeySet>, AuthError> {
        let current = self.snapshot();
        if current.fresh_for(kid, now_ms) {
            return Ok(current);
        }
        let mut fetch = self.fetch.lock().await;
        // Another request may have refreshed while this one waited.
        let current = self.snapshot();
        if current.fresh_for(kid, now_ms) {
            return Ok(current);
        }
        let may_fetch = fetch.last_attempt_ms.is_none_or(|t| now_ms.saturating_sub(t) >= JWKS_MIN_REFETCH_SECS * 1000);
        if !may_fetch {
            // Rate limited: answer from what is cached (an unknown kid then fails as UnknownKey).
            return if current.loaded() { Ok(current) } else { Err(AuthError::KeysUnavailable) };
        }
        fetch.last_attempt_ms = Some(now_ms);
        if let Some(set) = self.fetch_set(now_ms).await {
            let set = Arc::new(set);
            *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&set);
            return Ok(set);
        }
        // The fetch failed: keep serving the last good set when it can answer.
        if current.knows(kid) { Ok(current) } else { Err(AuthError::KeysUnavailable) }
    }

    /// Fetches and parses the set; `None` on any failure (network, status, size, JSON, no usable key).
    async fn fetch_set(&self, now_ms: u64) -> Option<KeySet> {
        let mut resp = self.client.get(self.url.clone()).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        if resp.content_length().is_some_and(|n| n > MAX_JWKS_BYTES as u64) {
            return None;
        }
        let max_age = resp.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()).and_then(max_age_secs);
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.ok()? {
            if body.len() + chunk.len() > MAX_JWKS_BYTES {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let keys = parse_jwks(&body)?;
        let ttl_secs = max_age.unwrap_or(self.default_ttl_secs).clamp(JWKS_MIN_CACHE_SECS, JWKS_MAX_CACHE_SECS);
        Some(KeySet { keys, expires_at_ms: now_ms.saturating_add(ttl_secs * 1000) })
    }
}

/// The usable signature keys of a JWKS document. Keys that don't parse or aren't usable are skipped; a set with
/// none is a failure, so a broken response never replaces a good set.
fn parse_jwks(body: &[u8]) -> Option<Vec<VerifyKey>> {
    #[derive(serde::Deserialize)]
    struct Doc {
        keys: Vec<serde_json::Value>,
    }
    let doc: Doc = serde_json::from_slice(body).ok()?;
    let keys: Vec<VerifyKey> = doc
        .keys
        .into_iter()
        .filter_map(|v| serde_json::from_value::<Jwk>(v).ok())
        .filter_map(|j| VerifyKey::from_jwk(&j))
        .collect();
    (!keys.is_empty()).then_some(keys)
}

/// `max-age` from a `Cache-Control` value (`no-store` and `no-cache` count as zero, then clamped up).
fn max_age_secs(v: &str) -> Option<u64> {
    let mut age = None;
    for d in v.split(',').map(str::trim) {
        let lower = d.to_ascii_lowercase();
        if lower == "no-store" || lower == "no-cache" {
            return Some(0);
        }
        if let Some(n) = lower.strip_prefix("max-age=") {
            age = n.trim_matches('"').parse().ok();
        }
    }
    age
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control_max_age() {
        assert_eq!(max_age_secs("public, max-age=3600"), Some(3600));
        assert_eq!(max_age_secs("Max-Age=\"90\", must-revalidate"), Some(90));
        assert_eq!(max_age_secs("no-store"), Some(0));
        assert_eq!(max_age_secs("public"), None);
        assert_eq!(max_age_secs("max-age=abc"), None);
    }

    #[test]
    fn urls_must_be_https_except_loopback() {
        assert!(Jwks::new("https://issuer.example/.well-known/jwks.json", 300).is_ok());
        assert!(Jwks::new("http://127.0.0.1:8080/jwks", 300).is_ok());
        assert!(Jwks::new("http://issuer.example/jwks", 300).is_err());
        assert!(Jwks::new("not a url", 300).is_err());
    }

    #[test]
    fn jwks_skips_unusable_keys() {
        let doc = br#"{"keys":[
            {"kty":"oct","k":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0","kid":"h"},
            {"kty":"OKP","crv":"Ed25519","x":"AAAA","kid":"short"},
            {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ok","use":"enc"},
            {"kty":"XYZ","kid":"weird"}
        ]}"#;
        assert!(parse_jwks(doc).is_none());
        let doc =
            br#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ok"}]}"#;
        let keys = parse_jwks(doc).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algs, vec![jsonwebtoken::Algorithm::EdDSA]);
    }
}
