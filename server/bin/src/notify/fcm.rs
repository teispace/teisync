//! FCM (HTTP v1): pushes to Android devices with a service account. Messages are data-only: the app's messaging
//! service opens the sealed payload and shows the notification itself, so FCM never carries readable text it
//! wasn't given as disclosed fields. Background notifications go at normal priority, everything else at high.

use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Deserialize;
use serde_json::{Value, json};
use teisync_server_core::NotifyClass;
use tokio::sync::Mutex;

use super::{Outcome, Push, Pusher, TenantId, by_status, client, retry_after, transport};
use crate::BoxError;
use crate::config::FcmConfig;

const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// An access token is used until this long before it expires.
const EARLY: Duration = Duration::from_secs(300);

/// The fields of a service account's JSON key the sender uses.
#[derive(Deserialize)]
struct Account {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

/// Google's answer to a token request.
#[derive(Deserialize)]
struct Granted {
    access_token: String,
    expires_in: u64,
}

pub(crate) struct Fcm {
    send_url: String,
    email: String,
    token_uri: String,
    key: EncodingKey,
    client: reqwest::Client,
    token: Mutex<Option<(String, Instant)>>,
}

impl Fcm {
    pub(crate) fn new(c: &FcmConfig, timeout: Duration) -> Result<Self, BoxError> {
        let a: Account = serde_json::from_str(&c.credentials()?)
            .map_err(|_| "notify.fcm: the credentials are not a service account's JSON key")?;
        let key = EncodingKey::from_rsa_pem(a.private_key.as_bytes())
            .map_err(|_| "notify.fcm: the service account's private_key is not a PEM RSA key")?;
        Ok(Self {
            send_url: format!("{}/v1/projects/{}/messages:send", c.url.trim_end_matches('/'), a.project_id),
            email: a.client_email,
            token_uri: a.token_uri,
            key,
            client: client(timeout, false)?,
            token: Mutex::new(None),
        })
    }

    /// An OAuth access token, fetched again near its expiry. One fetch at a time: the others wait for it.
    async fn access_token(&self) -> Result<String, Outcome> {
        let mut cached = self.token.lock().await;
        if let Some((t, until)) = cached.as_ref()
            && Instant::now() < *until
        {
            return Ok(t.clone());
        }
        let iat = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let claims = json!({ "iss": self.email, "scope": SCOPE, "aud": self.token_uri, "iat": iat, "exp": iat + 3600 });
        let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.key)
            .map_err(|e| Outcome::Failed(format!("couldn't sign the token request: {e}")))?;
        // A JWT is URL-safe as it is.
        let form = format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}");
        let answer = self
            .client
            .post(&self.token_uri)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .map_err(transport)?;
        let status = answer.status().as_u16();
        if status != 200 {
            let why = format!("Google's token service answered HTTP {status}");
            return Err(by_status(status, why, retry_after(answer.headers())));
        }
        let g: Granted = answer.json().await.map_err(|_| Outcome::Retry("a token answer didn't parse".into(), None))?;
        let until = Instant::now() + Duration::from_secs(g.expires_in).saturating_sub(EARLY);
        *cached = Some((g.access_token.clone(), until));
        Ok(g.access_token)
    }

    async fn forget_token(&self) {
        *self.token.lock().await = None;
    }
}

/// The message sent for `p`.
pub(crate) fn message(p: &Push<'_>) -> Value {
    let n = p.notice;
    let mut data = json!({ "teisync": p.app_fields().to_string() });
    if let Some(d) = &n.disclosed {
        data["disclosed"] = Value::Object(d.clone()).to_string().into();
    }
    let mut android = json!({
        "priority": if n.class == NotifyClass::Background { "NORMAL" } else { "HIGH" },
        "ttl": "86400s",
    });
    if let Some(key) = &n.collapse_key {
        android["collapse_key"] = key.as_str().into();
    }
    json!({ "message": { "token": p.target.token, "data": data, "android": android } })
}

/// What an FCM answer means; `code` is the error's FCM `errorCode` (or its status when it has none).
pub(crate) fn outcome(status: u16, code: &str, after: Option<Duration>) -> Outcome {
    match (status, code) {
        (200, _) => Outcome::Sent,
        (404, _) | (_, "UNREGISTERED" | "SENDER_ID_MISMATCH") => Outcome::Gone,
        (401, _) => Outcome::Retry("FCM refused the access token".into(), None),
        _ => by_status(status, format!("FCM answered HTTP {status} ({code})"), after),
    }
}

/// The most specific code in an FCM error body.
fn error_code(body: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(body) else { return String::new() };
    let fcm = v["error"]["details"].as_array().into_iter().flatten().find_map(|d| d["errorCode"].as_str());
    fcm.or_else(|| v["error"]["status"].as_str()).unwrap_or_default().to_owned()
}

impl Pusher for Fcm {
    fn send<'a>(&'a self, p: &'a Push<'a>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let token = match self.access_token().await {
                Ok(t) => t,
                Err(o) => return o,
            };
            let answer = match self.client.post(&self.send_url).bearer_auth(token).json(&message(p)).send().await {
                Ok(a) => a,
                Err(e) => return transport(e),
            };
            let status = answer.status().as_u16();
            let after = retry_after(answer.headers());
            let code = if status == 200 { String::new() } else { error_code(&answer.text().await.unwrap_or_default()) };
            if status == 401 {
                self.forget_token().await;
            }
            outcome(status, &code, after)
        })
    }

    fn sender(&self, _: TenantId, _: &str) -> &'static str {
        "fcm"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_outcomes() {
        let body = r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}"#;
        assert_eq!(error_code(body), "UNREGISTERED");
        assert_eq!(error_code(r#"{"error":{"status":"INVALID_ARGUMENT"}}"#), "INVALID_ARGUMENT");
        assert_eq!(outcome(404, "UNREGISTERED", None), Outcome::Gone);
        assert_eq!(outcome(403, "SENDER_ID_MISMATCH", None), Outcome::Gone);
        assert!(matches!(outcome(400, "INVALID_ARGUMENT", None), Outcome::Failed(_)));
        assert!(matches!(outcome(401, "UNAUTHENTICATED", None), Outcome::Retry(..)));
        let wait = Some(Duration::from_secs(30));
        assert_eq!(
            outcome(429, "QUOTA_EXCEEDED", wait),
            Outcome::Retry("FCM answered HTTP 429 (QUOTA_EXCEEDED)".into(), wait)
        );
        assert!(matches!(outcome(503, "UNAVAILABLE", None), Outcome::Retry(..)));
    }
}
