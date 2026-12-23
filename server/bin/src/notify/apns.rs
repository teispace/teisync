//! APNs: pushes to Apple devices over HTTP/2 with a token-based provider key (`.p8`, ES256).
//!
//! Alerts carry `mutable-content`, so the app's notification service extension opens the sealed payload (under
//! `teisync`) and replaces the placeholder text before it is shown. Critical and time-sensitive notifications set
//! their interruption level (critical needs Apple's entitlement); background ones are silent (`content-available`,
//! priority 5). Live activity targets get an `update` event whose content state is the disclosed fields.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Map, Value, json};
use teisync_server_core::NotifyClass;

use super::{Outcome, Push, Pusher, TenantId, by_status, client, retry_after, transport};
use crate::BoxError;
use crate::config::ApnsConfig;

/// How long a provider token is used: Apple refuses one older than an hour and too-frequent new ones.
const TOKEN_TTL: Duration = Duration::from_secs(50 * 60);

pub(crate) struct Apns {
    team_id: String,
    key_id: String,
    key: EncodingKey,
    url: String,
    sandbox_url: String,
    placeholder: String,
    client: reqwest::Client,
    sandbox_client: reqwest::Client,
    token: Mutex<Option<(String, Instant)>>,
}

/// The request for one push: everything but the address and the provider token.
#[derive(Debug, PartialEq)]
pub(crate) struct Request {
    pub push_type: &'static str,
    pub priority: u8,
    pub body: Value,
}

impl Apns {
    pub(crate) fn new(c: &ApnsConfig, placeholder: &str, timeout: Duration) -> Result<Self, BoxError> {
        let key = EncodingKey::from_ec_pem(c.key()?.as_bytes())
            .map_err(|_| "notify.apns: the key is not a PEM EC (P-256) private key")?;
        Ok(Self {
            team_id: c.team_id.clone(),
            key_id: c.key_id.clone(),
            key,
            url: c.url.trim_end_matches('/').to_owned(),
            sandbox_url: c.sandbox_url.trim_end_matches('/').to_owned(),
            placeholder: placeholder.to_owned(),
            client: client(timeout, c.url.starts_with("http://"))?,
            sandbox_client: client(timeout, c.sandbox_url.starts_with("http://"))?,
            token: Mutex::new(None),
        })
    }

    /// The provider token, signed again when the last one is old.
    fn token(&self) -> Result<String, String> {
        let mut cached = self.token.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((t, at)) = cached.as_ref()
            && at.elapsed() < TOKEN_TTL
        {
            return Ok(t.clone());
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let iat = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let claims = json!({ "iss": self.team_id, "iat": iat });
        let t = jsonwebtoken::encode(&header, &claims, &self.key).map_err(|e| format!("couldn't sign: {e}"))?;
        *cached = Some((t.clone(), Instant::now()));
        Ok(t)
    }

    fn forget_token(&self) {
        *self.token.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// What APNs is sent for `p`.
pub(crate) fn request(p: &Push<'_>, placeholder: &str) -> Request {
    let n = p.notice;
    let mut aps = Map::new();
    let (push_type, priority) = if p.target.kind == "live_activity" {
        aps.insert("timestamp".into(), (n.created_ms / 1000).into());
        aps.insert("event".into(), "update".into());
        aps.insert("content-state".into(), Value::Object(n.disclosed.clone().unwrap_or_default()));
        ("liveactivity", if n.class == NotifyClass::Background { 5 } else { 10 })
    } else if n.class == NotifyClass::Background {
        aps.insert("content-available".into(), 1.into());
        ("background", 5)
    } else {
        let mut alert = Map::new();
        for key in ["title", "subtitle"] {
            if let Some(v) = p.disclosed(key) {
                alert.insert(key.into(), v.into());
            }
        }
        alert.insert("body".into(), p.disclosed("body").unwrap_or(placeholder).into());
        aps.insert("alert".into(), Value::Object(alert));
        aps.insert("mutable-content".into(), 1.into());
        aps.insert("thread-id".into(), n.space.to_string().into());
        let (level, sound) = match n.class {
            NotifyClass::Critical => ("critical", json!({ "critical": 1, "name": "default", "volume": 1.0 })),
            NotifyClass::TimeSensitive => ("time-sensitive", json!("default")),
            _ => ("active", json!("default")),
        };
        aps.insert("interruption-level".into(), level.into());
        aps.insert("sound".into(), sound);
        ("alert", 10)
    };
    Request { push_type, priority, body: json!({ "aps": aps, "teisync": p.app_fields() }) }
}

/// What an APNs answer means; `reason` is the error body's `reason`.
pub(crate) fn outcome(status: u16, reason: &str, after: Option<Duration>) -> Outcome {
    match (status, reason) {
        (200, _) => Outcome::Sent,
        (410, _) | (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => Outcome::Gone,
        (403, "ExpiredProviderToken" | "InvalidProviderToken") => {
            Outcome::Retry(format!("APNs refused the provider token ({reason})"), None)
        }
        _ => by_status(status, format!("APNs answered HTTP {status} ({reason})"), after),
    }
}

impl Pusher for Apns {
    fn send<'a>(&'a self, p: &'a Push<'a>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let token = match self.token() {
                Ok(t) => t,
                Err(why) => return Outcome::Failed(why),
            };
            let Some(topic) = p.target.topic.as_deref() else {
                return Outcome::Failed("an APNs target has no topic".into());
            };
            let r = request(p, &self.placeholder);
            let Ok(body) = serde_json::to_vec(&r.body) else {
                return Outcome::Failed("couldn't encode the push".into());
            };
            let (base, client) = if p.target.platform == "apns_sandbox" {
                (&self.sandbox_url, &self.sandbox_client)
            } else {
                (&self.url, &self.client)
            };
            let mut req = client
                .post(format!("{base}/3/device/{}", p.target.token))
                .bearer_auth(token)
                .header("apns-topic", topic)
                .header("apns-push-type", r.push_type)
                .header("apns-priority", r.priority.to_string())
                .header("apns-expiration", p.expires_s().to_string())
                .header(reqwest::header::CONTENT_TYPE, "application/json");
            if let Some(key) = &p.notice.collapse_key {
                req = req.header("apns-collapse-id", key);
            }
            let answer = match req.body(body).send().await {
                Ok(a) => a,
                Err(e) => return transport(e),
            };
            let status = answer.status().as_u16();
            let after = retry_after(answer.headers());
            let reason = if status == 200 {
                String::new()
            } else {
                let text = answer.text().await.unwrap_or_default();
                serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v["reason"].as_str().map(str::to_owned))
                    .unwrap_or_default()
            };
            let outcome = outcome(status, &reason, after);
            if status == 403 && matches!(outcome, Outcome::Retry(..)) {
                self.forget_token();
            }
            outcome
        })
    }

    fn sender(&self, _: TenantId, _: &str) -> &'static str {
        "apns"
    }
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{AccountId, DeviceId, SpaceId, TenantId};
    use teisync_server_core::Notice;
    use teisync_storage::PushTarget;

    use super::*;

    fn notice(class: NotifyClass, disclosed: Option<Value>) -> Notice {
        Notice {
            id: "n1".into(),
            space: SpaceId::from_bytes([1; 16]),
            from: None,
            accounts: vec![],
            class,
            collapse_key: None,
            sealed: "AAEC".into(),
            disclosed: disclosed.and_then(|d| d.as_object().cloned()),
            created_ms: 1_800_000_000_000,
            done: vec![],
            scheduled: false,
            reach: vec![],
            held: 0,
        }
    }

    fn target(kind: &str) -> PushTarget {
        PushTarget {
            device: DeviceId::from_bytes([2; 16]),
            id: "app".into(),
            platform: "apns".into(),
            token: "ab".into(),
            topic: Some("com.example".into()),
            kind: kind.into(),
            updated_ms: 0,
        }
    }

    fn req(n: &Notice, t: &PushTarget) -> Request {
        let push = Push {
            tenant: TenantId::from_bytes([3; 16]),
            account: AccountId::from_bytes([4; 16]),
            target: t,
            notice: n,
        };
        request(&push, "New notification")
    }

    #[test]
    fn alerts_are_mutable_with_their_level() {
        let t = target("device");
        let r = req(&notice(NotifyClass::Critical, None), &t);
        assert_eq!((r.push_type, r.priority), ("alert", 10));
        let aps = &r.body["aps"];
        assert_eq!(aps["alert"], json!({ "body": "New notification" }));
        assert_eq!((aps["mutable-content"].as_u64(), aps["interruption-level"].as_str()), (Some(1), Some("critical")));
        assert_eq!(aps["sound"]["critical"], 1);
        assert_eq!(r.body["teisync"]["sealed"], "AAEC");
        let shown = notice(NotifyClass::TimeSensitive, Some(json!({ "title": "Ann", "body": "Here", "x": 1 })));
        let r = req(&shown, &t);
        assert_eq!(r.body["aps"]["alert"], json!({ "title": "Ann", "body": "Here" }));
        assert_eq!(r.body["aps"]["interruption-level"], "time-sensitive");
    }

    #[test]
    fn background_and_live_activities() {
        let r = req(&notice(NotifyClass::Background, None), &target("device"));
        assert_eq!((r.push_type, r.priority), ("background", 5));
        assert_eq!(r.body["aps"], json!({ "content-available": 1 }));
        let r = req(&notice(NotifyClass::Normal, Some(json!({ "eta": 4 }))), &target("live_activity"));
        assert_eq!((r.push_type, r.priority), ("liveactivity", 10));
        assert_eq!(r.body["aps"]["content-state"], json!({ "eta": 4 }));
        assert_eq!(r.body["aps"]["event"], "update");
    }

    #[test]
    fn answers_map_to_outcomes() {
        assert_eq!(outcome(200, "", None), Outcome::Sent);
        assert_eq!(outcome(410, "Unregistered", None), Outcome::Gone);
        assert_eq!(outcome(400, "BadDeviceToken", None), Outcome::Gone);
        assert!(matches!(outcome(400, "PayloadTooLarge", None), Outcome::Failed(_)));
        assert!(matches!(outcome(403, "ExpiredProviderToken", None), Outcome::Retry(..)));
        assert!(matches!(outcome(429, "TooManyRequests", None), Outcome::Retry(..)));
        assert!(matches!(outcome(503, "ServiceUnavailable", None), Outcome::Retry(..)));
    }
}
