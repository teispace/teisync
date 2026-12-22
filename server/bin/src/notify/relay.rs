//! The relay: every push posted to the app's backend, signed like webhooks, for apps that send pushes with their
//! own credentials (and for Web Push until it has an adapter). The backend answers 2xx when it sent the push, 410
//! when the target is gone, 429 or 5xx to be asked again.

use std::time::Duration;

use futures_util::future::BoxFuture;

use super::{Outcome, Push, Pusher, TenantId, by_status, client, retry_after, transport};
use crate::BoxError;

pub(crate) struct Relay {
    url: String,
    secret: String,
    client: reqwest::Client,
}

impl Relay {
    pub(crate) fn new(url: &str, secret: String, timeout: Duration) -> Result<Self, BoxError> {
        Ok(Self { url: url.to_owned(), secret, client: client(timeout, false)? })
    }

    /// The JSON posted for `p`: what the app opens, and where to send it.
    fn body(p: &Push<'_>) -> serde_json::Value {
        let mut body = p.app_fields();
        let t = p.target;
        body["tenant"] = p.tenant.to_string().into();
        body["target"] = serde_json::json!({
            "id": t.id, "platform": t.platform, "token": t.token, "topic": t.topic, "kind": t.kind,
        });
        body["disclosed"] = p.notice.disclosed.clone().map_or(serde_json::Value::Null, Into::into);
        body
    }
}

impl Pusher for Relay {
    fn send<'a>(&'a self, p: &'a Push<'a>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let Ok(body) = serde_json::to_vec(&Self::body(p)) else {
                return Outcome::Failed("couldn't encode the push".into());
            };
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let sent = self
                .client
                .post(&self.url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(crate::events::SIGNATURE, crate::events::sign(self.secret.as_bytes(), t, &body))
                .body(body)
                .send()
                .await;
            match sent {
                Ok(r) if r.status().is_success() => Outcome::Sent,
                Ok(r) if r.status() == reqwest::StatusCode::GONE => Outcome::Gone,
                Ok(r) => {
                    let status = r.status().as_u16();
                    by_status(status, format!("the relay answered HTTP {status}"), retry_after(r.headers()))
                }
                Err(e) => transport(e),
            }
        })
    }

    fn sender(&self, _: TenantId, _: &str) -> &'static str {
        "relay"
    }
}
