//! The window provider as a webhook (design §6.4): when a device subscribes to a stream the app's backend ranks and
//! no window of it was published for the subscriber, the server asks the backend with a signed POST.
//!
//! The request is JSON, signed as event webhooks are (Standard Webhooks headers `webhook-id`, `webhook-timestamp`
//! and `webhook-signature`):
//!
//! ```json
//! {"type": "window.request", "tenant": "<uuid>", "account": "<uuid>", "stream": "home",
//!  "params": {"<name>": <value>}, "limit": 20, "cursor": "<base64>"}
//! ```
//!
//! `limit` and `cursor` are `null` for a subscription that doesn't page. The backend answers `200` with
//!
//! ```json
//! {"space": "<uuid>", "ids": [{"collection": "post", "id": "<uuid>"}], "next_cursor": "<base64>", "version": 7}
//! ```
//!
//! (`next_cursor` and `version` may be left out), or `404` when it ranks no such stream for the subscriber. Anything
//! else, a timeout or an answer that doesn't read is an error the device sees as "try again later".

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde::Deserialize;
use teisync_foundation::{CollectionId, RecordId, SpaceId};
use teisync_schema::Schema;
use teisync_server_core::{
    MAX_PROVIDER_CURSOR, MAX_PROVIDER_IDS, Provided, ProvidedWindow, WindowAsk, WindowProvider, value_json,
};
use teisync_storage::RecordKey;

use crate::config::WindowProviderConfig;
use crate::events::{WEBHOOK_ID, WEBHOOK_SIGNATURE, WEBHOOK_TIMESTAMP, standard_sign};

/// The most bytes of an answer.
const MAX_ANSWER_BYTES: usize = 4 << 20;

/// Asks the app's backend over HTTP.
pub(crate) struct WebhookProvider {
    url: String,
    streams: HashSet<String>,
    secret: String,
    client: reqwest::Client,
    schema: Option<Arc<Schema>>,
}

/// An answer as the backend writes it.
#[derive(Deserialize)]
struct Answer {
    space: String,
    #[serde(default)]
    ids: Vec<AnswerId>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    version: Option<u64>,
}

/// One listed record.
#[derive(Deserialize)]
struct AnswerId {
    /// The collection's name in the server's schema, or its id.
    collection: serde_json::Value,
    id: String,
}

impl WebhookProvider {
    /// The provider the configuration asks for, if any.
    pub(crate) fn from_config(
        config: &crate::config::Config,
        schema: Option<&Arc<Schema>>,
    ) -> Result<Option<Arc<dyn WindowProvider>>, crate::BoxError> {
        let Some(c) = &config.window_provider else { return Ok(None) };
        Ok(Some(Arc::new(Self::new(c, c.secret()?, schema.cloned())?)))
    }

    /// A provider from the configuration.
    pub(crate) fn new(
        c: &WindowProviderConfig,
        secret: String,
        schema: Option<Arc<Schema>>,
    ) -> Result<Self, reqwest::Error> {
        let timeout = Duration::from_millis(c.timeout_ms);
        let client = reqwest::Client::builder()
            .user_agent(teisync_auth::USER_AGENT)
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { url: c.url.clone(), streams: c.streams.iter().cloned().collect(), secret, client, schema })
    }

    async fn ask(&self, ask: WindowAsk<'_>) -> Result<Option<ProvidedWindow>, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let params: serde_json::Map<String, serde_json::Value> =
            ask.params.iter().map(|(k, v)| (k.clone(), value_json(v))).collect();
        let body = serde_json::json!({
            "type": "window.request",
            "tenant": ask.tenant.to_string(),
            "account": ask.account.to_string(),
            "stream": ask.stream,
            "params": params,
            "limit": ask.limit,
            "cursor": ask.cursor.map(|c| b64.encode(c)),
        });
        let body = serde_json::to_vec(&body).map_err(|_| "the request didn't encode".to_owned())?;
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| "no randomness for the request's id".to_owned())?;
        let id = raw.iter().fold(String::from("msg_"), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut resp = self
            .client
            .post(&self.url)
            .header(WEBHOOK_ID, &id)
            .header(WEBHOOK_TIMESTAMP, t.to_string())
            .header(WEBHOOK_SIGNATURE, standard_sign(&[self.secret.as_str()], &id, t, &body))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("the request failed: {}", e.without_url()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("the backend answered {}", status.as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("the answer broke off: {}", e.without_url()))? {
            if bytes.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(format!("the answer is over {MAX_ANSWER_BYTES} bytes"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|_| "the answer isn't the expected JSON".to_owned())?;
        self.read(&answer).map(Some)
    }

    /// Checks an answer and puts it in the server's terms.
    fn read(&self, a: &Answer) -> Result<ProvidedWindow, String> {
        let space: SpaceId = a.space.parse().map_err(|_| "the answer's space isn't an id".to_owned())?;
        if a.ids.len() > MAX_PROVIDER_IDS {
            return Err(format!("the answer lists more than {MAX_PROVIDER_IDS} records"));
        }
        let ids = a
            .ids
            .iter()
            .map(|i| {
                let coll =
                    self.collection(&i.collection).ok_or_else(|| "an answer's collection isn't known".to_owned())?;
                let rec: RecordId = i.id.parse().map_err(|_| "an answer's record id isn't an id".to_owned())?;
                Ok(RecordKey { coll, rec })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let next_cursor = match a.next_cursor.as_deref().filter(|c| !c.is_empty()) {
            None => Vec::new(),
            Some(c) => base64::engine::general_purpose::STANDARD
                .decode(c)
                .map_err(|_| "the answer's next_cursor isn't base64".to_owned())?,
        };
        if next_cursor.len() > MAX_PROVIDER_CURSOR {
            return Err(format!("the answer's next_cursor is over {MAX_PROVIDER_CURSOR} bytes"));
        }
        Ok(ProvidedWindow { space, ids, next_cursor, version: a.version })
    }

    /// A collection by its name in the schema, or by its id.
    fn collection(&self, c: &serde_json::Value) -> Option<CollectionId> {
        match c {
            serde_json::Value::String(name) => match &self.schema {
                Some(s) => s.collection(name).map(|c| c.id),
                None => name.parse().ok().map(CollectionId),
            },
            serde_json::Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).map(CollectionId),
            _ => None,
        }
    }
}

impl WindowProvider for WebhookProvider {
    fn ranks(&self, stream: &str) -> bool {
        self.streams.contains(stream)
    }

    fn window<'a>(&'a self, ask: WindowAsk<'a>) -> Provided<'a> {
        Box::pin(self.ask(ask))
    }
}
