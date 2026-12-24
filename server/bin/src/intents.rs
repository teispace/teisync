//! Server mutations the binary runs without app code (design §6.4): async intents the app's backend finishes, and
//! the kill switch per mutation.
//!
//! ```toml
//! [intents]
//! reload_ms = 2000          # how often each node reads the stored switches again
//!
//! [[intents.queued]]        # accepted as queued, finished by the app's backend
//! name = "order.place"
//! version = 1
//! creates = ["order"]       # in server spaces, the call's own ops may create records of these collections
//! fields = ["order.item"]   # and set only these fields (empty: any); never a status or price the backend trusts
//!
//! [[intents.off]]           # a kill switch the configuration holds (the admin API adds stored ones)
//! name = "sms.send"
//! version = 1               # leave out: every version
//! tenant = "…"              # leave out: every tenant
//! retryable = true          # refused for now (the device pushes it again later), else for good
//! message = "Texts are paused for maintenance"
//! ```
//!
//! A queued call is answered `accepted` and writes an `intent.queued` event (with `intent`, the call's change id,
//! `name`, `version` and `args`) to the feeds that take it; the backend finishes it through
//! `POST /v1/admin/spaces/{space}/intents/{intent}` (`crate::admin_intents`).

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use teisync_foundation::TenantId;
use teisync_schema::Schema;
use teisync_server_core::{IntentMap, Queued, Server};
use teisync_storage::{MutationSwitch, StoreError, SyncStore};
use tracing::warn;

use crate::config::ConfigError;

/// The longest mutation name.
pub(crate) const MAX_NAME: usize = 128;
/// The longest switch message.
pub(crate) const MAX_MESSAGE: usize = 500;

/// `[intents]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct IntentsConfig {
    /// How often each node reads the stored switches again (200 to 60000 ms).
    pub reload_ms: u64,
    /// Async intents.
    pub queued: Vec<QueuedConfig>,
    /// Kill switches the configuration holds.
    pub off: Vec<SwitchConfig>,
}

impl Default for IntentsConfig {
    fn default() -> Self {
        Self { reload_ms: 2000, queued: Vec::new(), off: Vec::new() }
    }
}

/// `[[intents.queued]]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueuedConfig {
    /// The mutation's name (`order.place`).
    pub name: String,
    /// Its version.
    pub version: u32,
    /// The collections a call may create records of in a server space.
    #[serde(default)]
    pub creates: Vec<String>,
    /// The fields (`collection.field`) those creates may set; empty: any field. The values are the caller's claims.
    #[serde(default)]
    pub fields: Vec<String>,
}

/// `[[intents.off]]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwitchConfig {
    /// The mutation's name.
    pub name: String,
    /// The version (every version when left out).
    pub version: Option<u32>,
    /// The tenant (every tenant when left out).
    pub tenant: Option<String>,
    /// Refused for now rather than for good.
    #[serde(default)]
    pub retryable: bool,
    /// What the app may show.
    pub message: String,
}

/// Whether `name` may name a mutation: 1 to 128 bytes of letters, digits, `.`, `_` and `-`.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl IntentsConfig {
    /// The async intents, checked against the schema.
    pub(crate) fn intent_map(&self, schema: Option<&Schema>) -> Result<IntentMap, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("intents: {why}"));
        if !(200..=60_000).contains(&self.reload_ms) {
            return Err(bad("reload_ms: 200 to 60000".into()));
        }
        let mut map = IntentMap::new();
        for q in &self.queued {
            if !valid_name(&q.name) {
                return Err(bad(format!("{:?} is not a mutation name", q.name)));
            }
            for c in &q.creates {
                if schema.and_then(|s| s.collection(c)).is_none() {
                    return Err(bad(format!("{}@{}: the schema has no collection {c:?}", q.name, q.version)));
                }
            }
            for f in &q.fields {
                let known = f.split_once('.').is_some_and(|(c, field)| {
                    q.creates.iter().any(|n| n == c)
                        && schema.and_then(|s| s.collection(c)).is_some_and(|c| c.fields.contains_key(field))
                });
                if !known {
                    return Err(bad(format!("{}@{}: {f:?} is no field of a collection in creates", q.name, q.version)));
                }
            }
            let queued = Queued { creates: q.creates.clone(), fields: q.fields.clone() };
            map = map.queue(q.name.clone(), q.version, queued);
        }
        Ok(map)
    }

    /// The configuration's switches.
    pub(crate) fn switches(&self) -> Result<Vec<MutationSwitch>, ConfigError> {
        let bad = |why: String| ConfigError::Invalid(format!("intents.off: {why}"));
        self.off
            .iter()
            .map(|s| {
                if !valid_name(&s.name) {
                    return Err(bad(format!("{:?} is not a mutation name", s.name)));
                }
                if s.message.len() > MAX_MESSAGE {
                    return Err(bad(format!("{}: the message is at most {MAX_MESSAGE} bytes", s.name)));
                }
                let tenant = s
                    .tenant
                    .as_deref()
                    .map(|t| t.parse::<TenantId>().map_err(|_| bad(format!("{}: tenant is not an id", s.name))))
                    .transpose()?;
                let (name, message) = (s.name.clone(), s.message.clone());
                Ok(MutationSwitch { tenant, name, version: s.version, retryable: s.retryable, message, updated_ms: 0 })
            })
            .collect()
    }
}

/// Reads the stored switches into `server`.
pub(crate) async fn reload<S: SyncStore>(server: &Server<S>) -> Result<(), StoreError> {
    server.switches().set(server.store().switches().await?);
    Ok(())
}

/// Sets the configuration's switches and the stored ones, then reads the stored ones again every `reload_ms`.
pub(crate) async fn start<S: SyncStore>(server: Arc<Server<S>>, config: &IntentsConfig) -> Result<(), crate::BoxError> {
    server.switches().set_config(config.switches()?);
    reload(&server).await?;
    let every = Duration::from_millis(config.reload_ms);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = reload(&server).await {
                warn!(error = %e, "reading the mutation switches failed; the last ones stay");
            }
        }
    });
    Ok(())
}
