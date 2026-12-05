//! The retention worker (design §6.5): every `interval_secs`, each configured tenant's spaces drop the part of their
//! log older than the history window, a bounded number of changes per space and pass, so one pass never holds a
//! long transaction. Devices behind the new floor bootstrap from the space's records. Every node may run it: a
//! prune is one transaction that only ever raises the floor, so two nodes at once do the work once.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use teisync_foundation::{Clock, SpaceId, TenantId};
use teisync_server_core::Server;
use teisync_storage::SyncStore;
use teisync_telemetry::metrics;
use tracing::{info, warn};

use crate::config::ConfigError;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Spaces read per page while walking a tenant.
const SPACES_PAGE: u32 = 200;

/// `[retention]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct Retention {
    /// The history window in days (0 turns retention off). It must cover the longest time a device may stay
    /// offline and still catch up from the log; older devices bootstrap from the records and keep their outbox.
    pub history_days: u64,
    /// How often a pass runs.
    pub interval_secs: u64,
    /// The most changes one space drops per pass (the rest go in later passes).
    pub max_changes_per_space: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self { history_days: 90, interval_secs: 3600, max_changes_per_space: 10_000 }
    }
}

impl Retention {
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        if self.history_days > 0 && !(60..=7 * 24 * 3600).contains(&self.interval_secs) {
            return Err(ConfigError::Invalid("retention.interval_secs: 60 to 604800".into()));
        }
        if self.history_days > 0 && !(100..=1_000_000).contains(&self.max_changes_per_space) {
            return Err(ConfigError::Invalid("retention.max_changes_per_space: 100 to 1000000".into()));
        }
        Ok(())
    }
}

/// Starts the worker when retention is on and the server keeps records it can bootstrap devices from.
pub(crate) fn start<S: SyncStore>(
    server: Arc<Server<S>>,
    tenants: Vec<TenantId>,
    clock: Arc<dyn Clock>,
    config: &Retention,
) {
    if config.history_days == 0 {
        info!("retention off: logs are kept whole");
        return;
    }
    let Some(schema) = server.schema() else {
        info!("retention off: without a schema the server keeps no records to bootstrap devices from");
        return;
    };
    if schema.collections.values().any(|c| c.kind == teisync_schema::CollectionKind::Kv) {
        warn!("retention off: key-value collections live only in the log");
        return;
    }
    let config = config.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(config.interval_secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let started = Instant::now();
            let before_ms = clock.now_ms().saturating_sub(config.history_days.saturating_mul(DAY_MS));
            let (mut pruned, mut ok) = (0, true);
            for &t in &tenants {
                match pass(&server, t, before_ms, config.max_changes_per_space).await {
                    Ok(n) => pruned += n,
                    Err(e) => {
                        ok = false;
                        warn!(tenant = %t, "retention pass stopped early: {e}");
                    }
                }
            }
            metrics().retention_pass(pruned, ok, started.elapsed());
            if pruned > 0 {
                info!(pruned, took_ms = started.elapsed().as_millis() as u64, "retention pass");
            }
        }
    });
}

/// One tenant's spaces, a page at a time.
async fn pass<S: SyncStore>(
    server: &Server<S>,
    t: TenantId,
    before_ms: u64,
    max: u64,
) -> Result<u64, teisync_server_core::CoreError> {
    let mut after: Option<SpaceId> = None;
    let mut pruned = 0;
    loop {
        let page = server.store().spaces_page(t, after, SPACES_PAGE).await?;
        for space in &page {
            pruned += server.compact(t, space, before_ms, max).await?;
        }
        match page.last() {
            Some(last) if page.len() == SPACES_PAGE as usize => after = Some(last.id),
            _ => return Ok(pruned),
        }
    }
}
