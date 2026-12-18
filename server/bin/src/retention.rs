//! The retention worker (design §6.5): every `interval_secs`, each configured tenant's spaces drop the part of their
//! log older than the history window, a bounded number of changes per space and pass, so one pass never holds a
//! long transaction. Devices behind the new floor bootstrap from the space's records. In the same pass, records of
//! table collections with `retention_days` that have been in Trash that long expire for good (the log is left
//! alone), and entries of kv collections with `log = "latest"` whose `ttl_ms` has passed leave the log. Every node
//! may run it: a prune is one transaction that only ever raises the floor, and an expiry only removes tombstones
//! nothing wrote since or entries still lapsed under the space's lock, so two nodes at once do the work once.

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
    /// The history window in days (0 keeps logs whole; Trash expiry still runs). It must cover the longest time a
    /// device may stay offline and still catch up from the log; older devices bootstrap from the records and keep
    /// their outbox.
    pub history_days: u64,
    /// How often a pass runs.
    pub interval_secs: u64,
    /// The most changes one space drops per pass, and the most records one collection of a space expires from
    /// Trash per pass (the rest go in later passes).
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

/// Starts the worker when it has work: dropping logs past the history window (retention on, and the server keeps
/// records it can bootstrap devices from), expiring Trash (a table collection has `retention_days`), or dropping
/// lapsed kv entries (a kv collection has `log = "latest"`).
pub(crate) fn start<S: SyncStore>(
    server: Arc<Server<S>>,
    tenants: Vec<TenantId>,
    clock: Arc<dyn Clock>,
    config: &Retention,
) {
    let Some(schema) = server.schema() else {
        info!("retention off: without a schema the server keeps no records to bootstrap devices from");
        return;
    };
    let expire = schema.collections.values().any(teisync_schema::Collection::expires_trash);
    let lapse = schema.collections.values().any(teisync_schema::Collection::latest);
    let prune = if config.history_days == 0 {
        info!("log retention off: logs are kept whole");
        false
    } else if schema.collections.values().any(teisync_schema::Collection::log_only) {
        warn!("log retention off: key-value and series collections live only in the log");
        false
    } else {
        true
    };
    if !prune && !expire && !lapse {
        return;
    }
    let config = config.clone();
    tokio::spawn(async move {
        // Checked when log retention is on; Trash expiry alone takes the same bounds.
        let mut tick = tokio::time::interval(Duration::from_secs(config.interval_secs.clamp(60, 7 * 24 * 3600)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let max = config.max_changes_per_space.clamp(100, 1_000_000);
        loop {
            tick.tick().await;
            let started = Instant::now();
            let now_ms = clock.now_ms();
            let work = Work {
                prune_before_ms: prune.then(|| now_ms.saturating_sub(config.history_days.saturating_mul(DAY_MS))),
                expire_at_ms: expire.then_some(now_ms),
                lapse_at_ms: lapse.then_some(now_ms),
                max,
            };
            let (mut done, mut ok) = (Done::default(), true);
            for &t in &tenants {
                match pass(&server, t, &work, &mut done).await {
                    Ok(()) => {}
                    Err(e) => {
                        ok = false;
                        warn!(tenant = %t, "retention pass stopped early: {e}");
                    }
                }
            }
            metrics().retention_pass(done.pruned, done.expired, ok, started.elapsed());
            metrics().retention_kv_expired(done.lapsed);
            if done.pruned > 0 || done.expired > 0 || done.lapsed > 0 {
                let took_ms = started.elapsed().as_millis() as u64;
                info!(pruned = done.pruned, expired = done.expired, lapsed = done.lapsed, took_ms, "retention pass");
            }
        }
    });
}

/// What a pass does to each space.
struct Work {
    /// Drop changes stamped before this (log retention).
    prune_before_ms: Option<u64>,
    /// Expire Trash as of this time (collections with `retention_days`).
    expire_at_ms: Option<u64>,
    /// Drop kv entries lapsed by this time, and late ones kept as a head (kv collections with `log = "latest"`).
    lapse_at_ms: Option<u64>,
    /// The most changes dropped, and the most records expired per collection, in one space per pass.
    max: u64,
}

/// What a pass did.
#[derive(Default)]
struct Done {
    pruned: u64,
    expired: u64,
    lapsed: u64,
}

/// One tenant's spaces, a page at a time.
async fn pass<S: SyncStore>(
    server: &Server<S>,
    t: TenantId,
    work: &Work,
    done: &mut Done,
) -> Result<(), teisync_server_core::CoreError> {
    let mut after: Option<SpaceId> = None;
    let max_records = u32::try_from(work.max).unwrap_or(u32::MAX);
    loop {
        let page = server.store().spaces_page(t, after, SPACES_PAGE).await?;
        for space in &page {
            if let Some(at) = work.expire_at_ms {
                done.expired += server.expire_trash(t, space, at, max_records).await?;
            }
            if let Some(at) = work.lapse_at_ms {
                done.lapsed += server.expire_kv(t, space, at, max_records).await?;
            }
            if let Some(before) = work.prune_before_ms {
                done.pruned += server.compact(t, space, before, work.max).await?;
            }
        }
        match page.last() {
            Some(last) if page.len() == SPACES_PAGE as usize => after = Some(last.id),
            _ => return Ok(()),
        }
    }
}
