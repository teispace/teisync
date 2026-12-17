//! The storage-size sampler (#193): every `[metrics] storage_size_secs`, the database's size on disk and the rows
//! and bytes of the tables that grow with use go to the `teisync_storage_database_bytes` and
//! `teisync_storage_table_*` gauges, so a dashboard shows the database growing. Postgres and MySQL answer from their
//! statistics; SQLite counts on a connection of its own. Every node samples the same database, so dashboards take
//! the `max` across nodes, not the sum.

use std::sync::Arc;
use std::time::Duration;

use teisync_storage::SyncStore;
use teisync_telemetry::metrics;
use tracing::warn;

/// Starts the sampler; the first sample is taken at once. `every` of zero turns it off.
pub(crate) fn start<S: SyncStore>(store: Arc<S>, every: Duration) {
    if every.is_zero() {
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failing = false;
        loop {
            tick.tick().await;
            match store.storage_size().await {
                Ok(size) => {
                    metrics().storage_size(&size);
                    failing = false;
                }
                // Once per run of failures: the gauges keep their last values meanwhile.
                Err(e) if !failing => {
                    failing = true;
                    warn!(error = %e, "couldn't sample the database's size; trying again next time");
                }
                Err(_) => {}
            }
        }
    });
}
