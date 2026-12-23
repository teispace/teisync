//! The share-link sweep (#173): every few minutes, each configured tenant's lapsed share links are deleted with
//! their sealed bodies, a bounded batch at a time, so a body meant to expire doesn't stay in the database or its
//! backups. Every node may run it: deleting a lapsed link twice deletes it once.

use std::sync::Arc;
use std::time::Duration;

use teisync_foundation::TenantId;
use teisync_server_core::Server;
use teisync_storage::SyncStore;
use tracing::{info, warn};

/// How often a pass runs.
const EVERY: Duration = Duration::from_secs(600);
/// Links one delete takes.
const BATCH: u32 = 500;
/// Batches per tenant and pass; the rest wait for the next pass.
const MAX_BATCHES: u32 = 20;

/// Starts the sweep.
pub(crate) fn start<S: SyncStore>(server: Arc<Server<S>>, tenants: Vec<TenantId>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let mut purged = 0;
            for &tenant in &tenants {
                for _ in 0..MAX_BATCHES {
                    match server.purge_shares(tenant, BATCH).await {
                        Ok(n) => {
                            purged += n;
                            if n < u64::from(BATCH) {
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(%tenant, error = %e, "share sweep failed; trying again next pass");
                            break;
                        }
                    }
                }
            }
            if purged > 0 {
                info!(purged, "lapsed share links deleted");
            }
        }
    });
}
