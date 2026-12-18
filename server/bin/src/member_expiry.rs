//! The membership expiry sweep (design §14.1 G9): every few seconds, active memberships whose `expires_ms` has passed
//! are removed, with their events, and the accounts' open connections leave those spaces. Every node may run it: a
//! membership removed twice is removed once, with one event per removal that was written.

use std::sync::Arc;
use std::time::Duration;

use teisync_auth::Authenticator;
use teisync_bus::Bus;
use teisync_gateway::Gateway;
use teisync_storage::SyncStore;
use tracing::{info, warn};

/// How often a pass runs: how late, at most, a membership ends.
const EVERY: Duration = Duration::from_secs(2);
/// Memberships one pass removes; the rest wait for the next.
const BATCH: u32 = 500;

/// Starts the sweep.
pub(crate) fn start<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match gw.server.expire_members(BATCH).await {
                Ok(gone) if gone.is_empty() => {}
                Ok(gone) => {
                    info!(memberships = gone.len(), "expired memberships ended");
                    for (tenant, space, m) in gone {
                        gw.publish_members(tenant, space, &[m]).await;
                    }
                }
                Err(e) => warn!(error = %e, "membership expiry failed; trying again next pass"),
            }
        }
    });
}
