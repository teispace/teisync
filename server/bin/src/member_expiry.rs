//! The membership expiry sweep (design §14.1 G9): every few seconds, active memberships whose `expires_ms` has passed
//! are removed, with their events, and the accounts' open connections leave those spaces (and their children). Every
//! node may run it: a removal happens only over the row as read, so a membership ends once, with one event.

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
            let (gone, failed) = gw.server.expire_members(BATCH).await;
            if !gone.is_empty() {
                info!(memberships = gone.len(), "expired memberships ended");
            }
            // Out of the space, and of its children: the connections look their spaces up again.
            for (tenant, space, m) in gone {
                gw.publish_members(tenant, space, &[m]).await;
            }
            if let Some(e) = failed {
                warn!(error = %e, "some memberships didn't expire; trying again next pass");
            }
        }
    });
}
