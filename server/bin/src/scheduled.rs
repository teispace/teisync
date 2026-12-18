//! The timer loop for scheduled notifications (design §14.2 B6, dead-man alerts): leases timers as they come due
//! and fires each one ([`Server::fire_scheduled`]), which queues its notification for the notify worker in the same
//! transaction that removes the timer.
//!
//! Every node runs one next to the notify worker; leases are exclusive, so nodes share the timers, and a timer
//! whose node died mid-firing fires once its lease ends. Timers live in storage, so they survive restarts.

use std::sync::Arc;
use std::time::Duration;

use teisync_foundation::Clock;
use teisync_server_core::{Fired, Server};
use teisync_storage::SyncStore;
use teisync_telemetry::metrics;
use tracing::{debug, warn};

/// Timers leased at once.
const BATCH: u32 = 64;
/// How long a lease holds a timer: far longer than firing it takes, short enough that one a dead node held is
/// only that late.
const LEASE: Duration = Duration::from_secs(30);

/// Starts the loop on its own task; it looks for due timers every `poll`.
pub(crate) fn start<S: SyncStore>(
    server: Arc<Server<S>>,
    clock: Arc<dyn Clock>,
    poll: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run(server, clock, poll))
}

async fn run<S: SyncStore>(server: Arc<Server<S>>, clock: Arc<dyn Clock>, poll: Duration) {
    let lease = i64::try_from(LEASE.as_millis()).unwrap_or(i64::MAX);
    loop {
        let now = i64::try_from(clock.now_ms()).unwrap_or(i64::MAX);
        let due = match server.store().scheduled_lease(now, lease, BATCH).await {
            Ok(due) => due,
            Err(e) => {
                warn!("scheduled: couldn't lease due notifications: {e}");
                Vec::new()
            }
        };
        let more = due.len() >= BATCH as usize;
        for timer in &due {
            let result = match server.fire_scheduled(timer).await {
                Ok(Fired::Sent(class)) => {
                    debug!(space = %timer.space, "scheduled: a notification fired");
                    metrics().notify_queued("scheduled", class.as_str());
                    "sent"
                }
                Ok(Fired::Dropped) => {
                    warn!(space = %timer.space, "scheduled: dropped a notification its account may no longer send");
                    "dropped"
                }
                Ok(_) => "moved",
                Err(e) => {
                    warn!(space = %timer.space, "scheduled: couldn't fire; it fires when its lease ends: {e}");
                    "error"
                }
            };
            metrics().notify_scheduled_fired(result);
        }
        if !more {
            tokio::time::sleep(poll).await;
        }
    }
}
