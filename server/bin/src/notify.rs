//! The notify worker (design §14.2 B6): leases queued notifications, finds each recipient's push targets and sends
//! the notification to every one of them through a [`Pusher`], retrying what failed with backoff and dropping
//! targets the platform says are gone. Background notifications reach a device at most once every 15 minutes.
//!
//! Every node runs one; leases are exclusive, so nodes share the work. A notification's payload stays sealed: the
//! worker forwards it as it is.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::{StreamExt, stream};
use serde_json::json;
use teisync_foundation::{AccountId, Clock, DeviceId, TenantId};
use teisync_server_core::notify::BACKGROUND_EVERY_MS;
use teisync_server_core::{Notice, NotifyClass};
use teisync_storage::{NotifyJob, PushTarget, SyncStore};
use tracing::{debug, warn};

use crate::BoxError;
use crate::config::NotifyConfig;

/// Notifications leased at once.
const BATCH: u32 = 32;
/// Sends in flight at once, per notification.
const PARALLEL: usize = 32;
/// How long a lease holds a notification: longer than sending a batch takes.
const LEASE: Duration = Duration::from_secs(120);
/// The longest wait before a retry.
const MAX_BACKOFF: Duration = Duration::from_secs(600);
/// Devices remembered for the background limit before old entries are dropped.
const MAX_REMEMBERED: usize = 100_000;

/// One push: a notification, to one target of one recipient.
pub(crate) struct Push<'a> {
    pub tenant: TenantId,
    pub account: AccountId,
    pub target: &'a PushTarget,
    pub notice: &'a Notice,
}

/// How a push went.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The platform took it.
    Sent,
    /// The target no longer exists (the app was removed, the token expired): forget it.
    Gone,
    /// Try again later, after the platform's `Retry-After` when it gave one.
    Retry(String, Option<Duration>),
    /// It will never go through as it is.
    Failed(String),
}

/// A way to send pushes: a platform adapter, or the relay to the app's backend.
pub(crate) trait Pusher: Send + Sync {
    /// Sends one push.
    fn send<'a>(&'a self, push: &'a Push<'a>) -> BoxFuture<'a, Outcome>;
}

/// Posts every push to the app's backend, signed like webhooks, for apps that send pushes with their own
/// credentials. The backend answers 2xx when it sent it, 410 when the target is gone, 429 or 5xx to be asked again.
pub(crate) struct Relay {
    url: String,
    secret: String,
    client: reqwest::Client,
}

impl Relay {
    pub(crate) fn new(url: String, secret: String, timeout: Duration) -> Result<Self, BoxError> {
        let client = reqwest::Client::builder()
            .user_agent(teisync_auth::USER_AGENT)
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { url, secret, client })
    }

    /// The JSON posted for `p`.
    fn body(p: &Push<'_>) -> serde_json::Value {
        let n = p.notice;
        json!({
            "id": format!("{}:{}:{}", n.id, p.target.device, p.target.id),
            "notice": n.id,
            "tenant": p.tenant.to_string(),
            "space": n.space.to_string(),
            "from": n.from.map(|a| a.to_string()),
            "account": p.account.to_string(),
            "device": p.target.device.to_string(),
            "target": {
                "id": p.target.id,
                "platform": p.target.platform,
                "token": p.target.token,
                "topic": p.target.topic,
                "kind": p.target.kind,
            },
            "class": n.class,
            "collapse_key": n.collapse_key,
            "sealed": n.sealed,
            "disclosed": n.disclosed,
            "created_ms": n.created_ms,
        })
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
                    let status = r.status();
                    let after = r
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
                        .map(Duration::from_secs);
                    let why = format!("the relay answered HTTP {}", status.as_u16());
                    if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                        Outcome::Retry(why, after)
                    } else {
                        Outcome::Failed(why)
                    }
                }
                // Never the URL: only what went wrong.
                Err(e) => Outcome::Retry(e.without_url().to_string(), None),
            }
        })
    }
}

/// How the worker runs.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    poll: Duration,
    max_attempts: u32,
}

/// The worker: one per node.
pub(crate) struct Worker<S> {
    store: Arc<S>,
    clock: Arc<dyn Clock>,
    pusher: Arc<dyn Pusher>,
    s: Settings,
    /// When each device last got a background notification (Unix milliseconds), per node.
    woken: Mutex<HashMap<(TenantId, DeviceId), u64>>,
}

/// Starts the worker on its own task.
pub(crate) fn start<S: SyncStore>(
    store: Arc<S>,
    clock: Arc<dyn Clock>,
    config: &NotifyConfig,
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let timeout = Duration::from_secs(config.timeout_secs);
    let pusher: Arc<dyn Pusher> = match &config.relay {
        Some(r) => Arc::new(Relay::new(r.url.clone(), r.secret()?, timeout)?),
        None => return Err("notify: no way to send".into()),
    };
    let s = Settings { poll: Duration::from_millis(config.poll_ms), max_attempts: config.max_attempts };
    let w = Arc::new(Worker { store, clock, pusher, s, woken: Mutex::new(HashMap::new()) });
    Ok(tokio::spawn(w.run()))
}

/// How long to wait before attempt `n + 1`: 2 s, doubling, at most [`MAX_BACKOFF`].
fn backoff(n: u32) -> Duration {
    Duration::from_secs(2u64 << n.saturating_sub(1).min(20)).min(MAX_BACKOFF)
}

impl<S: SyncStore> Worker<S> {
    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    async fn run(self: Arc<Self>) {
        loop {
            let now = i64::try_from(self.now()).unwrap_or(i64::MAX);
            let lease = i64::try_from(LEASE.as_millis()).unwrap_or(i64::MAX);
            let jobs = match self.store.notify_lease(now, lease, BATCH).await {
                Ok(jobs) => jobs,
                Err(e) => {
                    warn!("notify: couldn't lease notifications: {e}");
                    Vec::new()
                }
            };
            let busy = !jobs.is_empty();
            for job in jobs {
                self.handle(job).await;
            }
            if !busy {
                tokio::time::sleep(self.s.poll).await;
            }
        }
    }

    /// Sends what is left of one notification, then finishes it or puts it back for what failed.
    async fn handle(&self, job: NotifyJob) {
        let Some(mut notice) = Notice::from_bytes(&job.payload) else {
            warn!(job = job.id, "notify: a queued notification doesn't parse; dropping it");
            let _ = self.store.notify_finish(job.id).await;
            return;
        };
        let mut pushes = Vec::new();
        for &account in &notice.accounts {
            match self.store.push_targets(job.tenant, account).await {
                Ok(targets) => pushes.extend(targets.into_iter().map(|t| (account, t))),
                Err(e) => {
                    warn!(job = job.id, "notify: couldn't read push targets: {e}");
                    self.retry(&job, &notice, None).await;
                    return;
                }
            }
        }
        pushes.retain(|(_, t)| !notice.done.iter().any(|(d, id)| *d == t.device && *id == t.id));
        if notice.class == NotifyClass::Background {
            pushes.retain(|(_, t)| self.may_wake(job.tenant, t.device));
        }
        let (tenant, current) = (job.tenant, &notice);
        let results: Vec<(AccountId, PushTarget, Outcome)> = stream::iter(pushes)
            .map(|(account, target)| async move {
                let outcome = self.pusher.send(&Push { tenant, account, target: &target, notice: current }).await;
                (account, target, outcome)
            })
            .buffer_unordered(PARALLEL)
            .collect()
            .await;
        let mut wait: Option<Duration> = None;
        let mut failed = 0usize;
        for (account, target, outcome) in results {
            match outcome {
                Outcome::Sent => {}
                Outcome::Gone => {
                    debug!(device = %target.device, "notify: a push target is gone; removing it");
                    let _ = self.store.push_target_delete(tenant, account, target.device, &target.id).await;
                }
                Outcome::Retry(why, after) => {
                    failed += 1;
                    debug!(job = job.id, device = %target.device, "notify: will retry: {why}");
                    wait = Some(wait.unwrap_or_default().max(after.unwrap_or_default()));
                    continue;
                }
                Outcome::Failed(why) => {
                    warn!(job = job.id, device = %target.device, platform = target.platform, "notify: refused: {why}");
                }
            }
            notice.done.push((target.device, target.id));
        }
        if failed == 0 || job.attempts >= self.s.max_attempts {
            if failed > 0 {
                warn!(job = job.id, failed, attempts = job.attempts, "notify: giving up on pushes that kept failing");
            }
            if let Err(e) = self.store.notify_finish(job.id).await {
                warn!(job = job.id, "notify: couldn't finish a notification: {e}");
            }
        } else {
            self.retry(&job, &notice, wait).await;
        }
    }

    /// Puts a notification back with what is left to send, due after its backoff (or the platform's wait).
    async fn retry(&self, job: &NotifyJob, notice: &Notice, after: Option<Duration>) {
        let wait = backoff(job.attempts).max(after.unwrap_or_default()).min(MAX_BACKOFF);
        let due = self.now().saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        let due = i64::try_from(due).unwrap_or(i64::MAX);
        if let Err(e) = self.store.notify_retry(job.id, due, notice.to_bytes()).await {
            warn!(job = job.id, "notify: couldn't put a notification back: {e}");
        }
    }

    /// Whether `device` may get a background notification now; if so, notes that it got one.
    fn may_wake(&self, tenant: TenantId, device: DeviceId) -> bool {
        let now = self.now();
        let mut woken = self.woken.lock().unwrap_or_else(PoisonError::into_inner);
        if woken.len() >= MAX_REMEMBERED {
            woken.retain(|_, at| now.saturating_sub(*at) < BACKGROUND_EVERY_MS);
        }
        match woken.get(&(tenant, device)) {
            Some(at) if now.saturating_sub(*at) < BACKGROUND_EVERY_MS => false,
            _ => {
                woken.insert((tenant, device), now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_ten_minutes() {
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(2), Duration::from_secs(4));
        assert_eq!(backoff(5), Duration::from_secs(32));
        assert_eq!(backoff(12), MAX_BACKOFF);
        assert_eq!(backoff(500), MAX_BACKOFF);
    }
}
