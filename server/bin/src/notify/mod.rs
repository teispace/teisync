//! The notify worker (design §14.2 B6): leases queued notifications, finds each recipient's push targets and sends
//! the notification to every one of them through a [`Pusher`], retrying what failed with backoff and dropping
//! targets the platform says are gone. Background notifications reach a device at most once every 15 minutes.
//!
//! Every node runs one; leases are exclusive, so nodes share the work. A notification's payload stays sealed: the
//! worker forwards it as it is. Senders: APNs ([`apns`]), FCM ([`fcm`]), Web Push ([`webpush`]) and a relay to the
//! app's backend ([`relay`]) for every platform without its own.
//!
//! Metrics (#193, docs/metrics.md): every push attempt by sender, class and outcome with its latency, the time from
//! queued to sent, pushes given up on and background pushes held back; with the metrics listener on, the backlog
//! (queued notifications, the oldest one's age and how late the earliest due is, armed timers and how late the
//! earliest is) is sampled every
//! [`SAMPLE_EVERY`]. Labels are words the server chooses, never ids, tokens or what a platform answered.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use futures_util::{StreamExt, stream};
use serde_json::json;
use teisync_foundation::{AccountId, Clock, DeviceId, SpaceId, TenantId};
use teisync_server_core::events::{Events, SpaceRef};
use teisync_server_core::notify::BACKGROUND_EVERY_MS;
use teisync_server_core::{Notice, NotifyClass, Reach};
use teisync_storage::{NewOutboxEvent, NotifyJob, NotifyStats, PushTarget, SyncStore};
use teisync_telemetry::{NotifyBacklog, metrics};
use tracing::{debug, info, warn};

use crate::BoxError;
use crate::config::{NotifyConfig, RelayConfig, TenantNotify, WebPushConfig};

mod apns;
mod fcm;
mod relay;
mod webpush;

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
/// How long a notification waits for a full event feed before it tries to write its events again.
const HOLD: Duration = Duration::from_secs(5);
/// How often the backlog is sampled for the metrics.
const SAMPLE_EVERY: Duration = Duration::from_secs(15);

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

impl Outcome {
    /// Its metric label.
    const fn label(&self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Gone => "gone",
            Self::Retry(..) => "retry",
            Self::Failed(_) => "failed",
        }
    }
}

/// A way to send pushes: a platform adapter, or the relay to the app's backend.
pub(crate) trait Pusher: Send + Sync {
    /// Sends one push.
    fn send<'a>(&'a self, push: &'a Push<'a>) -> BoxFuture<'a, Outcome>;

    /// Which sender takes `tenant`'s pushes to `platform`, for the metrics: `apns`, `fcm`, `webpush`, `relay`, or
    /// `none`. The kind of sender only, never whose: the same for a tenant's own adapter as for the server's.
    fn sender(&self, tenant: TenantId, platform: &str) -> &'static str;
}

impl Push<'_> {
    /// The push's id: the same on every retry, so receivers can drop duplicates.
    fn id(&self) -> String {
        format!("{}:{}:{}", self.notice.id, self.target.device, self.target.id)
    }

    /// What the app opens: the notification, its payload still sealed. Disclosed fields are left to each sender,
    /// which puts them where its platform shows them.
    fn app_fields(&self) -> serde_json::Value {
        let n = self.notice;
        json!({
            "id": self.id(),
            "notice": n.id,
            "space": n.space.to_string(),
            "from": n.from.map(|a| a.to_string()),
            "account": self.account.to_string(),
            "device": self.target.device.to_string(),
            "class": n.class,
            "collapse_key": n.collapse_key,
            "sealed": n.sealed,
            "created_ms": n.created_ms,
        })
    }

    /// A disclosed text field, when the notification has it.
    fn disclosed(&self, key: &str) -> Option<&str> {
        self.notice.disclosed.as_ref()?.get(key)?.as_str()
    }

    /// When the push stops being worth delivering (Unix seconds): a day after it was asked for.
    fn expires_s(&self) -> u64 {
        self.notice.created_ms / 1000 + 86_400
    }
}

/// An HTTP client for a push service. `h2c` speaks HTTP/2 without TLS, for a local stand-in of a service
/// that only speaks HTTP/2 (APNs); over TLS, HTTP/2 is negotiated.
fn client(timeout: Duration, h2c: bool) -> Result<reqwest::Client, BoxError> {
    let b = reqwest::Client::builder()
        .user_agent(teisync_auth::USER_AGENT)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .redirect(reqwest::redirect::Policy::none());
    Ok(if h2c { b.http2_prior_knowledge() } else { b }.build()?)
}

/// An answer's `Retry-After`, in seconds.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let v = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    v.trim().parse::<u64>().ok().map(Duration::from_secs)
}

/// What an error status means when the service says nothing more specific: 429 and 5xx are worth another try,
/// anything else won't go through as it is.
fn by_status(status: u16, why: String, after: Option<Duration>) -> Outcome {
    if status == 429 || status >= 500 { Outcome::Retry(why, after) } else { Outcome::Failed(why) }
}

/// A transport error, without its URL (an APNs URL carries the device token).
fn transport(e: reqwest::Error) -> Outcome {
    Outcome::Retry(format!("couldn't reach the push service: {}", e.without_url()), None)
}

/// One set of ways to send, the server's or a tenant's: each target goes to its platform's adapter, else to the
/// relay. Adapters are shared, so a tenant's set holds the server's adapters for what it leaves out.
#[derive(Clone, Default)]
struct Senders {
    apns: Option<Arc<apns::Apns>>,
    fcm: Option<Arc<fcm::Fcm>>,
    webpush: Option<Arc<webpush::WebPush>>,
    relay: Option<Arc<relay::Relay>>,
}

/// A Web Push sender, its VAPID public key logged for the browsers to subscribe with (and `tenant`'s, when it is
/// the tenant's own).
fn web_push(c: &WebPushConfig, timeout: Duration, tenant: Option<TenantId>) -> Result<Arc<webpush::WebPush>, BoxError> {
    let sender = webpush::WebPush::new(c, timeout)?;
    if let Some(tenant) = tenant {
        info!(
            %tenant,
            public_key = sender.public_key(),
            "notify: Web Push on for a tenant; its browsers subscribe with this VAPID key"
        );
    } else {
        info!(public_key = sender.public_key(), "notify: Web Push on; browsers subscribe with this VAPID key");
    }
    Ok(Arc::new(sender))
}

fn relay(c: &RelayConfig, timeout: Duration) -> Result<Arc<relay::Relay>, BoxError> {
    Ok(Arc::new(relay::Relay::new(&c.url, c.secret()?, timeout)?))
}

impl Senders {
    /// The server's own.
    fn new(c: &NotifyConfig, timeout: Duration) -> Result<Self, BoxError> {
        Ok(Self {
            apns: c.apns.as_ref().map(|a| apns::Apns::new(a, &c.placeholder, timeout).map(Arc::new)).transpose()?,
            fcm: c.fcm.as_ref().map(|f| fcm::Fcm::new(f, timeout).map(Arc::new)).transpose()?,
            webpush: c.webpush.as_ref().map(|w| web_push(w, timeout, None)).transpose()?,
            relay: c.relay.as_ref().map(|r| relay(r, timeout)).transpose()?,
        })
    }

    /// `tenant`'s: its own adapters and relay over the `server`'s. Its placeholder needs an APNs adapter of its own,
    /// with the server's key when it gives none.
    fn tenant(
        server: &Self,
        c: &NotifyConfig,
        tenant: TenantId,
        t: &TenantNotify,
        timeout: Duration,
    ) -> Result<Self, BoxError> {
        let placeholder = t.placeholder.as_deref();
        let apns = match (t.apns.as_ref(), placeholder) {
            (Some(a), _) => Some(Arc::new(apns::Apns::new(a, placeholder.unwrap_or(&c.placeholder), timeout)?)),
            (None, Some(p)) => c.apns.as_ref().map(|a| apns::Apns::new(a, p, timeout).map(Arc::new)).transpose()?,
            (None, None) => server.apns.clone(),
        };
        Ok(Self {
            apns,
            fcm: match &t.fcm {
                Some(f) => Some(Arc::new(fcm::Fcm::new(f, timeout)?)),
                None => server.fcm.clone(),
            },
            webpush: match &t.webpush {
                Some(w) => Some(web_push(w, timeout, Some(tenant))?),
                None => server.webpush.clone(),
            },
            relay: match &t.relay {
                Some(r) => Some(relay(r, timeout)?),
                None => server.relay.clone(),
            },
        })
    }

    fn pick(&self, platform: &str) -> Option<&dyn Pusher> {
        let native: Option<&dyn Pusher> = match platform {
            "apns" | "apns_sandbox" => self.apns.as_deref().map(|a| a as &dyn Pusher),
            "fcm" => self.fcm.as_deref().map(|f| f as &dyn Pusher),
            "webpush" => self.webpush.as_deref().map(|w| w as &dyn Pusher),
            _ => None,
        };
        native.or_else(|| self.relay.as_deref().map(|r| r as &dyn Pusher))
    }
}

/// Every way this server sends pushes: a tenant's own senders (`[[notify.tenant]]`), else the server's.
pub(crate) struct Tenants {
    server: Senders,
    own: HashMap<TenantId, Senders>,
}

impl Tenants {
    /// The senders of the server and of each tenant with its own; `tenants` are the configured tenants.
    fn new(c: &NotifyConfig, tenants: &[TenantId]) -> Result<Self, BoxError> {
        let timeout = Duration::from_secs(c.timeout_secs);
        let server = Senders::new(c, timeout)?;
        let mut own = HashMap::new();
        for (id, t) in c.tenants(tenants)? {
            let senders = Senders::tenant(&server, c, id, t, timeout)
                .map_err(|e| -> BoxError { format!("notify.tenant {id}: {e}").into() })?;
            own.insert(id, senders);
        }
        Ok(Self { server, own })
    }

    fn of(&self, tenant: TenantId) -> &Senders {
        self.own.get(&tenant).unwrap_or(&self.server)
    }
}

impl Pusher for Tenants {
    fn send<'a>(&'a self, push: &'a Push<'a>) -> BoxFuture<'a, Outcome> {
        if let Some(p) = self.of(push.tenant).pick(&push.target.platform) {
            return p.send(push);
        }
        let why = format!("no way to send to {} is configured", push.target.platform);
        Box::pin(async move { Outcome::Failed(why) })
    }

    fn sender(&self, tenant: TenantId, platform: &str) -> &'static str {
        self.of(tenant).pick(platform).map_or("none", |p| p.sender(tenant, platform))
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
    /// The event feeds, for `notify.sent` and `notify.failed`.
    events: Arc<Events>,
    s: Settings,
    /// When each device last got a background notification (Unix milliseconds), per node.
    woken: Mutex<HashMap<(TenantId, DeviceId), u64>>,
    /// Where the sync inspector reads the last result of each push target (#194).
    inspect: Arc<teisync_gateway::Inspect>,
}

/// The metrics' view of a backlog sampled at `now_ms`.
fn backlog(s: NotifyStats, now_ms: u64) -> NotifyBacklog {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let secs = |since: Option<i64>| since.map_or(0, |t| u64::try_from(now.saturating_sub(t)).unwrap_or(0) / 1000);
    NotifyBacklog {
        pending: s.jobs,
        oldest_secs: secs(s.oldest_job_ms),
        overdue_secs: secs(s.next_job_ms),
        armed: s.timers,
        timer_overdue_secs: secs(s.next_timer_ms),
    }
}

/// Starts the backlog sampler: every [`SAMPLE_EVERY`], the notify backlog goes to the `teisync_notify_*` gauges.
/// Every node samples the same database, so dashboards take the `max` across nodes.
pub(crate) fn sample<S: SyncStore>(store: Arc<S>, clock: Arc<dyn Clock>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SAMPLE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failing = false;
        loop {
            tick.tick().await;
            match store.notify_stats().await {
                Ok(s) => {
                    metrics().notify_backlog(backlog(s, clock.now_ms()));
                    failing = false;
                }
                // Once per run of failures: the gauges keep their last values meanwhile.
                Err(e) if !failing => {
                    failing = true;
                    warn!(error = %e, "notify: couldn't sample the backlog; trying again next time");
                }
                Err(_) => {}
            }
        }
    });
}

/// Starts the worker on its own task.
pub(crate) fn start<S: SyncStore>(
    store: Arc<S>,
    clock: Arc<dyn Clock>,
    events: Arc<Events>,
    inspect: Arc<teisync_gateway::Inspect>,
    config: &NotifyConfig,
    tenants: &[TenantId],
) -> Result<tokio::task::JoinHandle<()>, BoxError> {
    let pusher: Arc<dyn Pusher> = Arc::new(Tenants::new(config, tenants)?);
    let s = Settings { poll: Duration::from_millis(config.poll_ms), max_attempts: config.max_attempts };
    let w = Arc::new(Worker { store, clock, pusher, events, s, woken: Mutex::new(HashMap::new()), inspect });
    Ok(tokio::spawn(w.run()))
}

/// A recipient reported as having no push target hears nothing more of the notification, even if it registers a
/// target before a retry reaches it: its later entries count as reported, so the backend never gets a contradicting
/// answer.
fn settle_no_targets(reach: &mut [Reach]) {
    let none: HashSet<AccountId> =
        reach.iter().filter(|r| r.platform.is_empty() && r.reported).map(|r| r.account).collect();
    for r in reach.iter_mut().filter(|r| !r.platform.is_empty() && none.contains(&r.account)) {
        r.reported = true;
    }
}

/// The entry of `reach` for `account` on `platform`, added when it isn't there yet.
fn reach_of<'a>(reach: &'a mut Vec<Reach>, account: AccountId, platform: &str) -> &'a mut Reach {
    let i = reach.iter().position(|r| r.account == account && r.platform == platform).unwrap_or_else(|| {
        reach.push(Reach { account, platform: platform.to_owned(), sent: false, reason: None, reported: false });
        reach.len() - 1
    });
    &mut reach[i]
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

    /// Sends what is left of one notification, then finishes it or puts it back for what failed, with the
    /// `notify.sent` and `notify.failed` events of every recipient and platform whose pushes are final.
    #[allow(clippy::too_many_lines)] // one pass: targets, sends, outcomes, events
    async fn handle(&self, job: NotifyJob) {
        let Some(mut notice) = Notice::from_bytes(&job.payload) else {
            warn!(job = job.id, "notify: a queued notification doesn't parse; dropping it");
            let _ = self.store.notify_finish(job.id, job.tenant, SpaceId::nil(), Vec::new()).await;
            return;
        };
        // Background wake-ups are throttled by design: nothing to tell the backend about them.
        let track = notice.class != NotifyClass::Background;
        let mut pushes = Vec::new();
        let mut on_platform: HashMap<(AccountId, String), usize> = HashMap::new();
        for &account in &notice.accounts {
            match self.store.push_targets(job.tenant, account).await {
                Ok(targets) => {
                    if track && targets.is_empty() && !notice.reach.iter().any(|r| r.account == account) {
                        notice.reach.push(Reach {
                            account,
                            platform: String::new(),
                            sent: false,
                            reason: Some("no_targets".into()),
                            reported: false,
                        });
                    }
                    for t in &targets {
                        *on_platform.entry((account, t.platform.clone())).or_default() += 1;
                    }
                    pushes.extend(targets.into_iter().map(|t| (account, t)));
                }
                Err(e) => {
                    warn!(job = job.id, "notify: couldn't read push targets: {e}");
                    self.retry(&job, &notice, None, Vec::new()).await;
                    return;
                }
            }
        }
        pushes.retain(|(_, t)| !notice.done.iter().any(|(d, id)| *d == t.device && *id == t.id));
        if !track {
            let before = pushes.len();
            pushes.retain(|(_, t)| self.may_wake(job.tenant, t.device));
            metrics().notify_throttled((before - pushes.len()) as u64);
        }
        let (tenant, current) = (job.tenant, &notice);
        let results: Vec<(AccountId, PushTarget, Outcome, Duration)> = stream::iter(pushes)
            .map(|(account, target)| async move {
                let started = Instant::now();
                let outcome = self.pusher.send(&Push { tenant, account, target: &target, notice: current }).await;
                (account, target, outcome, started.elapsed())
            })
            .buffer_unordered(PARALLEL)
            .collect()
            .await;
        let results_were_empty = results.is_empty();
        let class = notice.class.as_str();
        let mut wait: Option<Duration> = None;
        let mut failed: Vec<&'static str> = Vec::new();
        let mut pending: HashSet<(AccountId, String)> = HashSet::new();
        for (account, target, outcome, took) in results {
            let sender = self.pusher.sender(tenant, &target.platform);
            metrics().notify_push(sender, class, outcome.label(), took);
            // The outcome's word only: a reason may echo the service's reply.
            self.inspect.push_result(tenant, account, target.device, &target.id, &target.platform, outcome.label());
            let reach = if track { Some(reach_of(&mut notice.reach, account, &target.platform)) } else { None };
            match outcome {
                Outcome::Sent => {
                    let after = self.now().saturating_sub(notice.created_ms);
                    metrics().notify_delivered(class, Duration::from_millis(after));
                    if let Some(r) = reach {
                        r.sent = true;
                    }
                }
                Outcome::Gone => {
                    debug!(device = %target.device, "notify: a push target is gone; removing it");
                    let _ = self.store.push_target_delete(tenant, account, target.device, &target.id).await;
                    if let Some(r) = reach {
                        r.reason = Some("gone".into());
                    }
                }
                Outcome::Retry(why, after) => {
                    failed.push(sender);
                    pending.insert((account, target.platform.clone()));
                    debug!(job = job.id, device = %target.device, "notify: will retry: {why}");
                    wait = Some(wait.unwrap_or_default().max(after.unwrap_or_default()));
                    continue;
                }
                Outcome::Failed(why) => {
                    warn!(job = job.id, device = %target.device, platform = target.platform, "notify: refused: {why}");
                    if let Some(r) = reach {
                        r.reason = Some(if sender == "none" { "no_sender" } else { "refused" }.into());
                    }
                }
            }
            notice.done.push((target.device, target.id));
        }
        // Leases that only waited for a full feed don't count against the pushes.
        let attempts = job.attempts.saturating_sub(notice.held);
        let sent_any = !results_were_empty;
        let finished = failed.is_empty() || attempts >= self.s.max_attempts;
        if finished && !failed.is_empty() {
            for r in notice.reach.iter_mut().filter(|r| pending.contains(&(r.account, r.platform.clone()))) {
                r.reason = Some("gave_up".into());
            }
            pending.clear();
        }
        let events = match self.reach_events(&job, &mut notice, &pending, &on_platform, attempts).await {
            Ok(events) => events,
            Err(e) => {
                // A feed that blocks when full (or storage that failed): keep the job, with what this lease sent,
                // and write its events once the feed drains. A lease that sent nothing doesn't count as an attempt.
                debug!(job = job.id, "notify: holding the notification for its events: {e}");
                if sent_any {
                    self.retry(&job, &notice, wait, Vec::new()).await;
                } else {
                    notice.held = notice.held.saturating_add(1);
                    self.put_back(&job, &notice, HOLD, Vec::new()).await;
                }
                return;
            }
        };
        if finished {
            if !failed.is_empty() {
                let n = failed.len();
                warn!(job = job.id, failed = n, attempts, "notify: giving up on pushes that kept failing");
                failed.sort_unstable();
                for sender in failed.chunk_by(|a, b| a == b) {
                    metrics().notify_given_up(sender[0], class, sender.len() as u64);
                }
            }
            if let Err(e) = self.store.notify_finish(job.id, job.tenant, notice.space, events).await {
                warn!(job = job.id, "notify: couldn't finish a notification: {e}");
            }
        } else {
            self.retry(&job, &notice, wait, events).await;
        }
    }

    /// The events of every recipient and platform whose pushes are final (none `pending`), marked reported in
    /// `notice`; none when no feed takes events or the space is gone.
    async fn reach_events(
        &self,
        job: &NotifyJob,
        notice: &mut Notice,
        pending: &HashSet<(AccountId, String)>,
        on_platform: &HashMap<(AccountId, String), usize>,
        attempts: u32,
    ) -> Result<Vec<NewOutboxEvent>, String> {
        settle_no_targets(&mut notice.reach);
        let ready = |r: &Reach| !r.reported && !pending.contains(&(r.account, r.platform.clone()));
        if self.events.is_empty() || !notice.reach.iter().any(ready) {
            for r in notice.reach.iter_mut().filter(|r| ready(r)) {
                r.reported = true;
            }
            return Ok(Vec::new());
        }
        let space = match self.store.space(job.tenant, notice.space).await {
            Ok(Some(info)) => SpaceRef::from(&info),
            Ok(None) => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let now = self.now();
        let mut out = Vec::new();
        for r in notice.reach.iter().filter(|r| ready(r)) {
            let targets = on_platform.get(&(r.account, r.platform.clone())).copied().unwrap_or(0);
            out.extend(
                self.events.notify(job.tenant, &space, notice, r, targets, attempts, now).map_err(|e| e.to_string())?,
            );
        }
        for r in notice.reach.iter_mut().filter(|r| ready(r)) {
            r.reported = true;
        }
        Ok(out)
    }

    /// Puts a notification back with what is left to send, due after its backoff (or the platform's wait), with
    /// the events of what became final.
    async fn retry(&self, job: &NotifyJob, notice: &Notice, after: Option<Duration>, events: Vec<NewOutboxEvent>) {
        let attempts = job.attempts.saturating_sub(notice.held).max(1);
        let wait = backoff(attempts).max(after.unwrap_or_default()).min(MAX_BACKOFF);
        self.put_back(job, notice, wait, events).await;
    }

    /// Puts a notification back, due after `wait`, with the events of what became final.
    async fn put_back(&self, job: &NotifyJob, notice: &Notice, wait: Duration, events: Vec<NewOutboxEvent>) {
        let due = self.now().saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        let due = i64::try_from(due).unwrap_or(i64::MAX);
        let (tenant, space) = (job.tenant, notice.space);
        if let Err(e) = self.store.notify_retry(job.id, due, notice.to_bytes(), tenant, space, events).await {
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
    fn backlog_ages_are_whole_seconds_and_never_negative() {
        let s = NotifyStats {
            jobs: 3,
            oldest_job_ms: Some(10_000),
            next_job_ms: Some(98_000),
            timers: 2,
            next_timer_ms: Some(95_000),
        };
        let b = backlog(s, 100_500);
        let want = NotifyBacklog { pending: 3, oldest_secs: 90, overdue_secs: 2, armed: 2, timer_overdue_secs: 5 };
        assert_eq!(b, want);
        let early = NotifyStats { next_job_ms: Some(130_000), next_timer_ms: Some(200_000), ..s };
        let b = backlog(early, 100_500);
        assert_eq!((b.overdue_secs, b.timer_overdue_secs), (0, 0), "not due yet");
        assert_eq!(backlog(NotifyStats::default(), 100_500), NotifyBacklog::default(), "nothing waits");
    }

    #[test]
    fn a_recipient_without_targets_gets_one_answer() {
        let (eve, bo) = (AccountId::from_bytes([1; 16]), AccountId::from_bytes([2; 16]));
        let none = Reach {
            account: eve,
            platform: String::new(),
            sent: false,
            reason: Some("no_targets".into()),
            reported: true,
        };
        let mut reach = vec![none.clone()];
        reach_of(&mut reach, eve, "fcm").sent = true;
        reach_of(&mut reach, bo, "fcm").sent = true;
        assert_eq!(reach.len(), 3);
        reach_of(&mut reach, bo, "fcm").reason = Some("x".into());
        assert_eq!(reach.len(), 3, "found, not added again");
        settle_no_targets(&mut reach);
        assert!(reach[1].reported, "Eve's later target says nothing");
        assert!(!reach[2].reported, "Bo's is still to report");
        let mut unreported = vec![Reach { reported: false, ..none }, reach[1].clone()];
        unreported[1].reported = false;
        settle_no_targets(&mut unreported);
        assert!(!unreported[1].reported, "only once no_targets went out");
    }

    /// Whether `a` and `b` are the same adapter, or both absent.
    fn same<T>(a: Option<&Arc<T>>, b: Option<&Arc<T>>) -> bool {
        match (a, b) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    #[test]
    fn a_tenant_uses_its_own_senders_and_the_servers_for_the_rest() {
        let (a, b, c) = (TenantId::from_bytes([1; 16]), TenantId::from_bytes([2; 16]), TenantId::from_bytes([3; 16]));
        let key = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/push/apns-test.p8");
        let config: NotifyConfig = toml::from_str(&format!(
            r#"
            [apns]
            team_id = "ABCDE12345"
            key_id = "KEY1234567"
            key_file = "{key}"
            [relay]
            url = "https://api.example.com/push"
            secret = "the-servers-relay-secret"
            [[tenant]]
            id = "{a}"
            [tenant.relay]
            url = "https://a.example.com/push"
            secret = "tenant-a-relay-secret"
            [[tenant]]
            id = "{b}"
            placeholder = "Something happened"
            "#
        ))
        .unwrap();
        let t = Tenants::new(&config, &[a, b, c]).unwrap();
        let (server, own_a, own_b) = (&t.server, t.of(a), t.of(b));
        assert!(!same(own_a.relay.as_ref(), server.relay.as_ref()), "A's own relay");
        assert!(same(own_a.apns.as_ref(), server.apns.as_ref()), "the server's APNs for A");
        assert!(own_a.fcm.is_none() && own_a.webpush.is_none());
        assert!(same(own_b.relay.as_ref(), server.relay.as_ref()), "the server's relay for B");
        assert!(own_b.apns.is_some() && !same(own_b.apns.as_ref(), server.apns.as_ref()), "B's text needs its own");
        assert!(std::ptr::eq(t.of(c), server), "C has no entry");
        // The metrics name the kind of sender, whoever's it is.
        for tenant in [a, b, c] {
            assert_eq!(t.sender(tenant, "apns_sandbox"), "apns");
            assert_eq!(t.sender(tenant, "fcm"), "relay");
            assert_eq!(t.sender(tenant, "webpush"), "relay");
        }
        assert!(Tenants::new(&config, &[a, c]).is_err(), "B isn't a configured tenant");
    }

    #[test]
    fn a_tenant_may_have_a_way_the_server_lacks() {
        let a = TenantId::from_bytes([1; 16]);
        let config: NotifyConfig = toml::from_str(&format!(
            "[[tenant]]\nid = \"{a}\"\n[tenant.relay]\nurl = \"https://a.example.com/push\"\nsecret = \"tenant-a-relay-secret\"\n"
        ))
        .unwrap();
        let t = Tenants::new(&config, &[a]).unwrap();
        assert_eq!(t.sender(a, "fcm"), "relay");
        assert_eq!(t.sender(TenantId::from_bytes([2; 16]), "fcm"), "none", "nothing for the others");
    }

    #[test]
    fn backoff_doubles_up_to_ten_minutes() {
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(2), Duration::from_secs(4));
        assert_eq!(backoff(5), Duration::from_secs(32));
        assert_eq!(backoff(12), MAX_BACKOFF);
        assert_eq!(backoff(500), MAX_BACKOFF);
    }
}
