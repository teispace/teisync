//! The event worker (design §8.5): posts each webhook feed's events to its URL, signed, retrying with backoff until
//! they are taken or run out of attempts; keeps the feeds and their backlogs fresh in the core, so a full feed
//! drops or blocks; deletes old delivered events and dead letters; and reports each feed's backlog as metrics and
//! warnings.
//!
//! Every node runs one. Leases are exclusive, so nodes share a feed's events between them; a lease never hands out
//! an event while an earlier one of its space is still out, so each space's events arrive in order.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::Sha256;
use teisync_foundation::Clock;
use teisync_server_core::events::{Feed, Origin, cloud_event, render};
use teisync_server_core::{Events, FeedKind, FeedSpec, Format};
use teisync_storage::{FeedId, FeedStats, OutboxEvent, OutboxPos, SyncStore};
use teisync_telemetry::{FeedBacklog, metrics};
use tracing::{info, warn};

use crate::BoxError;
use crate::config::{EventsConfig, FeedConfig};

/// The header that carries a post's older signature: `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">` with
/// the current secret only (receivers of this header expect one `v1`). Deprecated for the Standard Webhooks headers,
/// which carry a rotation's old secrets too; a feed turns it off with `teisync_signature = false`.
pub(crate) const SIGNATURE: &str = "teisync-signature";
/// The header that names the feed a post is for.
pub(crate) const FEED: &str = "teisync-feed";
/// Standard Webhooks (<https://www.standardwebhooks.com>): the post's id, the same on every retry of the same events.
pub(crate) const WEBHOOK_ID: &str = "webhook-id";
/// Standard Webhooks: when it was sent, in Unix seconds.
pub(crate) const WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";
/// Standard Webhooks: `v1,<base64 HMAC-SHA256 of "<id>.<timestamp>.<body>">`, one per live secret, space-separated.
pub(crate) const WEBHOOK_SIGNATURE: &str = "webhook-signature";
/// The most posts at once of a one-event format (one per space; each space's events go in order).
const PARALLEL_POSTS: usize = 16;
/// Events deleted per purge call.
const PURGE_BATCH: u32 = 10_000;
/// How often delivered events and dead letters past their retention are deleted.
const PURGE_EVERY: Duration = Duration::from_secs(60);

/// How the worker runs.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    poll: Duration,
    refresh: Duration,
    batch: u32,
    timeout: Duration,
    max_attempts: u32,
    max_backoff: Duration,
    retain_delivered: Duration,
    retain_dead: Duration,
    alert_after: Duration,
}

impl From<&EventsConfig> for Settings {
    fn from(c: &EventsConfig) -> Self {
        let poll = Duration::from_millis(c.poll_ms);
        Self {
            poll,
            // The backlog count is a query per node, so it runs less often than the lease when polling is fast.
            refresh: poll.clamp(Duration::from_millis(200), Duration::from_secs(5)),
            batch: c.batch,
            timeout: Duration::from_secs(c.timeout_secs),
            max_attempts: c.max_attempts,
            max_backoff: Duration::from_secs(c.max_backoff_secs),
            retain_delivered: Duration::from_secs(c.retain_delivered_secs),
            retain_dead: Duration::from_secs(c.retain_dead_secs),
            alert_after: Duration::from_secs(c.alert_after_secs),
        }
    }
}

/// The signature header's value for `body`, posted at `t` (Unix seconds).
pub(crate) fn sign(secret: &[u8], t: u64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).unwrap_or_else(|_| unreachable!());
    mac.update(t.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig = mac.finalize().into_bytes();
    let mut out = format!("t={t},v1=");
    for b in sig {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The Standard Webhooks signing key of a feed secret: the decoded bytes of a `whsec_<base64>` secret, otherwise the
/// secret's own bytes (a library then takes it as `whsec_` followed by the secret in base64).
fn standard_key(secret: &str) -> Vec<u8> {
    use base64::Engine;
    secret
        .strip_prefix(teisync_server_core::events::WHSEC)
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .filter(|k| !k.is_empty())
        .unwrap_or_else(|| secret.as_bytes().to_vec())
}

/// The Standard Webhooks signature header's value: `v1,<base64 HMAC-SHA256 of "<id>.<t>.<body>">` for each
/// secret, space-separated, in order.
pub(crate) fn standard_sign(secrets: &[&str], id: &str, t: u64, body: &[u8]) -> String {
    use base64::Engine;
    let one = |secret: &str| {
        let key = standard_key(secret);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap_or_else(|_| unreachable!());
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(t.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        format!("v1,{}", base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()))
    };
    secrets.iter().map(|s| one(s)).collect::<Vec<_>>().join(" ")
}

/// A post's id: a digest of the feed and the events' positions, so a retry of the same events carries the same id
/// and a receiver can de-duplicate whole posts as well as events.
fn post_id(feed: &FeedId, events: &[OutboxEvent]) -> String {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(feed.0.as_bytes());
    for e in events {
        h.update(e.pos.0.to_be_bytes());
    }
    let d = h.finalize();
    let mut out = String::from("msg_");
    for b in &d[..16] {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// How long to wait before attempt `n + 1` after `n` failed ones: 1 s, doubling, at most `max`, less a random part
/// of up to half so retries from many events don't line up.
pub(crate) fn backoff(n: u32, max: Duration) -> Duration {
    let full = Duration::from_secs(1u64 << n.saturating_sub(1).min(30)).min(max);
    let jitter = getrandom::u64().unwrap_or(0) % (full.as_millis() as u64 / 2 + 1);
    full.saturating_sub(Duration::from_millis(jitter))
}

/// Writes the configuration's feeds to storage (as `origin = "config"`), replacing what was stored under their
/// names, and removes config feeds no longer listed (with their events).
pub(crate) async fn register<S: SyncStore>(
    store: &S,
    feeds: &[FeedConfig],
    ledger: bool,
    now_ms: i64,
) -> Result<(), BoxError> {
    let stored = store.feeds().await?;
    // The deletion ledger's own feed, while there is a file store to keep the ledger in.
    if ledger {
        store
            .feed_put(&FeedId(crate::ledger::FEED.to_owned()), &serde_json::to_string(&crate::ledger::spec())?, now_ms)
            .await?;
    }
    for f in feeds {
        let spec = f.spec()?;
        let id = FeedId(f.name.clone());
        let before = stored.iter().find(|s| s.feed == id).and_then(|s| serde_json::from_str::<FeedSpec>(&s.spec).ok());
        if before.as_ref().is_some_and(|b| b.origin == Origin::Admin) {
            warn!(feed = f.name, "the configuration replaces a feed defined through the admin API");
        }
        // Its events were taken for its old tenant (or every tenant): they don't move to another.
        if before.as_ref().is_some_and(|b| b.tenant != spec.tenant) {
            store.feed_delete(&id).await?;
            warn!(feed = f.name, "an event feed's tenant changed; the events it held are dropped");
        }
        store.feed_put(&id, &serde_json::to_string(&spec)?, now_ms).await?;
    }
    for s in &stored {
        let from_config = serde_json::from_str::<FeedSpec>(&s.spec).is_ok_and(|spec| spec.origin == Origin::Config);
        let kept = feeds.iter().any(|f| f.name == s.feed.0) || (ledger && s.feed.0 == crate::ledger::FEED);
        if from_config && !kept {
            store.feed_delete(&s.feed).await?;
            warn!(feed = s.feed.0, "removed an event feed no longer in the configuration, with its events");
        }
    }
    Ok(())
}

/// Loads the stored feeds and their backlogs into the core; returns the feeds whose definitions don't parse.
pub(crate) async fn load<S: SyncStore>(store: &S, events: &Events) -> Result<Vec<(FeedId, String)>, BoxError> {
    let bad = events.set_feeds(&store.feeds().await?);
    events.set_backlog(&store.outbox_stats().await?);
    Ok(bad)
}

/// Registers the configured feeds, loads every feed into the core and starts the worker.
/// With the deletion ledger on, also the ledger replay a restore calls for, read before the worker can purge
/// anything (`ledger::due`).
pub(crate) async fn start<S: SyncStore>(
    store: &Arc<S>,
    config: &EventsConfig,
    ledger: bool,
    clock: &Arc<dyn Clock>,
) -> Result<(Arc<Events>, Option<crate::ledger::Due>), BoxError> {
    let due = crate::ledger::due_with(&**store, ledger).await?;
    let events = open(store, config, ledger, clock).await?;
    if !events.is_empty() {
        info!(feeds = events.feeds().len(), "event feeds on");
    }
    Worker::spawn(store.clone(), events.clone(), clock.clone(), config.into())?;
    Ok((events, due))
}

/// The feeds, registered and loaded, with no worker delivering them (a maintenance command writes events to the
/// outbox; the running server delivers them).
pub(crate) async fn open<S: SyncStore>(
    store: &Arc<S>,
    config: &EventsConfig,
    ledger: bool,
    clock: &Arc<dyn Clock>,
) -> Result<Arc<Events>, BoxError> {
    let events = Arc::new(Events::new(config.limits()));
    register(&**store, &config.feeds, ledger, clock.now_ms() as i64).await?;
    for (feed, why) in load(&**store, &events).await? {
        warn!(feed = feed.0, "an event feed's stored definition doesn't parse, so it is skipped: {why}");
    }
    Ok(events)
}

/// What the worker last saw of a feed, to warn on changes rather than on every round.
#[derive(Default)]
struct Watch {
    dropped: u64,
    dead: u64,
    full: bool,
    stale: bool,
    bad: bool,
    delivery: Option<tokio::task::JoinHandle<()>>,
}

/// The worker.
pub(crate) struct Worker<S> {
    store: Arc<S>,
    events: Arc<Events>,
    clock: Arc<dyn Clock>,
    client: reqwest::Client,
    s: Settings,
}

/// Events a post didn't deliver, and why.
type Failed = (Vec<OutboxEvent>, Failure);

/// A post that didn't go through.
struct Failure {
    /// Why, as kept with the events (the admin API shows it): with the start of the receiver's reply.
    error: String,
    /// Why, as logged: never the receiver's reply, which may echo the events' values back.
    logged: String,
    /// The receiver's `Retry-After`, in seconds.
    retry_after: Option<Duration>,
}

impl<S: SyncStore> Worker<S> {
    /// Starts the worker on its own task.
    pub(crate) fn spawn(
        store: Arc<S>,
        events: Arc<Events>,
        clock: Arc<dyn Clock>,
        s: Settings,
    ) -> Result<tokio::task::JoinHandle<()>, BoxError> {
        let client = reqwest::Client::builder()
            .user_agent(teisync_auth::USER_AGENT)
            .timeout(s.timeout)
            .connect_timeout(s.timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let w = Arc::new(Self { store, events, clock, client, s });
        Ok(tokio::spawn(w.run()))
    }

    fn now(&self) -> i64 {
        self.clock.now_ms() as i64
    }

    async fn run(self: Arc<Self>) {
        let mut watch: HashMap<FeedId, Watch> = HashMap::new();
        let mut purged: Option<Instant> = None;
        loop {
            self.refresh(&mut watch).await;
            if purged.is_none_or(|p| p.elapsed() >= PURGE_EVERY) {
                self.purge().await;
                purged = Some(Instant::now());
            }
            tokio::time::sleep(self.s.refresh).await;
        }
    }

    /// Reloads the feeds and their backlogs; starts delivery for new webhook feeds; reports and warns.
    async fn refresh(self: &Arc<Self>, watch: &mut HashMap<FeedId, Watch>) {
        let stored = match self.store.feeds().await {
            Ok(f) => f,
            Err(e) => return warn!("reading the event feeds: {e}"),
        };
        let bad = self.events.set_feeds(&stored);
        let stats = match self.store.outbox_stats().await {
            Ok(s) => s,
            Err(e) => return warn!("counting the event backlog: {e}"),
        };
        self.events.set_backlog(&stats);
        let now = self.now();
        let feeds = self.events.feeds();
        for (id, why) in &bad {
            let w = watch.entry(id.clone()).or_default();
            if !w.bad {
                warn!(feed = id.0, "an event feed's stored definition doesn't parse, so it is skipped: {why}");
                w.bad = true;
            }
        }
        for feed in feeds.iter() {
            let w = watch.entry(feed.id.clone()).or_default();
            w.bad = false;
            let st = stats
                .iter()
                .find(|s| s.feed == feed.id)
                .cloned()
                .unwrap_or_else(|| FeedStats { feed: feed.id.clone(), ..FeedStats::default() });
            self.report(feed, &st, now, w);
            let running = w.delivery.as_ref().is_some_and(|h| !h.is_finished());
            if feed.spec.kind == FeedKind::Webhook && !running {
                w.delivery = Some(tokio::spawn(self.clone().deliver(feed.id.clone())));
            }
        }
        watch.retain(|id, w| {
            let keep = feeds.iter().any(|f| f.id == *id) || bad.iter().any(|(b, _)| b == id);
            if !keep {
                if let Some(h) = w.delivery.take() {
                    h.abort();
                }
                metrics().forget_feed(&id.0);
                info!(feed = id.0, "event feed removed");
            }
            keep
        });
    }

    /// Metrics, and a warning when a feed fills, drops events, falls behind or gains dead letters.
    fn report(&self, feed: &Feed, st: &FeedStats, now: i64, w: &mut Watch) {
        let name = feed.id.0.as_str();
        let age = st.oldest_pending_ms.map_or(0, |t| (now - t).max(0) as u64 / 1000);
        metrics().event_backlog(name, FeedBacklog { pending: st.pending, dead: st.dead, oldest_secs: age });
        let dropped = feed.dropped();
        if dropped > w.dropped {
            metrics().events_dropped(name, dropped - w.dropped);
            warn!(feed = name, missed = dropped - w.dropped, "an event feed is full: it missed events");
        }
        w.dropped = dropped;
        if feed.is_full() != w.full {
            w.full = feed.is_full();
            if w.full {
                warn!(feed = name, pending = st.pending, on_full = ?feed.spec.on_full, "an event feed is full");
            } else {
                info!(feed = name, pending = st.pending, "an event feed has room again");
            }
        }
        let stale = age >= self.s.alert_after.as_secs();
        if stale != w.stale {
            w.stale = stale;
            if stale {
                warn!(feed = name, oldest_secs = age, pending = st.pending, "an event feed is falling behind");
            } else {
                info!(feed = name, "an event feed caught up");
            }
        }
        if st.dead > w.dead {
            warn!(feed = name, dead = st.dead, "an event feed has dead letters");
        }
        w.dead = st.dead;
    }

    /// Deletes delivered events and dead letters past their retention.
    async fn purge(&self) {
        let now = self.now();
        let delivered = now - self.s.retain_delivered.as_millis() as i64;
        let dead = now - self.s.retain_dead.as_millis() as i64;
        for feed in self.events.feeds().iter() {
            loop {
                match self.store.outbox_purge(&feed.id, delivered, dead, PURGE_BATCH).await {
                    Ok(n) if n == u64::from(PURGE_BATCH) => {}
                    Ok(_) => break,
                    Err(e) => {
                        warn!(feed = feed.id.0, "deleting old events: {e}");
                        break;
                    }
                }
            }
        }
    }

    /// Posts one webhook feed's events until the feed is gone or stops being a webhook.
    async fn deliver(self: Arc<Self>, id: FeedId) {
        // Long enough for a post to finish, so another node doesn't take the same events meanwhile.
        let lease_ms = (self.s.timeout * 2 + Duration::from_secs(5)).as_millis() as i64;
        let mut failures = 0u32;
        loop {
            let Some(feed) = self.events.feed(&id) else { return };
            if feed.spec.kind != FeedKind::Webhook {
                return;
            }
            // After a failure, one event at a time until the receiver takes one again.
            let limit = if failures > 0 { 1 } else { self.s.batch };
            let leased_at = Instant::now();
            let leased = match self.store.outbox_lease(&id, self.now(), lease_ms, limit).await {
                Ok(l) => l,
                Err(e) => {
                    warn!(feed = id.0, "leasing events: {e}");
                    tokio::time::sleep(self.s.poll).await;
                    continue;
                }
            };
            if leased.is_empty() {
                tokio::time::sleep(self.s.poll).await;
                continue;
            }
            let (delivered, failed) = if feed.spec.format.one_per_post() && leased.len() > 1 {
                // Start no post that could outlast the lease.
                let deadline = leased_at + Duration::from_millis(lease_ms as u64).saturating_sub(self.s.timeout * 2);
                self.post_each(&feed, leased, deadline).await
            } else {
                match self.post(&feed, &leased).await {
                    Ok(()) => (leased.iter().map(|e| e.pos).collect(), Vec::new()),
                    Err(f) => (Vec::new(), vec![(leased, f)]),
                }
            };
            // If this fails the lease runs out and the events go again: at least once.
            if !delivered.is_empty()
                && let Err(e) = self.store.outbox_ack(&id, &delivered, self.now()).await
            {
                warn!(feed = id.0, "acknowledging delivered events: {e}");
            }
            if failed.is_empty() {
                failures = 0;
                continue;
            }
            failures = failures.saturating_add(1);
            let mut pause = backoff(failures, self.s.max_backoff);
            for (events, f) in &failed {
                self.failed(&id, events, f).await;
                pause = pause.max(f.retry_after.unwrap_or_default());
                info!(feed = id.0, error = f.logged, pause_ms = pause.as_millis() as u64, "webhook post failed");
            }
            tokio::time::sleep(pause.min(self.s.max_backoff)).await;
        }
    }

    /// Posts leased events of a one-event format: each space's in order, several spaces at once, and none started
    /// after `deadline`, so every post ends within the lease. Returns the delivered positions and each failed event;
    /// a space's events after a failed (or unstarted) one stay leased and come again when the lease ends, behind it.
    async fn post_each(
        &self,
        feed: &Feed,
        leased: Vec<OutboxEvent>,
        deadline: Instant,
    ) -> (Vec<OutboxPos>, Vec<Failed>) {
        use futures_util::StreamExt;
        let mut spaces: Vec<Vec<OutboxEvent>> = Vec::new();
        for ev in leased {
            match spaces.iter_mut().find(|g| g[0].tenant == ev.tenant && g[0].space == ev.space) {
                Some(g) => g.push(ev),
                None => spaces.push(vec![ev]),
            }
        }
        let runs: Vec<(Vec<OutboxPos>, Option<Failed>)> = futures_util::stream::iter(spaces)
            .map(|events| async move {
                let mut done = Vec::new();
                for ev in events {
                    if Instant::now() >= deadline {
                        break;
                    }
                    match self.post(feed, std::slice::from_ref(&ev)).await {
                        Ok(()) => done.push(ev.pos),
                        Err(f) => return (done, Some((vec![ev], f))),
                    }
                }
                (done, None)
            })
            .buffer_unordered(PARALLEL_POSTS)
            .collect()
            .await;
        let mut delivered = Vec::new();
        let mut failed = Vec::new();
        for (done, f) in runs {
            delivered.extend(done);
            failed.extend(f);
        }
        (delivered, failed)
    }

    /// Schedules the failed events' next attempts, or gives up on those out of attempts.
    async fn failed(&self, id: &FeedId, leased: &[OutboxEvent], f: &Failure) {
        let now = self.now();
        let mut dead = Vec::new();
        for ev in leased {
            if ev.attempts >= self.s.max_attempts {
                dead.push(ev.pos);
                continue;
            }
            let wait = backoff(ev.attempts, self.s.max_backoff).max(f.retry_after.unwrap_or_default());
            let at = now + wait.as_millis() as i64;
            if let Err(e) = self.store.outbox_fail(id, &[ev.pos], Some(at), &f.error, now).await {
                warn!(feed = id.0, "scheduling a retry: {e}");
            }
        }
        if !dead.is_empty() {
            match self.store.outbox_fail(id, &dead, None, &f.error, now).await {
                Ok(_) => {
                    metrics().events_dead_lettered(&id.0, dead.len());
                    warn!(feed = id.0, events = dead.len(), error = f.logged, "events ran out of attempts");
                }
                Err(e) => warn!(feed = id.0, "giving up on events: {e}"),
            }
        }
    }

    /// One signed post of `events` to the feed's URL.
    async fn post(&self, feed: &Feed, events: &[OutboxEvent]) -> Result<(), Failure> {
        let fail = |error: String| Failure { logged: error.clone(), error, retry_after: None };
        let secrets = feed.spec.signing_secrets(self.now());
        let (Some(url), false) = (&feed.spec.url, secrets.is_empty()) else {
            return Err(fail("the feed has no url or secret".into()));
        };
        // Binary mode: the CloudEvent's attributes as headers (the signed body holds the same values).
        let mut ce_headers = Vec::new();
        let (body, content_type) = match (feed.spec.format, events) {
            (Format::Cloudevents, _) => {
                let list: Vec<_> = events.iter().map(cloud_event).collect();
                (serde_json::to_vec(&list), "application/cloudevents-batch+json")
            }
            (Format::CloudeventsStructured, [one]) => {
                (serde_json::to_vec(&cloud_event(one)), "application/cloudevents+json")
            }
            (Format::CloudeventsBinary, [one]) => {
                let ce = cloud_event(one);
                if let Some(attrs) = ce.as_object() {
                    for (k, v) in attrs.iter().filter(|(k, _)| !matches!(k.as_str(), "data" | "datacontenttype")) {
                        if let Some(v) = v.as_str() {
                            ce_headers.push((format!("ce-{k}"), v.to_owned()));
                        }
                    }
                }
                (serde_json::to_vec(&render(one, false)), "application/json")
            }
            (Format::CloudeventsStructured | Format::CloudeventsBinary, _) => {
                return Err(fail("a one-event format got several events".into()));
            }
            _ => {
                let list: Vec<_> = events.iter().map(|e| render(e, false)).collect();
                (serde_json::to_vec(&json!({ "events": list })), "application/json")
            }
        };
        let body = body.map_err(|e| fail(e.to_string()))?;
        let t = self.clock.now_ms() / 1000;
        let id = post_id(&feed.id, events);
        let started = Instant::now();
        let mut req = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header(WEBHOOK_ID, &id)
            .header(WEBHOOK_TIMESTAMP, t.to_string())
            .header(WEBHOOK_SIGNATURE, standard_sign(&secrets, &id, t, &body))
            .header(FEED, &feed.id.0);
        for (name, value) in &ce_headers {
            req = req.header(name.as_str(), value.as_str());
        }
        if feed.spec.teisync_signature {
            req = req.header(SIGNATURE, sign(secrets[0].as_bytes(), t, &body));
        }
        let sent = req.body(body).send().await;
        let result = match sent {
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) => {
                let status = r.status().as_u16();
                let retry_after = r
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                let text = r.text().await.unwrap_or_default();
                let text: String = text.chars().take(300).collect();
                Err(Failure { error: format!("HTTP {status}: {text}"), logged: format!("HTTP {status}"), retry_after })
            }
            Err(e) => {
                // The cause chain names what went wrong (refused, timed out, a TLS failure); never the URL.
                let e = e.without_url();
                let mut why = e.to_string();
                let mut cause = std::error::Error::source(&e);
                while let Some(c) = cause {
                    why.push_str(": ");
                    why.push_str(&c.to_string());
                    cause = c.source();
                }
                Err(fail(why))
            }
        };
        metrics().event_delivery(&feed.id.0, events.len(), result.is_ok(), started.elapsed());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_cover_the_time_and_the_body() {
        // HMAC-SHA256("a-secret-of-16-bytes", "1765000000.{}"), as Python's hmac module computes it.
        let s = sign(b"a-secret-of-16-bytes", 1_765_000_000, b"{}");
        assert_eq!(s, "t=1765000000,v1=a9b55e75c1368d112f39f43047edde62bd13985487945ff57fada7701e72a62f");
        assert_ne!(s, sign(b"a-secret-of-16-bytes", 1_765_000_001, b"{}"));
        assert_ne!(s, sign(b"a-secret-of-16-bytes", 1_765_000_000, b"{ }"));
        assert_ne!(s, sign(b"another-secret-of-16", 1_765_000_000, b"{}"));
    }

    #[test]
    fn standard_webhooks_signatures_match_the_spec() {
        // The Standard Webhooks specification's example: secret, id, timestamp, body and signature.
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let body = br#"{"test": 2432232314}"#;
        let sig = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
        assert_eq!(standard_sign(&[secret], "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, body), sig);
        // Several secrets: their signatures, space-separated, in order.
        let other = standard_sign(&["a-secret-of-16-bytes"], "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, body);
        assert_eq!(
            standard_sign(&[secret, "a-secret-of-16-bytes"], "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, body),
            format!("{sig} {other}")
        );
        // Any other secret is used as it is.
        assert_eq!(standard_key("a-secret-of-16-bytes"), b"a-secret-of-16-bytes");
        assert_eq!(standard_key("whsec_not base64!"), b"whsec_not base64!");
    }

    #[test]
    fn a_post_id_names_its_events() {
        let ev = |pos| OutboxEvent {
            pos: OutboxPos(pos),
            feed: FeedId("f".into()),
            tenant: teisync_foundation::TenantId::default(),
            space: teisync_foundation::SpaceId::default(),
            seq: teisync_foundation::Seq(0),
            created_ms: 0,
            state: teisync_storage::OutboxState::Pending,
            attempts: 0,
            last_error: None,
            payload: Vec::new(),
        };
        let f = FeedId("f".into());
        let id = post_id(&f, &[ev(1), ev(2)]);
        assert!(id.starts_with("msg_") && id.len() == 36, "{id}");
        assert_eq!(id, post_id(&f, &[ev(1), ev(2)]));
        assert_ne!(id, post_id(&f, &[ev(1), ev(3)]));
        assert_ne!(id, post_id(&FeedId("g".into()), &[ev(1), ev(2)]));
    }

    #[test]
    fn backoff_doubles_up_to_the_cap_with_jitter() {
        let max = Duration::from_secs(3600);
        for (n, full) in [(1, 1), (2, 2), (3, 4), (10, 512), (13, 3600), (40, 3600)] {
            for _ in 0..20 {
                let d = backoff(n, max);
                assert!(d <= Duration::from_secs(full) && d >= Duration::from_millis(full * 500), "{n}: {d:?}");
            }
        }
        assert!(backoff(5, Duration::from_secs(3)) <= Duration::from_secs(3));
    }
}
