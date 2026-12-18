//! The server's Prometheus metrics: one process-wide set, encoded in the OpenMetrics text format.
//!
//! Labels are small fixed sets (operations, outcomes, error kinds, route templates, the operator's event feed
//! names), never ids or values (design §8.1), so a series count never grows with users or data.

use std::borrow::Cow;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::{Registry, Unit};
use teisync_foundation::ErrorKind;
use teisync_storage::StorageSize;

type L1 = [(&'static str, &'static str); 1];
type L2 = [(&'static str, &'static str); 2];
type Http = [(&'static str, Cow<'static, str>); 3];
type Route = [(&'static str, Cow<'static, str>); 1];
/// An event feed's name: the operator names feeds, a handful per deployment.
type FeedL = [(&'static str, Cow<'static, str>); 1];
type Timings<L> = Family<L, Histogram, fn() -> Histogram>;

/// Latency buckets: 0.5 ms to about 16 s.
fn latency() -> Histogram {
    Histogram::new(exponential_buckets(0.0005, 2.0, 16))
}

/// Every metric the server keeps.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    connections_open: Gauge,
    connections_opened: Counter,
    connections_closed: Family<L1, Counter>,
    frames: Family<L1, Counter>,
    frame_bytes: Family<L1, Counter>,
    requests: Family<L2, Counter>,
    request_seconds: Timings<L1>,
    push_changes: Family<L1, Counter>,
    bus_lagged: Family<L1, Counter>,
    bus_publish_errors: Counter,
    storage_seconds: Timings<L1>,
    storage_errors: Family<L2, Counter>,
    storage_database_bytes: Gauge,
    storage_table_rows: Family<L1, Gauge>,
    storage_table_bytes: Family<L1, Gauge>,
    errors: Family<L1, Counter>,
    limited: Family<L2, Counter>,
    http_requests: Family<Http, Counter>,
    http_seconds: Timings<Route>,
    files: Family<L2, Counter>,
    file_objects: Family<L1, Counter>,
    file_bytes: Counter,
    file_gc: Family<L1, Counter>,
    events_pending: Family<FeedL, Gauge>,
    events_dead: Family<FeedL, Gauge>,
    events_oldest: Family<FeedL, Gauge>,
    events_delivered: Family<FeedL, Counter>,
    events_failed: Family<FeedL, Counter>,
    events_dead_lettered: Family<FeedL, Counter>,
    events_dropped: Family<FeedL, Counter>,
    event_delivery_seconds: Timings<FeedL>,
    snapshot_pages: Counter,
    snapshot_records: Counter,
    retention_pruned: Counter,
    retention_expired: Counter,
    retention_expired_kv: Counter,
    retention_passes: Family<L1, Counter>,
    retention_pass_seconds: Histogram,
}

static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::new);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The process's metrics.
pub fn metrics() -> &'static Metrics {
    &METRICS
}

/// A process-unique id for a connection or a request, for log correlation (never a metric label).
pub fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Whether a result went through.
const fn outcome(ok: bool) -> &'static str {
    if ok { "ok" } else { "error" }
}

impl Metrics {
    #[allow(clippy::too_many_lines)] // one registration per metric, with its help text
    fn new() -> Self {
        let mut registry = Registry::with_prefix("teisync");
        let m = Self {
            registry: Registry::default(),
            connections_open: Gauge::default(),
            connections_opened: Counter::default(),
            connections_closed: Family::default(),
            frames: Family::default(),
            frame_bytes: Family::default(),
            requests: Family::default(),
            request_seconds: Family::new_with_constructor(latency),
            push_changes: Family::default(),
            bus_lagged: Family::default(),
            bus_publish_errors: Counter::default(),
            storage_seconds: Family::new_with_constructor(latency),
            storage_errors: Family::default(),
            storage_database_bytes: Gauge::default(),
            storage_table_rows: Family::default(),
            storage_table_bytes: Family::default(),
            errors: Family::default(),
            limited: Family::default(),
            http_requests: Family::default(),
            http_seconds: Family::new_with_constructor(latency),
            files: Family::default(),
            file_objects: Family::default(),
            file_bytes: Counter::default(),
            file_gc: Family::default(),
            events_pending: Family::default(),
            events_dead: Family::default(),
            events_oldest: Family::default(),
            events_delivered: Family::default(),
            events_failed: Family::default(),
            events_dead_lettered: Family::default(),
            events_dropped: Family::default(),
            event_delivery_seconds: Family::new_with_constructor(latency),
            snapshot_pages: Counter::default(),
            snapshot_records: Counter::default(),
            retention_pruned: Counter::default(),
            retention_expired: Counter::default(),
            retention_expired_kv: Counter::default(),
            retention_passes: Family::default(),
            retention_pass_seconds: Histogram::new(exponential_buckets(0.01, 2.0, 16)),
        };
        let r = &mut registry;
        r.register("connections_open", "Open sync connections", m.connections_open.clone());
        r.register("connections_opened", "Sync connections that completed the handshake", m.connections_opened.clone());
        r.register("connections_closed", "Sync connections closed, by reason", m.connections_closed.clone());
        r.register("frames", "Sync frames, by direction (in, out)", m.frames.clone());
        r.register_with_unit("frame", "Sync frame bytes, by direction", Unit::Bytes, m.frame_bytes.clone());
        r.register("requests", "Sync requests, by operation and outcome", m.requests.clone());
        r.register_with_unit("request", "Sync request latency, by operation", Unit::Seconds, m.request_seconds.clone());
        r.register("push_changes", "Pushed changes, by outcome", m.push_changes.clone());
        r.register("bus_lagged", "Bus deliveries lost to lag, by topic kind", m.bus_lagged.clone());
        r.register("bus_publish_errors", "Bus publishes that failed", m.bus_publish_errors.clone());
        r.register_with_unit("storage", "Storage call latency, by operation", Unit::Seconds, m.storage_seconds.clone());
        r.register("storage_errors", "Storage calls that failed, by operation and kind", m.storage_errors.clone());
        r.register_with_unit(
            "storage_database",
            "The database's size on disk, as last sampled",
            Unit::Bytes,
            m.storage_database_bytes.clone(),
        );
        r.register(
            "storage_table_rows",
            "Rows in the tables that grow with use, by table, as last sampled (estimates on Postgres and MySQL)",
            m.storage_table_rows.clone(),
        );
        r.register_with_unit(
            "storage_table",
            "Bytes on disk of the tables that grow with use, indexes included, by table, as last sampled",
            Unit::Bytes,
            m.storage_table_bytes.clone(),
        );
        r.register("errors", "Errors and refusals sent to clients, by kind", m.errors.clone());
        r.register("limited", "Requests refused by a rate limit, by operation and scope", m.limited.clone());
        r.register("http_requests", "HTTP requests, by route, method and status", m.http_requests.clone());
        r.register_with_unit("http_request", "HTTP request latency, by route", Unit::Seconds, m.http_seconds.clone());
        r.register("file_requests", "File API requests, by operation and outcome", m.files.clone());
        r.register("file_objects", "File objects presigned or checked, by operation", m.file_objects.clone());
        r.register_with_unit("file_committed", "File bytes committed to spaces", Unit::Bytes, m.file_bytes.clone());
        r.register(
            "file_gc",
            "Garbage collection of files, by result (purged holds, deleted files, failures)",
            m.file_gc.clone(),
        );
        r.register("events_pending", "Undelivered events, by feed", m.events_pending.clone());
        r.register("events_dead", "Events given up on (dead letters), by feed", m.events_dead.clone());
        r.register_with_unit(
            "events_oldest_pending",
            "Age of the oldest undelivered event, by feed",
            Unit::Seconds,
            m.events_oldest.clone(),
        );
        r.register("events_delivered", "Events delivered, by feed", m.events_delivered.clone());
        r.register("events_delivery_failures", "Events whose delivery failed, by feed", m.events_failed.clone());
        r.register("events_dead_lettered", "Events that ran out of attempts, by feed", m.events_dead_lettered.clone());
        r.register("events_dropped", "Events a full feed missed, by feed", m.events_dropped.clone());
        r.register_with_unit(
            "event_delivery",
            "Webhook delivery latency, by feed",
            Unit::Seconds,
            m.event_delivery_seconds.clone(),
        );
        r.register(
            "snapshot_pages",
            "Bootstrap snapshot pages sent to devices behind the floor",
            m.snapshot_pages.clone(),
        );
        r.register(
            "snapshot_records",
            "Records and kv entries sent in bootstrap snapshot pages",
            m.snapshot_records.clone(),
        );
        r.register(
            "retention_pruned_changes",
            "Changes dropped from logs past the history window",
            m.retention_pruned.clone(),
        );
        r.register(
            "retention_expired_records",
            "Records expired from Trash under their collection's retention_days",
            m.retention_expired.clone(),
        );
        r.register(
            "retention_expired_kv_entries",
            "Entries of kv collections with log = latest dropped from logs once their ttl_ms passed",
            m.retention_expired_kv.clone(),
        );
        r.register("retention_passes", "Retention passes, by outcome", m.retention_passes.clone());
        r.register_with_unit(
            "retention_pass",
            "How long a retention pass took",
            Unit::Seconds,
            m.retention_pass_seconds.clone(),
        );
        Self { registry, ..m }
    }

    /// The metrics in the OpenMetrics text format.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        // Writing to a String can't fail.
        let _ = encode(&mut out, &self.registry);
        out
    }

    /// One bootstrap snapshot page with `records` records and kv entries went to a device.
    pub fn snapshot_page(&self, records: usize) {
        self.snapshot_pages.inc();
        self.snapshot_records.inc_by(records as u64);
    }

    /// A retention pass ended: how many changes it dropped, how many records it expired from Trash, and whether
    /// every space was handled.
    pub fn retention_pass(&self, pruned: u64, expired: u64, ok: bool, took: Duration) {
        self.retention_pruned.inc_by(pruned);
        self.retention_expired.inc_by(expired);
        self.retention_passes.get_or_create(&[("outcome", outcome(ok))]).inc();
        self.retention_pass_seconds.observe(took.as_secs_f64());
    }

    /// A retention pass dropped `n` lapsed entries of kv collections that keep only their latest entries.
    pub fn retention_kv_expired(&self, n: u64) {
        self.retention_expired_kv.inc_by(n);
    }

    /// A connection completed its handshake.
    pub fn connection_opened(&self) {
        self.connections_opened.inc();
        self.connections_open.inc();
    }

    /// A connection that completed its handshake closed, for `reason` (a fixed word: `client`, `expired`…).
    pub fn connection_closed(&self, reason: &'static str) {
        self.connections_open.dec();
        self.connections_closed.get_or_create(&[("reason", reason)]).inc();
    }

    /// A frame of `bytes` went `direction` (`in` or `out`).
    pub fn frame(&self, direction: &'static str, bytes: usize) {
        let l = [("direction", direction)];
        self.frames.get_or_create(&l).inc();
        self.frame_bytes.get_or_create(&l).inc_by(bytes as u64);
    }

    /// A sync request (`push`, `pull`, `hello`…) finished.
    pub fn request(&self, op: &'static str, ok: bool, took: Duration) {
        self.requests.get_or_create(&[("op", op), ("outcome", outcome(ok))]).inc();
        self.request_seconds.get_or_create(&[("op", op)]).observe(took.as_secs_f64());
    }

    /// One pushed change's outcome (`accepted`, `rewritten`, `duplicate`, `rejected`, `later`).
    pub fn push_change(&self, outcome: &'static str) {
        self.push_changes.get_or_create(&[("outcome", outcome)]).inc();
    }

    /// A subscriber lost bus events on a topic of this kind (`space`, `account`, `window`).
    pub fn bus_lagged(&self, topic: &'static str) {
        self.bus_lagged.get_or_create(&[("topic", topic)]).inc();
    }

    /// A bus publish failed.
    pub fn bus_publish_failed(&self) {
        self.bus_publish_errors.inc();
    }

    /// A storage call finished; `error` is its kind when it failed.
    pub fn storage(&self, op: &'static str, took: Duration, error: Option<ErrorKind>) {
        self.storage_seconds.get_or_create(&[("op", op)]).observe(took.as_secs_f64());
        if let Some(kind) = error {
            self.storage_errors.get_or_create(&[("op", op), ("kind", kind.code())]).inc();
        }
    }

    /// The database's size, as just sampled.
    pub fn storage_size(&self, size: &StorageSize) {
        let g = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        self.storage_database_bytes.set(g(size.database_bytes));
        for t in &size.tables {
            let l = [("table", t.table)];
            self.storage_table_rows.get_or_create(&l).set(g(t.rows));
            self.storage_table_bytes.get_or_create(&l).set(g(t.bytes));
        }
    }

    /// An error or refusal of this kind went to a client.
    pub fn error(&self, kind: ErrorKind) {
        self.errors.get_or_create(&[("kind", kind.code())]).inc();
    }

    /// A rate limit refused an `op` request (`push`, `pull`, `subscribe`, `http`) in `scope` (`connection`,
    /// `account`, `tenant`).
    pub fn limited(&self, op: &'static str, scope: &'static str) {
        self.limited.get_or_create(&[("op", op), ("scope", scope)]).inc();
    }

    /// An HTTP request finished. `route` is the matched route template (`/v1/devices/{device}`), never a path.
    pub fn http(&self, route: Cow<'static, str>, method: &'static str, status: u16, took: Duration) {
        self.http_seconds.get_or_create(&[("route", route.clone())]).observe(took.as_secs_f64());
        let l = [("route", route), ("method", Cow::Borrowed(method)), ("status", Cow::Owned(status.to_string()))];
        self.http_requests.get_or_create(&l).inc();
    }

    /// A file API request (`upload`, `download`, `commit`) finished.
    pub fn file_request(&self, op: &'static str, ok: bool) {
        self.files.get_or_create(&[("op", op), ("outcome", outcome(ok))]).inc();
    }

    /// `n` file objects were presigned or checked for `op`.
    pub fn file_objects(&self, op: &'static str, n: usize) {
        self.file_objects.get_or_create(&[("op", op)]).inc_by(n as u64);
    }

    /// A file of `bytes` was committed to a space.
    pub fn file_committed(&self, bytes: u64) {
        self.file_bytes.inc_by(bytes);
    }

    /// Garbage collection did `n` of `what`: `purged` (released holds forgotten), `deleted` (files whose objects
    /// went) or `failed` (a file left for the next round).
    pub fn file_gc(&self, what: &'static str, n: u64) {
        if n > 0 {
            self.file_gc.get_or_create(&[("result", what)]).inc_by(n);
        }
    }
}

/// An event feed's backlog, as last counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedBacklog {
    /// Undelivered events.
    pub pending: u64,
    /// Dead letters.
    pub dead: u64,
    /// How old the oldest undelivered event is, in seconds.
    pub oldest_secs: u64,
}

impl Metrics {
    fn feed(feed: &str) -> FeedL {
        [("feed", Cow::Owned(feed.to_owned()))]
    }

    /// The feed's backlog, as counted now.
    pub fn event_backlog(&self, feed: &str, b: FeedBacklog) {
        let l = Self::feed(feed);
        self.events_pending.get_or_create(&l).set(b.pending as i64);
        self.events_dead.get_or_create(&l).set(b.dead as i64);
        self.events_oldest.get_or_create(&l).set(b.oldest_secs as i64);
    }

    /// A webhook post of `n` events to the feed finished in `took`; `ok` when the receiver took them.
    pub fn event_delivery(&self, feed: &str, n: usize, ok: bool, took: Duration) {
        let l = Self::feed(feed);
        self.event_delivery_seconds.get_or_create(&l).observe(took.as_secs_f64());
        let c = if ok { &self.events_delivered } else { &self.events_failed };
        c.get_or_create(&l).inc_by(n as u64);
    }

    /// `n` events were acknowledged through the pull API.
    pub fn events_acked(&self, feed: &str, n: usize) {
        self.events_delivered.get_or_create(&Self::feed(feed)).inc_by(n as u64);
    }

    /// `n` events of the feed ran out of attempts.
    pub fn events_dead_lettered(&self, feed: &str, n: usize) {
        self.events_dead_lettered.get_or_create(&Self::feed(feed)).inc_by(n as u64);
    }

    /// The feed missed `n` more events because it was full.
    pub fn events_dropped(&self, feed: &str, n: u64) {
        self.events_dropped.get_or_create(&Self::feed(feed)).inc_by(n);
    }

    /// The feed is gone: its series go too.
    pub fn forget_feed(&self, feed: &str) {
        let l = Self::feed(feed);
        self.events_pending.remove(&l);
        self.events_dead.remove(&l);
        self.events_oldest.remove(&l);
        self.events_delivered.remove(&l);
        self.events_failed.remove(&l);
        self.events_dead_lettered.remove(&l);
        self.events_dropped.remove(&l);
        self.event_delivery_seconds.remove(&l);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_encode_with_their_labels() {
        let m = metrics();
        m.connection_opened();
        m.frame("in", 10);
        m.request("push", true, Duration::from_millis(3));
        m.storage("begin_write", Duration::from_millis(1), Some(ErrorKind::Retry));
        m.error(ErrorKind::Quota);
        m.http(Cow::Borrowed("/v1/devices/{device}"), "DELETE", 204, Duration::from_millis(2));
        m.event_backlog("hooks", FeedBacklog { pending: 3, dead: 1, oldest_secs: 9 });
        m.event_delivery("hooks", 2, true, Duration::from_millis(4));
        m.event_delivery("hooks", 1, false, Duration::from_millis(4));
        m.events_dead_lettered("hooks", 1);
        m.events_dropped("hooks", 5);
        m.storage_size(&teisync_storage::storage_size(4096, [("changes".to_owned(), 7, 2048)]));
        m.event_backlog("gone", FeedBacklog::default());
        m.forget_feed("gone");
        let text = m.encode();
        assert!(!text.contains("feed=\"gone\""), "{text}");
        for line in [
            "teisync_connections_open ",
            "teisync_frames_total{direction=\"in\"}",
            "teisync_frame_bytes_total{direction=\"in\"}",
            "teisync_requests_total{op=\"push\",outcome=\"ok\"}",
            "teisync_request_seconds_bucket{le=",
            "teisync_storage_errors_total{op=\"begin_write\",kind=\"retry\"}",
            "teisync_errors_total{kind=\"quota\"}",
            "teisync_http_requests_total{route=\"/v1/devices/{device}\",method=\"DELETE\",status=\"204\"}",
            "teisync_events_pending{feed=\"hooks\"} 3",
            "teisync_events_dead{feed=\"hooks\"} 1",
            "teisync_events_oldest_pending_seconds{feed=\"hooks\"} 9",
            "teisync_events_delivered_total{feed=\"hooks\"} 2",
            "teisync_events_delivery_failures_total{feed=\"hooks\"} 1",
            "teisync_events_dead_lettered_total{feed=\"hooks\"} 1",
            "teisync_events_dropped_total{feed=\"hooks\"} 5",
            "teisync_event_delivery_seconds_count{feed=\"hooks\"} 2",
            "teisync_storage_database_bytes 4096",
            "teisync_storage_table_rows{table=\"changes\"} 7",
            "teisync_storage_table_bytes{table=\"changes\"} 2048",
            "teisync_storage_table_rows{table=\"outbox\"} 0",
        ] {
            assert!(text.contains(line), "{line} missing from:\n{text}");
        }
        assert!(next_id() < next_id());
    }
}
