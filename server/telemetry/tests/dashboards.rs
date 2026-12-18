//! The shipped Grafana dashboard and Prometheus alert rules (deploy/observability) only name metrics the server
//! exports, so renaming a metric can't silently blank a panel or an alert.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use teisync_foundation::ErrorKind;
use teisync_telemetry::{FeedBacklog, NotifyBacklog};

/// The metric families the server exports, from the `# TYPE` lines of its OpenMetrics output. A labelled family
/// shows up only once it has a value, so one of each is recorded first.
fn families() -> BTreeSet<String> {
    let m = teisync_telemetry::metrics();
    let t = Duration::from_millis(3);
    m.snapshot_page(1);
    m.retention_pass(1, 1, false, t);
    m.retention_kv_expired(1);
    m.connection_opened();
    m.connection_closed("test");
    m.frame("in", 1);
    m.request("test", false, t);
    m.push_change("test");
    m.bus_lagged("test");
    m.bus_publish_failed();
    m.storage("test", t, Some(ErrorKind::Io));
    m.error(ErrorKind::Io);
    m.limited("test", "test");
    m.http("/test".into(), "GET", 500, t);
    m.file_request("test", true);
    m.file_objects("test", 1);
    m.file_committed(1);
    m.file_gc("test", 1);
    m.event_backlog("test", FeedBacklog { pending: 1, dead: 1, oldest_secs: 1 });
    m.event_delivery("test", 1, false, t);
    m.events_acked("test", 1);
    m.events_dead_lettered("test", 1);
    m.events_dropped("test", 1);
    m.storage_size(&teisync_storage::storage_size(1, [("changes".to_owned(), 1, 1)]));
    m.notify_queued("test", "test");
    m.notify_push("test", "test", "test", t);
    m.notify_delivered("test", t);
    m.notify_given_up("test", "test", 1);
    m.notify_throttled(1);
    m.notify_scheduled_fired("test");
    m.notify_backlog(NotifyBacklog::default());
    m.encode()
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE "))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// Every `teisync_*` series name in `text`.
fn series(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find("teisync_") {
        // Skip words that merely contain it (a dashboard uid, a job name).
        let before = rest[..at].chars().next_back();
        let tail = &rest[at..];
        let end = tail.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(tail.len());
        if !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            out.insert(tail[..end].to_owned());
        }
        rest = &tail[end..];
    }
    out
}

/// The family a series belongs to: counters add `_total`, histograms `_bucket`, `_sum` and `_count`.
fn family(series: &str, families: &BTreeSet<String>) -> Option<String> {
    [series, series.trim_end_matches("_total")]
        .into_iter()
        .chain(["_bucket", "_sum", "_count"].iter().filter_map(|s| series.strip_suffix(s)))
        .find(|f| families.contains(*f))
        .map(str::to_owned)
}

fn check(file: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/observability").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let families = families();
    let names = series(&text);
    assert!(!names.is_empty(), "{file} names no teisync metric");
    let unknown: Vec<_> = names.iter().filter(|s| family(s, &families).is_none()).collect();
    assert!(unknown.is_empty(), "{file} names metrics the server doesn't export: {unknown:?}\nexported: {families:?}");
}

#[test]
fn the_dashboard_names_only_exported_metrics() {
    check("grafana/dashboards/teisync.json");
}

#[test]
fn the_alert_rules_name_only_exported_metrics() {
    check("alerts.yml");
}
