# Metrics and dashboards

The server serves Prometheus metrics (OpenMetrics text) at `/metrics` on its metrics listener (`[metrics] listen`,
or `TEISYNC_METRICS_LISTEN`), apart from the public API. The same listener answers `/healthz` (the process is up) and
`/readyz` (storage answers; drained during shutdown; the bus is reported in the body, not required).

Labels are small fixed sets (operations, outcomes, error kinds, route templates, table names, push senders and
notification classes, the event feed names the operator chose), never ids or values, so the number of series doesn't grow with users or data, and no private
value can reach a metric. What logs and traces may carry is listed by field class in the
[security model](security-model.md#69-logs-metrics-and-traces-193).

## Running Prometheus and Grafana

`deploy/observability` holds a Prometheus configuration with [alert rules](../deploy/observability/alerts.yml) and a
Grafana dashboard, provisioned for you by the compose profile:

```sh
docker compose -f deploy/compose.yml --profile observability up --build
# Prometheus: http://127.0.0.1:9090 (Alerts tab), Grafana: http://127.0.0.1:3000 (dashboards, teisync folder)
```

With your own Prometheus, copy the `teisync` scrape job (one target per server node) and `alerts.yml`, and import
`grafana/dashboards/teisync.json` into Grafana (it asks for a Prometheus data source). The alert thresholds are
starting points. A test in `server/telemetry` checks that the dashboard and the rules name only metrics the server
exports.

## Reference

Every name is prefixed `teisync_`. Counters end in `_total`; histograms have `_bucket`, `_sum` and `_count`.

### Sync

| Metric | Type | Labels | What |
|---|---|---|---|
| `connections_open` | gauge | | Open sync connections. A device holds one while it syncs, so across nodes this is close to the number of connected devices (see below) |
| `connections_opened_total` | counter | | Connections that completed the handshake |
| `connections_closed_total` | counter | `reason` | Connections closed |
| `frames_total` | counter | `direction` (`in`, `out`) | Sync frames |
| `frame_bytes_total` | counter | `direction` | Sync frame bytes |
| `requests_total` | counter | `op`, `outcome` (`ok`, `error`) | Sync requests |
| `request_seconds` | histogram | `op` | Sync request latency (0.5 ms to 16 s) |
| `push_changes_total` | counter | `outcome` | Pushed changes |
| `push_group` | histogram | | Pushes that shared each push's commit (1: alone; group commit, design §4.5) |
| `errors_total` | counter | `kind` | Errors and refusals sent to clients, by error kind |
| `limited_total` | counter | `op`, `scope` | Requests refused by a rate limit (`op`: `push`, `pull`, `subscribe`, `http`, `invite`, `notify`, `share`, `connect`, `admin`; `scope`: `ip`, `connection`, `device`, `account`, `tenant`) |
| `rate_limited_total` | counter | `scope`, `route` | The same refusals by route: an HTTP route template (`/v1/devices`) or `sync:push`, `sync:pull`, `sync:subscribe`, `sync:connect`; never an id |
| `rate_limit_fallback_total` | counter | | Requests judged by the node's own buckets because the cluster's (Valkey) didn't answer within `limits.cluster_timeout_ms`; limits then hold per node (§8.3) |
| `api_key_auth_total` | counter | `result` (`ok`, `unknown`, `ended`, `wrong_secret`, `unavailable`) | Sign-ins with an API key (#191), on sync and HTTP; never labelled by key. A rise in `wrong_secret` or `unknown` is someone guessing |
| `support_auth_total` | counter | `result` (as `api_key_auth_total`) | Sign-ins with support access acting for a user (#191); never labelled by request |
| `plan_limited_total` | counter | `scope` (`space`, `account`), `limit` (`bytes`, `records`, `spaces`) | Changes and new spaces held back by a limit the app's backend set (§8.3): bytes wait on the device, records and spaces are refused for good |
| `snapshot_pages_total` | counter | | Bootstrap snapshot pages sent to devices behind the floor |
| `snapshot_records_total` | counter | | Records and kv entries in those pages |

### Memory for reads

| Metric | Type | Labels | What |
|---|---|---|---|
| `read_reserved_bytes` | gauge | `pool` (`accounts`, `backend`) | Memory held for reads and for answers the socket hasn't taken yet (design §8.4); at most `limits.read_memory_bytes` in all, but for single records larger than a page |
| `read_wait_seconds` | histogram | | How long a read that found no memory free waited, whether it got some or not (0.5 ms to 16 s) |
| `read_refused_total` | counter | `scope` (`account`, `node`, `backend`) | Reads refused after `limits.read_wait_ms`: the account's own reads held its share, all accounts together held theirs, or the admin API's did |

### HTTP and files

| Metric | Type | Labels | What |
|---|---|---|---|
| `http_requests_total` | counter | `route`, `method`, `status` | HTTP requests, by route template |
| `http_request_seconds` | histogram | `route` | HTTP latency |
| `file_requests_total` | counter | `op`, `outcome` | File API requests |
| `file_objects_total` | counter | `op` | File objects presigned or checked |
| `file_committed_bytes_total` | counter | | File bytes committed to spaces |
| `file_gc_total` | counter | `result` | File garbage collection: purged holds, deleted files, failures |

### Storage and retention

| Metric | Type | Labels | What |
|---|---|---|---|
| `storage_seconds` | histogram | `op` | Latency of every storage call |
| `storage_errors_total` | counter | `op`, `kind` | Storage calls that failed |
| `storage_retries_total` | counter | `op` | Transactions run again after losing a deadlock (Postgres and MySQL) |
| `storage_retries_exhausted_total` | counter | `op` | Transactions that lost a deadlock on their last attempt and were answered with `retry` |
| `retention_pruned_changes_total` | counter | | Changes dropped from logs past the history window |
| `retention_passes_total` | counter | `outcome` | Retention passes |
| `retention_pass_seconds` | histogram | | How long a pass took |
| `storage_database_bytes` | gauge | | The database's size on disk, as last sampled |
| `storage_table_rows` | gauge | `table` | Rows in each table that grows with use, as last sampled |
| `storage_table_bytes` | gauge | `table` | Bytes on disk of each such table, indexes included, as last sampled |

The `storage_*` gauges are sampled every `[metrics] storage_size_secs` (300 by default, 0 turns them off) while the
metrics listener is on, and once at start. `table` is one of `changes` (the change logs), `records`, `series`,
`bucket_rows` (sync-rule buckets), `key_events` (private spaces' key logs) and `outbox` (events for the app's
backend). Postgres answers from its statistics (`pg_stat_user_tables.n_live_tup`, `pg_total_relation_size`,
`pg_database_size`) and MySQL from `information_schema.TABLES`, so neither reads a table and their row counts are
estimates; SQLite counts the rows and sums the tables' pages (`dbstat`) on a connection of its own, which is fine at
the sizes SQLite serves. Every node samples the same database: take the `max` across nodes, not the sum.

### Events for the app's backend

| Metric | Type | Labels | What |
|---|---|---|---|
| `events_pending` | gauge | `feed` | Undelivered events |
| `events_dead` | gauge | `feed` | Dead letters |
| `events_oldest_pending_seconds` | gauge | `feed` | Age of the oldest undelivered event |
| `events_delivered_total` | counter | `feed` | Events delivered |
| `events_delivery_failures_total` | counter | `feed` | Deliveries that failed |
| `events_dead_lettered_total` | counter | `feed` | Events that ran out of attempts |
| `events_dropped_total` | counter | `feed` | Events a full feed missed |
| `event_delivery_seconds` | histogram | `feed` | Webhook delivery latency |

### Push notifications

| Metric | Type | Labels | What |
|---|---|---|---|
| `notify_queued_total` | counter | `source` (`member`, `backend`, `scheduled`), `class` | Notifications queued for the notify worker |
| `notify_pushes_total` | counter | `sender`, `class`, `outcome` | Push attempts: one notification to one target |
| `notify_send_seconds` | histogram | `sender` | How long one send took (0.5 ms to 16 s) |
| `notify_delivery_seconds` | histogram | `class` | From queued to taken by the platform, retries included (50 ms to 1.8 h) |
| `notify_given_up_total` | counter | `sender`, `class` | Pushes still failing at a notification's last attempt (`[notify] max_attempts`) |
| `notify_throttled_total` | counter | | Background pushes held back: a device is woken at most once every 15 minutes |
| `notify_jobs_pending` | gauge | | Notifications waiting: queued, in flight or due for a retry, as last sampled |
| `notify_oldest_pending_seconds` | gauge | | Age of the oldest of them, as last sampled; it grows while a push is retried |
| `notify_jobs_overdue_seconds` | gauge | | How far past its due time (queued, or its retry's backoff over) the earliest of them is, as last sampled (0 when none is late): a healthy worker keeps it near 0 |
| `notify_scheduled_armed` | gauge | | Scheduled notifications armed (dead-man and check-in timers), as last sampled |
| `notify_scheduled_overdue_seconds` | gauge | | How far past its due time the earliest timer is, as last sampled (0 when none is late) |
| `notify_scheduled_fired_total` | counter | `result` | Timers the timer loop handled |
| `tenants` | gauge | `residency` (the operator's labels, `none` when unlabelled) | Configured tenants per residency label, set at startup (#198) |

`sender` is who sent the push: `apns`, `fcm`, `webpush`, `relay` (the app's backend), or `none` when nothing is configured for
the target's platform (such pushes fail at once). `class` is the notification's class: `critical`,
`time_sensitive`, `normal` or `background`. `outcome` is `sent` (the platform took it), `retry` (it will be tried
again: 429, 5xx, a timeout, a refused provider token), `failed` (it never will be, as it is) or `gone` (the platform
says the target no longer exists, and it is forgotten). `result` is `sent` (the notification was queued),
`dropped` (its account is no longer an active member, or nobody is left to reach), `moved` (extended, re-armed or
cancelled since the loop leased it) or `error` (a storage error: it fires when its lease ends, 30 s later).

The gauges are sampled every 15 s while the metrics listener and `[notify]` are on. Every node samples the same
database: take the `max` across nodes. Labels never carry push tokens, ids, payloads or what a platform answered
(see [§6.9](security-model.md#69-logs-metrics-and-traces-193)).

### Bus

| Metric | Type | Labels | What |
|---|---|---|---|
| `bus_lagged_total` | counter | `topic` | Deliveries lost to lag (devices then catch up from the log) |
| `bus_publish_errors_total` | counter | | Publishes of changes and access changes that failed: Valkey is away, and live updates between nodes wait for it (alert `TeisyncBusPublishFailing`) |

## Useful queries

```promql
# Sync p95 latency, by operation
histogram_quantile(0.95, sum by (le, op) (rate(teisync_request_seconds_bucket[5m])))
# Connected devices across nodes (connections: a device that just moved nodes may count twice for a moment)
sum(teisync_connections_open)
# Share of failed sync requests
sum(rate(teisync_requests_total{outcome="error"}[5m])) / sum(rate(teisync_requests_total[5m]))
# Storage p95, by operation
histogram_quantile(0.95, sum by (le, op) (rate(teisync_storage_seconds_bucket[5m])))
# Deadlocks run again, and the ones that still lost (answered 503 retry), by operation
sum by (op) (rate(teisync_storage_retries_total[5m]))
sum by (op) (rate(teisync_storage_retries_exhausted_total[5m]))
# Share of push attempts that failed or will be retried, by sender
sum by (sender) (rate(teisync_notify_pushes_total{outcome=~"failed|retry"}[15m]))
  / sum by (sender) (rate(teisync_notify_pushes_total[15m]))
# Notification delivery p95 (queued to taken by the platform), by class
histogram_quantile(0.95, sum by (le, class) (rate(teisync_notify_delivery_seconds_bucket[5m])))
# Database growth per day, and the change log's share of the database
deriv(max(teisync_storage_database_bytes)[1d:5m]) * 86400
max(teisync_storage_table_bytes{table="changes"}) / max(teisync_storage_database_bytes)
```

Connected devices are counted as connections: the gateway doesn't keep a set of device ids per node, and summing
per-node distinct counts would count the same thing. A device syncs over one connection, so the two differ only
while a device reconnects to another node and the old connection hasn't timed out yet.

## OpenTelemetry

Traces: a server built with `--features otel` sends its spans over OTLP/HTTP to the collector in `[otel] endpoint`
(see `deploy/teisync.example.toml`). Spans carry what the logs carry: connection and request ids, operations, route
templates, never private values.

Metrics: `/metrics` is the one source; there is no OTLP metrics exporter. To put the metrics in an OpenTelemetry
pipeline, scrape `/metrics` with the collector's `prometheus` receiver (in the collector's contrib distribution)
and export them wherever the pipeline goes:

```yaml
receivers:
  prometheus:
    config:
      scrape_configs:
        - job_name: teisync
          scrape_interval: 15s
          static_configs:
            - targets: ["teisync-1:9464", "teisync-2:9464"]  # every node's [metrics] listen
exporters:
  otlphttp:
    endpoint: https://otlp.example.com
service:
  pipelines:
    metrics:
      receivers: [prometheus]
      exporters: [otlphttp]
```

Depending on its settings, the receiver may normalise names (dropping `_total` or a unit suffix); the dashboard and
the alert rules here expect the names as `/metrics` serves them, so point them at a backend that keeps those names
or adjust the queries.
