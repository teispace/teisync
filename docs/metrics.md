# Metrics and dashboards

The server serves Prometheus metrics (OpenMetrics text) at `/metrics` on its metrics listener (`[metrics] listen`,
or `TEISYNC_METRICS_LISTEN`), apart from the public API. The same listener answers `/healthz` (the process is up) and
`/readyz` (storage answers; drained during shutdown).

Labels are small fixed sets (operations, outcomes, error kinds, route templates, the event feed names the operator
chose), never ids or values, so the number of series doesn't grow with users or data, and no private value can reach
a metric.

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
| `connections_open` | gauge | | Open sync connections |
| `connections_opened_total` | counter | | Connections that completed the handshake |
| `connections_closed_total` | counter | `reason` | Connections closed |
| `frames_total` | counter | `direction` (`in`, `out`) | Sync frames |
| `frame_bytes_total` | counter | `direction` | Sync frame bytes |
| `requests_total` | counter | `op`, `outcome` (`ok`, `error`) | Sync requests |
| `request_seconds` | histogram | `op` | Sync request latency (0.5 ms to 16 s) |
| `push_changes_total` | counter | `outcome` | Pushed changes |
| `errors_total` | counter | `kind` | Errors and refusals sent to clients, by error kind |
| `limited_total` | counter | `op`, `scope` | Requests refused by a rate limit |
| `snapshot_pages_total` | counter | | Bootstrap snapshot pages sent to devices behind the floor |
| `snapshot_records_total` | counter | | Records in those pages |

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
| `retention_pruned_changes_total` | counter | | Changes dropped from logs past the history window |
| `retention_passes_total` | counter | `outcome` | Retention passes |
| `retention_pass_seconds` | histogram | | How long a pass took |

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

### Bus

| Metric | Type | Labels | What |
|---|---|---|---|
| `bus_lagged_total` | counter | `topic` | Deliveries lost to lag (devices then catch up from the log) |
| `bus_publish_errors_total` | counter | | Publishes that failed |

## Useful queries

```promql
# Sync p95 latency, by operation
histogram_quantile(0.95, sum by (le, op) (rate(teisync_request_seconds_bucket[5m])))
# Connected devices across nodes
sum(teisync_connections_open)
# Share of failed sync requests
sum(rate(teisync_requests_total{outcome="error"}[5m])) / sum(rate(teisync_requests_total[5m]))
# Storage p95, by operation
histogram_quantile(0.95, sum by (le, op) (rate(teisync_storage_seconds_bucket[5m])))
```
