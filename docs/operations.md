# Running teisync in production

How to deploy, configure, observe, back up and upgrade `teisync-server`. Every setting is described in
[`deploy/teisync.example.toml`](../deploy/teisync.example.toml); this guide says which ones matter and why.

## Shape

- **One binary**, `teisync-server`, stateless apart from its database. Run one node, or several behind a load
  balancer sharing one database and a Valkey (or Redis) bus.
- **Storage**: Postgres (recommended), MySQL 8.0.19+, or SQLite for a single node.
- **Files**: a local directory (`store = "fs"`, one node) or an S3-compatible bucket (`store = "s3"`, any number).
- **Ports**: the public API and sync WebSocket on `listen` (8080 in the image); metrics and probes on
  `[metrics] listen` (9464), which must not be public.

## Install

The image is built from the repository's `Dockerfile`: a static binary on distroless, running as `65532:65532`, with a
health check that probes the metrics listener.

```sh
docker build -t teisync-server .
docker run -p 8080:8080 -v ./teisync.toml:/etc/teisync/teisync.toml:ro teisync-server
```

`deploy/compose.yml` runs Postgres, Valkey and the server together; add `--profile observability` for Prometheus and
Grafana ([metrics](metrics.md)). Without Docker: `cargo build --release -p teisync-server` and run
`teisync-server /path/to/teisync.toml` (or set `TEISYNC_CONFIG`).

## Configuration checklist

1. **Tenants and sign-in** (`[[tenants]]`): pin the issuer, audiences, algorithms and token type, and use a JWKS
   URL. `hs256_dev_secret` works only with `TEISYNC_ALLOW_DEV_SECRETS=1` and never belongs in production. If an
   issuer's ID tokens are short-lived (Sign in with Apple), enable `[sessions]` with a key from
   `openssl rand -base64 32`.
2. **Secrets from the environment**, not the file: `TEISYNC_DATABASE_URL`, `TEISYNC_BUS_URL`,
   `TEISYNC_ADMIN_TOKEN` (32+ characters), `TEISYNC_FILES_SECRET`, `TEISYNC_SESSION_KEY`, webhook secrets via each
   feed's `secret_env`, `TEISYNC_FRANKING_SECRET`.
3. **Schema** (`schema = ...`) when the app has readable spaces: it enables validation and server-side records.
4. **TLS**: terminate at your load balancer, or set `[tls]` (TLS 1.3, hybrid post-quantum key exchange preferred;
   certificates reload every `reload_secs`). A proxy must pass WebSocket upgrades on `/v1/sync` and should allow
   idle connections of at least `[timeouts] idle_secs` (90 s).
5. **Pool size**: `[storage] max_connections` at about pushes per second × commit time × 3 per node (64 served
   10,000 devices at 200 pushes/s; see [benchmarks](benchmarks.md)). Put PgBouncer (transaction mode) in front of
   Postgres when several nodes share it.
6. **Limits**: the defaults are safe; raise per-tenant rates for large tenants. The app's backend sets per-space
   plan limits through `PUT /v1/admin/spaces/{space}/limits` and per-account file quotas through
   `PUT /v1/admin/accounts/{account}/quota`.
7. **Events** for your backend: one `[[events.feeds]]` per consumer; verify the `teisync-signature` header, reject
   stale timestamps and de-duplicate by event `id`.
8. **Retention**: `[retention] history_days` must be at least the longest time a device may stay offline and still
   push its edits through the log (90 by default). Devices offline longer catch up from records.
9. **Logs**: `[log] format = "json"` for collectors. Logs and traces never carry private values (what they may
   carry, by field class: [security model §6.9](security-model.md#69-logs-metrics-and-traces-193)); keep
   `level = "info"`.

## Several nodes

Every node gets the same configuration and the same `[bus] url`. Sync connections are long-lived, so the load
balancer needs no stickiness: a device that reconnects elsewhere resumes from its cursor. Background work (event
delivery, retention, file collection) runs on every node and is coordinated through the database, so passes are
idempotent. Files must use `store = "s3"` once there is more than one node.

## Health, metrics and alerts

- `/healthz`: the process is up. `/readyz`: storage answers and the node isn't draining. Point the load balancer at
  `/readyz` and the orchestrator's liveness check at `/healthz`. In containers, `teisync-server probe 127.0.0.1:9464`
  does the same check.
- Scrape `/metrics` on every node and load `deploy/observability/alerts.yml`; see [metrics](metrics.md) for each
  metric and the dashboard. An OpenTelemetry collector takes the same metrics through its `prometheus` receiver,
  and traces over OTLP from a server built with `otel` ([metrics § OpenTelemetry](metrics.md#opentelemetry)).

## Shutdown and rolling restarts

On SIGTERM, `/readyz` turns 503 for `[shutdown] delay_secs` (so the load balancer stops sending), then the node stops
accepting, asks devices to reconnect elsewhere (WebSocket close 1012) and waits up to `drain_secs` (25 s). Give
the orchestrator a stop timeout of at least `delay_secs + drain_secs` (the compose file uses 30 s). In Kubernetes,
set `delay_secs` a little above your endpoint propagation time and `terminationGracePeriodSeconds` accordingly.
Restart nodes one at a time.

## Upgrades and migrations

Migrations are embedded in the binary and run at startup, in one transaction under a database lock (an advisory
lock on Postgres, `GET_LOCK` on MySQL), so several nodes starting together apply them once. To upgrade:

1. Back up the database.
2. Read the release notes for migrations that rewrite large tables; run those in a quiet hour.
3. Roll the nodes one at a time. New nodes migrate on start; older nodes keep serving until they're replaced, so
   migrations are additive (new tables and columns) within a release line.

Rolling back a release that migrated means restoring the backup taken in step 1.

## Backups and restore

Back up the database with its own tools: continuous archiving with point-in-time recovery for Postgres
(`pg_basebackup` plus WAL archiving, or your provider's snapshots), binary-log based backups for MySQL, or the
SQLite online backup (`sqlite3 data.db ".backup backup.db"`) for a single node. Back up the file store separately
(bucket versioning or replication for S3; a filesystem snapshot for `fs`). Keep the configuration and secrets in your
secret manager: without the session key and webhook secrets a restored server can't serve the same clients.

What a backup holds: in private spaces only ciphertext, sealed keys and signed key logs, never plaintext or device
keys; in readable spaces the app's data in the clear, so protect backups like the live database.

**Restoring.** Restore the database, then the file store from the same point or later, then start the nodes.
Devices that synced after the backup was taken hold changes the restored server lacks. Detecting a restore and
re-pushing those changes automatically (design §12, "Server restored from backup") is tracked in
[#184](https://github.com/teispace/teisync/issues/184) and not complete yet, so for now:

- prefer point-in-time recovery to the latest moment you can, to keep that gap small;
- after a restore, delete the stored epoch before starting the server, so the restored database is told apart from
  the old one once devices check it: `DELETE FROM meta WHERE key = 'backend_epoch';` (the same on every backend; the
  server makes a new one at start).

## Accounts, data rights and support

- **Erase an account** (right to erasure): `DELETE /v1/admin/accounts/{subject}?issuer=…&tenant=…`. Spaces nobody
  else is in are deleted with everything in them; in shared spaces its membership ends and what it wrote stays. Its
  identity, devices, card, recovery envelopes, sessions and quota go, its connections close, and an `account.erased`
  event is written. Safe to repeat: 404 means already done.
- **Remove one device** (sign-out from your backend):
  `DELETE /v1/admin/accounts/{subject}/devices/{device}?issuer=…&tenant=…` ends its connections and refuses its
  tokens.
- **Remove many devices** (a fleet clean-up, a lost-device sweep): `POST /v1/admin/devices/remove` with
  `{"issuer", "tenant"?, "dry_run", "devices": [{"subject", "device"}, …]}`, at most 1000 per call. Each item answers
  `removed` (or `would_remove` in a dry run), `gone` or `invalid`, with totals; each removal is audited as a single one
  is. Run it with `"dry_run": true` first.
- **Export a space**: `GET /v1/admin/spaces/{space}/export` (bodies stay sealed in private spaces).
- **Records**: `GET /v1/admin/spaces/{space}/records/{collection}?tenant=…` reads a readable or server space's
  records a page at a time (`after`, `limit` up to 1000, `deleted=true` for Trash). Add `subject` to read as that
  account would. Each read is audited as `records.read`.
- **Audit log**: `GET /v1/admin/audit` lists admin actions and device removals.
- **Repair memberships** added by subject before `subject_is_account`: `teisync-server repair-members --dry-run`,
  then without `--dry-run`.

All admin routes take `Authorization: Bearer <admin token>`; keep the admin API on an internal network.

## Capacity notes

Measured numbers are in [benchmarks](benchmarks.md). The database does the heavy lifting: size its disk for the change
logs within the history window plus current records, and watch `teisync_storage_seconds` p95 and the database's growth
(`teisync_storage_database_bytes`, `teisync_storage_table_bytes`; the "Storage growth" panel). Connections are cheap
per node (memory per connection is bounded by `[connection]`); add nodes for connection count and CPU, and database
capacity for write rate.