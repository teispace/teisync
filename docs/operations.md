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

Four ways to run it, from the `deploy/` directory:

- **Production on one machine** (R1): `deploy/compose.prod.yml`, with Caddy for TLS, secrets in `deploy/.env`, and
  volumes for Postgres and the file store ([Production compose](#production-compose)).
- **Without Docker**: the binary under systemd with `deploy/systemd/teisync.service` ([systemd](#systemd)).
- **Kubernetes**: the Helm chart in `deploy/helm/teisync`, or the manifests rendered from it in
  `deploy/kubernetes` ([Kubernetes](kubernetes.md)).
- **A local stack** to try it: `deploy/compose.yml` runs Postgres, Valkey and the server on :8080 with the example's
  values; add `--profile observability` for Prometheus and Grafana ([metrics](metrics.md)). Not for production: the
  Postgres password is in the file and nothing terminates TLS.

The binary builds with `cargo build --release --locked -p teisync-server` and runs as
`teisync-server /path/to/teisync.toml` (or with `TEISYNC_CONFIG` set).

### A fresh machine

Ubuntu 24.04 LTS at the size in [R1 on one machine](#r1-on-one-machine), with `/var/lib/docker` (every volume:
Postgres, its backups, the files) on the data disk. Point the domain's DNS (A and AAAA) at the machine first: Caddy
asks Let's Encrypt for a certificate as soon as it starts.

```sh
curl -fsSL https://get.docker.com | sudo sh          # Docker Engine with the compose plugin
sudo apt-get install -y git jq
sudo usermod -aG docker "$USER"                      # then log out and in again
sudo ufw allow OpenSSH && sudo ufw allow 80,443/tcp && sudo ufw allow 443/udp && sudo ufw enable
sudo git clone --branch <release tag> https://github.com/teispace/teisync /opt/teisync
sudo chown -R "$USER": /opt/teisync && cd /opt/teisync/deploy
```

Every command from here on runs in `deploy/`. CI runs them as written, from [Production compose](#production-compose)
to a [point-in-time restore](#point-in-time-recovery-with-the-production-compose), on a fresh machine weekly and on
every change to `deploy/` or this guide (`.github/workflows/rehearsal.yml`); what it can't do is in
[First release: what a person checks](#first-release-what-a-person-checks).

### Production compose

`deploy/compose.prod.yml` runs Caddy, the server, Postgres and Valkey on one machine. Caddy takes ports 80 and 443,
gets a Let's Encrypt certificate for `TEISYNC_DOMAIN` and proxies to the server; nothing else listens publicly.

The secrets are made here; then fill in the rest of `.env` (`TEISYNC_DOMAIN`, `ACME_EMAIL`, `TEISYNC_IMAGE`, and the
optional ones your configuration uses) and `teisync.toml` (your `[[tenants]]`, `[files] public_url =
"https://<TEISYNC_DOMAIN>"`, `schema` uncommented, `[notify]`, `[events]`):

<!-- rehearsal: prod-config -->
```sh
cp .env.example .env && chmod 600 .env
for v in POSTGRES_PASSWORD VALKEY_PASSWORD TEISYNC_ADMIN_TOKEN TEISYNC_FILES_SECRET; do
  sed -i "s/^$v=\$/$v=$(openssl rand -hex 32)/" .env
done
"${EDITOR:-nano}" .env
cp teisync.example.toml teisync.toml
"${EDITOR:-nano}" teisync.toml
cp <the app's schema.toml> schema.toml        # an app without a schema: touch schema.toml
```

Push credentials go into `.env` on one line each: the APNs key (`.p8`) with its line breaks written `\n` inside
double quotes, which Compose turns back into line breaks, and the FCM service account's JSON compacted, in single
quotes. `teisync.toml` then names them: `key_env = "TEISYNC_APNS_KEY"` in `[notify.apns]` (with `team_id` and
`key_id`), `credentials_env = "TEISYNC_FCM_CREDENTIALS"` in `[notify.fcm]`.

<!-- rehearsal: push-credentials -->
```sh
printf 'TEISYNC_APNS_KEY="%s"\n' "$(awk '{printf "%s\\n", $0}' <AuthKey_XXXXXXXXXX.p8>)" >> .env
printf "TEISYNC_FCM_CREDENTIALS='%s'\n" "$(jq -c . <service-account.json>)" >> .env
```

Build the image (about 15 minutes on 4 vCPU; with a published release, set `TEISYNC_IMAGE` to its
`ghcr.io/teispace/teisync-server:<version>` and run `docker compose -f compose.prod.yml pull teisync` instead) and
start everything:

<!-- rehearsal: prod-up -->
```sh
docker compose -f compose.prod.yml build
docker compose -f compose.prod.yml up -d --wait   # returns once teisync and Postgres are healthy
docker compose -f compose.prod.yml ps
```

Without a public name yet (a staging machine, the CI rehearsal), set `ACME_EMAIL=internal`: Caddy then issues from
its own CA, and the machine trusts that CA's root for the checks below:

<!-- rehearsal: internal-ca -->
```sh
until docker compose -f compose.prod.yml cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt 2>/dev/null; do sleep 1; done
sudo cp caddy-root.crt /usr/local/share/ca-certificates/caddy-root.crt && sudo update-ca-certificates
```

Then check, from the machine (the first `curl` waits while Caddy gets the certificate):

<!-- rehearsal: prod-check -->
```sh
curl -fsS --retry 10 --retry-all-errors --retry-delay 3 https://<TEISYNC_DOMAIN>/readyz && echo
curl -s -o /dev/null -w '%{http_code}\n' https://<TEISYNC_DOMAIN>/v1/admin/tenants     # 404: not public
curl -fsS -H "Authorization: Bearer $(sed -n 's/^TEISYNC_ADMIN_TOKEN=//p' .env)" http://127.0.0.1:8080/v1/admin/tenants && echo
```

Phones can't use a machine on Caddy's own CA: the SDK trusts the public web PKI only, with roots of its own rather
than the phone's, so the apps need the real domain and Let's Encrypt.

- **Secrets** live in `deploy/.env` (git ignores it; `.env.example` lists every one with how to make it). The server
  gets every variable in it, so a feed's `secret_env` or the `AWS_*` set needs no change to the compose file.
  `teisync.toml` holds no secrets: `TEISYNC_DATABASE_URL`, `TEISYNC_BUS_URL` and `TEISYNC_ADMIN_TOKEN` override what
  it says.
- **TLS and the proxy** (`deploy/Caddyfile`): WebSocket upgrades on `/v1/sync` pass through and an open stream has
  no proxy timeout, so the server's own `[timeouts] idle_secs` applies. Caddy only sends to a node whose `/readyz`
  answers 200, and answers 404 for `/v1/admin` so the admin API stays off the internet. Keep the `caddy_data`
  volume: it holds the certificates and the ACME account.
- **The app's backend on the same machine** (Teiride's NestJS) calls the admin API on `http://127.0.0.1:8080`
  (published on loopback only), or on `http://teisync:8080` from a container on the same compose network. Point
  `[[events.feeds]] url` at it. To serve it through the same Caddy, uncomment the second site in the Caddyfile.
  The HTTP API, admin and device routes alike, is described in OpenAPI 3.1 in `docs/openapi.json`
  (`teisync-server openapi` prints the description of the binary at hand); generate the backend's client from it
  (`clients/README.md`: CI builds TypeScript and Python clients and tests them against a running server).
- **Files** (`store = "fs"`): the `files` volume is mounted on `[files] dir` (`/var/lib/teisync/files`). The image
  creates that directory owned by its user (65532), and a new volume takes that owner, so uploads work. Bind-mount a
  host directory instead only after `chown -R 65532:65532` on it. `public_url` must be the public `https://` name:
  devices upload to and download from signed URLs under it.
- **Files in S3** (`store = "s3"`, required once there is a second node): set `bucket` in `[files]`, put the `AWS_*`
  variables in `.env` and drop the `files` volume. Devices use presigned URLs on `AWS_ENDPOINT` directly, so it must
  be reachable from phones over `https`. For MinIO on this machine, put it behind Caddy on its own name (Caddy keeps
  the `Host` header, which the signatures cover), set `AWS_ENDPOINT=https://<that name>`, `AWS_REGION=us-east-1` and
  create the bucket first; path-style requests are the default, as MinIO wants. `AWS_ALLOW_HTTP=true` is only for a
  plain-`http` endpoint, which phones should never see. Devices upload through S3 POST policies (`upload = "post"`,
  the default), so the bucket itself refuses an object past a blob field's `max_bytes` or of another type; Cloudflare
  R2 has no POST policies, so an R2 endpoint (`*.r2.cloudflarestorage.com`) gets presigned PUTs (`upload = "put"`)
  by default, and the server's commit check alone holds the limits there (stored bytes no field could take are
  deleted at that commit). Devices on an SDK older than upload policies get PUTs too.
- **Valkey** carries pub/sub between nodes and holds nothing durable, so it has no volume. One node can leave out
  `TEISYNC_BUS_URL` (and Valkey); keeping it means a second node needs no configuration change.
- **Postgres** is tuned in the compose file for the R1 machine ([R1 on one machine](#r1-on-one-machine)) and archives
  its WAL to the `pgbackup` volume for point-in-time recovery: schedule `pitr.sh` as in [Point-in-time recovery with
  the production compose](#point-in-time-recovery-with-the-production-compose). The file store's volume is
  `teisync_files`:
  `docker run --rm -v teisync_files:/f:ro -v "$PWD":/b busybox tar czf /b/files-$(date +%F).tgz -C /f .`

### systemd

`deploy/systemd/teisync.service` runs the binary directly: a user made for the service at each start
(`DynamicUser`), `/var/lib/teisync` as its only writable place (`StateDirectory`; `[files] dir` and a SQLite file go
there), the rest of the system read-only, no capabilities, a filtered set of system calls, and secrets from
`/etc/teisync/teisync.env`, which systemd reads before the server starts so it stays root's and `0600`.

```sh
install -D -m 0755 target/release/teisync-server /opt/teisync/<version>/teisync-server
ln -sfn /opt/teisync/<version>/teisync-server /usr/local/bin/teisync-server
install -d /etc/teisync
install -m 0644 teisync.toml /etc/teisync/teisync.toml                 # no secrets in it
install -m 0600 deploy/systemd/teisync.env.example /etc/teisync/teisync.env   # then fill it in
install -m 0644 deploy/systemd/teisync.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now teisync
journalctl -u teisync -f
```

It restarts on failure (3 s apart, at most 5 times in 2 minutes), gives the drain 40 s on stop, and allows 65,536
open files. Put a TLS proxy in front (the Caddyfile works with `reverse_proxy 127.0.0.1:8080`), or set `[tls]` and
follow the unit's comments for the key and for ports below 1024.

## Configuration checklist

1. **Tenants and sign-in** (`[[tenants]]`): pin the issuer, audiences, algorithms and token type, and use a JWKS
   URL (or `discovery = true`). Start from the tested entry for your provider in [Identity
   providers](#identity-providers). `hs256_dev_secret` works only with `TEISYNC_ALLOW_DEV_SECRETS=1` and never
   belongs in production. If an issuer's ID tokens are short-lived (Sign in with Apple), enable `[sessions]` with a
   key from `openssl rand -base64 32`.
2. **Secrets from the environment**, not the file: `TEISYNC_DATABASE_URL`, `TEISYNC_BUS_URL`,
   `TEISYNC_ADMIN_TOKEN` (32+ characters), `TEISYNC_FILES_SECRET`, `TEISYNC_SESSION_KEY`, webhook secrets via each
   feed's `secret_env`, `TEISYNC_FRANKING_SECRET`. Every variable is in
   [Environment variables](#environment-variables).
3. **Schema** (`schema = ...`) when the app has readable spaces: it enables validation and server-side records.
4. **TLS**: terminate at your load balancer, or set `[tls]` (TLS 1.3, hybrid post-quantum key exchange preferred;
   certificates reload every `reload_secs`). A proxy must pass WebSocket upgrades on `/v1/sync` and should allow
   idle connections of at least `[timeouts] idle_secs` (90 s).
5. **Pool size**: `[storage] max_connections` at about pushes per second × commit time × 3 per node (64 served
   10,000 devices at 200 pushes/s; see [benchmarks](benchmarks.md)). Put PgBouncer (transaction mode) in front of
   Postgres when several nodes share it.
6. **Limits**: the defaults are safe; raise rates for large tenants with `[[limits.tenant]]`. Behind a load balancer,
   list it in `[limits] trusted_proxies` before turning on any `ip` scope (off by default): otherwise every request
   has the balancer's address and one limit holds everyone. See [Rate limits](#rate-limits). The app's backend sets per-space
   plan limits through `PUT /v1/admin/spaces/{space}/limits`, caps summed across an account's spaces through
   `PUT /v1/admin/accounts/{account}/limits`, and per-account file quotas through
   `PUT /v1/admin/accounts/{account}/quota`. If an account's totals ever drift (a database restored in part),
   `POST /v1/admin/accounts/{account}/usage/rebuild` counts them again.
7. **Events** for your backend: one `[[events.feeds]]` per consumer; verify each post with a Standard Webhooks
   library (`webhook-id`, `webhook-timestamp`, `webhook-signature`; it rejects stale timestamps) and de-duplicate by
   event `id`. The older `teisync-signature` header is deprecated: once the receiver uses the library, set
   `teisync_signature = false`. To rotate a config feed's secret, set the new one as `secret`, the old one as
   `old_secret` (both sign each post's `webhook-signature`), restart, move the receiver to the new secret, then
   remove `old_secret`. Upgrade every node before rotating, turning the older header off or filtering by `spaces`:
   older servers skip a feed whose definition has these fields; a feed from the admin API rotates with
   `POST /v1/admin/events/feeds/{name}/rotate` (design §8.5). A receiver that lost events (a restore on its side)
   asks for them again with `POST /v1/admin/events/{feed}/replay {"since_ms": …}` while retention
   (`retain_delivered_secs`) still keeps them; dead letters are listed (`GET /v1/admin/events/{feed}?state=dead`),
   redelivered and discarded through the same API.
8. **Server mutations** (design §6.4): list each async intent the app's backend finishes as `[[intents.queued]]`
   (in server spaces, `creates` names the collections a call may create records of), give the backend a pull feed
   or webhook of `intent.*` events, and have it finish each intent with
   `POST /v1/admin/spaces/{space}/intents/{intent}` (safe to retry). To stop one mutation without a release, turn it
   off with `PUT /v1/admin/mutations/{name}` (`retryable: true` holds calls on devices until it is back on; `false`
   refuses them with your message) and back on with `DELETE`; the configuration's `[[intents.off]]` switches stay
   until the next deploy.
9. **Retention**: `[retention] history_days` must be at least the longest time a device may stay offline and still
   push its edits through the log (90 by default). Devices offline longer catch up from records and, for kv
   collections with `log = "latest"`, the change each key keeps. A schema with a series collection or a kv
   collection with `log = "history"` keeps logs whole (the server logs a warning); declare a kv collection
   `log = "latest"` to let its space's log be dropped. Switching an existing kv collection from `history` to
   `latest`: before each prune the pass indexes the changes written before the switch, keeping each key's newest
   (design §6.5). A key last written before the switch in a write that also touched other keys or records can't be
   indexed: write such keys again after the switch, or it is lost from bootstraps once the window passes it. In
   private spaces those older sealed changes stay in the log. The same pass, every
   `interval_secs`, drops entries of kv collections with `log = "latest"` once their `ttl_ms` has passed, and late
   writes to them it had to keep for a while (`teisync_retention_expired_kv_entries_total`), also with
   `history_days = 0`.
10. **Logs**: `[log] format = "json"` for collectors. Logs and traces never carry private values (what they may
    carry, by field class: [security model §6.9](security-model.md#69-logs-metrics-and-traces-193)); keep
    `level = "info"`.

## Identity providers

`examples/auth/` has a `[[tenants]]` entry per provider; CI runs each against a mock issuer of that provider's
shape (`server/bin/src/config/issuer_examples.rs`): a real-looking token passes, and a wrong audience or issuer,
an expired token, `alg: none`, HMAC signed with the public key, another key's signature and the provider's other
kinds of token are refused; a rotated key is picked up.

| Provider | Example | Keys | Audience | What else it pins |
|---|---|---|---|---|
| Auth0 | `auth0.toml` | `jwks_url` (or `discovery`) | the API identifier | `at+jwt` with the RFC 9068 token profile; the issuer ends with `/` |
| Clerk | `clerk.toml` | `jwks_url` | a JWT template's `aud` (web only: `audience_claim = "azp"` and your origins) | RS256 |
| Keycloak | `keycloak.toml` | `discovery` | an Audience mapper's value | `claim_values = { typ = "Bearer" }` refuses ID and refresh tokens; roles at `/realm_access/roles` |
| Firebase | `firebase.toml` | `x509_certs_url` (or the JWK form) | the project id | `auth_time` present |
| Supabase | `supabase.toml` | `jwks_url` (asymmetric signing keys) | `authenticated` | `claim_values = { role = "authenticated" }` refuses the anon and service keys; the legacy HS256 secret is development-only |
| Cognito | `cognito.toml` | `discovery` (issuer per user pool) | the app client id in `client_id` (`audience_claim`) | `claim_values = { token_use = "access" }` |
| Your own JWTs | `own-jwt.toml` | `es256_pem` / `ed25519_public_keys`, or your JWKS | yours | `at+jwt`, a device claim |

The mapping keys: `audience_claim` names the claim checked against `audiences` when tokens carry no `aud` (`aud`,
if present anyway, must match too); `claim_values` requires exact values (a list must hold the value);
`roles_claim` maps roles (a claim name, or an RFC 6901 pointer such as `/realm_access/roles`) into the principal,
informational until space rules use them (#166). One key source per entry: `jwks_url`, `discovery`,
`x509_certs_url` or static keys. `discovery` reads `jwks_uri` from `{issuer}/.well-known/openid-configuration`,
whose `issuer` must equal the configured one, on every key refresh (so a moved endpoint is followed). `leeway_secs` (60) is
the clock skew allowed; an unknown `kid` refetches keys (at most every 30 s), which is how rotation is picked up.

## Environment variables

Every variable the server reads. A variable that is set wins over the file, even when it is empty, so leave unused
ones out rather than empty. Every key of the file is in `deploy/teisync.example.toml` (a test keeps it complete).

| Variable | What it sets | Notes |
|---|---|---|
| `TEISYNC_CONFIG` | The configuration file, when no path is given on the command line | `teisync.toml` in the working directory by default; the image sets `/etc/teisync/teisync.toml` |
| `TEISYNC_DATABASE_URL` | `[storage] url` | Secret (holds the password) |
| `TEISYNC_BUS_URL` | `[bus] url` | Secret when Valkey has a password |
| `TEISYNC_ADMIN_TOKEN` | `[admin] token` | Secret; 32 characters or more. Unset and not in the file: no admin API |
| `TEISYNC_METRICS_LISTEN` | `[metrics] listen` | An address such as `127.0.0.1:9464`; anything else stops the start |
| `TEISYNC_FILES_SECRET` | `[files] secret` (`store = "fs"`) | Secret; 64 hex characters |
| `TEISYNC_SESSION_KEY` | `[sessions] key` | Secret; 32 bytes as base64 |
| `TEISYNC_FRANKING_SECRET` | `[franking]` secret when neither `secret` nor `secret_env` is given | Secret; 32 to 256 bytes |
| `TEISYNC_OPENBAO_TOKEN` | The OpenBao token (`[field_keys] store = "openbao"`), instead of `token_file` | Secret. teisync doesn't renew it: use a periodic token, or an agent writing `token_file` |
| `TEISYNC_FIELD_MASTER_KEY` | `[field_keys] master_key` (`store = "local"`) | Secret; 32 bytes as base64. Keep a copy apart from the server: without it nothing encrypted can be read |
| Any name a `secret_env` gives | `[[events.feeds]] secret_env` and `old_secret_env`, `[notify.relay] secret_env` (and a tenant's own, `[notify.tenant.relay] secret_env`), `[franking] secret_env` | Secrets. The examples use `TEISYNC_WEBHOOK_SECRET`, `TEISYNC_WEBHOOK_OLD_SECRET` (during a rotation) and `TEISYNC_PUSH_RELAY_SECRET`; a name that is unset stops the start |
| Any name a `key_env` or `credentials_env` gives | `[notify.apns] key_env` (the `.p8` provider key, PEM), `[notify.fcm] credentials_env` (the service account's JSON key), `[notify.webpush] key_env` (the VAPID key, P-256 PEM), and the same keys of a tenant's own senders (`[notify.tenant.apns]`, `[notify.tenant.fcm]`, `[notify.tenant.webpush]`) | Secrets. The examples use `TEISYNC_APNS_KEY`, `TEISYNC_FCM_CREDENTIALS` and `TEISYNC_VAPID_KEY` (a tenant's: `TEISYNC_APNS_KEY_APP2`, and so on); give the `_file` form or the `_env` one, not both; a name that is unset stops the start. Changing the VAPID key ends every Web Push subscription made with the old one |
| `TEISYNC_ALLOW_DEV_SECRETS` | `1` allows a tenant's `hs256_dev_secret` | Development and CI only; never in production |
| `RUST_LOG` | `[log] level` | A `tracing` filter (`info`, `info,teisync_gateway=debug`) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `[otel] endpoint` | Only with `[otel]` set, in a server built with `--features otel` |
| `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT`, `OTEL_RESOURCE_ATTRIBUTES` (and the `_TRACES_` forms) | Read by the OpenTelemetry SDK when `[otel]` is on | Headers carry a hosted collector's key: a secret |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The bucket's credentials (`store = "s3"`) | Secret. Leave both out on a machine with an instance role |
| `AWS_SESSION_TOKEN` | Temporary credentials' token | Secret; with keys from STS |
| `AWS_REGION` (or `AWS_DEFAULT_REGION`) | The bucket's region | `us-east-1` for MinIO and most S3-compatible services; `auto` for R2 |
| `AWS_ENDPOINT` (or `AWS_ENDPOINT_URL`) | An S3-compatible service instead of AWS | Devices fetch presigned URLs from it: it must be reachable from phones |
| `AWS_ALLOW_HTTP` | `true` allows a plain-`http` endpoint | Only on a private network; phones would get `http` URLs |
| `AWS_VIRTUAL_HOSTED_STYLE_REQUEST` | `true` for `<bucket>.<endpoint>` addressing | Path-style by default |
| Other `AWS_*` the [object_store](https://docs.rs/object_store/latest/object_store/aws/enum.AmazonS3ConfigKey.html) crate knows | IAM roles (`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`), encryption (`AWS_SERVER_SIDE_ENCRYPTION`, `AWS_SSE_KMS_KEY_ID`) | The bucket itself comes from `[files] bucket`, not `AWS_BUCKET` |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` | A proxy for outbound requests: JWKS, event webhooks, the push relay | Leave unset for direct connections |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Extra or replacement CA certificates for those requests (Linux) | The system's roots by default; the image carries Debian's |

The Web Push sender posts to the endpoint each browser or UnifiedPush distributor registered. It refuses plain `http`,
`localhost`, and addresses on loopback, private, link-local, shared or reserved networks (IPv6 forms that carry one
too), both as written and as each host name resolves when it connects. Through `HTTPS_PROXY` the proxy resolves the
name instead, so keep the proxy's or the server's egress rules in place. A subscription that is malformed or points
there is dropped, as is one the push service answers 403 (made with another VAPID key), 404 or 410.
`[notify.webpush] allow_private_endpoints = true` lifts the check for tests and closed networks. At start the server
logs the VAPID public key browsers subscribe with.

A server that hosts several apps (tenants) may give each its own push credentials: a `[[notify.tenant]]` entry per
tenant (a `[[tenants]]` id, listed once) with its own `apns`, `fcm`, `webpush` or `relay` tables, shaped like the
server's, and optionally its own APNs `placeholder`. For each platform a tenant's pushes go to its own sender when it
has one and to the server's otherwise; what no sender takes goes to the tenant's relay, else the server's. A tenant
with no entry uses the server's throughout; when the server gives no sender of its own, every tenant needs an entry
with one. Every key is checked at start, and a bad one stops it as the server's would; a tenant's own VAPID public key
is logged with its tenant id. The polling, timeout and retry settings stay server-wide, and the push metrics name the
kind of sender, never the tenant.

## Several nodes

Run several nodes behind a load balancer, sharing one database and one Valkey (or Redis). Every node gets the
same configuration:

- the same `[bus] url`;
- the same tenants, admin tokens, `[sessions] key`, `[files]` secret, schema and `[field_keys]` store.

A token or URL signed by one node must check out on every other. Files must use `store = "s3"`.
[Kubernetes](kubernetes.md) has a chart that sets this up.

### What each node keeps, and what they share

The database is the truth. The bus only makes delivery fast, at most once: a node that misses events re-reads
storage.

| What | Where | Across nodes |
|---|---|---|
| Records, change logs, members, devices, keys, the event outbox, push jobs, timers | The database | Shared |
| A device's sync connection | One node, for as long as the connection lasts | A reconnect may land on any node and resumes from the device's cursor |
| Accepted changes reaching connected devices; access changes (joined, left, device removed, account erased, sign in again); key events; sync-rule and window pokes | Valkey pub/sub. Changes up to 4 KiB travel whole, larger ones as a poke and the device pulls | Every node that has a subscriber to the topic gets each event. A node that falls behind, or reconnects to Valkey, re-reads storage |
| Ephemeral messages (presence, live location) and share-link live streams | Valkey pub/sub | Lossy by design. Followers of a share link are capped per node (32 per link, 10,000 in all) |
| Watcher counts | A Valkey sorted set per channel. Entries last 5 s and are refreshed every 2 s | Shared |
| Rate limits | Shared buckets in Valkey, one script call per request (`[limits] cluster`). Each node also keeps its own buckets | Shared; per node when Valkey doesn't answer ([Rate limits](#rate-limits)) |
| Push notifications and scheduled timers | Every node runs a sender and a timer loop. Each takes jobs under database leases (`FOR UPDATE SKIP LOCKED`): pushes 32 at a time for 120 s, timers 64 at a time for 30 s | Shared. A job whose node died is taken again when its lease ends. Background wakes are throttled per node, so a device may get one per node in 15 minutes |
| Event delivery (webhooks, pull feeds) | Every node runs a deliverer. Leases are per feed in the database, never handing out an event while an earlier one of its space is still out | Shared, in order per space, at least once |
| Kill switches per mutation (`/v1/admin/mutations`) | The database; each node reads them every `[intents] reload_ms` (2 s) | Shared. The node that took the change applies it at once, the others within `reload_ms` |
| Retention, Trash expiry, file collection, expired share links and memberships | Every node, on a timer | Passes are idempotent; file collection takes files under leases |
| Migrations | Whichever node starts first, under a database lock | Once |
| The sync inspector's recent events | Each node's memory | `GET /v1/admin/inspect` asks every node over the bus and waits up to 750 ms |
| Field-key cache (`server_encrypt`) | Each node's memory | A node stops opening values under a destroyed key within 60 s. Writes never trust the cache |
| JWKS, push senders' tokens, the TLS certificate | Each node | Each fetches or reads its own |

### Load balancing

- **No sticky sessions.** Any node serves any device, at any layer (TCP, HTTP or WebSocket). A device keeps one
  WebSocket open to one node and reconnects anywhere.
- **Balancing connections.** Connections are long-lived, so they don't rebalance by themselves. A node added to the
  cluster takes new connections only: devices reconnecting after a network change, an app start, or a drain. Prefer
  least-connections balancing where the load balancer offers it.
- **Health checks.** Point the load balancer's health check at `/readyz`. Allow WebSocket upgrades on `/v1/sync`,
  with an idle timeout above 30 s (devices ping every 30 s).
- **HTTP/1.1 to the node.** Leave the proxy's connections to the server, health checks included, on HTTP/1.1, the
  default of Caddy, nginx and most load balancers: the listener without `[tls]` closes HTTP/2 connections, and the one
  with `[tls]` offers HTTP/1.1 only. What the proxy speaks to its clients is its own matter.

### Deploys

Restart nodes one at a time ([Shutdown and rolling restarts](#shutdown-and-rolling-restarts)). Each restart moves one
node's devices. Each device gets a retry hint spread over 0.5 to 3 s before its connection closes with 1012, so the
devices don't all arrive at once. R1's load test connected 10,000 devices to one node in 11 to 23 s.

A write a device sent just before its node went away, cleanly or not, is either accepted (committed before the
answer) or still in the device's outbox, and the device pushes it again on its next connection. Pushes are
idempotent. `server/bin/tests/cluster.rs` checks this: it kills a node with SIGKILL in the middle of 200 writes, the
device reconnects to the other node, and every write arrives.

### Background work

Push senders, timer loops and event deliverers run on every node, so adding nodes adds senders. Their throughput is
mostly the push services' and webhook receivers' latency, at 32 pushes or one batch of events per lease and node.
Nothing needs to be pinned to one node.

- A push job or event batch whose node dies is sent again when its lease ends: 120 s for pushes, `2 × timeout_secs
  + 5 s` for webhooks. Delivery is at least once for both; receivers deduplicate events by `id`.
- Push backlog gauges and storage size are sampled by every node from the same database: take the `max` across
  nodes, not the sum.

### Valkey

**Sizing.** Valkey holds no data of record, so turn off snapshots and the append-only file (`--save ""
--appendonly no`, as the compose file does). Its load:

- **Publishes.** One per accepted push, per ephemeral message and per access change. Each is delivered to every
  node with a subscriber to the topic, so traffic grows with writes × nodes.
- **Script calls.** One per request with cluster rate limits on.
- **Memory.** Watcher sets and rate buckets, both with TTLs: tens of megabytes for R1's 10,000 devices.

A single small instance carries R1 many times over. Watch its CPU and network first.

**What a node expects of it.**

- One endpoint, `redis://` without TLS. Keep it on a private network.
- A managed service whose failover keeps one address works.
- Valkey Cluster (sharded) isn't supported.

### When Valkey is away

A node that can't reach Valkey at start exits, and the orchestrator starts it again. Once nodes are running, a
Valkey outage or restart degrades them; they keep serving:

| | While Valkey is away | When it's back |
|---|---|---|
| Readiness | Nodes stay ready. `/readyz` answers 200 with `{"storage": true, "bus": false}` | `ready` |
| Pushes, pulls, the HTTP and admin APIs | Unaffected: storage | |
| New connections | Accepted; devices sync from storage | |
| Live updates between devices | Stop, also between devices on the same node: publishes go through Valkey. Failures count in `teisync_bus_publish_errors_total` | Each node reconnects (backoff 50 ms to 5 s), subscribes its topics again and marks every subscriber lagged. Every device is poked to pull, and gets what it missed |
| Ephemeral messages, watcher counts | Dropped; counts unknown | Rebuilt within 2 s |
| Access changes | Signals are lost. Storage refuses a removed member's pulls and pushes at once | Each connection re-reads its account's spaces and devices. A connection whose device was removed, whose account was erased, or whose account lost another device meanwhile closes as the signal would have had it |
| Rate limits | Per node after `cluster_timeout_ms` (50 ms), with a 5 s pause between tries (`teisync_rate_limit_fallback_total`) | Shared again |
| The sync inspector | Shows this node only | |
| Timers extended by channel messages | Nodes learn of a newly armed timer within 30 s instead of at once | |

A partition that drops packets silently is noticed when a publish or subscribe to Valkey times out (5 s): the node
then reconnects as above. `server/bin/tests/cluster.rs` cuts Valkey away from two running nodes and checks the rows
above: readiness, a device connecting and syncing meanwhile, the catch-up afterwards, and a device removed meanwhile. The alerts
`TeisyncBusPublishFailing` and `TeisyncRateLimitsPerNode` (`deploy/observability/alerts.yml`) fire while it lasts.

### The database

`[storage] max_connections` is per node: nodes × it must fit the database's `max_connections`, with room for
migrations and your own tools, or put a pooler in front. Writes scale with the database, not with nodes: add nodes
for connections and CPU, and database capacity for the write rate ([Capacity notes](#capacity-notes)).

### Rate limits

Rates (`[limits]`, design §8.3) are GCRA buckets per client address, connection, device, account and tenant, for
pushes, pulls, subscriptions, connects, API requests and the admin API. A request is judged narrowest first and
refused at the first dry bucket: `429` with `Retry-After` and `{"kind": "quota", "retry_after_ms"}` over HTTP,
`Error { kind: quota, retry_after_ms }` over sync. The sync engine closes and stays away at least that long, file
transfers retry, and the SDKs hand the wait to the app (`Error::retry_after`, `TeisyncError.retryAfterMs`,
`TeisyncException.retryAfterMs`).

- **Across nodes.** With a Valkey bus the rates hold for the cluster: each request a node lets through is checked
  against shared buckets in one Valkey script call (Valkey's clock, so node clocks don't matter). `cluster = false`
  keeps them per node. If Valkey doesn't answer within `cluster_timeout_ms` (50 ms), the node's own buckets have
  judged the request and Valkey is left alone for 5 s; limits are then per node, up to N times looser on N nodes.
  The server logs a warning once per pause and counts each such request in `teisync_rate_limit_fallback_total`:
  alert on it staying above zero.
- **Addresses.** The IP scope (IPv6 per /64) is off by default. Turn it on (`ip = { … }` under `[limits.http]`,
  `[limits.connect]`, `[limits.admin]` or the sync operations) only with `trusted_proxies` set to your proxies:
  the server then reads `X-Forwarded-For` from the right, past every trusted hop. Untrusted peers' headers are
  ignored. Probes and file bytes (signed URLs) are never judged per address.
- **Watching.** `teisync_rate_limited_total{scope, route}` shows who is refused where; a rise in `scope="tenant"`
  means a tenant's rates are too low for its traffic, and `scope="account"` or `"device"` is usually one misbehaving
  client. The load test in [benchmarks](benchmarks.md#rate-limits-under-a-flood-serverbintestsload_limitsrs) shows a flooding account held to
  its rate while the others keep their latency.

### Memory for reads

A node holds at most `[limits] read_memory_bytes` (512 MiB) for reads and answers its clients haven't taken yet, and
one account at most `account_read_memory_bytes` (64 MiB) of it; a quarter is kept for the admin API and exports (design
§8.4). A read that finds none free waits up to `read_wait_ms` (10 s) and is then refused with a time to come back, which
devices do on their own.

- **Sizing.** Connections, pushes and the rest of the process come on top: give the process about twice
  `read_memory_bytes`, and lower it on a small machine or container (96 MiB is the least). Raise the account's part, not
  only the node's, for accounts with very many devices starting at once. Below 64 MiB for an account, its windows wait
  while one of its devices catches up: at the least (32 MiB) a window needs all of it. An eighth of the accounts' memory
  is only for the pages devices pull, so they catch up while the HTTP API's reads fill the rest.
- **Slow clients.** The answer of a read over HTTP has 60 s to go out for each started 8 MiB; then its connection
  closes. File downloads and exports have no such time. An account whose clients haven't taken 17 MiB of its answers
  waits with its next large read. A client of your own that reads large answers over a slow link should ask for smaller
  pages, one or two at a time.
- **Watching.** `teisync_read_reserved_bytes{pool}` is what is held now; `teisync_read_wait_seconds` counts the reads
  that had to wait. `teisync_read_refused_total{scope="account"}` rising is usually one client that asks for much and
  doesn't read it; `scope="node"` means the node needs more memory for reads, or more nodes; `scope="backend"` that
  exports or admin reads run too many at once.

## Tenants and schemas

A server runs one schema (`schema` in `teisync.toml`), and every tenant it serves syncs against it. Tenants are
isolated from each other (accounts, spaces, devices, events, API keys, support access and admin tokens), and
each may have its own limits (`[[limits.tenant]]`), push credentials (`[[notify.tenant]]`), admin token
(`[[admin.tenant]]`) and residency label. Apps whose schemas differ run as separate deployments, which may share
machines and a database server (each deployment with its own database). A schema per tenant is tracked in #343.

## Data residency

Each tenant may carry a residency label (`residency = "eu"` on its `[[tenants]]` entries), and the server a region
(`region = "eu"` at the top of `teisync.toml`). The label shows where a tenant's data is meant to live. What it does:
- **At startup:** a server that names its region refuses to start with a tenant labelled for another region. An EU
  app can't be served by a US deployment by mistake.
- **In the admin API:** `GET /v1/admin/tenants` lists each tenant's label, issuers and the server's region (a
  tenant's own admin token sees only its tenant).
- **In exports:** the label is carried on the `space` line of a JSON-lines export, and in `export.json` of a zip.
- **In metrics:** `teisync_tenants{residency}` counts the configured tenants per label (`none` when unlabelled), never
  by tenant id.

What it doesn't do: move or place data. The database, the bus, the file bucket, backups, logs and traces live where
you run them, and one deployment serves every tenant it is configured with. To keep tenants' data in different
regions, run one deployment per region (its own database, bucket, bus and backups), each with its `region` and only
the tenants labelled for it, and route each app's devices to its region's URL.

## Health, metrics and alerts

- `/healthz`: the process is up. `/readyz`: storage answers and the node isn't draining (200 `ready`; 200 with
  `{"storage": true, "bus": false}` while Valkey is away, since the node still serves: [When Valkey is
  away](#when-valkey-is-away)). Point the load balancer at `/readyz` and the orchestrator's liveness check at
  `/healthz`. In containers, `teisync-server probe 127.0.0.1:9464`
  does the same check.
- Scrape `/metrics` on every node and load `deploy/observability/alerts.yml`; see [metrics](metrics.md) for each
  metric and the dashboard. With `[notify]` on, the push alerts watch give-ups, failing senders, a stuck queue and
  scheduled alerts going out late ([metrics § Push notifications](metrics.md#push-notifications)). An OpenTelemetry collector takes the same metrics through its `prometheus` receiver,
  and traces over OTLP from a server built with `otel` ([metrics § OpenTelemetry](metrics.md#opentelemetry)).
- On Postgres and MySQL, a write that loses a deadlock to another runs again, up to 3 attempts, before the client
  gets a 503 `retry` ([design §8.2](design.md#82-storage-trait)). `teisync_storage_retries_total{op}` counts the
  re-runs: a steady trickle is normal under concurrent writes. `teisync_storage_retries_exhausted_total{op}` counts
  the writes that lost all 3 attempts; if it grows, look at what else writes those rows at once (one `op` usually
  stands out) and at the database's deadlock log (`SHOW ENGINE INNODB STATUS`, Postgres's `log_lock_waits`). A MySQL
  lock wait timeout (1205) is not run again and shows only in `teisync_storage_errors_total{kind="retry"}`.

## Shutdown and rolling restarts

On SIGTERM, `/readyz` turns 503 for `[shutdown] delay_secs` (so the load balancer stops sending), then the node stops
accepting, asks devices to reconnect elsewhere (WebSocket close 1012) and waits up to `drain_secs` (25 s). Give
the orchestrator a stop timeout of at least `delay_secs + drain_secs` (the compose file uses 30 s). In Kubernetes,
set `delay_secs` a little above your endpoint propagation time and `terminationGracePeriodSeconds` accordingly (the
Helm chart derives both from `shutdown`: [Kubernetes](kubernetes.md#shutdown-rollouts-and-drains)).
Restart nodes one at a time.

## Upgrades and migrations

Migrations are embedded in the binary and run at startup, in one transaction under a database lock (an advisory
lock on Postgres, `GET_LOCK` on MySQL), so several nodes starting together apply them once. To upgrade:

1. Back up the database.
2. Read the release notes and [Upgrading](upgrading.md) for migrations that rewrite large tables; run those in a
   quiet hour.
3. Roll the nodes one at a time. New nodes migrate on start; older nodes keep serving until they're replaced, so
   migrations are additive (new tables and columns) within a release line.

Rolling back a release that migrated means restoring the backup taken in step 1.

**A release that adds an op or a field state** (a new merge kind, such as resettable `max` or `first_wins`): roll
every node to it before shipping app builds that write the new op. A node still on the older build can't read a
change or record that a newer node stored with it, and reports it as corrupt (`CoreError::Corrupt` in its logs)
instead of serving it. Until every node runs the new build, it also refuses (`unsupported`, retryable) a push
carrying the op, so devices hold it and send it again later. Older app builds don't need to update first: they keep
what they can't read and apply it once they're updated (design §4.3, §8b `_ts_unknown`).

The app's schema (`schema = …`) changes on its own schedule: deploy a new one to every node before the apps built with
it ship, after `teisync schema check` in the app's CI. [Evolving an app's schema](schema-evolution.md) has the rules
and a worked migration.

`SELECT max(version) FROM teisync_migrations;` (Postgres and MySQL) says which migrations a database has: compare it
before and after to know whether a release migrated. A binary older than the database starts anyway (it applies
only migrations it knows and doesn't refuse newer ones), so swapping the binary back is enough when nothing
migrated, and works for additive migrations; restore the backup when the release notes say a migration changed
existing data.

**With the production compose:**

```sh
git fetch --tags && git checkout <new release tag>          # the clone is on a tag, so not `git pull`
sed -i 's/^TEISYNC_IMAGE=.*/TEISYNC_IMAGE=teisync-server:<new>/' .env
docker compose -f compose.prod.yml build teisync
docker compose -f compose.prod.yml exec -T postgres pg_dump -U teisync -Fc teisync > teisync-$(date +%F-%H%M).dump
docker compose -f compose.prod.yml up -d teisync           # the old container drains, the new one migrates and starts
docker compose -f compose.prod.yml ps teisync              # healthy
docker compose -f compose.prod.yml logs --since 5m teisync
```

When a release changes the `postgres` service in `compose.prod.yml` (WAL archiving and the `pgbackup` volume came
that way), apply it on its own first, in a quiet minute: `docker compose -f compose.prod.yml up -d postgres`
(Postgres restarts; devices retry). For archiving, check that
`docker compose -f compose.prod.yml exec postgres psql -U teisync -Atc 'SHOW archive_mode'` says `on`. A deployment
from before the schema mount needs `deploy/schema.toml` (`touch` it when the app has none) before `up`.

Devices are asked to reconnect (WebSocket close 1012) and catch up from their cursors. To roll back, set
`TEISYNC_IMAGE` to the previous tag (the old image is still there) and `up -d teisync` again. If the database must go
back too: `docker compose -f compose.prod.yml stop teisync`, then
`docker compose -f compose.prod.yml exec -T postgres pg_restore -U teisync -d teisync --clean --if-exists < <dump>`,
delete the stored epoch as in [Restoring](#backups-and-restore), and start the previous image. Writes accepted
between the upgrade and the restore are gone from the server, as in any restore.

**With systemd:** keep each release in its own directory and point the symlink at the one to run.

```sh
install -D -m 0755 teisync-server /opt/teisync/<new>/teisync-server
pg_dump -Fc -h 127.0.0.1 -U teisync teisync > teisync-$(date +%F-%H%M).dump   # or note the time for PITR
ln -sfn /opt/teisync/<new>/teisync-server /usr/local/bin/teisync-server
systemctl restart teisync                                  # drains, then the new binary migrates and starts
journalctl -u teisync --since -5min
```

To roll back, `ln -sfn` to the previous release and `systemctl restart teisync`; restore the dump first (with the
service stopped) when the database must go back too, as above.

## Backups and restore

Back up the database with its own tools: continuous archiving with point-in-time recovery for Postgres
(`pg_basebackup` plus WAL archiving, or your provider's snapshots), binary-log based backups for MySQL, or the
SQLite online backup (`sqlite3 data.db ".backup backup.db"`) for a single node. Back up the file store separately
(bucket versioning or replication for S3; a filesystem snapshot for `fs`). Keep the configuration and secrets in your
secret manager: without the session key and webhook secrets a restored server can't serve the same clients.

What a backup holds: in private spaces only ciphertext, sealed keys and signed key logs, never plaintext or device
keys; in readable spaces the app's data in the clear, so protect backups like the live database. Fields the schema
marks `server_encrypt` are sealed there too, and their keys are not in it.

**Field keys** (`[field_keys]`, when the schema has `server_encrypt` fields) live apart from the database so that
destroying one reaches every database backup. Keep it that way:

- Back up the key directory on its own, and delete those copies after the time a destroyed key may linger (say 7
  days). A copy from before a key was destroyed can still open what it sealed.
- Keep the master key in your secret manager, not with either backup.
- Losing the directory or the master key loses every encrypted field. A server that can't open this database's keys
  doesn't start (`[field_keys]: …`).
- **After restoring the key directory** from a copy, run `teisync-server destroy-field-keys teisync.toml` before
  starting the nodes: the copy brings back keys destroyed since it was made, and this destroys every key the database
  marks destroyed (it prints how many; running it again is fine). Restoring only the database needs nothing. When both
  are restored, use the newest database you have for this: an older one doesn't know of later erasures.
- **OpenBao** (`store = "openbao"`): give the token this policy, with this database's own prefix (here mount `transit`
  and prefix `teisync-`; databases sharing an engine take prefixes where neither starts with the other, such as
  `teisync-a-` and `teisync-b-`), and keep OpenBao's snapshots only as long as a destroyed key may linger:

  ```hcl
  path "transit/keys/teisync-*"    { capabilities = ["create", "read", "update", "delete"] }
  path "transit/encrypt/teisync-*" { capabilities = ["create", "update"] }
  path "transit/decrypt/teisync-*" { capabilities = ["create", "update"] }
  ```

  Every field key is a transit key of its own; a destroyed one leaves an empty `<name>-destroyed` key as its mark.
  **After restoring OpenBao from a snapshot**, run `teisync-server destroy-field-keys teisync.toml` before starting
  the nodes, as for a key directory: the snapshot brings back keys destroyed since, without their marks.
- **AWS KMS** (`store = "aws_kms"`): a key directory as with `store = "local"`, its files sealed by a symmetric KMS key
  instead of a master key. The server's credentials need `kms:Encrypt` and `kms:Decrypt` on that key. The directory,
  not KMS, is what a destroy removes (one KMS key seals every field key), so its rules apply: one per database, not
  in the database's backups, and `destroy-field-keys` after restoring a copy. Disabling or deleting the KMS key makes
  every encrypted field unreadable.
- **A new key directory** is set up only by a server whose database has no field keys yet. Any other start refuses a
  directory without its mark: an empty directory there is a volume that isn't mounted.
- **Turning `server_encrypt` on** takes two rollouts: first `[field_keys]` on every node, then the schema. A node
  without `[field_keys]` can't open what the others seal, and would send devices the sealed bytes. Rolling the schema
  back keeps working as long as `[field_keys]` stays; a server without it refuses to start on a database that has
  field keys.

**Restoring.** Restore the database, then the file store from the same point or later. Then, with every node
stopped, give the restored database a new epoch, and start the nodes:

```sh
teisync-server new-epoch teisync.toml   # prints {"backend_epoch": "…"}; with compose: run --rm teisync new-epoch …
```

(Deleting the stored epoch, `DELETE FROM meta WHERE key = 'backend_epoch';`, does the same at the next start; `deploy/pitr.sh restore` does that.) A
restored database without a new epoch can't be told apart from the old one, and devices would be stuck: run it after
every restore, also one to the latest moment.

What devices then do (design §6.5): each one that synced with the old database sees the new epoch when it connects,
pushes again the changes it had pushed in the last 14 days (up to 32 MiB), ahead of anything new, and reads its
spaces from the start. The server takes back what it lost and answers `duplicate` for what it has; a device whose
device sequence the database lost goes on past the gap. Writes accepted after the restore point come back as far as
devices kept them: one offline for more than 14 days across the restore, a wiped device, and writes from your
backend through the admin API after the restore point are not pushed again. So prefer point-in-time recovery to the
latest moment you can. In the sync inspector, a device that stays `push_waiting` after a restore is worth a look.

**What was deleted stays deleted.** With a file store (`[files]`), the server keeps a deletion ledger there, under
`ledger/`: every record delete, membership change, space deletion, device removal and account erasure, written within
seconds of it. When the server starts on a restored database, it applies again what the database lacks before it
serves, and logs `the deletion ledger was applied again after a restore` with the counts: erased accounts stay
erased, removed members removed, deleted spaces and the records your backend deleted stay deleted. So:

- never roll the file store's `ledger/` back with the database (restore the files "from the same point or later"
  means later for `ledger/`), and keep it in your file store backups;
- the event feed `teisync.ledger` is the server's own: leave it alone in the admin API (the server defines it again at
  start);
- without `[files]` there is no ledger: only devices push back what they deleted;
- if the file store is unreachable for long, the ledger backs up in the database; a million events behind, writes
  that would add to it (deletes, membership changes, erasures) are answered "try again later" until it drains, rather
  than go unrecorded. Watch the `teisync.ledger` feed's backlog in `GET /v1/admin/events/feeds` and the server's log
  (`the deletion ledger couldn't be written`);
- the ledger keeps ids, never an erased account's subject: an erasure applied again names the account only.

### Point-in-time recovery with the production compose

Postgres in `compose.prod.yml` archives every finished WAL segment to the `pgbackup` volume (`wal/`), and at least
one a minute when it is quiet (`archive_timeout = 60`). `deploy/pitr.sh` takes base backups into the same volume
(`base/`) and restores from them. Take the first one once the stack is up:

<!-- rehearsal: pitr-backup -->
```sh
./pitr.sh backup
./pitr.sh list
```

Then daily from cron, keeping a week (`prune` keeps the newest base backups and the WAL they need):
`15 3 * * * /opt/teisync/deploy/pitr.sh backup && /opt/teisync/deploy/pitr.sh prune 7`. Copy the `teisync_pgbackup`
and `teisync_files` volumes (under `/var/lib/docker/volumes/`) off the machine with your backup tool, or snapshot
the disk at your provider: a backup on the machine it protects is lost with it.

To restore, name the moment in UTC, or `latest` for everything the archive has:

<!-- rehearsal: pitr-restore -->
```sh
./pitr.sh restore '<YYYY-MM-DD HH:MM:SS+00>'
./pitr.sh backup                              # the restored database is on a new timeline: back it up afresh
```

`restore` stops teisync, sends the WAL segment in progress to the archive while Postgres still runs, stops Postgres,
moves its data aside to `pre-restore/<time>` in the backup volume (delete it once the restore is good), unpacks the
newest base backup from before the target, replays the archive up to the target, promotes, deletes the stored epoch
and starts teisync. It prints how long it took. Restore the file store to the same moment or later.

**What devices do after a restore**, as the CI rehearsal measures it: two devices write before the base backup,
before the target, after the target (accepted by the server), and while the server is down for the restore; then
they reconnect. The job's summary has each run's numbers.

- **Time.** `restore` takes 12 to 14 s on CI's runner, with a database of a few megabytes: most of it is stopping
  and starting the containers. Unpacking the base backup and replaying the WAL since it grow with their size; time
  your own on the VM.
- **Up to the target** everything is back, and devices reconnect and go live at once.
- **The epoch.** `restore` deletes the stored epoch; the server makes a new one at start and marks every device's
  sequence as restored. Devices see it in the handshake.
- **Writes after the target that the server had accepted** come back: each device pushes again what it had pushed in
  the last 14 days, ahead of anything new, and the server takes what it lost (#184). What no device holds any more
  stays lost, such as the backend's own writes through the admin API after the target.
- **A device that wrote after the target** goes on: its sequence may skip past what the restore took back, once, so
  what it wrote while the server was down, and after, goes up behind its re-pushes.
- **A device that had pulled past the target** reads its spaces again from the start, so it gets what is written
  after the restore, live and on reconnect, from devices and from the backend.
- **Deletes after the target stay deleted**: a note Ann's device deleted is pushed again, and one the backend deleted
  through the admin API comes back deleted from the deletion ledger when the server starts.

Restore to `latest` whenever the database is still there (`restore` sends the WAL in progress to the archive first,
so `latest` loses no committed write). A restore to an earlier moment doesn't undo what devices wrote after it: they
push back what they still hold. To undo bad writes, write the correction instead (or delete through the admin API).

## Accounts, data rights and support

- **Erase an account** (right to erasure): `DELETE /v1/admin/accounts/{subject}?issuer=…&tenant=…`. Spaces nobody
  else is in are deleted with everything in them; in shared spaces its membership ends and what it wrote stays. Its
  identity, devices, card, recovery envelopes, sessions, API keys and quota go, its connections close, and an `account.erased`
  event is written. Its key for `server_encrypt = "subject_key"` fields is destroyed, and audited as `subject.shred`.
  Safe to repeat: 404 means already done. A `keys_left` list in the audit entry names deleted spaces whose field key
  couldn't be destroyed then: `DELETE /v1/admin/spaces/{space}` on each finishes it.
- **Destroy one person's encrypted data** (someone without an account, or before the account goes):
  `DELETE /v1/admin/subjects/{id}/key?tenant=…`, with the id in the collection's `subject` field. 204 when done; on 503
  ask again. Devices keep their copies until the records are deleted, so delete those too. `PUT` on the same path lets
  that id have new values.
- **Remove one device** (sign-out from your backend):
  `DELETE /v1/admin/accounts/{subject}/devices/{device}?issuer=…&tenant=…` ends its connections and refuses its
  tokens.
- **Remove many devices** (a fleet clean-up, a lost-device sweep): `POST /v1/admin/devices/remove` with
  `{"issuer", "tenant"?, "dry_run", "devices": [{"subject", "device"}, …]}`, at most 1000 per call. Each item answers
  `removed` (or `would_remove` in a dry run), `gone` or `invalid`, with totals; each removal is audited as a single one
  is. Run it with `"dry_run": true` first.
- **Close a space**: `PUT /v1/admin/spaces/{space}/status` with `{"tenant", "status"}`: `read_only`, `frozen`,
  `archived` or `deleting` stop writes to it (members still read it, and devices keep what they wrote until it opens);
  `active` opens it again. Use `deleting` for the grace period before `DELETE /v1/admin/spaces/{space}`. A server
  from before `deleting` existed can't read a space that has it, so first upgrade every node, and take it back
  (`active`) before rolling one back.
- **Requests, bans and expiry**: `PUT /v1/admin/spaces/{space}/members` takes `"state"` (`active`, `removed`,
  `requested`, `banned`) and, for an active member of a readable or server space, `"expires_ms"` (`null` takes it off).
  Expired memberships are removed within a few seconds, with a `member.changed` event (`cause: "expired"`). Accounts ask
  to join with `POST /v1/spaces/{space}/requests`; the requests show as `requested` members.
- **Membership from an identity service**: for space kinds with `members = "external"`, post CloudEvents
  (`teisync.member.set`, `sequence` 1, 2, 3… per source and space) to `POST /v1/admin/membership/events`. Each answer
  says `applied`, `duplicate`, `out_of_order` (send again from `expected`) or `refused`.
- **Give a space a parent**: `PUT /v1/admin/spaces/{space}/parent` with `{"tenant", "parent"}` (`null` takes it out).
  The parent's active members are then members of the space too, at once. Readable and server spaces only. Parents
  stored by a server from before this opened nothing to anyone; the migration clears them, so set them again.
- **Export a space**: `GET /v1/admin/spaces/{space}/export` (bodies stay sealed in private spaces). For the person's
  readable copy of a readable or server space, add `&format=zip`: the export format a device writes, with its files
  (design §8b). It holds every member's records, not one member's view. A private space answers 409; its members
  export it on a device.
- **Records**: `GET /v1/admin/spaces/{space}/records/{collection}?tenant=…` reads a readable or server space's
  records a page at a time (`after`, `limit` up to 1000, `deleted=true` for Trash). Add `subject` to read as that
  account would. Each read is audited as `records.read`.
- **API keys for server devices** (a backend process that syncs or calls the API as one device of an account, #191):
  `POST /v1/admin/api-keys` with `{"tenant", "subject", "issuer"?, "device"?, "name", "read_only"?, "expires_ms"?}`
  answers `201` with `key` (`tsk_…`), shown only then: store it in your secret manager and give it to the process
  as its bearer token, on sync and over HTTP. The key signs in as that account's `device` (a new id when left out;
  the process's `Hello` must name it). Give a service its own account and make it a member of only the spaces it
  needs: memberships are a key's space scope. `read_only` keys may only read: pulls and subscriptions on sync, and
  over HTTP reading records, devices, file usage, file downloads, account cards and invite lists; anything else is
  `403`. A read-only key can't register a device key, so it never gets private spaces' keys. `GET /v1/admin/api-keys?tenant=…`
  (`&subject=…` for one account) lists them without secrets. `POST /v1/admin/api-keys/{id}/rotate?tenant=…` with
  `{"grace_secs"}` (up to 7 days) gives a new key with the same scope and ends the old one after the grace;
  `DELETE /v1/admin/api-keys/{id}?tenant=…` ends a key now. Both close the device's open connections at once, so
  a revoked key loses them; a key's connections sign in again at least hourly anyway (closing with `retry`, so the
  SDK reconnects by itself). A key of a tenant no longer in `[[tenants]]` is refused. A key can't be exchanged for a
  session. Only a SHA-256 of the secret is stored; making, rotating and revoking are audited (`api_key.*`), and
  `teisync_api_key_auth_total{result}` counts sign-ins (watch `wrong_secret` and `unknown`).
- **Support access** (an operator acts for a user, with their approval, #191): your backend, which knows its staff,
  asks with `POST /v1/admin/support/requests` and `{"tenant", "subject", "issuer"?, "operator", "reason",
  "read_only"? (true), "ttl_secs"? (3600, at most 86400), "wait_secs"? (86400, at most 7 days)}`. The `201` holds
  a `request_token` (`tsr_…`), shown only then. The user sees the request on their device (the SDK's
  `support_requests`, `supportRequests()` in Swift and Kotlin) with who asks and why, and approves or denies it
  there; only their own sign-in may, not an API key. Then your backend exchanges the request token (RFC 8693):
  `POST /v1/admin/support/token`, form-encoded, `Authorization: Bearer <admin token>`,
  `grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=tsr_…&subject_token_type=urn:teisync:params:oauth:token-type:support-request`.
  The answer's `access_token` (`tss_…`, `scope` `read` unless the request allowed writes) acts as the user's
  account, as the request's own `device`, until the approved window ends: over HTTP on the read API and files (never
  keys, recovery, devices or links), and on sync for a client that names that device. Exchanging again replaces the earlier token. The user sees when it was
  last used and revokes it at any time; `DELETE /v1/admin/support/requests/{id}?tenant=…` ends it from your side.
  Either way the token is refused at once and its connections close. `GET /v1/admin/support/requests?tenant=…`
  (`&subject=…`) lists requests. Every step is audited (`support.request`, `.approve`, `.deny`, `.exchange`,
  `.revoke`), and `teisync_support_auth_total{result}` counts sign-ins. Support access never gets private spaces'
  keys, and can't be exchanged for a session.
- **"My phone doesn't sync"** (the sync inspector, #194): open `/v1/admin/inspector` in a browser, paste the admin
  token (kept in the tab's memory only, never saved or put in the address) and the account id or subject (and the
  device, if known). For each device it walks a checklist and flags the most likely cause: registered → not removed
  → connected now → a member of its spaces → caught up (its position against each space's head) → pushes accepted
  (changes refused, with the reason and how many) → not rate-limited → no other refusals (an app newer than the
  server's schema, `upgrade_required`) → push notifications reach it (the last result per target: `sent`, `gone`,
  `retry`, `failed`). Below that: open connections on every node (since when, last frames each way, subscriptions
  and bucket positions), spaces (membership, status, head and key head), recent events, limits, timers, API keys and
  support requests. The same answer, as JSON, is `GET /v1/admin/inspect?tenant=…&account=…` (or `subject=…&issuer=…`,
  and `&device=…` for one device); each `checks` step has a `status` (`ok`, `warn`, `fail`) and a `cause` code to
  script against. It shows ids, states, counts, times and the server's own error messages, never a record value, a
  payload, a token or a key. Each node keeps its connections and the account's last 64 kinds of event in memory
  (repeats are counted), so a restart forgets them; the answer says how many nodes answered (`nodes`) within 750 ms.
  Every lookup is audited (`inspect.account`). Quarantined changes wait on the device, out of the server's sight: a
  private space whose key head is past what the device pulled is what that looks like here.
- **Audit log**: `GET /v1/admin/audit` lists admin actions and device removals.
- **Repair memberships** added by subject before `subject_is_account`: `teisync-server repair-members --dry-run`,
  then without `--dry-run`.

All admin routes take `Authorization: Bearer <admin token>`; keep the admin API on an internal network.

When one server hosts several apps, give each app's backend a token of its own tenant (`[[admin.tenant]]`, with
`id` and `token_env` naming the environment variable that holds it) instead of the server's token. Such a token acts
for that tenant only:
- a route it calls must name that tenant, or answers 403;
- where a route may leave the tenant out (the audit log, account erasure, device removal), it means that tenant;
- it lists, reads, leases and changes only the event feeds limited to its tenant. The feeds it makes are limited to
  that tenant, are pull feeds (webhooks, which this server posts to from inside your network, stay the operator's),
  number at most 16, and hold no more than the server's `max_pending`. A feed's tenant never changes: its events were
  taken for that tenant;
- it exchanges only its tenant's support requests and feeds only its tenant's memberships.

Keep the server's own token, if any, for the operator.

The per-address rate (`[limits.http] ip`) is off by default. On a public deployment, turn it on: it is the only rate
on the routes that run before the server knows who is asking (`/v1/auth/exchange`, `/v1/auth/refresh`,
`/v1/auth/logout`). A tenant named in an unchecked refresh token is never charged, so made-up tokens can't spend that
tenant's budget.

## Capacity notes

Measured numbers are in [benchmarks](benchmarks.md). The database does the heavy lifting: size its disk for the
change logs within the history window plus current records, and watch `teisync_storage_seconds` p95 and the
database's growth (`teisync_storage_database_bytes`, `teisync_storage_table_bytes`; the "Storage growth" panel).
Connections are cheap per node (memory per connection is bounded by `[connection]`, and reads by
[`read_memory_bytes`](#memory-for-reads)); add nodes for connection count
and CPU, and database capacity for write rate.

One write reads the records it changes under its space's lock, so other writes to the space wait. Two settings bound
it: `[sync] max_push_stored_bytes` (8 MiB; the changes past it come in the device's next push) and
`max_change_stored_bytes` (64 MiB; a single change to more is refused for good with `too_large`, and shows under
"Couldn't sync" on the device). If users see that refusal, have the app write fewer records per transaction rather
than raise the limit: the records a change leaves must fit a commit of 16 MiB in any case.

### R1 on one machine

Teiride's first release runs teisync, Postgres, Valkey, Caddy and the app's NestJS backend on one VM. What
[load_r1](benchmarks.md#r1-load-test-10000-devices-on-one-node-serverbintestsload_r1rs) measured, with 10,000
devices, 1,000 ride groups and 200 pushes a second, on a shared 10-core Mac running the devices too:

- **Server memory**: about 20 KiB per idle connection once settled, 70 KiB just after the connect burst: about
  200 MiB for 10,000 devices, 700 MiB at the burst.
- **Server CPU**: under 1% of a core with 10,000 idle connections; about 16% of one core at 200 pushes a second.
- **Postgres pool**: 64 connections kept push p95 at 91 ms and p99 at 144 ms; 16 let p95 reach 976 ms.
- **Reconnects**: 10,000 devices connected in 11 to 23 s.

Estimated from those numbers and the schema, not measured; the VM run should confirm them:

| | Size | Why |
|---|---|---|
| vCPU | 4 | teisync needs under one core at R1; the rest is Postgres commits, TLS handshakes when every device reconnects after a restart, and the backend |
| RAM | 8 GB | teisync up to 1 GB at the connect burst; Postgres 2 GB `shared_buffers` and its connections (the compose file's settings); Valkey and Caddy under 100 MB each; 1 to 2 GB for the backend; the rest page cache |
| Postgres disk | 200 GB SSD to start, on its own volume | See below |

Each accepted change adds a `changes` row (ids, and a body of a few hundred bytes for a small edit) and a `dedupe`
row, each with two indexes: roughly 0.5 to 1 KB. The log keeps `[retention] history_days` (90) of them, so:

> disk ≈ average pushes per second × 86,400 × history_days × 1 KB, plus current records, WAL and 30% headroom

The 200 pushes a second of the load test is a peak. Held around the clock for 90 days it would be about 1.5 TB; an
average of 20 a second is about 150 GB, which is where the 200 GB start comes from. Measure the real cost per change
in the first week and resize before 70% full:

```sql
SELECT (pg_total_relation_size('changes') + pg_total_relation_size('dedupe')) / greatest(count(*), 1) AS bytes_per_change
FROM changes;
```

Files (`store = "fs"`) take their own space on the `files` volume: plan it from the app's attachment sizes, apart
from the database.

## First release: what a person checks

CI rehearses everything above on a fresh machine (`.github/workflows/rehearsal.yml`): this guide's commands, the
production compose behind Caddy, two devices on the SDK through it (sign-in, sync both ways, live location, a push to
a stand-in for FCM, a share link with live location opened without an account), and a point-in-time restore. What
it can't do needs a person, once, before the apps ship:

1. **A real domain and TLS.** DNS for `TEISYNC_DOMAIN` at the VM, `ACME_EMAIL` a real address, and from a phone on
   mobile data: `https://<TEISYNC_DOMAIN>/readyz` answers, and `/v1/admin/tenants` is 404. CI's Caddy uses its own
   CA, which the SDK doesn't trust.
2. **The VM's size.** Install on the machine in [R1 on one machine](#r1-on-one-machine); after the first week of
   real use, run the `bytes_per_change` query there, check `docker stats` against the memory estimates, and resize
   the disk before 70% full.
3. **Two phones on the Teiride app.** Sign in through Teiride's backend (its real `[[tenants]]` entry), start a ride,
   see each other's notes and live location, open a share link in a phone's browser.
4. **Real push credentials.** The APNs key and FCM service account in `.env` as above; a push reaches each phone,
   locked, on iOS and Android.
5. **Backups off the machine.** The cron line above runs, and the volumes reach your off-machine copy.
