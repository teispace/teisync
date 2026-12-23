# teisync on Kubernetes

The Helm chart in [`deploy/helm/teisync`](../deploy/helm/teisync) runs `teisync-server` as a Deployment, with
Services for the API and for metrics, and optionally an Ingress or Gateway API HTTPRoute, a HorizontalPodAutoscaler,
a PodDisruptionBudget, a ServiceMonitor and a NetworkPolicy. [`deploy/kubernetes`](../deploy/kubernetes) has the
same manifests rendered from it for clusters without Helm. Everything else (what each setting does, upgrades,
backups) is in [operations](operations.md).

The chart bundles neither Postgres nor Valkey, and creates no Secret. Run them as you run databases already (a
managed service, an operator, another chart) and give the server their URLs in a Secret.

## Install

```sh
kubectl create namespace teisync
# Keys are environment variable names, as in deploy/.env (operations, "Environment variables").
cat > teisync.env <<'EOF'
TEISYNC_DATABASE_URL=postgres://teisync:…@postgres.db.svc:5432/teisync
TEISYNC_BUS_URL=redis://:…@valkey.db.svc:6379
TEISYNC_ADMIN_TOKEN=…
EOF
kubectl -n teisync create secret generic teisync --from-env-file=teisync.env
helm install teisync deploy/helm/teisync -n teisync -f my-values.yaml
helm test teisync -n teisync
```

`my-values.yaml` needs `existingSecret: teisync` and at least one tenant; `helm install` refuses to render without
one:

```yaml
existingSecret: teisync
config:
  tenants:
    - id: 0193a1b2-0000-7000-8000-000000000001
      issuer: https://auth.example.com
      audiences: [teisync]
      jwks_url: https://auth.example.com/.well-known/jwks.json
  files:
    store: s3
    bucket: teisync-files
```

The chart has no published repository or image yet: install it from a checkout, and set `image.repository` and
`image.tag` (or `image.digest`) to an image you built from the `Dockerfile` until releases publish
`ghcr.io/teispace/teisync-server`.

## Configuration

`config` is `teisync.toml` written as YAML: every key of
[`deploy/teisync.example.toml`](../deploy/teisync.example.toml), nested the same way. `[limits.push]` is
`limits.push`, `[[tenants]]` is the list `tenants`, and an inline table such as `account = { per_sec = 50, burst = 200 }`
is a map. The chart renders it into a ConfigMap as TOML, and a changed ConfigMap rolls the pods. It sets four things
itself:

| Key | From |
|---|---|
| `listen` | `listenAddress` and `ports.http` (8080) |
| `metrics.listen` | `listenAddress` and `ports.metrics` (9464) |
| `shutdown.delay_secs`, `shutdown.drain_secs` | `shutdown.delaySeconds` and `shutdown.drainSeconds` |
| `schema` | `/etc/teisync/schema.toml` when the `schema` value holds the app's schema (`schema.json` when it starts with `{`) |

and `files.dir` (`/var/lib/teisync/files`) for `store = "fs"` when it's left out.

Secrets never go in `config`. Each has an environment variable (`TEISYNC_DATABASE_URL`, `TEISYNC_BUS_URL`,
`TEISYNC_ADMIN_TOKEN`, `TEISYNC_FILES_SECRET`, `TEISYNC_SESSION_KEY`, `TEISYNC_FIELD_MASTER_KEY`) or a `*_env` key
that names one (a feed's `secret_env`, the push senders' `key_env`). Put them in `existingSecret`: every key of
that Secret becomes an environment variable. `env` and `envFrom` add more, such as a `secretKeyRef` to a Secret
another operator manages. The bucket's credentials can be `AWS_*` keys in the Secret, or workload identity through
`serviceAccount.annotations` (IRSA's `eks.amazonaws.com/role-arn`, GKE's `iam.gke.io/gcp-service-account`).

The chart refuses, at install, settings that can't work or would lose data with the pod:

- with more than one replica (or autoscaling): `files.store = "fs"`, a SQLite `storage.url`, or a ReadWriteOnce
  volume;
- a SQLite file, `fs` files or a `field_keys.dir` on `/var/lib/teisync` without `persistence.enabled` (an emptyDir
  goes with the pod), or, with several replicas, without a ReadWriteMany volume (every pod needs the same keys);
- `httpRoute` without `parentRefs`.

## The pod

- **Security.** The pod runs as `65532:65532` (the image's nonroot user) with a read-only root filesystem, no
  capabilities, no privilege escalation and the runtime's default seccomp profile. It never calls the Kubernetes
  API, so the service account's token isn't mounted.
- **Writable paths.** `/tmp` is a small memory-backed emptyDir. `/var/lib/teisync` is an emptyDir, or a volume
  claim with `persistence.enabled`. It holds `[files] dir` with `store = "fs"`, a SQLite file, and a local
  `[field_keys]` directory. Pods with `store = "fs"` and a ReadWriteOnce claim are limited to one replica, and roll
  with `Recreate`: the old pod lets go of the volume before the new one mounts it.
- **Probes.** All three probes use the metrics port, which is plain HTTP even when the main listener has `[tls]`.
  - Startup probe: `/healthz`. It allows 5 minutes (`startupProbe.failureThreshold × periodSeconds`), because
    migrations run at start before the listeners open. Give it more for a release whose notes say it rewrites a
    large table.
  - Liveness probe: `/healthz`.
  - Readiness probe: `/readyz`, which answers 200 while storage answers and the node isn't draining. A Valkey
    outage doesn't take pods out of the Service: they keep serving from storage ([operations, When Valkey is
    away](operations.md#when-valkey-is-away)).
- **Resources.** Requests are 250m CPU and 256 MiB; the memory limit is 1 GiB, and there is no CPU limit. The R1 load
  test measured about 20 KiB per idle connection and 70 KiB just after a reconnect burst, and well under a core for
  10,000 devices ([operations, Capacity notes](operations.md#capacity-notes)). Each sync connection holds a file
  descriptor: check that the container runtime gives the pod a `nofile` limit above the connections you expect per
  pod.
- **Spread.** Pods spread over nodes and zones when they can (`topologySpreadConstraints`). The
  PodDisruptionBudget (`maxUnavailable: 1`, with more than one replica) keeps node drains to one pod at a time.

## Shutdown, rollouts and drains

A pod that is told to stop runs the server's own drain, `[shutdown]` ([operations, Shutdown and rolling
restarts](operations.md#shutdown-and-rolling-restarts)). The pod might be stopping because of a rollout, a
scale-down, a node drain or an eviction. The drain goes like this:

1. **Delay (`shutdown.delaySeconds`, 10 s).** `/readyz` answers 503, but the server still serves. Kubernetes removes
   the pod from the Service's endpoints at the same time it sends SIGTERM, so ingress controllers and kube-proxy
   stop sending new connections here. Requests that were already on their way still get answered.
2. **Drain (`shutdown.drainSeconds`, 25 s).** The server stops accepting. Each sync connection gets a retry hint
   spread over 0.5 to 3 s, and then a WebSocket close with code 1012 ("service restart"). Devices reconnect through
   the Service to another pod and resume from their cursors. Requests still in flight get up to `drainSeconds` to
   finish.
3. **SIGKILL.** `terminationGracePeriodSeconds` is `delaySeconds + drainSeconds + graceSeconds` (40 s by default),
   so Kubernetes kills the process only after the server has had all of that time.

That delay does what a `preStop` sleep does in other charts, and needs no shell in the image (it is distroless)
and no recent Kubernetes (the `sleep` preStop action). Raise `delaySeconds` when your ingress controller takes
longer than about 10 s to notice an endpoint change.

Rollouts replace one pod at a time (`maxSurge: 1`, `maxUnavailable: 0`, `minReadySeconds: 10`), so each step moves
one pod's devices. A write a device sent just before its connection closed is either accepted, or still in the
device's outbox and pushed again after the reconnect. Pushes are idempotent, so the retry can't apply it twice.

## Exposing it

Devices need `/v1/sync` (a WebSocket) and the HTTP API, through TLS. The admin API (`/v1/admin`) is on the same
port. Your backend calls it inside the cluster, at `http://<release>-teisync.<namespace>.svc:8080` (or
`http://teisync.<namespace>.svc:8080` when the release is named `teisync`). Keep it off the internet.

- **Ingress** (`ingress.enabled`). Any controller that passes WebSocket upgrades will do.
  - ingress-nginx closes a connection that has been quiet for `proxy-read-timeout`, which is 60 s by default.
    Devices ping every 30 s, so the default works; `values.yaml` shows annotations for longer timeouts and an
    8 MiB body limit.
  - An Ingress can't refuse one path portably. Block `/v1/admin` with your controller's own configuration, such as
    a `server-snippet` on ingress-nginx where snippets are allowed, or route the public hostname through a gateway
    that can block it.
- **Gateway API** (`httpRoute.enabled`, `gateway.networking.k8s.io/v1`).
  - The route sends `/` to the Service. With `blockAdmin` (the default) it also adds a rule for `/v1/admin` that
    has no backend, so the gateway answers that path itself.
  - Leave `timeouts.request` unset: a WebSocket counts as one request for its whole life.
- **A LoadBalancer Service** (`service.type: LoadBalancer`) with TLS in the server (`[tls]`) also works. In that
  case the admin API is public, behind its bearer token.

No setup needs sticky sessions, at any layer: any pod serves any device.

## Scaling

`replicaCount` sets the number of pods; with `autoscaling.enabled`, the HorizontalPodAutoscaler sets it instead:

- It scales on CPU (70%), and optionally on memory.
- `connectionsPerPod` adds a target for open sync connections per pod. That needs a custom metrics adapter
  (prometheus-adapter, KEDA) that serves `teisync_connections_open` per pod under `autoscaling.connectionsMetric`.
- Scale-down is deliberately slow: at most one pod every two minutes, after ten stable minutes. Every pod removed
  sends its devices to reconnect elsewhere.

More than one pod needs one shared database (Postgres or MySQL), the Valkey bus, and files in a bucket
(`files.store = "s3"`) or no files at all. Every pod gets the same configuration.
[Operations, Several nodes](operations.md#several-nodes) has more on running several nodes.

`config.storage.max_connections` is per pod. The pods' total, at `maxReplicas`, must fit the database's
`max_connections`, or put PgBouncer (transaction pooling) in front.

## Metrics and alerts

The metrics Service (`<release>-teisync-metrics`, port 9464) serves `/metrics`, `/healthz` and `/readyz`. The main
Service never exposes it, so an Ingress or LoadBalancer in front of the API can't publish metrics.

- With the Prometheus Operator, `serviceMonitor.enabled` scrapes every pod. Load
  [`deploy/observability/alerts.yml`](../deploy/observability/alerts.yml) as a PrometheusRule, and the dashboard as
  in [metrics](metrics.md).
- Without the operator, scrape the pods directly, with the usual `prometheus.io/*` annotations in `podAnnotations`.

## NetworkPolicy

`networkPolicy.enabled` lets in only the API port, from the peers in `httpFrom` (everyone when it's empty), and the
metrics port, from the peers in `metricsFrom` (no one when it's empty; kubelet probes aren't affected). The
`helm test` pod is allowed on both.

Egress is open unless `networkPolicy.egress` lists rules. DNS is then allowed besides them, and the rules must
cover everything the server reaches:

- the database and Valkey;
- each issuer's JWKS;
- the bucket;
- webhook receivers;
- APNs, FCM and Web Push services.

## Without Helm

[`deploy/kubernetes/teisync.yaml`](../deploy/kubernetes/teisync.yaml) is the chart rendered with
[`deploy/kubernetes/values.yaml`](../deploy/kubernetes/values.yaml): two pods, files in a bucket and the metrics
Service, with no Ingress. To use it:

1. Copy it.
2. Edit its ConfigMap's `teisync.toml`: your tenants, `[files] bucket`.
3. Create the `teisync` Secret as above.
4. `kubectl -n teisync apply -f teisync.yaml`.

Or keep it as a base and patch it with kustomize (`kubectl apply -k`, [`kustomization.yaml`](../deploy/kubernetes/kustomization.yaml)).
CI renders it again on every change to the chart, and fails if the committed file differs.

## Upgrades

`helm upgrade` rolls the pods one at a time, as above. Migrations run when the first new pod starts, under a
database lock, and are additive within a release line, so old pods keep serving next to it. Back up the database
first, and read the release notes ([operations, Upgrades and migrations](operations.md#upgrades-and-migrations)).
`helm rollback` returns to the previous image; restore the backup only when a release's notes say a migration
changed existing data.

## What CI checks

`.github/workflows/kubernetes.yml` runs on changes to the chart, the manifests or the workflow, and daily.

- **Lint and render.** `helm lint --strict` and `helm template` run with each values set in
  `deploy/helm/teisync/ci`, on Helm 3 and Helm 4. Each set must render a TOML file that parses and holds what its
  values say, with integers kept as integers. Settings that can't work must be refused.
- **Schemas.** `kubeconform -strict` checks every rendered manifest against Kubernetes 1.30's schemas, and against
  the published CRD schemas for ServiceMonitor and HTTPRoute.
- **Rendered manifests.** `deploy/kubernetes/teisync.yaml` must be what `render.sh` makes.
- **kind.** A cluster runs two pods from an image of the commit's binary, next to Postgres and Valkey.
  1. `helm test` must pass.
  2. One device connects to each pod and one through the Service, and each must see every write live (within 10 s,
     well under a device's 30 s ping). That includes a write the backend makes through the admin API
     (`server/bin/tests/cluster.rs`).
  3. A rolling restart must drain the old pods, and the new pods must pass the same test.
