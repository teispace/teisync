# Rate limits

The server holds every client to rates, so one misbehaving app install or tenant can't starve the others. Limits are
on by default with safe values; most deployments only raise them for large tenants.

- **What is limited:** pushes, pulls, subscriptions, sync connections, HTTP API requests, invite claims, notify
  requests, public share-link reads and the admin API (`[limits.*]` in the [configuration](../reference/config.md)).
- **Scopes:** client address, connection, device, account and tenant, judged narrowest first. Each is a GCRA bucket
  with a rate and a burst.
- **What a client sees:** `429` with `Retry-After` and `retry_after_ms` over HTTP, or an error with `retry_after_ms`
  over sync. The sync engine closes and waits at least that long; file transfers retry; the SDKs hand the wait to the
  app (`Error::retry_after`, `TeisyncError.retryAfterMs`, `TeisyncException.retryAfterMs`).
- **Large reads at once:** what a node holds in memory for reads is limited too, per account and in all. A read past it
  waits a few seconds, then gets the same answer as a rate limit (or `503` when it is the node that is full). See
  [Memory for reads](../operations.md#memory-for-reads).
- **Per tenant:** `[[limits.tenant]]` raises a tenant's rates. Per space and per account, the app's backend sets plan
  limits (`PUT /v1/admin/spaces/{space}/limits`, `PUT /v1/admin/accounts/{account}/limits`).
- **Across nodes:** with a Valkey bus the rates hold for the whole cluster, checked in one script call per request.
  If Valkey is slow, nodes fall back to their own buckets for a few seconds (and count it in
  `teisync_rate_limit_fallback_total`).
- **Behind a proxy:** the per-address scope is off by default. Turn it on only with `trusted_proxies` listing your
  load balancers, or every request has the balancer's address and one limit holds everyone.

Watch `teisync_rate_limited_total{scope, route}`: a rise in `scope="tenant"` means a tenant's rates are too low for
its traffic; `account` or `device` is usually one client looping.

The details are in [Running in production § Rate limits](../operations.md#rate-limits), and a load test of a flood
in [Benchmarks](../benchmarks.md#rate-limits-under-a-flood-serverbintestsload_limitsrs).
