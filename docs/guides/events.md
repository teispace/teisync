# Events and webhooks

Apps run teisync beside their own backend. The backend learns what happened in teisync from **events**, to notify,
index, moderate, count and audit, and writes back through the admin API.

## What is an event

Every accepted change, membership change, device registered or removed, space created or deleted, file added or
removed, and notification sent or failed writes an event to a durable outbox **in the same transaction** as the
write. An event is never lost and never written for a write that rolled back. Each one is JSON with a unique `id`
(the same across feeds), a `kind` (`record.changed`, `member.changed`, `space.created`, `notify.failed`, …), the
tenant, space, collection, record, change, the acting account and device, and the sequence number. Field values are
included only for readable and server spaces, only for collections a feed lists in `values`, never for private
data, and never fields of class `c3` or `c4` or that the server encrypts.

## Feeds

A feed is one consumer, with its own delivery state, so a slow one never holds up another:

```toml
[[events.feeds]]
name = "backend"
kind = "webhook"                           # or "pull"
url = "https://api.example.com/teisync/events"
secret_env = "TEISYNC_WEBHOOK_SECRET"
kinds = ["record.*", "member.changed", "space.*"]
collections = ["task"]
values = ["task"]
```

- **Webhooks** are posted as `{"events": [...]}` and signed with the Standard Webhooks headers (`webhook-id`,
  `webhook-timestamp`, `webhook-signature`). Verify each post with a Standard Webhooks library (it rejects stale
  timestamps), and de-duplicate by event `id`: delivery is at least once. A 2xx takes the whole post; anything else
  is retried with backoff, one space's events always in order. CloudEvents 1.0 is available as a `format`.
- **Pull feeds** suit a backend that prefers to ask: lease due events (`POST /v1/admin/events/{feed}/lease`), handle
  them, acknowledge (`…/ack`), and lease again until none comes (large events come fewer at a time than `limit`).
- **Dead letters** (an event that failed `max_attempts` times) are listed, redelivered or discarded through
  `/v1/admin/events/{feed}`; a receiver that lost events asks for them again with `…/replay` while retention keeps
  them.
- **Feeds from the admin API** (`PUT /v1/admin/events/feeds/{feed}`) need no restart, and their secrets rotate
  with `…/rotate`.

## Writing back

The backend writes into a space as the server (`POST /v1/admin/spaces/{space}/changes`), creates spaces and manages
members (`/v1/admin/spaces`), publishes feed windows, sends notifications and reads records. The
[HTTP API reference](../reference/http-api.md) lists every route; `clients/` in the repository has TypeScript and
Python clients generated from the same description.

The checklist for running feeds (secret rotation, replays, the deprecated `teisync-signature` header) is in
[Running in production § Configuration checklist](../operations.md#configuration-checklist). **In the design:**
[§8.5 Events for the app's backend](../design.md#85-events-for-the-apps-backend).
