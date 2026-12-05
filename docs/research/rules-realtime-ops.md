# Research: rules, streams, realtime, push, hooks, search, operations

Status: research note for design v2 (2026-12-05). It covers the areas [design.md](../design.md) leaves thin and does not
repeat [sync-engines](sync-engines.md), [security](security.md), [files](files.md) or
[storage-server-platforms](storage-server-platforms.md). Crate versions and licences were read from crates.io and
GitHub on 2026-12-05. Where this note and design.md disagree, design.md wins until it is updated.

---

## 0. Summary of recommendations

| Area | Decision |
|---|---|
| Rule language | **Declarative TOML first** (roles per space kind, a permission matrix per collection, field visibility per role), plus **CEL-syntax expressions** for the cases a matrix can't say. Expressions are parsed and type-checked by the schema compiler and shipped as a **versioned rule IR** (protobuf bytecode). One small interpreter crate (`teisync-rules`) runs the IR on the server and on devices. No Cedar, Polar, OPA or Zanzibar engine in v1 |
| Role model | Flat roles per space, declared per **space kind**. Membership rows `(tenant, space, account, role)`; role sets and the rule version are pinned in the space's signed membership log. Groups and nested spaces (org → team) later, as relation tuples |
| Private spaces | The server enforces a **blinded write ACL** (role → allowed blinded collection ids) signed by a space admin. Devices re-run the full rules on apply, against the confirmed base at `seq − 1`, so every device rejects the same changes |
| Stream language | TOML stream declarations with a CEL `where`. The compiler splits it into **partition keys** (bucket ids), **row filters** and **parameter checks**, after PowerSync's sync plan. Anything else is refused at compile time. The compiled plan is stored and versioned so a compiler upgrade never changes a deployed stream |
| Realtime | `Ephemeral` frames on **channels** declared in the schema, with per-channel rate, size and **latest-value cache** (memory or Valkey with a TTL, never the database). **Demand-driven publishing:** the server tells a publisher how many devices are watching, so live location drops to a slow beat or stops when nobody looks. Sealed with the space's ephemeral key and signed |
| Push | A `push` worker role. APNs with `apns-h2` 0.11 (MIT, Threema), FCM HTTP v1 with `reqwest` + `gcp_auth` 0.13, Web Push and UnifiedPush with `web-push-native` 0.5. Payload = **Poke, or a sender-sealed preview** (≤ 2 KB) that the notification extension decrypts. Collapse per space and kind. SOS is a durable record plus a push kind, never ephemeral |
| Extension points | **Outbox feed first** (pull, cursor, at-least-once, idempotency key = `change_id`). Webhooks are one consumer of the feed (Standard Webhooks signing). In-transaction mutation handlers: declarative ops, Rust compiled in, or **WASM components on wasmtime 51** with fuel and no clock or randomness. Slow or external logic runs **after** commit as an intent the backend answers |
| Search | Devices: **SQLite FTS5** inside the encrypted database (external-content or contentless tables generated from `search = true` fields), `unicode61` + optional `trigram`. Server: `SearchIndex` trait, **Postgres FTS** first, **tantivy 0.27** (MIT) embedded for SQLite and KV self-hosts, Meilisearch adapter optional. Results filtered by the caller's resolved buckets. Private data is never indexed on the server |
| Admin and ops | A separate admin listener with scoped admin tokens; a sync inspector that shows envelopes, cursors, checksums and sizes, never private values; device-side export for private data; account deletion as crypto-shredding plus a **deletion ledger that survives a backup restore** and is re-applied when `backend_epoch` changes; `governor` 0.10 in-process plus a Valkey GCRA for cluster-wide limits |
| Testing (phase H) | Our own deterministic simulator over the sans-I/O client and `server-core` (FoundationDB and TigerBeetle style), turmoil 0.7 for the real server binary over a simulated network, proptest 1.12, cargo-fuzz with `arbitrary` 1.5, a Rust Elle-style history checker, goose 0.19 for socket load |
| Peer-to-peer later | Keep `device_seq` + `prev_hash` per device (a version vector for peers), accept **relayed uploads** (changes signed by another device), keep rules device-checkable. iroh 1.6 is the likely transport |

---

## 1. Permission and write-rule language

### 1.1 What others do

| System | Form | Where it runs | Lesson for teisync |
|---|---|---|---|
| [PowerSync sync rules / streams](https://docs.powersync.com/sync/streams/overview) | SQL `SELECT … WHERE owner_id = auth.user_id()`; writes are the app backend's job | Server only | Read permission = which buckets you get. Write permission lives elsewhere |
| [Zero](https://zero.rocicorp.dev/docs/auth) | Was declarative ZQL permissions; now "Zero does not have (or need) a first-class permission system": read permission is a filter inside synced queries, write permission is code in custom mutators, both on the app server | App server | Authority drifted from declarative rules to code. Declarative rules don't cover everything; keep an escape hatch |
| [Supabase RLS](https://supabase.com/docs/guides/database/postgres/row-level-security) | Postgres policies (`USING`, `WITH CHECK`) per table and command | Database | Read and write policies are separate; `USING` vs `WITH CHECK` (old row vs new row) is the right split. Not portable to devices |
| [Firestore rules](https://firebase.google.com/docs/rules/rules-language) | Own language, CEL-like expressions per path and method (`get`, `list`, `create`, `update`, `delete`); `request.resource` vs `resource`; `get()`/`exists()` lookups with a cap of 10–20 per request | Server | The closest model to ours: path = space/collection, method split, old vs new record, capped lookups. "Rules are not filters": a query must provably satisfy the rule |
| [CEL](https://github.com/google/cel-spec) | Expression language, non-Turing-complete, linear cost, typed; used by Kubernetes, Envoy, Firebase | Anywhere | The best expression syntax: standard, small, deterministic subset is easy to define. Rust: [`cel`](https://crates.io/crates/cel) 0.16.1 (MIT; formerly `cel-interpreter`; parser via `antlr4rust`, so heavy for devices) |
| [Cedar](https://github.com/cedar-policy/cedar) | Policies `permit/forbid (principal, action, resource) when {…}`, entity hierarchy, schema validation, formally verified in Lean | Anywhere (Rust) | Excellent for admin and org authorization. Wrong shape for per-field, per-op sync rules on devices; `cedar-policy` 4.15.0 (Apache-2.0) brings a large dependency tree into a 4 MB client budget |
| [Oso / Polar](https://github.com/osohq/oso) | Logic language, Rust core | Anywhere | The open-source library repo is **archived**; Oso moved to a hosted service. Don't depend on it |
| [OpenFGA](https://github.com/openfga/openfga) / [SpiceDB](https://github.com/authzed/spicedb) (Zanzibar) | Relationship tuples `object#relation@user`, schema of relations | Separate Go service | Right model for deep sharing graphs (folders, orgs, teams). Our unit is the space with a flat role, so a tuple store is overkill in v1. Keep tuple-shaped membership so it can grow into this |
| [Convex](https://docs.convex.dev/auth/functions-auth) | No rule language: auth checks in TypeScript query and mutation functions | Server | Same as Zero: code is the escape hatch |

### 1.2 Recommendation

**Three layers, all in the schema bundle, all compiled once:**

1. **Roles per space kind.** A space has a `kind` (declared by the app: `family`, `team`, `club`, `calendar`,
   `feed`). The kind fixes the mode, the role list, who can invite and who can change roles. A member has exactly
   one role per space. Role names are strings in the schema, numbered with stable `u16` role ids on the wire
   **[frozen]**.
2. **A permission matrix per collection:** `read`, `create`, `update`, `delete`, `move_in`, `move_out` → list of
   roles, or an expression. Most collections need nothing more.
3. **CEL-syntax expressions** for the rest (`record.created_by == account`, `changed.subset(['done'])`,
   `new.amount <= 500`). They run where the space's mode says: on the server for readable and server spaces, on every
   member device for private spaces.

**Why not adopt an engine.** Cedar and OpenFGA answer "may principal P do action A on resource R", which suits the
admin API and maybe organisation policies later. Sync rules also need *old vs new record*, *which fields changed*,
*field projection per role*, and they must run identically on a phone. A matrix plus a CEL subset says all of that,
and a ~1,500-line interpreter fits the size budget.

**How expressions compile (deterministic on both sides):**

- The **schema compiler** (`crates/schema`, run by the server at load time and by `cargo xtask schema`) parses CEL with
  the `cel` crate's parser (tooling only, never linked into device builds), type-checks it against the collection's
  fields, and emits **rule IR**: a small stack bytecode in protobuf (`RuleProgram { ir_version, consts, code }`). The
  schema bundle carries the IR and its hash; devices never parse CEL.
- **Allowed:** literals, field access on `old` / `new` / `account` / `space` / `mutation.args`, `== != < <= > >=`,
  `&& || !`, `in`, `size()`, `has()`, `startsWith`, `subset` on sets, integer arithmetic with checked overflow,
  `role in [...]`, `is_member(acct)`, `has_role(acct, role)`, and at most 4 `get(coll, id)` lookups per rule.
- **Forbidden:** `now()` (use `change.hlc`), regex (the cost and engine differ by platform), floats in comparisons
  other than `<`/`>` on declared `f64` fields, string formatting, maps with iteration order, unbounded macros
  (`all`/`exists` only over declared bounded lists, ≤ 64 items).
- **Fail closed:** any evaluation error (overflow, missing field, lookup limit, cost budget of 10,000 steps) is a
  reject with code `rule_error`, identical everywhere.
- **Oracle testing:** the IR interpreter is differential-fuzzed against the `cel` crate on the allowed subset (phase H).

**Private spaces: who checks what.**

- The server can't read names or values. It checks signature, membership, **role → blinded collection** write ACL,
  size, quota and rate. The ACL is a record in the space's signed membership log (`AclEntry { role, blinded_coll,
  ops: create|update|delete }`), written by an admin device when the space is created or the schema changes. So a
  `viewer` device can't even land a change, and the server learns nothing new.
- Every member device runs the full rules on apply, against the **confirmed base at `seq − 1`** (never against its
  pending overlay). Because merges are order-independent and the seq order is shared, all devices evaluate the same
  state and reject the same changes. A rejected change is recorded as `rejected(seq, code)` and skipped by everyone;
  the writer's own device moves it to "Couldn't sync".
- `get()` lookups in private spaces may only read collections with `load = instant | pinned`, so every device holds
  the data the rule reads. The compiler enforces this.
- **Rule version pinning [frozen]:** a change is judged by `max(change.schema, space.rules_floor)`. The floor lives
  in the signed membership log and only admins raise it. Without this, a malicious member could stamp an old schema
  version to use laxer rules.

**Field visibility per role** works only where the server can read: in readable and server spaces the server
projects fields per role when it fills buckets (the role becomes part of the bucket key, §2.3). In private spaces
every member holds the epoch key, so per-role hiding can't be enforced. Put restricted fields in a **separate space**
(for example `family` and `family-adults`) or a collection with `privacy = "private"` in a sub-space. The compiler
refuses `visible = [...]` on a private-mode collection.

### 1.3 Example (extends design §5)

```toml
[space_kinds.family]
mode = "private"
roles = { owner = 1, adult = 2, child = 3, viewer = 4 }   # role ids are frozen once used
invite = ["owner", "adult"]
change_roles = ["owner"]
history_for_new_members = true

[space_kinds.club]                     # a club: server checks rosters and uniqueness
mode = "readable"
roles = { owner = 1, organiser = 2, member = 3, guest = 4 }
invite = ["owner", "organiser"]

[space_kinds.calendar_org]             # an organisation's calendar
mode = "readable"
roles = { admin = 1, editor = 2, member = 3, guest = 4 }

[collections.task.rules]
read   = "*"                                   # every role
create = ["owner", "adult", "child"]
update = "role in ['owner','adult'] || old.created_by == account"
delete = "role == 'owner' || old.created_by == account"

[collections.emergency_contact.rules]          # children may read but never edit
read   = "*"
create = ["owner", "adult"]
update = ["owner", "adult"]
delete = ["owner"]

[collections.event]                            # in a calendar_org space
id = 40
kind = "table"
[collections.event.fields]
title    = { tag = 1, type = "text", merge = "lww", max = 300 }
starts   = { tag = 2, type = "i64",  merge = "lww" }
notes    = { tag = 3, type = "text", merge = "lww", visible = ["admin", "editor", "member"] }  # guests don't get it
budget   = { tag = 4, type = "i64",  merge = "lww", visible = ["admin"] }
[collections.event.rules]
read   = "*"
create = ["admin", "editor"]
update = "role in ['admin','editor'] || (role == 'member' && changed.subset(['rsvp']))"
delete = ["admin"]
check  = "new.starts < new.ends && size(new.title) > 0"     # validation, every write

[mutations."club.join@1"]                      # named mutation with its own guard
space_kind = "club"
allow = "!is_member(account) && space.member_count < 500"
handler = "declarative"                        # §5; or "wasm:club.wasm#join", or "backend"
```

---

## 2. Stream and partial-sync query language

### 2.1 What others do

- **PowerSync Sync Streams** (YAML): `streams: { name: { query: "SELECT * FROM todos WHERE list_id =
  subscription.parameter('list_id')", auto_subscribe: true } }`, with `auth.user_id()`, `auth.parameter()`,
  `subscription.parameter()`, `connection.parameter()`, subqueries `IN (SELECT …)`, inner joins with equality only,
  a `queries:` list and `with:` CTEs ([parameters](https://docs.powersync.com/sync/streams/parameters),
  [queries](https://docs.powersync.com/sync/streams/queries)). The compiler turns all streams into one **sync plan**:
  row processors (filters + partition keys → bucket ids), parameter lookup indexes, and queriers that turn a
  connection's parameters into bucket ids. The plan is **serialised and stored**, "allowing us to make changes to the
  compiler without that affecting existing deployed sync instances"
  ([`sync_plan/plan.ts`](https://github.com/powersync-ja/powersync-service/blob/main/packages/sync-rules/src/sync_plan/plan.ts)).
  Table-valued keys (`json_each(p.tags)`) put one row in many buckets, and two of them multiply.
- **Electric shapes:** one root table + `where` + `columns` + positional `params`; subqueries filter on related tables
  but only root rows sync; no `now()`, no aggregates; immutable once subscribed; HTTP `offset` + `handle`, `409` /
  `must-refetch` when a shape is dropped ([shapes](https://electric.ax/docs/guides/shapes)). Shapes are per-query
  logs, cached at the CDN.
- **Zero ZQL:** full relational queries with IVM on the server and a per-client CVR. Most expressive, and the most
  server state per client (sync-engines.md §2.3).
- **Firestore:** queries limited to what indexes serve; "rules are not filters" (the query must prove it satisfies the
  rules); existence filters on resume.

### 2.2 Recommendation: TOML declarations, bucket compilation, refused if not bucketable

A stream names a **source** (collection), a **space selector**, optional **parameters**, a CEL `where`, priority, TTL
and kind (`records` or `window`). The compiler normalises `where` into a conjunction and classifies each term:

| Term shape | Becomes | Example |
|---|---|---|
| `record.f == P` or `P in record.f` (P built from params/auth/lookups) | **Partition key**: bucket id = `H(stream, plan_version, space, role_class, key values)` | `record.post == params.post` |
| Term on `record` only | **Row filter**, evaluated when a change is written into buckets | `record.kind == 'public'` |
| Term on params/auth only | **Subscription check**, evaluated once at subscribe | `params.limit <= 200` |
| `P` from a lookup collection | **Parameter index**: a server-maintained map from lookup rows to bucket keys | `record.author in lookup('follow', 'followee', where: follower == account)` |
| Anything else (`record.x > params.y`, OR across keys, joins) | **Compile error**: "not bucketable; use a window stream or `Fetch`" | |

**Mode limits.** In private spaces partition keys may only use `space`, `collection`, record id and `exposed` fields
(design §6.3); the server never evaluates a filter on ciphertext. Readable and server spaces may use any plaintext
field. `role_class` joins the bucket key only when a collection has `visible` fields, so roles that see the same
fields share buckets.

**Limits:** at most 1,000 buckets per connection (PowerSync's number), at most 2 table-valued keys per stream, and a
compile-time warning when a stream's fan-out estimate (keys × rows) exceeds a threshold.

**Stored plan [frozen per plan version]:** the compiled plan is protobuf, stored with a `plan_version`, and bucket ids
include it. A new compiler or edited stream creates a new plan version; old buckets keep serving until clients move
over, then are dropped. Cursors are opaque, so devices never notice.

**Windows** (ranked feeds) aren't buckets: a `window` stream names a ranker (a hook, §5) that returns ordered ids; the
server intersects them with what the caller may read (bucket membership) before sending `Window`.

### 2.3 Example

```toml
[streams.my_spaces]                 # implicit default; shown for clarity
source = "*"
spaces = "member"                   # every space the account belongs to
where  = "collection.load in ['instant', 'pinned']"
auto = true
priority = 0

[streams.trip_points]               # lazy GPS chunks of one trip (private space)
source = "trip_point_chunk"         # append collection
spaces = "member"
params = { trip = "uuid" }
where  = "record.exposed.trip == params.trip"     # `trip` is an exposed, blinded field
priority = 2
ttl = "7d"

[streams.club_roster]               # readable space
source = "member_profile"
spaces = { kind = "club", param = "club" }
params = { club = "uuid" }
where  = "record.active == true"    # row filter
priority = 1

[streams.following_posts]           # server space, parameter index
source = "post"
spaces = { id = "tenant:social" }
where  = "record.author in lookup('follow', 'followee', 'follower == account') && record.visibility == 'public'"
ttl = "3d"
eviction = "cache"

[streams.home_feed]
kind = "window"
source = "post"
spaces = { id = "tenant:social" }
ranker = "hook:feed_rank"           # returns ordered ids; filtered by readable buckets
page = 30

[streams.post_comments]
source = "comment"
spaces = { id = "tenant:social" }
params = { post = "uuid" }
where  = "record.post == params.post && !record.hidden"
priority = 2
ttl = "1d"
```

The SDK subscribes with `db.subscribe("post_comments", {post})`, gets a handle with `StreamStatus`, and the TTL
starts when the last handle drops (Zero's TTL rule).

---

## 3. Realtime, presence and ephemeral channels

### 3.1 What others do

| System | Model | Notes |
|---|---|---|
| [Phoenix Presence](https://hexdocs.pm/phoenix/Phoenix.Presence.html) | `Phoenix.Tracker`: a delta CRDT replicated by heartbeats between nodes; join/leave diffs to clients | No central store, conflict-free across nodes; needs a BEAM cluster |
| [Supabase Realtime](https://github.com/supabase/realtime) (Apache-2.0) | Elixir; Broadcast, Presence (Phoenix tracker), Postgres Changes; per-plan message and connection quotas | Broadcast and presence are separate from durable data, as we want |
| [Centrifugo](https://github.com/centrifugal/centrifugo) (Apache-2.0, Go) | Channels with namespaces, history with TTL, presence, join/leave, delta compression (Fossil), Redis/NATS brokers, per-channel options | Best example of channel options as config: history size/TTL, presence on/off, publish rights, "positioning" to detect missed messages |
| [Liveblocks](https://liveblocks.io/docs) | Per-room presence object plus `broadcastEvent`; client throttles updates (default ~100 ms) | Presence is "latest state per user", not a log; throttle in the client |
| [Ably](https://ably.com/docs/presence-occupancy) | Presence sets, **occupancy** events (counts without member lists), message rate limits per channel | Occupancy is the trick for "is anyone watching" |
| [LiveKit data](https://docs.livekit.io/home/client/data/) (Apache-2.0) | WebRTC data channels, reliable and lossy modes | Right for media-grade rates (≥ 10 Hz); too heavy as the default path for a family map |
| [Matrix](https://spec.matrix.org/latest/client-server-api/#typing-notifications) | Ephemeral EDUs for typing, receipts, presence; live location (MSC3489) uses **stored** `m.beacon` events | Typing and receipts never stored; location history stored because Matrix has no other channel. We do better with a latest-value cache |

### 3.2 Design

- **Channels are declared** in the schema per space kind (below). An `Ephemeral` frame carries `{space, channel,
  sender_device, seq_hint, sealed_payload}`. The server routes on `(tenant, space, channel)` over the bus (Valkey
  sharded pub/sub, `ts:{tenant}:{space}:e`), at-most-once.
- **Latest-value cache:** for channels with `latest`, the gateway keeps the newest sealed payload per sender in memory
  (Valkey hash with TTL in clusters). A map screen that opens gets everyone's last position at once. This is relay
  state, never written to the database or backups, and dropped at TTL (default 5 min, max 1 h).
- **Demand-driven publishing (the battery win).** The server tracks watchers per `(space, channel)` (devices that
  sent `Watch{channel}` with the app in the foreground) and sends the publisher `Demand{channel, watchers,
  suggested_interval}` when the count crosses zero. With no watchers, a sharer's phone publishes every 60–300 s (or
  only on significant change); with watchers, every 3–5 s while moving and on change while still. A family where
  nobody looks costs almost nothing.
- **Background publishing:** a phone in the background posts location through the HTTP fallback (`POST
  /v1/ephemeral`) from its location callback; no socket needed. **Watchers in the background get nothing:** never one
  push per location update. They read the latest-value cache when they open the app.
- **Durable when it matters:** "share my trip" history and SOS are **records** (append collection and a `sos`
  collection), not ephemeral. Ephemeral is for "where is she now", typing and presence.
- **Presence** comes from sockets: the gateway knows which devices are connected. Presence state = `{device, status,
  last_active_bucket}` kept as Valkey keys with TTL refreshed by Ping; join/leave diffs published on the space's
  ephemeral channel. Rich presence (status text, "driving") is a sealed payload in a `presence` channel. No CRDT
  needed: one key per device, TTL decides.
- **E2EE:** payload = XChaCha20-Poly1305 under `HKDF(EK[n], "teisync/v1/ephemeral")`, AAD = `(space, channel, epoch,
  sender_device, counter)`, signed with the device key (Ed25519, ~50 µs, cheap at these rates). The counter (inside
  the AAD, monotonic per device and channel) lets receivers drop replays and stale positions. `typing` may skip the
  signature (`sign = false`). Payloads are padded to the channel's `max_bytes`.
- **Rate limits** are enforced by the gateway per `(device, channel)` with `governor` (GCRA): excess frames are
  dropped silently (ephemeral data is lossy by contract), and repeat offenders get `retry_after`.
- **Cost.** A family of 5, one person moving, 4 watchers at 5 s: 0.2 msg/s in, 0.8 msg/s out, ~250 B each. 100,000
  such families with 10 % active ≈ 8,000 msg/s out at peak, well within one Valkey shard and a few gateways. The
  latest-value cache for 1 M devices at 300 B is ~300 MB.

### 3.3 Example

```toml
[space_kinds.family.channels.location]
id = 1
rate = { min_interval_ms = 2000, burst = 3 }
max_bytes = 192                      # padded size; lat/lon/accuracy/speed/heading/battery
latest = { ttl_s = 600 }
demand = { idle_interval_s = 180, watched_interval_s = 5 }
sign = true

[space_kinds.family.channels.typing]
id = 2
rate = { min_interval_ms = 1000, burst = 2 }
max_bytes = 32
sign = false

[space_kinds.family.channels.presence]
id = 3
rate = { min_interval_ms = 10000, burst = 2 }
max_bytes = 128
latest = { ttl_s = 120 }
```

---

## 4. Push notifications

### 4.1 Platform facts that shape the design

- **APNs** ([sending](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns)):
  HTTP/2, token auth (p8 JWT, refreshed ≤ 60 min), 4 KB payload, `apns-push-type` (`alert`, `background`,
  `liveactivity`, `voip`), `apns-priority` 10/5/1 (background must be 5), `apns-collapse-id` ≤ 64 bytes,
  `apns-expiration`. 410 `Unregistered` means delete the token.
  - **Notification Service Extension:** needs `mutable-content: 1` and a visible `alert`; ~30 s and a ~24 MB memory
    ceiling (storage-server-platforms.md §5.4). With the `com.apple.developer.usernotifications.filtering`
    entitlement (requested from Apple) the extension can suppress a notification, which lets muted chats and
    already-read messages vanish.
  - **Silent pushes** are throttled to a few per hour and not delivered after force-quit
    ([background updates](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app)).
  - **Live Activities** (`apns-topic: <bundle>.push-type.liveactivity`, push-to-start since iOS 17.2, channel
    broadcast since iOS 18) render `content-state` **in plaintext with no extension**, so the server and Apple see it
    ([ActivityKit push](https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications)).
  - **Critical alerts** need an Apple entitlement; time-sensitive interruption level does not.
- **FCM HTTP v1** ([priority](https://firebase.google.com/docs/cloud-messaging/android/message-priority)): OAuth2
  service-account token, 4 KB data payload. High-priority data messages that don't lead to a visible notification
  get **deprioritised**, and are deprioritised whenever the user has notifications off. At most 4 distinct collapse
  keys are kept per device. Android 14+ restricts full-screen intents to calling and alarm apps.
- **Web Push:** RFC 8030 (protocol), [RFC 8291](https://www.rfc-editor.org/rfc/rfc8291) (`aes128gcm` payload
  encryption to the browser's P-256 key), [RFC 8292](https://www.rfc-editor.org/rfc/rfc8292) (VAPID). ~4 KB. Safari
  needs a home-screen web app on iOS. **UnifiedPush** (de-Googled Android) speaks the same protocol
  ([spec](https://unifiedpush.org/developers/spec/)), so one Web Push client covers both.
- **How messengers do it.** Signal sends a content-free push; the app or extension fetches and decrypts messages.
  WhatsApp sends an encrypted payload the extension decrypts. Matrix's push gateway
  ([Sygnal](https://github.com/element-hq/sygnal), now AGPL-3.0 under Element; the matrix-org repo is archived)
  supports `event_id_only` so the push carries ids, not content.

### 4.2 Design: a push gateway inside teisync

- **Registration:** `PushRegister { provider: apns|fcm|webpush|unifiedpush, token, env: prod|sandbox, topic,
  push_key_pub (X25519, the extension's per-device key from security.md §8), caps: [alert, background,
  live_activity] }`, stored per device in `push_tokens (tenant, device, provider, …)`. Tokens rotate on every app
  start if changed; dead tokens are deleted on 410 / `UNREGISTERED`.
- **Triggers:** after commit the acceptance path writes an outbox event `notify{space, seq, kind, sender_device,
  preview?}` when the change's collection or mutation declares `notify`. The `push` worker consumes the feed, so
  pushes are at-least-once and retried, and a crashed node loses none.
- **Recipients:** all member devices of the space except the sender's, minus devices with an open socket that
  already received the change (the gateway records "delivered live" in Valkey for 30 s), minus devices with
  server-visible mutes (readable spaces only). Mutes inside private spaces are decided by the extension (filtering
  entitlement), because the server can't read them.
- **Payload (two forms):**
  1. **Poke-as-push:** `HPKE(push_key_pub, Poke{space, seq, kind})`. Smallest metadata. The extension fetches
     `/v1/pull` for that space (bounded: last 20 changes), decrypts with the epoch key from the shared keychain, and
     renders. Used for background sync and when there's no preview.
  2. **Sender-sealed preview:** the writing device attaches `preview = Seal(HKDF(EK[n], "teisync/v1/notify"),
     {title, body, thread, deep_link, kind})`, ≤ 2 KB padded to 512 B steps, beside the change (not inside it, so the
     server can forward it without reading it). The server wraps it as `HPKE(push_key_pub, preview)` per recipient
     device and sends it. The extension decrypts with no network: fast and reliable. WhatsApp-like.
- **Collapse and coalescing:** `apns-collapse-id` / FCM `collapse_key` = `base32(HMAC(tenant_push_secret, space ‖
  kind))[..20]`, so a burst of chat messages shows the latest and Apple/Google can't link the id to a space across
  tenants. Silent pushes: at most one per device per 15 min (an earlier in-house rule); alert pushes: per `(device, space)`
  token bucket (e.g. 10/min, then one summary push).
- **Priorities:** `message`, `mention`, `invite` → alert, high/10. `sync` → background, normal/5. `sos` → alert,
  high/10, `interruption-level: critical` when the app holds the entitlement, else `time-sensitive`; on Android a
  high-priority data message the app turns into a full-screen or heads-up alarm notification.
- **SOS** is a record in a `sos` collection plus `notify = "sos"`. Retries with backoff until each recipient device
  acks (`Ack{sos_id}` over the socket or HTTP), with an SMS or call hook (§5) as a backend option after N minutes.
- **Live Activities:** the device updates its own Live Activity locally while it runs. Remote Live Activity pushes are
  opt-in per space kind and may carry only coarse, user-approved fields (e.g. "On the way, ETA 12 min"), because the
  content is plaintext to the server and Apple. Documented in the privacy manifest.
- **Crates:** [`apns-h2`](https://github.com/threema-ch/apns-h2) 0.11.0 (MIT; Threema's maintained fork of `a2`) over
  HTTP/2; FCM v1 is a ~200-line client on `reqwest` + [`gcp_auth`](https://crates.io/crates/gcp_auth) 0.13.0 (MIT)
  (the `fcm`/`fcm_v1` crates are stale since 2022–23); Web Push and UnifiedPush with
  [`web-push-native`](https://crates.io/crates/web-push-native) 0.5.0 (MIT OR Apache-2.0; `ece` 2.4 is MPL-2.0).
  Credentials per tenant are envelope-encrypted with a server KMS key.
- **What Apple and Google see:** token, time, size bucket, collapse id, priority. No space id, no sender, no content.

```toml
[push]
providers = ["apns", "fcm", "webpush"]
silent_min_interval_s = 900

[push.kinds.message]
type = "alert"
priority = "high"
collapse = "space_kind"
preview = "sender_sealed"           # or "poke"
per_space_rate = { per_min = 10 }

[push.kinds.sos]
type = "alert"
priority = "high"
interruption = "critical"           # falls back to time-sensitive without the entitlement
retry_until_ack = { max_minutes = 30 }
escalate_hook = "backend:sos_escalate"

[collections.message]
notify = "message"
[collections.sos]
notify = "sos"
```

---

## 5. Server-side extension points

### 5.1 What others do

- **Zero custom mutators:** client and server implementations of the same mutator in TypeScript; zero-cache forwards
  pushes to the app's endpoint, which runs the mutator in a database transaction.
- **PowerSync:** the client's `uploadData()` calls the app's own API; the app writes to its database; the change comes
  back through replication.
- **Convex:** queries, mutations (transactional, deterministic, auto-retried) and actions (side effects, not
  transactional) as TypeScript functions in Convex's runtime; scheduled functions for follow-ups.
- **Supabase:** database triggers, `pg_net` webhooks and Deno edge functions.
- **Embedded WASM:** [wasmtime](https://github.com/bytecodealliance/wasmtime) 51.0.1 (Apache-2.0 WITH
  LLVM-exception) with the component model and WIT interfaces, fuel and epoch interruption;
  [Extism](https://github.com/extism/extism) 1.41.0 (BSD-3-Clause) wraps wasmtime with a simpler plug-in ABI and
  PDKs in many languages.

### 5.2 Recommendation: feed first, then four kinds of hook

1. **Outbox feed (foundation).** Every commit writes outbox events in the same transaction (design §4.5):
   `change.accepted`, `intent.received`, `blob.committed`, `member.*`, `space.*`, `notify`. Consumers pull with
   `outbox_claim(feed, after, limit)` and ack a position; at-least-once; the idempotency key is `change_id` (or
   `event_id` for non-change events). Private spaces emit **envelope-only** events (who, when, size, blinded
   collection).
2. **Webhooks** are one consumer of the feed: HTTPS POST signed per the
   [Standard Webhooks](https://www.standardwebhooks.com/) spec (`webhook-id`, `webhook-timestamp`,
   `webhook-signature`, HMAC-SHA256), retries with exponential backoff for 24 h, then a dead-letter list in the admin
   console. Ordered per space, so a consumer never sees seq 11 before seq 10.
3. **In-transaction mutation handlers** (readable and server spaces), run inside acceptance with a 50 ms budget:
   - `declarative`: guards (§1) plus op templates (`set`, `add`, `create` with ids from args). Runs on devices too,
     so the optimistic overlay matches the server exactly. Covers likes, joins, RSVPs, counters.
   - `rust`: compiled into a custom server build (embedding `server-core`).
   - `wasm`: a component implementing WIT world `teisync:mutation/handler@1` (`run(ctx, args) -> result<ops, error>`,
     with `read(record-key)` and `query(index, key)` imports only). wasmtime with fuel, a 16 MB memory cap, no WASI
     clocks, randomness, network or files, so handlers stay deterministic. Precompiled per node at schema load.
     Pick raw wasmtime + WIT over Extism: WIT gives typed bindings for Rust, JS, Go, Python and C#, and we avoid one
     more ABI to freeze.
4. **Backend intents (asynchronous):** `handler = "backend"` accepts the intent into the log with status `pending`
   (it gets a seq, so it's durable and ordered), and the app's backend answers through the server API as a server
   device (`intent.result{change_id, ops | error}`). The device's overlay stays until the result arrives. Used for
   payments, stock, third-party calls, anything slow. **No external call ever runs while a space lock is held.**

**Built-in consumers of the feed:** search indexer (§6), push worker (§4), blob pipeline (`blob.committed` → transcode,
thumbnails, moderation → variants written back as the server device; files.md §6), analytics export (envelope
counts; values only from readable/server spaces and only fields marked `analytics = true`).

**Moderation:** for server spaces, a `pre_publish` hook class (sync, wasm or declarative, e.g. word lists, size
limits) and `post_publish` (async, backend or ML service, may hide a record by writing `hidden = true`).

```toml
[hooks.webhooks.backend]
url = "https://api.example.com/teisync"
events = ["intent.received:order.*", "blob.committed", "member.joined"]
secret = "env:TEISYNC_WEBHOOK_SECRET"
spaces = ["server", "readable"]

[hooks.wasm.social]
module = "hooks/social.wasm"        # component, WIT teisync:mutation/handler@1
fuel = 5_000_000
memory_mb = 16

[mutations."post.like@1"]
space_kind = "feed"
handler = "declarative"
ops = ["set_add(post(args.post).likers, account)", "add(post(args.post).likes, 1)"]
allow = "!(account in post(args.post).likers)"

[mutations."order.place@1"]
space_kind = "shop"
handler = "backend"
timeout = "10m"                    # then rejected with `retryable`

[mutations."post.publish@1"]
handler = "wasm:social#publish_post"
```

---

## 6. Search

### 6.1 Devices

- **SQLite FTS5** ([docs](https://sqlite.org/fts5.html)) is already in the binary, works on every platform including
  wasm, and lives inside the sqlite3mc-encrypted database, so **E2EE data is indexed only after decryption, only on
  the device, and encrypted at rest**. This is the only sound answer for private spaces.
- Generated from the schema: a field with `search = true` adds it to a per-collection FTS5 table. Use an
  external-content table (`content=<table>`) maintained by the store in the same transaction as the write, or a
  **contentless** table with `contentless_delete=1` (SQLite ≥ 3.43) for large append collections (messages) to save
  space.
- **Tokenizers:** `unicode61 remove_diacritics 2` default. It treats every non-space, non-punctuation character as a
  token character, so Devanagari (Nepali, Hindi) words with matras stay whole; diacritic removal only touches Latin
  letters. Add a `trigram` table (SQLite ≥ 3.34) per field with `search = "substring"` for partial-word search and
  scripts without spaces. Verify Nepali and Hindi ranking in a spike.
- Search covers **loaded data only**. A collection that must be searchable offline should be `instant` or `pinned`;
  the SDK marks results "on this device".
- **tantivy on devices: no.** It adds megabytes, has no first-class wasm story, and needs its own encrypted directory.
  Blind-index server search over private data (keyword HMAC tokens) leaks frequency and co-occurrence; refuse it
  except for exact-match `exposed` fields the app opts into.

### 6.2 Server (readable and server spaces)

| Option | Licence | Fit |
|---|---|---|
| Postgres FTS (`tsvector` + GIN) | PostgreSQL | **Default.** No new service; good enough for clubs, catalogues, posts at small–mid scale. No BM25, weak typo tolerance |
| [tantivy](https://github.com/quickwit-oss/tantivy) 0.27.0 | MIT | **Embedded** in the worker for SQLite and ordered-KV deployments and larger tenants; BM25, fast; `lindera` 7.3 / `tantivy-jieba` for CJK |
| [Meilisearch](https://github.com/meilisearch/meilisearch) | MIT core, Enterprise parts BUSL-1.1 | Optional adapter for typo-tolerant shop/catalogue search; another service to run |
| [Typesense](https://github.com/typesense/typesense) | GPL-3.0 | External service only; fine to call, don't embed |
| ParadeDB `pg_search` | AGPL-3.0 | Avoid as a default dependency |

A `SearchIndex` trait (`upsert(doc)`, `delete(id)`, `query(q, filter, page)`) fed by the outbox feed (§5). Every
document stores its **bucket ids**; a query is filtered by the caller's resolved buckets (§2), so search can never
return what the caller can't sync. Per-role `visible` fields are indexed per role class or excluded.

```toml
[collections.post.fields]
body = { tag = 2, type = "text", merge = "lww", max = 5000, search = true }
[collections.message.fields]
text = { tag = 3, type = "text", merge = "lww", search = "contentless" }   # device only (private space)
[collections.product.fields]
name = { tag = 1, type = "text", merge = "lww", search = { server = "meilisearch", device = true } }
```

---

## 7. Admin, operations and multi-tenancy

### 7.1 Admin API and console

- **Separate listener** (`admin_addr`, default loopback) with its own auth: admin tokens scoped to
  `platform | tenant:<id>` and to read or write, plus optional OIDC login for the console. Every admin write is
  audited (who, what, when) in an append-only `admin_audit` table. OpenAPI published (design §11.3).
- **Resources:** tenants (issuers, schema bundles, quotas, push credentials, webhooks, dictionaries), accounts (state,
  devices, push tokens, deletion), spaces (kind, mode, members and roles, head seq, sizes, epochs, history window),
  devices (last seen, proto version, client build, cursors, lag, revoke), streams (plan versions, bucket counts,
  fan-out), feeds (consumer positions, lag, dead letters, replay), quotas and rate-limit hits.
- **Sync inspector, never reading private data:** per device and space: `device_seq` acked, outbox depth (reported
  by the device in `Hello`), cursor vs head, checksum match, last error codes, the "Couldn't sync" count, ciphertext
  sizes, epoch. For readable spaces, record values only with a **break-glass** permission that is audited and shown
  to the tenant. Private spaces show envelopes only, by construction.
- **Stuck outboxes:** a device can report the first blocked change's code; the console can tell the device (in
  `Welcome`) to retry, re-bootstrap, or move the change to "Couldn't sync". The server can never edit a device's
  outbox.

### 7.2 Export and account deletion (GDPR)

- **Export:** readable and server data and account metadata from the server (`GET /admin/v1/accounts/{id}/export`,
  async job, zip of JSON + files). **Private spaces are exported by the device** (`db.export_account()` in the SDK:
  JSON + decrypted files), since the server holds only ciphertext. The app's "Download my data" runs both.
- **Deletion:** account → `deleting` (grace period, default 7 days, cancellable) → `deleted`:
  - sole-member spaces: delete rows, blobs (through GC), dedupe and outbox rows; **crypto-shredding** makes any copy
    left in backups unreadable once the account's key-ring backup and wrapped epoch keys are gone;
  - shared spaces: the server marks the member `account_deleted` and refuses its devices; the remaining admins'
    devices author the removal and the key rotation (the server can't author private membership); authored records
    follow the space kind's `on_member_delete = keep | anonymise | delete_authored`;
  - push tokens, device keys, sessions and recovery envelopes are deleted at once.
- **Backups vs deletion:** backups keep ≤ 35 days. All deletions (accounts, spaces, member removals, device
  revocations, blob releases) are also written to a **deletion ledger**: an append-only store outside the main
  database (its own small database or object storage with versioning), replicated with the backups but never
  restored from them.

### 7.3 Restore, `backend_epoch` and point-in-time recovery

- Any restore or PITR **must** mint a new `backend_epoch` (a startup check: if the database's restore marker
  differs from the ledger's last-seen epoch, refuse to serve until an operator confirms, then mint).
- On a new epoch: re-apply the deletion ledger first, then accept re-pushes. Devices re-push their outbox **and**
  changes they hold that the server lacks. For other devices' private changes this needs **relayed upload**: a device
  may upload a sealed change signed by another member device; the server checks the original signature and dedupes
  by `change_id`. The same capability is needed for peer-to-peer (§9), so build it once. Signed membership-log
  entries are re-pushed the same way, and the ledger refuses re-pushes from deleted accounts and revoked devices.
- Seq numbers after a restore are new; cursors carry the epoch, so devices re-bootstrap safely.

### 7.4 Migrations, rolling deploys, protocol versions

- **Server database:** forward-only, expand-then-contract migrations (`refinery` or `sqlx` migrations), each tested
  against the conformance suite. A release never needs downtime: expand (add columns or tables) → deploy code that
  writes both → backfill job → contract in a later release.
- **Mixed-version nodes:** nodes run N and N−1 together during a deploy. Bus messages and outbox events are protobuf
  with field numbers frozen; a node ignores unknown fields. New behaviour is gated by a cluster-wide
  `min_node_version` the operator raises after the rollout.
- **Socket drain:** on shutdown a gateway sends `Error{code: draining, retry_after: random(0..30 s)}` in batches, so
  reconnects spread out (no thundering herd).
- **Schema bundles** are stored by version in the database; every node loads all live versions; devices send their
  range in `Hello` (design §5).

### 7.5 Rate limiting and abuse

- [`governor`](https://crates.io/crates/governor) 0.10.4 (MIT, GCRA, keyed) for in-process limits per device, account
  and socket; [`tower_governor`](https://crates.io/crates/tower_governor) 0.8.0 for HTTP routes. In clusters,
  per-account and per-tenant limits use a Valkey GCRA script (one round trip; `retry_after` from the script), with
  the node-local governor as the first, cheaper filter.
- **Quotas** (bytes stored, records, spaces, members, blob bytes per day, pushes per day) per tenant plan and per
  account, checked in acceptance and reported in `Welcome.limits`.
- **Noisy neighbours:** per-tenant socket caps, per-tenant shares of the database pool (weighted fair queue in front
  of group commit), and moving a big tenant to its own database through the shard directory.
- **Abuse:** single-use, expiring invite tokens with per-account invite limits; sign-up throttles belong to the app's
  auth, but teisync limits new accounts per tenant per minute; blob scanning and moderation hooks only for `direct`
  uploads and server spaces. In private spaces the server can't scan, so abuse reports are **reporter-submitted**: the
  reporter's device uploads the decrypted content with the sealed change and signature, which proves the sender wrote
  it (a light form of message franking). Block lists live in a readable per-account space so the server can refuse
  invites and server-space interactions from blocked accounts.

---

## 8. Testing and benchmarking for phase H (brief)

| Tool | Version, licence | Use |
|---|---|---|
| Own deterministic simulator (`sim/`) | — | The client is a sans-I/O state machine and `server-core` is generic over store and bus, so a seeded single-threaded loop can drive N devices + server with fault injection (drops, reorder, duplicates, crashes, clock skew, backup restore). This is the FoundationDB / TigerBeetle VOPR approach and finds the most bugs per CPU hour |
| [turmoil](https://github.com/tokio-rs/turmoil) | 0.7.2, MIT | Runs the real tokio server binary (axum, SQLite store) over a simulated network with partitions and latency. Less invasive than madsim |
| [madsim](https://github.com/madsim-rs/madsim) | 0.2.34, Apache-2.0 | Replaces tokio and std time/rand through cfg for full determinism (RisingWave uses it). More invasive; skip unless turmoil runs prove flaky |
| [proptest](https://crates.io/crates/proptest) | 1.12.0, MIT/Apache | Merge laws (commutative, associative, idempotent) for every merge kind; rule IR vs `cel` oracle; stream compiler (bucket routing equals filter evaluation) |
| cargo-fuzz + [`arbitrary`](https://crates.io/crates/arbitrary) | 1.5.0, MIT/Apache | Frame decoding, sealed envelopes, schema and stream parsers, rule IR loader, push payload decoder |
| Elle-style checker | own, in Rust | Records every op in sim and turmoil runs; checks "no acknowledged write lost", convergence of all devices, seq gap-freedom, read-your-writes. [Elle](https://github.com/jepsen-io/elle) (EPL-2.0, Clojure) and a Jepsen run against Postgres and FoundationDB backends before 1.0 |
| [Antithesis](https://antithesis.com) | commercial | Optional later: whole-system deterministic hypervisor |
| [goose](https://github.com/tag1consulting/goose) | 0.19.2, Apache-2.0 | Load in Rust with our own client crate over WebSocket: 100k idle sockets, push storms, reconnect storms. [k6](https://github.com/grafana/k6) (AGPL-3.0, used as a tool only) for HTTP fallback and admin API |
| loom / shuttle | 0.7.3 MIT / 0.9.11 Apache | The few lock-free or concurrent structures (socket queues, group commit) |

PowerSync and Electric publish benchmark pages; FoundationDB's simulation and TigerBeetle's VOPR are the models for
"millions of simulated hours before release".

---

## 9. Peer-to-peer and local network later (brief)

- **Transports:** [iroh](https://github.com/n0-computer/iroh) 1.6.0 (MIT OR Apache-2.0; QUIC, hole-punching, relays,
  `iroh-gossip`) is the likely pick: dialing by public key fits our device keys. libp2p 0.57 (MIT) is broader and
  heavier. LAN discovery with `mdns-sd` 0.22; Bluetooth through host ports (CoreBluetooth, Android BLE), not
  `btleplug`, on phones. Groups travelling together with no signal (hiking, a convoy) are the use case.
- **What must stay open now:**
  1. Merge stays order-independent (HLC, design §3) — already so.
  2. Change sets are self-contained, signed and carry `device_seq` + `prev_hash`, so peers exchange **per-device heads**
     (a version vector) instead of the server seq — keep both fields mandatory **[frozen]**.
  3. The server accepts **relayed uploads** of changes signed by another device (§7.3).
  4. Write rules for private spaces are device-checkable (§1.2), so a peer can refuse bad changes without the server.
  5. The device store must accept changes that arrive before their server seq: they live in a "peer-applied, unsequenced"
     state, and the later server seq only confirms them (the change id dedupes).
  6. Readable and server spaces stay server-only; peers sync private spaces only.

---

## 10. Decisions expensive to change later

| Decision | Why it's expensive |
|---|---|
| Role ids per space kind (`u16`) and one role per member | Stored in membership logs, ACLs and bucket keys |
| Rule IR format and `ir_version`; the allowed CEL subset | Devices evaluate old changes with old IR forever; widening is fine, changing semantics is not |
| Rule version pinning (`max(change.schema, rules_floor)`) in the signed membership log | Without it, old-schema writes bypass new rules; adding it later needs a membership-log migration |
| Blinded write ACL in private spaces | Server enforcement depends on it; retrofitting means every space admin re-signs |
| "Validate against confirmed base at `seq − 1`" | Changing the evaluation point makes devices disagree on past rejections |
| Field visibility only in readable/server spaces | Apps will design spaces around it |
| Stream plan format, `plan_version` inside bucket ids, partition-key rules | Bucket storage and cursors are keyed by them |
| Ephemeral frame header (channel id, counter in AAD, signature) and `teisync/v1/ephemeral` and `/notify` key labels | Every device must read every other device's frames |
| Push payload format (HPKE to the extension key; Poke vs sealed preview) and the collapse-id derivation | Old extensions in the field must decode new pushes |
| Outbox event schema and the idempotency key (`change_id` / `event_id`) | Every backend consumer and webhook depends on them |
| WIT world `teisync:mutation/handler@1` | Third-party hook modules compile against it |
| Deletion ledger outside the main database, re-applied on a new `backend_epoch` | Without it a restore resurrects deleted accounts |
| Relayed upload of other devices' signed changes | Needed by restore and peer sync; the envelope must keep the original signer |
| FTS tables generated from `search` fields | Rebuilding indexes on millions of devices costs battery; decide tokenizers early |

## 11. Spikes to add before B6

1. Rule IR interpreter: size on iOS arm64 (target < 150 KB), differential fuzz against `cel` 0.16.
2. Stream compiler on the example streams in §2.3: bucket counts for a large social tenant (1 M accounts, 50 follows
   each).
3. Notification extension: decrypt a sealed preview with `teisync-push` + HPKE; measure RSS under 24 MB; test the
   filtering entitlement.
4. Live location: battery on an iPhone over one hour at watched (5 s) vs unwatched (180 s) rates with demand signals.
5. FTS5 with Nepali and Hindi text: tokenisation, ranking, contentless delete on 1 M messages.
6. Restore drill: PITR on Postgres, new epoch, deletion-ledger replay, relayed re-upload; checker passes.

## Sources

- PowerSync Sync Streams: https://docs.powersync.com/sync/streams/overview, /parameters, /queries; sync plan source:
  https://github.com/powersync-ja/powersync-service/tree/main/packages/sync-rules/src (the repo root LICENSE now reads
  Apache-2.0; sync-engines.md recorded FSL; check per package before copying code)
- Zero auth: https://zero.rocicorp.dev/docs/auth ; Electric shapes: https://electric.ax/docs/guides/shapes
- Supabase RLS: https://supabase.com/docs/guides/database/postgres/row-level-security ; Firestore rules:
  https://firebase.google.com/docs/rules/rules-language ; CEL spec: https://github.com/google/cel-spec ; cel-rust:
  https://github.com/cel-rust/cel-rust ; Cedar: https://github.com/cedar-policy/cedar ; OpenFGA:
  https://github.com/openfga/openfga ; SpiceDB: https://github.com/authzed/spicedb ; Oso (archived):
  https://github.com/osohq/oso ; Convex auth: https://docs.convex.dev/auth/functions-auth
- Phoenix Presence: https://hexdocs.pm/phoenix/Phoenix.Presence.html ; Supabase Realtime:
  https://github.com/supabase/realtime ; Centrifugo: https://centrifugal.dev/docs ; Ably occupancy:
  https://ably.com/docs/presence-occupancy ; LiveKit data: https://docs.livekit.io/home/client/data/ ; Matrix
  typing/EDUs: https://spec.matrix.org/latest/client-server-api/ ; MSC3489:
  https://github.com/matrix-org/matrix-spec-proposals/pull/3489
- APNs: https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns ;
  background pushes:
  https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app ; NSE:
  https://developer.apple.com/documentation/usernotifications/modifying-content-in-newly-delivered-notifications ;
  filtering entitlement:
  https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.usernotifications.filtering ;
  Live Activities push:
  https://developer.apple.com/documentation/activitykit/starting-and-updating-live-activities-with-activitykit-push-notifications
- FCM priority: https://firebase.google.com/docs/cloud-messaging/android/message-priority ; FCM collapse keys:
  https://firebase.google.com/docs/cloud-messaging/customize-messages/collapsible-message-types
- Web Push: RFC 8030, RFC 8291, RFC 8292 (https://www.rfc-editor.org/) ; UnifiedPush: https://unifiedpush.org/ ;
  Sygnal: https://github.com/element-hq/sygnal ; Standard Webhooks: https://www.standardwebhooks.com/
- apns-h2: https://github.com/threema-ch/apns-h2 ; web-push-native: https://github.com/leotaku/web-push-native ;
  gcp_auth: https://crates.io/crates/gcp_auth ; wasmtime: https://github.com/bytecodealliance/wasmtime ; Extism:
  https://github.com/extism/extism ; governor: https://github.com/boinkor-net/governor
- SQLite FTS5: https://sqlite.org/fts5.html ; tantivy: https://github.com/quickwit-oss/tantivy ; Meilisearch licence:
  https://github.com/meilisearch/meilisearch/blob/main/LICENSE ; Typesense: https://github.com/typesense/typesense
- turmoil: https://github.com/tokio-rs/turmoil ; madsim: https://github.com/madsim-rs/madsim ; Elle:
  https://github.com/jepsen-io/elle ; goose: https://github.com/tag1consulting/goose ; TigerBeetle VOPR:
  https://docs.tigerbeetle.com/concepts/safety/ ; FoundationDB testing: https://apple.github.io/foundationdb/testing.html
- iroh: https://github.com/n0-computer/iroh ; libp2p: https://github.com/libp2p/rust-libp2p
