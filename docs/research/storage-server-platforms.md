# Research: storage, server and platforms

Status: research input for [design.md](../design.md), 2026-12-05. Crate versions and licences were read from
crates.io on that date. Each section ends with a decision; §9 lists the decisions that are expensive to change later.

Context this builds on: the design in `design.md` (mutations applied locally, pushed in order, a gap-free sequence per
space assigned by the server, devices rebase; private spaces store ciphertext only) and an earlier in-house sync
design (space row lock with group commit, `changes` and `mutations` partitioned by month, Valkey for fan-out, axum,
`tokio-postgres`, prost).

---

## 0. Summary of recommendations

| Area | Pick | Version, licence | Why |
|---|---|---|---|
| Server change log | App-level `changes` table, one gap-free `u64` sequence per space, written in the same transaction as the records | n/a | E2EE spaces have no server-side rows to replicate; a mutation engine needs its own log anyway |
| Sequence allocation | Counter column on the `spaces` row, `UPDATE … RETURNING` (Postgres) or `LAST_INSERT_ID(seq + n)` (MySQL); the row lock is held to commit | n/a | Gap-free and commit-ordered per space, with no global hot spot |
| Server DB access | One narrow storage trait; hand-written SQL per backend; `tokio-postgres` + `deadpool-postgres` for Postgres, `sqlx` (mysql) for MySQL, `rusqlite` for SQLite; `sea-query` only for schema-generated DDL and collection queries | tokio-postgres 0.7.19, deadpool-postgres 0.15.0, sqlx 0.9.1, rusqlite 0.43.0, sea-query 1.0.2; all MIT/Apache | Each backend gets its best driver and idioms; no ORM shapes the trait |
| CDC (logical replication, binlog) | Not in the core. Optional later `teisync-source-*` adapters to ingest an app's existing tables into server-owned collections | supabase/etl (Apache-2.0), `mysql_async` binlog stream | Only needed for "sync my existing Postgres", PowerSync style |
| Device SQLite | `rusqlite` over SQLite3 Multiple Ciphers (sqlite3mc) in SQLCipher v4 compatible mode, one writer and a small reader pool, sync API on a dedicated thread | rusqlite 0.43.0 (MIT); sqlite3mc (MIT) | Same code on iOS, Android, desktop and wasm; no OpenSSL |
| Browser SQLite | `rusqlite` with feature `ffi-sqlite-wasm-rs` on `sqlite-wasm-rs` (OPFS `sahpool` VFS, `sqlite3mc` feature) in a dedicated Worker, leader tab by Web Locks | sqlite-wasm-rs 0.7.0 (MIT) | The store crate compiles unchanged for `wasm32-unknown-unknown` |
| Live queries | Change-tag invalidation from our own write path, throttled re-run, keyed diff; per-row fast path for "by id" queries | n/a | Same as PowerSync/LiveStore in practice; full IVM (Zero) costs more than it saves at our query sizes |
| Server HTTP and sockets | `axum` 0.8 on `tokio`; WebSocket through axum (`tokio-tungstenite`) behind a frame trait; benchmark `fastwebsockets` at S4 | axum 0.8.9 (MIT), tokio 1.54.1 (MIT), tokio-tungstenite 0.30.0 (MIT), fastwebsockets 0.10.0 (Apache-2.0) | Proven; swap is local if the 100k-socket test needs it |
| gRPC, HTTP/3 | No gRPC on the public edge; no HTTP/3 in S1. WebTransport and `quinn` later behind the transport trait | tonic 0.14.9 (MIT), quinn 0.11.12 (MIT/Apache) | Browser, binary size, proxy friendliness |
| Fan-out bus | `Bus` trait: in-process (single node), Valkey sharded pub/sub (default for clusters), NATS (option). Postgres LISTEN/NOTIFY only for small self-hosts | redis 1.8.3 (BSD-3), async-nats 0.53.0 (Apache-2.0) | NOTIFY takes a global lock at commit; Valkey also holds presence and rate limits |
| Auth | JWT with JWKS per tenant (`jsonwebtoken` + `moka` cache); OIDC discovery by plain HTTP; DPoP checked by our own code | jsonwebtoken 12.0.0 (MIT), moka 0.12.16 | `openidconnect` is a client-flow crate; the server only verifies |
| Observability | `tracing` + `tracing-opentelemetry` (OTLP) + `prometheus-client` | tracing 0.1.44, opentelemetry 0.33.1, prometheus-client 0.26.0 | Standard; no ids as metric labels |
| Wire format | Protocol Buffers (`prost`), record values as opaque field-map bytes, `buf` lint and breaking checks | prost 0.14.6 (Apache-2.0) | Best multi-language story; evolution rules well known |
| Compression | zstd per frame with trained dictionaries negotiated by id; compress before encrypt | zstd 0.14.5 (BSD-3); ruzstd 0.9.1 (MIT) decode-only fallback | Small frames gain 2–5x with dictionaries |
| Bindings | UniFFI in the host's megazord; `wasm-bindgen` facade for the browser; no KMP in S1 | uniffi 0.33.0 (MPL-2.0), wasm-bindgen 0.2.130 | Matches design §11 |
| Mobile networking | Transport port with native adapters (URLSession, OkHttp) on phones; Rust `tokio-tungstenite` + `rustls` only on desktop | n/a | Saves 1–2 MB, gets system proxies, background sessions and radio management for free |
| Async on mobile | One `tokio` current-thread runtime on one background thread for I/O and timers; SQLite on its own threads | tokio features `rt`, `time`, `sync`, `macros` | No idle wakeups; small |
| Errors | `thiserror` 2 per crate, `#[non_exhaustive]` enums; `anyhow` only in binaries and tests | thiserror 2.0.21 | Stable public API |

---

## 1. Server database layer

### 1.1 App-level change log vs WAL / binlog

| | App-level log (`changes` table) | Postgres logical replication | MySQL binlog |
|---|---|---|---|
| Used by | Replicache/Zero server, our earlier design, Firestore internally | [PowerSync](https://docs.powersync.com/architecture/powersync-service), [Electric](https://electric-sql.com/docs/guides/deployment) | Debezium, PowerSync's MySQL source |
| Works for E2EE spaces | Yes (log rows are ciphertext) | No meaning: there are no plaintext rows to decode | Same |
| Order | Per space, gap-free, chosen by us | Per database, LSN (commit order), gap-tolerant | Per server, binlog position / GTID |
| Needs superuser-ish setup | No | `wal_level=logical`, a replication slot, `REPLICATION` role; managed providers vary | `binlog_format=ROW`, `binlog_row_image=FULL`, replication grants |
| Failure modes | A bug skips writing the log (prevented by one write path) | A stuck slot retains WAL until the disk fills; slot lost on failover unless failover slots (PG 17+) | Binlog purged before the consumer reads it; GTID gaps on failover |
| Portability | Any SQL or KV store | Postgres only (Cockroach and Yugabyte differ) | MySQL/MariaDB/TiDB differ |

teisync is a mutation engine: every accepted change already passes through the server's write path, which must also
check idempotency, roles and quotas. Writing the log row in that transaction is cheaper and simpler than reading the
same information back from WAL, and it is the only option that works for ciphertext. Logical replication helps only
where the source of truth is someone else's tables.

**Decision:** the core uses an app-level log. "Server-owned collections" written by the app's backend go through the
internal mutation endpoint (design §3 hooks), not CDC. An optional `teisync-source-postgres` (logical replication,
via [supabase/etl](https://github.com/supabase/etl), Apache-2.0) and `teisync-source-mysql` (binlog via
[`mysql_async`](https://docs.rs/mysql_async) `get_binlog_stream`) can come later to turn an existing table into a
server-owned, readable collection. They translate row events into server mutations, so the log stays the one source.
Lesson from Electric worth copying: its initial shape fetch is plain HTTP and CDN-cacheable
([Electric HTTP API](https://electric-sql.com/docs/api/http)). Snapshots of public, server-owned collections should be
packs on a CDN, not per-device database reads.

### 1.2 Per-space sequence allocation

Goal: `seq` is a `u64`, starts at 1 per space, has no gaps, and **becomes visible in seq order**. Visibility order
matters more than gap-freedom: a reader doing `WHERE seq > cursor` must never see seq 7 committed while seq 6 is still
in flight, or the device advances past 6 and never gets it.

**Why not database sequences or AUTO_INCREMENT.** `bigserial`/`IDENTITY` and InnoDB `AUTO_INCREMENT` are global, have
gaps on rollback, and commit out of order (txn A takes 6, txn B takes 7, B commits first). Electric and PowerSync
handle this with LSN/checkpoint logic; we avoid it per space. InnoDB has no per-group auto-increment (only MyISAM had
one).

**Postgres (recommended form):**

```sql
-- one transaction per space batch (group commit: many devices' mutations together)
BEGIN;  -- READ COMMITTED is enough; the row lock serialises writers of this space
UPDATE spaces SET seq = seq + $n, updated_at = now()
 WHERE tenant_id = $1 AND id = $2 AND status = 'active'
 RETURNING seq - $n + 1 AS first_seq, seq AS last_seq;
-- idempotency lookups, authorise, apply, then:
INSERT INTO changes (tenant_id, space_id, seq, bucket, mutation_id, device_id, hlc, kind, payload) ...;  -- COPY or multi-row
INSERT INTO mutations ...; INSERT INTO outbox ...;
COMMIT;
```

The row lock taken by `UPDATE` is held to commit, so the next writer of the same space waits, gets the next numbers,
and commits later: gap-free and commit-ordered. A rollback undoes the counter too. If the engine needs `n` before it
knows how many mutations succeed (rejections also take a seq in the earlier design, which keeps `n` known), lock first
with `SELECT seq FROM spaces … FOR UPDATE` and write the counter at the end.

Throughput per space is bounded by lock hold time. With group commit (the gateway or API node batches concurrent
pushes for one space into one transaction) and `synchronous_commit=on`, one hot space should sustain hundreds to a few
thousand commits per second; many spaces run in parallel with no shared hot row. A "hot" space (a big club chat) is
the case to load-test in S4.

**Global feeds (outbox to the backend, a global change feed):** use a separate gap-tolerant `bigint` sequence plus a
watermark: readers only read up to `pg_snapshot_xmin(pg_current_snapshot())`-safe positions, or the outbox is drained
by one worker with `FOR UPDATE SKIP LOCKED`. Don't reuse the per-space trick globally: it would serialise every write.

**MySQL 8.4 LTS:**

```sql
SET SESSION transaction_isolation = 'READ-COMMITTED';   -- avoids next-key gap locks on changes inserts
START TRANSACTION;
UPDATE spaces SET seq = LAST_INSERT_ID(seq + ?) WHERE tenant_id = ? AND id = ?;
SELECT LAST_INSERT_ID();          -- connection-scoped, returns the new seq; no RETURNING in MySQL
-- inserts ...
COMMIT;
```

`LAST_INSERT_ID(expr)` is the documented counter idiom
([MySQL docs](https://dev.mysql.com/doc/refman/8.4/en/information-functions.html#function_last-insert-id)); the
InnoDB row lock gives the same ordering as Postgres. MariaDB 10.5+ also has `INSERT … RETURNING` but not
`UPDATE … RETURNING`. Use `BINARY(16)` for UUIDs, `LONGBLOB` for payloads, and raise `max_allowed_packet` above the
largest batch.

**Cursor format (decide now):** the wire cursor is **opaque bytes** to the client: `{format_version, store_epoch,
seq}`. `store_epoch` changes when the server is restored from backup or a space is migrated; a device whose cursor
carries an older epoch runs the existence check of design §9 instead of trusting `seq`. Opaque cursors also let a
future backend (FoundationDB versionstamps) use a different position type without a protocol change. Internally the
trait uses `Seq(u64)`.

### 1.3 Partitioning and retention

- **Postgres:** keep the earlier design's monthly range partitions for `changes` and `mutations` (cheap retention by
  `DETACH`/`DROP`). Every unique key must include the partition key, so the key is `(tenant_id, space_id, seq,
  bucket)` with `bucket` = month. Reads `WHERE space_id = ? AND seq > ?` probe every live partition's index (one
  B-tree probe each, fine for 3–24 partitions). To prune, keep a tiny `space_buckets(space_id, bucket, first_seq)`
  table and add `AND bucket >= $b`. Use [`pg_partman`](https://github.com/pgpartman/pg_partman) (PostgreSQL licence)
  or a worker job to create partitions ahead.
- Payloads are `bytea`; set `ALTER TABLE … SET (toast_compression = lz4)` only for readable spaces' JSON-ish payloads;
  ciphertext doesn't compress, so store it with `STORAGE EXTERNAL` to skip compression attempts.
- Hash partitioning by space is the shard path past one primary: shard = `hash(space_id) % N` **at the application
  level** (one Postgres cluster per shard, a directory table maps space to shard). Picking N inside Postgres
  partitioning is hard to change; a directory is not. Citus (AGPL) is not an option for a permissive product to
  require.
- **MySQL:** partitioned tables can't have foreign keys, and every unique key must contain the partition column; same
  layout works. Dropping a partition is instant there too.

### 1.4 How to abstract the database

| Option | Fit | Verdict |
|---|---|---|
| `sqlx` 0.9 for all backends | One API; compile-time checked queries need a live DB or offline data per backend; its Postgres driver lacks pipelining and is slower than `tokio-postgres` in hot loops | Good for MySQL |
| `sea-query` 1.0 | Builds SQL strings for Postgres, MySQL and SQLite from one AST; no driver | Use for **schema-generated** DDL and per-collection record tables, which are dynamic |
| `diesel` 2.4 | Static schemas, sync core (diesel-async separate); fights dynamic collection tables | No |
| Hand-written SQL per backend behind a trait | Most code, but each backend uses its idioms (COPY, `RETURNING`, `LAST_INSERT_ID`, `SKIP LOCKED`) | **Yes**, with a shared conformance test suite |

`tokio-postgres` with `deadpool-postgres`: pipelining (many statements in flight on one connection), binary `COPY`
for bulk change inserts and bootstrap exports, cached prepared statements. Behind PgBouncer use transaction pooling
with `max_prepared_statements` (PgBouncer 1.21+), or keep pools small and direct (Postgres connections cost about
10 MB each).

**What the trait must not assume** (so CockroachDB, TiDB, FoundationDB or libSQL stay possible):

- LISTEN/NOTIFY, advisory locks, triggers, stored procedures, RLS (Postgres may use RLS internally, but correctness
  can't depend on it).
- Native gap-free counters or `RETURNING`.
- Long transactions: FoundationDB aborts after 5 s and 10 MB; batch commits must stay small (cap the batch at, say,
  2 MB and 500 mutations, already the design's push batch).
- Large values: FoundationDB caps a value at 100 KB; chunk payloads above 64 KB in that adapter, or put them in blob
  storage.
- Isolation level: CockroachDB is SERIALIZABLE by default and returns retry errors (`40001`); the engine must retry a
  whole batch on a `StoreError::Retry`. TiDB pessimistic mode behaves like InnoDB; optimistic mode fails at commit.
- DDL inside transactions (MySQL commits implicitly on DDL).
- Clock functions from the database (`now()` differs per node in distributed stores; the server passes time in).

Plausible backends: **SQLite** (single-node self-host and tests; one writer thread, WAL); **CockroachDB/YugabyteDB**
(Postgres wire, but the per-space counter row becomes a contended range under SERIALIZABLE; works, slower per space);
**TiDB** (MySQL wire; fine in pessimistic mode); **FoundationDB** (`foundationdb` 0.11.0, MIT/Apache: a per-space
counter key read-modify-write gives gap-free seq; versionstamps give commit order cheaply but with gaps). libSQL and
Turso as server stores add little over SQLite for us.

**Decision:** `teisync-storage` (trait, types, conformance tests) plus one crate per backend. Postgres first, SQLite
second (it carries the test suite and small self-hosts), MySQL third. The server binary selects backends by Cargo
feature.

### 1.5 Bootstrap reads

A device bootstrapping a space reads records at a snapshot and then pulls the log after it. Postgres: `REPEATABLE
READ` transaction, read `spaces.seq` (the `as_of`), then page records. MySQL: `START TRANSACTION WITH CONSISTENT
SNAPSHOT`. Long snapshots hold back vacuum, so pages are resumable across transactions: page records by `(id)` with
any version, give the device `as_of` from the first page, and let it pull `changes > as_of` afterwards; field-level
HLC merge makes re-applying a newer row and then an older log entry safe. If `as_of` falls outside the history window
by the end, the device starts over (rare).

---

## 2. Device storage

### 2.1 Library

| Option | State Dec 2026 | Notes | Verdict |
|---|---|---|---|
| [`rusqlite`](https://github.com/rusqlite/rusqlite) 0.43.0 (MIT) | Mature; features `bundled`, `bundled-sqlcipher`, `session`, `preupdate_hook`, `hooks`, `ffi-sqlite-wasm-rs` | Sync API; thin; works on wasm through `sqlite-wasm-rs` | **Yes** |
| `sqlx` sqlite | Async wrapper with a worker thread per connection | Extra hop per query, no wasm, larger | No |
| [`libsql`](https://github.com/tursodatabase/libsql) 0.10.0 (MIT) | Fork of SQLite with extensions and embedded replicas | Turso's effort has moved to the Rust rewrite; adds weight | No |
| [`turso`](https://github.com/tursodatabase/turso) 0.8.4 (MIT, formerly Limbo) | Rust rewrite of SQLite; async I/O, MVCC, pure-Rust crypto, its own `sync` feature | Pre-1.0; not proven on phones; file-format compatibility still maturing | Watch; re-evaluate at teisync 1.0 |

**Decision:** `rusqlite`. Keep the device store API **synchronous**, run it on dedicated threads (one writer, two or
three readers), and put the async facade above it. Async SQLite wrappers add latency and fight the 4 ms live-query
budget.

### 2.2 Encryption at rest

- **SQLCipher** (BSD-3 community edition): rusqlite `bundled-sqlcipher` uses CommonCrypto on Apple but needs OpenSSL
  or libcrypto elsewhere (`bundled-sqlcipher-vendored-openssl` adds roughly 2–3 MB per Android ABI). Bad for the
  4 MB budget.
- **[SQLite3 Multiple Ciphers](https://utelle.github.io/SQLite3MultipleCiphers/)** (sqlite3mc, MIT): an amalgamation
  with built-in ciphers, including a **SQLCipher v4 compatible** scheme (AES-256-CBC, HMAC-SHA512, PBKDF2) and
  ChaCha20-Poly1305; no external crypto library; supported by `sqlite-wasm-rs` (feature `sqlite3mc`).
  `libsqlite3-sys` has no sqlite3mc feature, so ship a small `teisync-sqlite-sys` build script that compiles the
  sqlite3mc amalgamation and links rusqlite to it (rusqlite without `bundled`, `SQLITE3_STATIC=1`), or vendor a
  patched `libsqlite3-sys`.
- **Decision:** sqlite3mc in SQLCipher v4 mode with a raw 256-bit key (skip PBKDF2: the key comes from Keychain or
  Keystore, not a password; `PRAGMA key = "x'…'"` with `kdf_iter` irrelevant for raw keys). This honours design §2's
  "SQLCipher-compatible" and lets debugging tools open a database with the key.
- **iOS 0xdead10cc:** iOS kills a suspended app that holds a lock on a SQLite file in an **App Group** container,
  unless the file's first bytes are a recognisable SQLite header. Encrypted files need a plaintext header
  (`cipher_plaintext_header_size = 32` in SQLCipher; `plaintext_header_size` in sqlite3mc) and the app must store the
  salt separately ([SQLCipher note](https://www.zetetic.net/sqlcipher/sqlcipher-api/#cipher_plaintext_header_size)).
  Simplest: keep the main database **outside** the App Group (design §9 already gives extensions a separate snapshot).

### 2.3 Tuning

| Setting | Value | Why |
|---|---|---|
| `journal_mode` | `WAL` | Readers don't block the writer |
| `synchronous` | `NORMAL` on the main DB; `FULL` on the small pending-journal DB | NORMAL can lose the last commits on power loss, never corrupts; pending mutations must survive (design §9) |
| `page_size` | 4096 | Matches flash pages; **set before the first table, can't change cheaply with encryption** |
| `auto_vacuum` | `INCREMENTAL`, run `PRAGMA incremental_vacuum(N)` when idle and charging | Must be set at creation; changing it means a full `VACUUM` |
| `cache_size` | -8000 (8 MB) per connection on phones, smaller on watch-class devices | Memory budget |
| `mmap_size` | 0 with encryption (codec pages can't be mapped); up to 256 MB unencrypted on desktop | |
| `temp_store` | `MEMORY` | |
| `wal_autocheckpoint` / `journal_size_limit` | 1000 pages / 4 MB; explicit `wal_checkpoint(TRUNCATE)` on background | Keeps the WAL small, cold open fast |
| `busy_timeout` | 5000 | Only one writer, but extensions or a crash-recovered handle may lock |
| Statements | `prepare_cached` for every hot query; `PRAGMA optimize` on close | |
| Schema | `STRICT` tables; `WITHOUT ROWID` for narrow lookup tables only (`update_hook` doesn't fire for them) | |

Cold open of a 100 MB encrypted database under 150 ms (design §1) is realistic: opening reads a few pages; costs come
from key derivation (skipped with raw keys), WAL recovery after a crash, and schema parsing. Measure in S0.

### 2.4 Live queries

| System | How it does it |
|---|---|
| [PowerSync](https://docs.powersync.com/client-sdk-references/javascript-web#watch-queries) | Table-level change notifications from its SQLite core (update hook), throttled (30 ms default); `watch()` re-runs the query; newer SDKs add differential watch that diffs results by key |
| [Electric](https://electric-sql.com/docs/guides/shapes) / [PGlite live](https://pglite.dev/docs/live-queries) | Server streams shape logs; PGlite live queries re-run on table change, `incrementalQuery` diffs by a key column |
| [LiveStore](https://docs.livestore.dev/) | Event-sourced; a reactive signal graph where each query depends on tables; re-run on dependency change |
| [Zero](https://zero.rocicorp.dev/docs/introduction) | True incremental view maintenance over its own query language (ZQL), on server and client |

**Decision:** we own every write, so the store emits **change tags** (`space`, `collection`, optionally record id)
inside the write transaction and publishes them after commit. Each live query declares its tags (derived from the
query plan the schema crate generates). On a matching tag: throttle (one frame, ~16 ms, coalescing bursts), re-run on a
reader connection, diff by primary key and row version, emit inserts/updates/deletes/moves to the UI. Fast path: a
query by primary key, or a list whose sort key and filter are simple column predicates, patches the cached result from
the changed row without re-running. Full IVM is not worth it: our lists page through the API (design §5), so re-runs
are bounded.

### 2.5 Browser

- [Official sqlite-wasm](https://sqlite.org/wasm/doc/trunk/persistence.md): the `opfs` VFS needs
  `SharedArrayBuffer` (COOP/COEP headers, which many apps can't set); `opfs-sahpool` needs no special headers, is the
  fastest, but allows **one connection per origin** (so one tab owns the database).
- [wa-sqlite](https://github.com/rhashimoto/wa-sqlite) (MIT): several OPFS and IndexedDB VFSs including multi-tab
  ones; JavaScript-side, so Rust would call it across the JS boundary for every statement.
- [`sqlite-wasm-rs`](https://github.com/Spxg/sqlite-wasm-rs) 0.7.0 (MIT): compiles SQLite C to
  `wasm32-unknown-unknown` inside our Rust module, ports `sahpool` to Rust, offers `sqlcipher`/`sqlite3mc` features,
  and rusqlite supports it with `ffi-sqlite-wasm-rs`. SQLite is compiled single-threaded.
- **Decision:** rusqlite + sqlite-wasm-rs (`sahpool`, `sqlite3mc`) inside one dedicated Worker per origin. OPFS sync
  access handles exist only in workers. Tabs elect a leader with the Web Locks API; the leader's worker owns the
  database and the socket; other tabs talk to it over `BroadcastChannel`/`MessagePort`. Encryption in the browser
  protects little (the key lives in the same origin, as a non-extractable WebCrypto key wrapping a data key), but it
  keeps one file format everywhere.

---

## 3. Server stack

### 3.1 HTTP, WebSocket, gRPC, HTTP/3

- **axum 0.8.9 on tokio 1.54.1.** One binary, roles `api`, `gateway`, `worker` (as in the earlier design).
- **WebSocket:** axum's `ws` (tokio-tungstenite 0.30) first. [fastwebsockets](https://github.com/denoland/fastwebsockets)
  (Deno, Apache-2.0) is faster and passes Autobahn but has no permessage-deflate (we don't want it anyway). Hide the
  socket behind a `FrameSink`/`FrameStream` trait so swapping is one file. **Disable permessage-deflate:** a zlib
  context per connection costs hundreds of KB and burns CPU; zstd at the frame level is better (§4).
- **Memory per socket:** budget ~20–40 KB (task, buffers, subscriptions). 100k sockets per gateway (design S4) means
  2–4 GB plus kernel buffers; raise `nofile`, tune `net.ipv4.tcp_rmem/wmem` small defaults, use `SO_REUSEPORT` or one
  listener with a multi-thread runtime.
- **Heartbeats:** app-level ping every 45–120 s, adaptive (start high, drop when a NAT timeout is detected). Cloud load
  balancers default to short idle timeouts (AWS ALB 60 s), so set the LB idle timeout above the ping interval.
- **gRPC (tonic 0.14.9):** not on the public edge. Browsers need grpc-web; mobile size grows by `h2` + `tonic`; long
  bidirectional streams through proxies are fragile. Fine for internal backend APIs if a backend team wants it, but
  the internal mutation endpoint can be the same protobuf over HTTP.
- **HTTP/2 (hyper, automatic in axum):** for the HTTP fallback, pulls and blob chunks.
- **HTTP/3, WebTransport (`quinn` 0.11.12, `h3` 0.0.8):** later. `h3` is still 0.0.x; WebTransport browser coverage
  isn't universal. Keep the transport trait ready; LAN peer sync can use `quinn` directly (design §2 transport).

### 3.2 Fan-out and presence across nodes

| Option | Fits | Limits |
|---|---|---|
| In-process broadcast | Single-node self-host | One node |
| Postgres LISTEN/NOTIFY | Small self-host with 2–3 nodes, pokes only | `NOTIFY` takes a database-wide lock at commit, serialising every notifying transaction ([Recall.ai write-up, 2025](https://www.recall.ai/blog/postgres-listen-notify-does-not-scale)); 8 KB payload; one listening connection per node |
| [Valkey](https://valkey.io/) sharded pub/sub (`SSUBSCRIBE`, BSD-3) | Clusters; also presence (keys with TTL), rate limits, membership caches | At-most-once; a node that misses messages must re-pull (it does: pokes carry seq) |
| [NATS](https://nats.io/) core (Apache-2.0) | Huge subject counts with interest-based routing, multi-region superclusters | Another system to run |

**Decision:** `Bus` trait with `memory`, `postgres-notify`, `valkey` (default for clusters, the earlier design's choice) and
`nats`. Prefer Valkey over Redis 8 for self-hosters (Redis is AGPLv3/SSPL/RSAL since 8.0). After commit the API node
publishes `(tenant, space, seq, inline_payload_if_small)` on channel `ts:{tenant}:{space}`; each gateway subscribes to
the spaces its sockets hold, reference-counted. Delivery is at-most-once; correctness comes from cursors: a device
that sees a seq jump pulls the gap.

### 3.3 Horizontal scale and backpressure

- **Stateless nodes, no sticky sessions.** A socket lands on any gateway via an L4 balancer; any API node can write any
  space (the space row lock orders writes). Deploys drain sockets gradually with jittered reconnects.
- **Per-connection outbound queue, bounded** (e.g. 256 frames or 1 MB). When full, drop queued inline changes for that
  space and send one `Poke{space, seq}`: the device pulls. This is the `Lagged` rule, and keeps a slow phone from
  growing server memory.
- **Admission control:** a per-node socket cap and a token bucket per device and per space (Valkey-backed in
  clusters); reply `RetryAfter`.
- **DB pool:** small (≈ 2–4 × cores per node), pipelined; group commit per space through an in-node queue keyed by
  space, so one node issues one transaction for a burst.
- **Reconnect storms:** full-jitter backoff on devices (design), plus server-side `RetryAfter` with randomised
  values when a node restarts.

### 3.4 Auth and multi-tenancy

- **JWT/JWKS:** `jsonwebtoken` 12.0.0 (MIT; pick its `rust_crypto` or `aws_lc_rs` backend feature). Cache JWKS per
  issuer in `moka` with the provider's `Cache-Control`; on an unknown `kid`, refetch at most once a minute. Validate
  `iss`, `aud`, `exp`, `nbf`, algorithm allow-list per tenant (no `none`, no HS* with public keys).
- **OIDC:** fetch `/.well-known/openid-configuration` with `reqwest` to find `jwks_uri`. `openidconnect` 4.1.0 is for
  login flows on clients and is not needed on the server.
- **DPoP (RFC 9449):** no mature Rust crate; verify the proof JWT with `jsonwebtoken`, check `htm`, `htu`, `iat`,
  `ath`, and a `jti` replay cache (Valkey, TTL 5 min). On a socket, bind DPoP to the connection's `Hello` and to each
  `Refresh`.
- **Never put tokens in the WebSocket URL** (they end up in logs); send them in the first frame.
- **Multi-tenancy (one server, many apps):** a `tenant_id` (16 bytes) is the first column of every primary key, every
  bus channel and every cache key, from day one. Per-tenant config: issuers, JWKS, schema versions, quotas, push
  credentials, dictionaries. Shared tables, not schema-per-tenant (thousands of schemas break migrations and pg
  catalog caches). A large customer can get its own database through the shard directory.

### 3.5 Observability

`tracing` 0.1.44 spans per request and per mutation batch; `tracing-opentelemetry` 0.34 exporting OTLP;
`prometheus-client` 0.26 (Apache/MIT, OpenMetrics) or `metrics` + `metrics-exporter-prometheus` 0.19. Rules: no
tenant, space or device ids as metric labels (cardinality); ids go in trace attributes, sampled; never field values
(design §9). Key metrics: commit latency per batch, lock wait per space (histogram), socket count, outbound queue
drops, bus lag, pull page sizes, compression ratio.

---

## 4. Wire format and compression

### 4.1 Format

| Format | Swift | Kotlin | TypeScript | Evolution | Size and speed | Verdict |
|---|---|---|---|---|---|---|
| Protocol Buffers (`prost` 0.14.6, Apache-2.0) | [swift-protobuf](https://github.com/apple/swift-protobuf) | [Wire](https://github.com/square/wire) or protobuf-javalite | [protobuf-es](https://github.com/bufbuild/protobuf-es) | Field numbers, `reserved`, unknown fields kept by most runtimes; [buf breaking](https://buf.build/docs/breaking/) | Compact varints; fast enough | **Yes** |
| FlatBuffers (25.12, Apache-2.0) | Yes | Yes | Yes | Append-only tables; awkward unions | Zero-copy, but larger on the wire and clumsy builders | No |
| Cap'n Proto (`capnp` 0.28, MIT) | Weak | Weak | Weak | Good | Zero-copy | No (clients) |
| postcard 1.2 (MIT/Apache) | No | No | No | None (positional) | Tiny | Internal Rust-only storage only |
| bincode | No | No | No | None | | No; 3.0.0 (Dec 2025) marks the end of maintenance |

Rules that matter more than the format:

1. **`prost` drops unknown fields** on decode. Design §1 requires that old clients never erase fields they don't know.
   So **record values are not protobuf messages decoded into structs**: a record change carries an opaque `bytes`
   payload that is a field map keyed by stable field ids (`u32` id → typed value), kept raw on devices and merged at
   the field level. Unknown ids are stored and re-sent untouched. For the frame envelope, unknown fields can be lost
   safely because envelopes are not stored.
2. proto3 with explicit `optional`; no `required`; every enum has `*_UNSPECIFIED = 0` and decoders map unknown values
   to an `Unknown(i32)` case; never renumber or reuse a field number (`reserved` it); never change a field's type;
   `oneof` may only gain members.
3. One `ProtocolVersion` in `Hello`; the server speaks the current and two previous versions (design §1). `buf lint`
   and `buf breaking` against the last released tag in CI.
4. Frames are length-delimited inside WebSocket binary messages; cap frame size (e.g. 4 MB) and nested depth in every
   decoder; fuzz every decoder (design §6).
5. Sealed changes (private spaces): the signed, encrypted unit is the field-map payload plus its header; the server
   sees only the header fields it needs (ids, seq-related, sizes).

### 4.2 Compression

- **zstd per frame with a trained dictionary**, dictionary id carried in the frame and negotiated in `Hello` (the
  server lists ids it has; devices download dictionaries as packs). zstd's own numbers show 2–5× better ratios on
  small JSON-like records with dictionaries ([zstd README, "Dictionary compression"](https://github.com/facebook/zstd#the-case-for-small-data-compression)).
- Train one dictionary per tenant and schema version from **readable** payloads only (`zstd --train`), never from
  private data the server can't read; devices may train locally for local storage if ever useful.
- **Compress before encrypting** in private spaces; ciphertext doesn't compress. Length leaks of compressed records
  are acceptable for stored records (not attacker-interactive like CRIME) but note it in the threat model; offer
  "pad to bucket" for sensitive collections.
- Per-frame contexts, not per-connection streaming contexts: a streaming zstd context per socket costs hundreds of KB
  at 100k sockets. Skip compression under ~128 bytes.
- Crates: `zstd` 0.14.5 (BSD-3, binds libzstd; ~300–500 KB with level ≤ 3, less with `default-features = false`).
  On wasm, `zstd` builds for `wasm32-unknown-unknown` with a C toolchain; `ruzstd` 0.9.1 (MIT, pure Rust) decodes with
  dictionaries and is the fallback if the C build is a problem. Browser uploads can go uncompressed if needed (uploads
  are small).

---

## 5. Platforms

### 5.1 UniFFI

- **Version 0.33.0** (2026-11-20, MPL-2.0; allowed in `cargo-deny` as a build-time and scaffolding dependency; MPL is
  file-level and doesn't touch teisync's licence). Recent changes that matter: async functions map to Swift `async` and
  Kotlin `suspend`, with `async_runtime = "tokio"` on exports and trait exports (0.32); foreign traits through
  `#[uniffi::export(foreign)]` / `export(rust, foreign)` (0.32); zero-copy `&[u8]` arguments (0.32) and `&mut [u8]`
  output buffers for sync calls (0.33); Kotlin no longer allocates a status structure per successful call, and an
  experimental JNI bindgen arrived (0.33); a panic while dropping an async future is now caught (unreleased). Source:
  [CHANGELOG](https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md).
- **Breaking cadence:** a minor release roughly every 3–5 months with breaking changes; pin the version in the host
  megazord, and keep teisync free of UniFFI types (design §11). teisync can offer `uniffi` derive behind an optional
  feature for hosts that want it.
- **Cost per call:** Kotlin via JNA is the slow side (microseconds per call); return **one buffer per query result**
  (design §5) instead of one object per row; watch the experimental JNI bindgen.
- **Callbacks for live queries:** a foreign trait `SyncListener { fn on_change(&self, delta: Vec<u8>) }` invoked from
  the core's thread; Swift side hops to the main actor itself.
- **Kotlin Multiplatform:** no official UniFFI support; [Gobley](https://gobley.dev/) (`gobley-uniffi-bindgen`
  0.3.7, MPL-2.0) generates KMP bindings. Not in S1; Android uses plain Kotlin/JVM bindings.
- **Building:** iOS/macOS: build static libs per target (`aarch64-apple-ios`, `aarch64-apple-ios-sim`,
  `x86_64-apple-ios` if still needed, `aarch64-apple-darwin`, `x86_64-apple-darwin`), `lipo` the simulator and macOS
  pairs, then `xcodebuild -create-xcframework`; ship as a Swift package binary target. Android: `cargo-ndk` 4.1.2
  (Apache/MIT) for `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`; `.so` files in `jniLibs` of an AAR built by Gradle.
  **16 KB pages:** Google Play requires 16 KB-aligned native libraries for apps targeting Android 15+; NDK r28+
  aligns by default, otherwise link with `-Wl,-z,max-page-size=16384`
  ([Android docs](https://developer.android.com/guide/practices/page-sizes)).
- Wrap these steps in an `xtask` crate so contributors run `cargo xtask xcframework|aar|wasm`.

### 5.2 Browser

A separate `teisync-wasm` facade with `wasm-bindgen` 0.2.130 (UniFFI's wasm support is still the
`wasm-unstable-single-threaded` feature). Build with `--target wasm32-unknown-unknown`, `wasm-opt -Oz`, and publish an
npm package with TypeScript types generated from the schema crate. No tokio in the browser: `wasm-bindgen-futures`
implements the `Spawn` port, `web-sys` WebSocket the `Transport` port, WebCrypto non-extractable keys the `KeyStore`
port. Expect SQLite to cost ~1 MB raw, ~400 KB brotli; target the whole module under 2 MB brotli.

### 5.3 Size budget (under 4 MB compressed per platform)

- Release profile for the client libraries: `opt-level = "s"` (measure `"z"`), `lto = "fat"`, `codegen-units = 1`,
  `strip = true`, `debug = false` with separate dSYM/symbol upload.
- `panic = "abort"` saves ~10% but turns every panic into a crash; UniFFI otherwise converts panics into foreign
  errors. Keep `unwind` until the fuzzing and simulation coverage is strong; revisit.
- The big items: SQLite + cipher (~1.2 MB per arch), OpenMLS and its crypto provider (S0 measures), TLS. **Using the
  OS for TLS and sockets** (URLSession `URLSessionWebSocketTask`, OkHttp `WebSocket`) through the `Transport` port
  removes `rustls` + `ring`/`aws-lc-rs` + `tokio-tungstenite` + `hyper` (1–2 MB), and brings system proxies,
  certificate handling, background `URLSession` for blob transfers, and OS radio management. Desktop and CLI hosts use
  the Rust adapter.
- Measure with `cargo bloat` and `twiggy` (wasm) in CI against budgets; fail the build on regressions.
- App Store "download size" counts the thinned, compressed app, so measure the arm64 slice compressed, not the
  XCFramework.

### 5.4 iOS background and extensions

- **Foreground first.** Sync on open and on push; correctness never depends on background time (design §9).
- **BGAppRefreshTask:** ~30 s, system-chosen times based on usage; **BGProcessingTask:** minutes, usually idle and
  charging; good for compaction, snapshots, incremental vacuum and dictionary updates.
  ([BackgroundTasks](https://developer.apple.com/documentation/backgroundtasks)).
- **Silent pushes** (`content-available: 1`, `apns-priority: 5`, `apns-push-type: background`): throttled by the
  system (a few per hour), not delivered after the user force-quits the app; ~30 s to run
  ([Apple](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app)).
  Coalesce on the server: at most one per device per 15 minutes (as in the earlier design).
- **Notification Service Extension:** ~24 MB memory limit (not documented by Apple; observed widely) and ~30 s. It
  decrypts a sealed push payload with keys from a shared Keychain access group, and **never opens the main database**.
  Ship a small `teisync-push` crate (crypto + proto decode only, no SQLite, no networking) that the host can build as a
  separate tiny static library for the extension, or link the megazord and touch only those functions (code pages are
  clean memory; dirty memory is what counts). Measure in S0.
- **Widgets, Live Activities, watch:** read a small snapshot file the core writes atomically (write temp, `fsync`,
  rename) into the App Group container; the watch gets it through WatchConnectivity (`updateApplicationContext` for
  latest state, `transferUserInfo` for queued items).
- **Keychain:** device keys `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so background work after first unlock
  can open the database; Secure Enclave keys wrap, not hold, the database key.

### 5.5 Android background

- **WorkManager** for deferred sync and uploads (constraints: network, charging, battery not low); expedited work for
  user-visible pushes; a worker gets ~10 minutes.
- **Doze and App Standby Buckets** defer jobs and network; **FCM high-priority** messages wake the app briefly and are
  deprioritised if they don't show a notification ([FCM docs](https://firebase.google.com/docs/cloud-messaging/android/message-priority)).
  Use normal priority for data-only sync pokes; high priority only when a notification will be shown.
- **Foreground services:** Android 14 requires a declared type; Android 15 limits `dataSync` to 6 hours per 24 h. Use
  user-initiated data transfer jobs for big blob uploads instead.
- **Widgets and Wear:** Glance widgets run in the app's process, so they can call the core directly (read-only API);
  other processes use a read-only `ContentProvider`; Wear through the Data Layer API.

### 5.6 Async runtime on devices

One `tokio` runtime, `current_thread` flavour, on one background thread the core owns (features `rt`, `time`, `sync`,
`macros`, plus `net` only on desktop). tokio parks the thread with no wakeups when idle, which is what battery needs.
SQLite runs on its own writer thread and reader threads, fed through channels, never on the runtime thread. Core
logic depends on the `Spawn` and `Clock` ports and on runtime-agnostic primitives (`futures`, `tokio::sync` which
works on wasm), so the browser build uses `wasm-bindgen-futures` without tokio's runtime. UniFFI async exports with
`async_runtime = "tokio"` need the host to enter this runtime; the host megazord owns it (design §11).

---

## 6. Workspace layout

```
teisync/
├─ Cargo.toml                    [workspace], [workspace.dependencies], [workspace.lints], release profiles
├─ crates/
│  ├─ teisync-foundation         ids, HLC, Seq, Cursor, errors base, bytes
│  ├─ teisync-schema             schema model + macro; codegen (SQLite, Postgres, MySQL DDL via sea-query; wire; Swift/Kotlin/TS types)
│  ├─ teisync-proto              .proto files, prost output, frame codec, field-map payload codec
│  ├─ teisync-mutations          deterministic mutation runtime, merge kinds (no I/O)
│  ├─ teisync-crypto             feature-gated in client (`e2ee`); always built on server for signature checks
│  ├─ teisync-push               tiny: decrypt + decode a push payload (notification extensions)
│  ├─ teisync-store              device store: rusqlite, migrations, pending journal, change tags, live queries
│  ├─ teisync-sqlite-sys         builds sqlite3mc amalgamation (native); wasm uses sqlite-wasm-rs
│  ├─ teisync-client             sync state machine (sans-I/O where possible), scheduler, ports
│  ├─ teisync-transport          Transport trait; adapters: tungstenite (desktop), web-sys (wasm); native ones live in hosts
│  ├─ teisync-blobs, teisync-packs
│  ├─ teisync-ffi                optional UniFFI facade for apps without a core and the examples
│  └─ teisync-wasm               wasm-bindgen facade, worker + leader-tab glue
├─ server/
│  ├─ teisync-server             binary: config, roles (api, gateway, worker), feature-selected backends
│  ├─ teisync-server-core        push/pull/bootstrap logic, generic over SyncStore and Bus (no axum types)
│  ├─ teisync-server-http        axum routes, WebSocket gateway, auth middleware
│  ├─ teisync-auth               JWT/JWKS/DPoP, tenant config
│  ├─ teisync-storage            the SyncStore trait, types, conformance test suite (feature `conformance`)
│  ├─ teisync-storage-postgres   tokio-postgres + deadpool
│  ├─ teisync-storage-sqlite     rusqlite, single writer
│  ├─ teisync-storage-mysql      sqlx (mysql)
│  ├─ teisync-bus                Bus trait + memory, postgres-notify, valkey, nats (features)
│  └─ teisync-blobstore          object_store-style trait: S3, filesystem
├─ sim/                           turmoil + proptest, drives server-core and client over in-memory transports
├─ xtask/                         xcframework, aar, wasm, size budgets, proto checks
└─ examples/
```

Rules:

- **Backends are crates, not features of one crate.** The binary's features (`postgres` default, `mysql`, `sqlite`,
  `valkey`, `nats`) only choose which crates link. Features must be additive: Cargo unifies features across the graph,
  so `e2ee` may add code but must never change the wire format or the database layout.
- `teisync-server-core` and `teisync-client` are sans-I/O where practical (state machines fed events, returning
  actions), which makes `sim` deterministic and keeps wasm and native paths identical.
- **Static dispatch on the server:** `ServerCore<S: SyncStore, B: Bus>`; one `match` in `main` picks the concrete
  types. Use native `async fn` in traits (Rust 1.75+) with `Send` bounds spelled out (`trait_variant`), no
  `async-trait` boxing in hot paths.
- **Errors:** `thiserror` 2.0.21 per crate; public enums `#[non_exhaustive]`; a `kind()` method returning a small
  stable enum (`Retry`, `Conflict`, `NotFound`, `Unauthorized`, `Quota`, `Corrupt`, `Io`, `Internal`) that FFI and the
  wire map to codes; no `anyhow` in library crates; no panics across FFI.
- **Testing:** unit tests in crates; `teisync-storage` ships a conformance suite every backend runs (via
  `testcontainers` 0.28 for Postgres and MySQL in CI; the repo is public so GitHub Actions minutes are free);
  `cargo-nextest`; `sim` with seeds per PR and nightly; `cargo-fuzz` targets in `fuzz/`; `cargo-deny` config allowing
  MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0, MPL-2.0 (UniFFI only), and denying GPL/AGPL/SSPL.
- **MSRV:** follow UniFFI's (1.87 in 0.31+) or newer; state it in `rust-version`.

---

## 7. Trait sketches

### 7.1 Server storage

```rust
pub struct TenantId(pub [u8; 16]);
pub struct SpaceId(pub [u8; 16]);      // UUIDv7
pub struct DeviceId(pub [u8; 16]);
pub struct MutationId(pub [u8; 16]);
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seq(pub u64);                // per space, gap-free, starts at 1

pub struct StoreCaps {
    pub max_batch_bytes: usize,         // e.g. 2 MiB for FoundationDB, 16 MiB for Postgres
    pub max_value_bytes: usize,         // payloads above go to blob storage or are chunked
    pub max_txn: std::time::Duration,   // 5 s on FoundationDB
    pub native_notify: bool,            // Postgres NOTIFY available (bus may use it)
}

pub trait SyncStore: Send + Sync + 'static {
    type Write<'a>: SpaceWrite + Send + 'a where Self: 'a;

    fn caps(&self) -> &StoreCaps;

    /// Locks the space for writing (row lock, counter key, ...). Dropping the guard without
    /// `commit` rolls back. Fails with `StoreError::Retry` on serialisation conflicts.
    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<Self::Write<'_>, StoreError>;

    /// Changes after `after`, in seq order, at most `limit` rows or `max_bytes`.
    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: u32, max_bytes: u32,
                           filter: &DeliveryFilter) -> Result<ChangePage, StoreError>;

    /// Current head and lowest retained seq (for "cursor too old → bootstrap").
    async fn space_head(&self, t: TenantId, s: SpaceId) -> Result<SpaceHead, StoreError>;

    /// Resumable bootstrap: records by key with a stable as-of seq from the first page.
    async fn snapshot_page(&self, t: TenantId, s: SpaceId, collection: CollectionId,
                           after_key: Option<&RecordKey>, limit: u32) -> Result<SnapshotPage, StoreError>;

    async fn membership(&self, t: TenantId, s: SpaceId, account: AccountId) -> Result<Option<Member>, StoreError>;
    async fn device_cursors(&self, t: TenantId, d: DeviceId) -> Result<Vec<(SpaceId, Seq)>, StoreError>;
    async fn save_cursor(&self, t: TenantId, d: DeviceId, s: SpaceId, seq: Seq) -> Result<(), StoreError>;

    /// Outbox for backend feeds: claim in order, ack after delivery.
    async fn outbox_claim(&self, feed: FeedId, after: OutboxPos, limit: u32) -> Result<Vec<OutboxEvent>, StoreError>;

    /// Retention: drop changes and mutation records below `before` (after a snapshot covers them).
    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError>;

    async fn migrate(&self, schema: &ServerSchema) -> Result<(), StoreError>;
}

pub trait SpaceWrite {
    fn head(&self) -> Seq;                                              // read under the lock
    async fn known_mutations(&mut self, ids: &[MutationId]) -> Result<Vec<StoredResult>, StoreError>;
    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError>; // readable spaces
    /// Writes everything for one batch and assigns seqs `head+1 ..= head+n` in order.
    async fn commit(self, batch: CommitBatch) -> Result<CommitOutcome, StoreError>;
}

pub struct CommitBatch {
    pub entries: Vec<BatchEntry>,         // one per mutation: result, changes (payload bytes), record upserts
    pub outbox: Vec<OutboxEvent>,
    pub now_ms: i64,                      // time comes from the server, not the database
}
pub struct CommitOutcome { pub first: Seq, pub last: Seq }

#[non_exhaustive]
pub enum StoreError { Retry, NotFound, SpaceFrozen, TooLarge, Unavailable(Box<dyn std::error::Error + Send + Sync>), Internal(Box<dyn std::error::Error + Send + Sync>) }
```

Notes: the engine computes the batch in memory between `begin_write` and `commit`, so backends with short
transaction limits only hold the transaction for reads and one write call. Private spaces skip `read_records`.

### 7.2 Bus

```rust
pub trait Bus: Send + Sync + 'static {
    async fn publish(&self, t: TenantId, s: SpaceId, msg: SpaceEvent) -> Result<(), BusError>;   // at-most-once
    async fn subscribe(&self, t: TenantId, s: SpaceId) -> Result<Subscription, BusError>;        // ref-counted per node
    async fn presence_set(&self, key: PresenceKey, value: Bytes, ttl: Duration) -> Result<(), BusError>;
}
```

### 7.3 Device store (synchronous, own threads)

```rust
pub struct LocalStore { /* writer thread handle, reader pool, tag bus */ }

impl LocalStore {
    pub fn open(path: &Path, key: &SecretKey, schema: &Schema, opts: StoreOptions) -> Result<Self, StoreError>;

    /// Runs a local mutation: check + apply + pending append + change tags, one transaction.
    pub fn apply_local(&self, m: &LocalMutation) -> Result<AppliedLocal, StoreError>;

    /// Next push batch in order (squashed), and marking results.
    pub fn pending_batch(&self, max: usize, max_bytes: usize) -> Result<Vec<PendingMutation>, StoreError>;
    pub fn ack(&self, results: &[PushResult]) -> Result<(), StoreError>;

    /// Server changes for one space: roll back pending effects, apply in seq order, re-apply pending,
    /// advance the cursor; one transaction; emits tags once.
    pub fn apply_remote(&self, space: SpaceId, page: &ChangePage, cursor: Cursor) -> Result<RebaseReport, StoreError>;

    pub fn cursor(&self, space: SpaceId) -> Result<Option<Cursor>, StoreError>;

    /// Reads on a reader connection; `QueryPlan` comes from the schema crate (no raw SQL across FFI).
    pub fn query(&self, plan: &QueryPlan, page: PageReq) -> Result<RowBuffer, StoreError>;
    pub fn watch(&self, plan: QueryPlan, sink: Box<dyn LiveSink>) -> Result<WatchHandle, StoreError>;

    pub fn write_extension_snapshot(&self, spec: &SnapshotSpec, dest: &Path) -> Result<(), StoreError>;
    pub fn maintenance(&self, budget: Duration) -> Result<MaintenanceReport, StoreError>; // checkpoint, vacuum, optimize
}

pub trait LiveSink: Send { fn on_delta(&self, delta: RowDelta); }
```

No device-store trait over several engines: SQLite everywhere is the point. Tests use `:memory:` or a temp file.

---

## 8. Pitfalls

1. **Visibility order, not gap-freedom, is what loses data.** Any allocation that can commit seq 7 before seq 6 lets a
   device skip 6. Keep the space lock held to commit; test it in `sim` with injected commit delays.
2. **prost drops unknown fields.** Keep record payloads as raw field maps; never round-trip records through generated
   structs on devices or the server.
3. **NOTIFY global commit lock** under load; don't make Postgres the cluster bus.
4. **Stuck replication slots fill disks** (if CDC sources are ever added): monitor `pg_replication_slots` lag, set
   `max_slot_wal_keep_size`.
5. **0xdead10cc** on iOS for locked SQLite files in App Group containers; keep the main DB out of it or use a
   plaintext header.
6. **`auto_vacuum`, `page_size`, cipher scheme** are fixed at creation; changing them later means rewriting every
   user's database on their phone.
7. **SQLite `update_hook`** doesn't fire for `WITHOUT ROWID` tables or for changes made by another process; our change
   tags come from the write path instead.
8. **OPFS `sahpool` is one connection per origin:** without a leader tab, a second tab fails to open the database.
9. **permessage-deflate** per socket eats memory; turn it off.
10. **Token in WebSocket URL** leaks to logs; send it in the first frame.
11. **Metric cardinality:** a space id label takes Prometheus down.
12. **CockroachDB and TiDB retries:** the push handler must be retry-safe for the whole batch (it is, through mutation
    idempotency), and must not have side effects before commit (bus publish after commit only).
13. **Silent pushes are best-effort:** throttled, dropped after force-quit; never rely on them for correctness.
14. **Android 16 KB pages:** unaligned `.so` files are rejected by Play for new targets.
15. **UniFFI breaking releases** every few months; pin, and upgrade both apps together.
16. **Compression oracle:** don't mix attacker-chosen and secret data in one compressed private payload where an
    attacker can observe sizes repeatedly; pad sensitive collections.
17. **Long bootstrap snapshots** hold back Postgres vacuum; page across transactions (§1.5).
18. **Licences:** Redis 8 (AGPL/SSPL/RSAL), Citus (AGPL), libsignal (AGPL) are not dependencies a permissive product can
    require; Valkey, plain Postgres and OpenMLS are.

---

## 9. Decisions that are expensive to change later

| Decision | Recommendation | Why it's expensive |
|---|---|---|
| Record payload encoding on the wire and on disk | Field map keyed by stable `u32` field ids, opaque to envelopes | Every stored record, every client version |
| Cursor shape | Opaque bytes `{version, store_epoch, seq}`; `Seq` is `u64` per space | Persisted on every device |
| Sequence semantics | Gap-free, commit-ordered per space | Integrity checks and hash chains build on it |
| `tenant_id` in every key | From the first migration | Retro-fitting means rewriting every table and channel |
| Space id as the shard key, shard directory at app level | UUIDv7, 16 bytes | Resharding moves data |
| Partitioning scheme of `changes` | Monthly range partitions + app-level sharding | Repartitioning large tables is a migration project |
| Device database: cipher, KDF mode, `page_size`, `auto_vacuum` | sqlite3mc SQLCipher-v4 compatible, raw key, 4096, incremental | Rewriting databases on millions of phones |
| Protobuf field numbers and enum values | Reviewed with `buf breaking` from the first public release | Forever |
| Native networking on phones vs Rust networking | Transport port, native adapters | Changes size, background behaviour and proxy handling for all hosts |
| Storage trait surface | Narrow, batch-oriented, no Postgres-only assumptions (§1.4) | Every backend implements it; widening later breaks third-party adapters |
| Sync vs async device store API | Sync core on threads, async facade | Every host binding depends on it |

Cheap to change later, so don't over-think now: WebSocket library, bus implementation, metrics crate, Postgres driver
version, zstd dictionary contents (versioned by id), UniFFI version (pinned per host).

---

## 10. Spikes to add to S0

- sqlite3mc through `teisync-sqlite-sys` + rusqlite on iOS, Android (4 ABIs) and wasm (`sqlite-wasm-rs`): open time
  for a 100 MB encrypted database, size per arch.
- Live query re-emit after one row change < 4 ms with change tags and keyed diff.
- Postgres: one hot space, group commit, 1 000 concurrent devices pushing: commits per second and p99 lock wait.
- Gateway: 100k idle sockets with axum ws vs fastwebsockets: RSS per socket, CPU at 1 ping/60 s.
- Notification extension: RSS while decrypting with `teisync-push` linked alone vs the megazord.
- Size: a minimal megazord (store + client + proto + crypto) with native transport, compressed arm64 slice.

## Sources

- PowerSync architecture: https://docs.powersync.com/architecture/powersync-service
- Electric HTTP API and shapes: https://electric-sql.com/docs/api/http, https://electric-sql.com/docs/guides/shapes
- PGlite live queries: https://pglite.dev/docs/live-queries
- LiveStore: https://docs.livestore.dev/ ; Zero: https://zero.rocicorp.dev/docs/introduction
- Postgres logical replication: https://www.postgresql.org/docs/current/logical-replication.html ; supabase/etl: https://github.com/supabase/etl
- Postgres NOTIFY lock: https://www.recall.ai/blog/postgres-listen-notify-does-not-scale
- MySQL `LAST_INSERT_ID(expr)`: https://dev.mysql.com/doc/refman/8.4/en/information-functions.html#function_last-insert-id
- FoundationDB limits: https://apple.github.io/foundationdb/known-limitations.html
- CockroachDB transaction retries: https://www.cockroachlabs.com/docs/stable/transaction-retry-error-reference
- SQLite WAL and pragmas: https://sqlite.org/wal.html, https://sqlite.org/pragma.html
- SQLite wasm persistence (OPFS, sahpool): https://sqlite.org/wasm/doc/trunk/persistence.md
- sqlite-wasm-rs: https://github.com/Spxg/sqlite-wasm-rs ; wa-sqlite: https://github.com/rhashimoto/wa-sqlite
- SQLite3 Multiple Ciphers: https://utelle.github.io/SQLite3MultipleCiphers/
- SQLCipher plaintext header: https://www.zetetic.net/sqlcipher/sqlcipher-api/#cipher_plaintext_header_size
- Turso (Limbo): https://github.com/tursodatabase/turso
- UniFFI changelog: https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md ; Gobley: https://gobley.dev/
- fastwebsockets: https://github.com/denoland/fastwebsockets
- Buf breaking-change rules: https://buf.build/docs/breaking/
- zstd small-data compression: https://github.com/facebook/zstd#the-case-for-small-data-compression
- Apple background updates: https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app ; BackgroundTasks: https://developer.apple.com/documentation/backgroundtasks
- Android 16 KB pages: https://developer.android.com/guide/practices/page-sizes ; FCM priority: https://firebase.google.com/docs/cloud-messaging/android/message-priority
- DPoP: https://www.rfc-editor.org/rfc/rfc9449
- Valkey: https://valkey.io/ ; NATS: https://nats.io/
- Crate versions and licences: crates.io API, read 2026-12-05
