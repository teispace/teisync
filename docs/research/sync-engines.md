# How existing sync engines work, and what teisync should take

Status: research note, 2026-12-05. Input to [design.md](../design.md). Facts come from official docs and from the
source of each open engine (shallow clones read on 2026-12-05; nothing was built or run). Where a fact is from a
vendor blog or a competitor, it says so.

**Why this note exists.** teisync must choose a data model, a merge model and a protocol before the first line of
`proto`. Some of those choices (ids, clock, change format, wire versioning, key model, outbox durability) are very
hard to change once devices in the field hold data. This note studies the 15 engines people actually ship with, then
makes one decisive recommendation (§4).

Contents: §1 the questions we asked of every engine · §2 engine by engine · §3 comparison table · §4 recommendation
for teisync · §5 decisions that are expensive to change later · §6 sources.

---

## 1. The questions

For each engine: **data model**; **merge** (LWW per row or field, CRDT types, server-authoritative rebase);
**partial replication and permissions**; **offline write queue and durability**; **ordering and clock**;
**protocol and transport**; **schema evolution**; **bootstrap of large data**; **deletes, tombstones, compaction**;
**E2EE fit** (can it work if the server can't read?); **scale**; **licence**; **what went wrong in production**.

Three families came out of it:

| Family | Engines | Who decides the final value |
|---|---|---|
| **Server-authoritative replication** (the server's database is the truth; devices hold a cache plus a queue of intents) | PowerSync, ElectricSQL, Zero/Replicache, Firestore, Realm, InstantDB, Triplit 1.x, Jazz 2.0, LiveStore | The server, by arrival order or by re-running the mutation |
| **CRDT documents** (every replica can merge on its own; the server is a relay and store) | Automerge, Yjs, Loro, Jazz Classic, Ditto | The merge function, identically everywhere |
| **CRDT tables** (relational rows with per-column CRDT metadata) | cr-sqlite (and Corrosion on top of it), Couchbase (revision trees, not a true CRDT) | The merge function, plus app resolvers |

teisync needs both: server authority for readable and server-owned data, and merge-anywhere for private (E2EE)
spaces where the server can't read, let alone decide.

---

## 2. Engine by engine

### 2.1 PowerSync (client SDKs + PowerSync Service)

- **Data model.** Server: your own Postgres, MongoDB, MySQL or SQL Server (the service repo also has a Convex module).
  The service replicates changes (Postgres logical replication, Mongo change streams, MySQL binlog) into its own
  **bucket storage** (MongoDB or Postgres). Client: SQLite with an extension written in Rust
  (`powersync-sqlite-core`). Rows land in schemaless JSON tables `ps_data__<table>`; the typed tables the app sees are
  **views** over them, so a client schema change needs no SQLite migration.
- **Buckets and the op log.** Each bucket is an ordered op log. Ops are `PUT`, `REMOVE`, `MOVE`, `CLEAR`
  (`OpType` in `crates/core/src/sync/line.rs`). Every op has a monotonically increasing `op_id` and a 32-bit checksum;
  a bucket's checksum is the **wrapping sum** of its op checksums, so client and server compare buckets cheaply and a
  mismatch triggers a re-download of that bucket only. Client tables: `ps_oplog`, `ps_buckets` (`last_applied_op`,
  `target_op`, `add_checksum`, `op_checksum`), `ps_crud` (upload queue), `ps_stream_subscriptions`.
- **Partial replication and permissions.** Originally **sync rules** (YAML `bucket_definitions`: a *parameter query*
  picks bucket ids from the user's token, *data queries* pick rows into each bucket). Now **Sync Streams**: named,
  parameterised streams the client subscribes to (`stream`, `parameters`, `override_priority`; default streams are
  auto-subscribed). Buckets are shared between users who resolve to the same parameters, which is what makes it
  scale: one write to a shared bucket fans out by reading, not by copying. A connection may hold at most
  `maxBuckets` buckets (default 1,000; "Too many buckets" error in `BucketChecksumState.ts`).
- **Writes.** Local writes go to SQLite and to `ps_crud` in the same transaction (`PUT`/`PATCH`/`DELETE` JSON per
  row, grouped by `tx_id`). The app implements `uploadData()`, which calls **its own backend API**; the backend writes
  to the source database; the change comes back through replication. There is no conflict logic in PowerSync: the
  backend decides, so in practice it is row-level last write wins at the server.
- **Consistency.** The client only moves to a new **checkpoint** after downloading all its data (no partial states),
  and **never while `ps_crud` is non-empty**: local writes stay on top until the server has acknowledged them and a
  **write checkpoint** (per `user_id/client_id`) proves the replicated stream has passed them
  ([consistency docs](https://docs.powersync.com/architecture/consistency)). Priorities (0–3) let a hot set complete
  before the rest (`partial_checkpoint_complete`).
- **Protocol.** HTTP streaming of NDJSON lines or RSocket over WebSocket with BSON. Request: `buckets[{name, after}]`,
  `client_id`, `parameters`, `streams.subscriptions`. Down lines: `checkpoint`, `checkpoint_diff`, `data`
  (`bucket`, `after`, `next_after`, `has_more`), `checkpoint_complete`, `partial_checkpoint_complete`,
  `token_expires_in` keepalive (`packages/service-core/src/util/protocol-types.ts`).
- **Compaction.** Server-side: superseded `PUT`s become `MOVE`, and the start of a bucket is collapsed into one
  `CLEAR` op; checksums stay additive, so compaction never changes a bucket's checksum.
- **E2EE fit.** None built in. Data is filtered by server-side SQL over plaintext columns. You can store ciphertext in
  a column, but the bucket logic must then use plaintext keys only.
- **Licence.** Client SDKs Apache-2.0/MIT; the service is FSL (source-available, non-compete, converts to Apache-2.0
  after two years) ([licensing](https://www.powersync.com/legal/overview)).
- **Lessons from production.** (1) Head-of-line blocking: a mutation the backend keeps failing blocks newer synced
  data from applying (stated in their consistency docs). (2) Bucket fan-out: per-user buckets over many-to-many
  relations explode in count, hence the bucket cap and the move to streams. (3) Checksums catch silent divergence and
  turn it into a cheap re-download; this is worth copying.

### 2.2 ElectricSQL (current architecture, "Electric Next" and later)

- **History.** The 2023 Electric was active-active: SQLite on devices, CRDT-based merge ("rich CRDTs"), its own
  Satellite protocol, writes flowing both ways. In July 2024 it was **rewritten from scratch** as a read-path-only sync
  engine ([Electric Next](https://electric-sql.com/blog/2024/07/17/electric-next)); legacy development stopped. The
  repository in late 2026 is dominated by "agents" and "durable streams" packages: the company is moving on to
  adjacent products, a risk signal for anyone depending on it.
- **Data model.** A **shape** = one table + optional `where` + optional column list (now with subqueries compiled to
  DNF, `shapes/dnf_plan.ex`). The sync service (Elixir) consumes Postgres logical replication and writes a **shape
  log** per shape to disk.
- **Protocol.** Plain HTTP GET with `offset` (LSN plus op index), `handle` (shape instance) and `cursor`; responses
  are immutable chunks, so **CDNs cache them** and thousands of clients share one fetch. Live mode is long-polling.
  When a shape is rotated (TRUNCATE, schema change, cleanup) the server answers **409 `must-refetch`** and the client
  starts again. Log modes: full log or `changes_only` with on-demand subset snapshots.
- **Writes.** Not provided. The app writes through its own API and can wait for the Postgres `txid` to appear in the
  shape stream (`awaitTxId`) before dropping its optimistic state.
- **Merge.** None on the client; Postgres is the truth.
- **Limits (their `LIMITATIONS.md`).** No transaction boundaries in shape logs; TRUNCATE just invalidates shapes.
- **E2EE fit.** None; shapes filter plaintext.
- **Licence.** Apache-2.0.
- **Lessons.** The team itself judged general active-active CRDT sync over relational data too complex to ship and
  narrowed scope. HTTP/CDN-friendly immutable log chunks are an excellent idea for large public or shared data.

### 2.3 Replicache and Zero (Rocicorp)

- **Replicache model.** A client-side key-value store. Writes are **named mutators** (`name`, `args`) run locally
  at once. Push sends `{clientID, id, name, args}`; the server runs **its own implementation** of the same mutator in
  a transaction and records `lastMutationID` per client. Pull returns a patch, a new **cookie** and
  `lastMutationIDChanges`; the client discards confirmed mutations and **rebases** the rest by re-running them on the
  new server snapshot. A **poke** is just a hint to pull. Merge is "server re-execution": the server's result is final,
  and mutators can express intent ("add 1", "move after X") so they rebase sensibly
  ([how Replicache works](https://doc.replicache.dev/concepts/how-it-works)).
- **Zero model.** `zero-cache` replicates Postgres into a SQLite replica, runs ZQL queries with incremental view
  maintenance (IVM), and keeps a **Client View Record (CVR)** per client group in Postgres: which rows each client
  has, with `refCounts` per query hash and a `patchVersion` per row (`view-syncer/schema/cvr.ts`). That lets it send
  exactly the diff a reconnecting client needs. Downstream data comes in **multi-part pokes**
  (`pokeStart{baseCookie, cookie, schemaVersions}` → `pokePart{lastMutationIDChanges, desiredQueriesPatches,
  gotQueriesPatch, rowsPatch, mutationsPatch}` → `pokeEnd`; binary chunks since protocol 52).
- **Writes and permissions today.** CRUD mutations still exist, but **custom mutators** are forwarded to the app's
  own push endpoint, and **named queries** are sent to the app server, which returns the AST it allows
  (`custom-queries.ts`: `transform` request `{id, name, args}` → `{id, name, ast}`). Authority moved from declarative
  rules into app server code.
- **Versioning.** `PROTOCOL_VERSION = 57`, `MIN_SERVER_SUPPORTED_SYNC_PROTOCOL = 30`, with the rule written in the
  source: the minimum "must never be increased", every wire change an old client can't ignore must branch on the
  client's version (`protocol-version.ts`). Queries have a TTL so recently used data stays cached after unmount.
- **E2EE fit.** None: the server runs mutators and queries over plaintext.
- **Licence.** Apache-2.0 (Replicache was open-sourced; Zero is `1.13.0` in the repo).
- **Lessons.** (1) Named mutators + server re-run is the best model for server-owned data (likes, orders, stock).
  (2) CVRs are expensive: the repo has hydration budgets, circuit breakers and a CVR purger, a sign that per-client
  server state is the main operational cost at scale. (3) 57 protocol versions in ~2 years: plan for versioning
  from day one.

### 2.4 Firebase / Firestore offline persistence

- **Data model.** Documents (JSON-like maps, ≤ 1 MiB) in collections and subcollections.
- **Offline.** A local cache (IndexedDB on web, LevelDB/SQLite on mobile) and a persistent **mutation queue**;
  writes are applied locally at once ("latency compensation"); transactions need the network and fail offline.
  Server-side values like `serverTimestamp()` are placeholders until acknowledged.
- **Merge.** Last write wins per document write; `update()` writes only the named fields, so it is effectively
  field-level LWW in server arrival order. No CRDTs.
- **Ordering and resume.** Each listen **target** gets a **resume token** (a server snapshot version); on reconnect
  the server sends only changes since. To detect documents removed while the client wasn't listening, it sends an
  **existence filter**: a count, plus optionally a **Bloom filter** of unchanged document names; any cached document
  not in the filter is re-checked; if there's no filter the client re-listens without a token
  ([ExistenceFilter](https://cloud.google.com/java/docs/reference/google-cloud-firestore/3.11.0/com.google.firestore.v1.ExistenceFilter)).
- **Permissions.** Security Rules evaluated per read and write on the server.
- **E2EE fit.** None; closed source.
- **Lessons.** Sustained writes to one document are limited (about 1 per second); offline queries over a large cache
  are slow without local indexes; the cache is size-bounded with LRU garbage collection. The existence-filter idea is
  directly useful to teisync for cached server-owned sets.

### 2.5 Automerge

- **Data model.** A JSON-like document CRDT: maps, lists, text, counters. Every op id is `(counter, actorId)`
  (Lamport). Lists and text use an RGA-style sequence; map keys are multi-value registers (concurrent values are kept
  and one wins deterministically, the others are visible as conflicts).
- **Sync.** Changes form a hash DAG; the sync protocol exchanges **heads** and Bloom filters of change hashes until
  both sides have the same set. Storage is a compressed columnar format. `automerge-repo` adds storage and network
  adapters and documents addressed by URL.
- **History.** Full history is kept; that is what lets any two replicas merge. Automerge 2 moved to a Rust core;
  [Automerge 3](https://automerge.org/blog/automerge-3/) cut memory use sharply.
- **E2EE fit.** Good in principle: changes are opaque blobs to a relay. Ink & Switch's Keyhive and Beelay explore
  E2EE with capabilities; pre-alpha.
- **Licence.** MIT.
- **Lessons.** One document is the unit of sync; thousands of small relational records as thousands of documents
  is costly, and one huge document is slow to load. Excellent for rich collaborative state, wrong as the record store.

### 2.6 Yjs (and Loro)

- **Yjs.** YATA sequence CRDT; items identified by `(clientID, clock)`; **state vectors** summarise what a replica
  has; sync is *step 1* (send my state vector) → *step 2* (send what you lack) → incremental updates. Deleted content
  is garbage-collected, but delete-set metadata stays. Providers: y-websocket, Hocuspocus, y-indexeddb. MIT. Fastest
  mainstream text CRDT; documents grow without bound under heavy edit history; server-side compaction needs to read
  the document (fine on a relay that holds keys, impossible on a blind server).
- **Loro.** Rust CRDT library: Fugue-based text, movable lists, movable trees, maps, counters; **shallow snapshots**
  that drop old history while keeping the ability to merge with peers past a point. MIT. Already named in our design
  as the `text` kind. It's the right choice for rich text in Rust.

### 2.7 cr-sqlite (and Corrosion)

- **Data model.** Ordinary SQLite tables upgraded to "conflict-free replicated relations". Each table gets a clock
  table `<table>__crsql_clock(key, col_name, col_version, db_version, seq, site_id)` and a `__crsql_pks` table
  (`core/rs/core/src/bootstrap.rs`).
- **Merge.** Per-column LWW: higher `col_version` wins; ties broken by comparing values, then `site_id`. Row
  existence uses a **causal length** (odd = alive, even = deleted), so delete and re-insert merge correctly.
- **Sync.** Read changes from the `crsql_changes` virtual table where `db_version > X`, ship them, insert them on the
  other side. Transport is yours. Schema changes must go through `crsql_begin_alter` / `crsql_commit_alter`.
- **Production.** fly.io's [Corrosion](https://github.com/superfly/corrosion) runs it as gossip-replicated state
  across their fleet. Its author moved on to work on Zero; commits are now occasional.
- **E2EE fit.** Merge needs only `(col_version, site_id, value)`; the value could be ciphertext if ties are broken
  without comparing values. Server-side filtering needs plaintext.
- **Licence.** MIT.
- **Lessons.** Per-column metadata rows cost about one clock row per written cell (write amplification); per-column
  LWW on SQLite is proven at fleet scale; `col_version` (a per-cell counter) instead of wall time avoids clock-skew
  problems but makes "most recent edit wins" mean "most edited wins" in odd cases.

### 2.8 Ditto (docs only; closed source)

- **Data model.** Documents in collections queried with DQL; each field is a CRDT: **REGISTER** (LWW), **MAP**
  (add-wins), **ATTACHMENT** (content-addressed blob fetched on demand), counters
  ([data types](https://docs.ditto.live/data-types/map), [delta-state CRDTs](https://www.ditto.com/blog/dittos-delta-state-crdts)).
- **Topology.** Peer-to-peer mesh (Bluetooth LE, peer-to-peer Wi-Fi, LAN) between "small peers", plus a cloud "Big
  Peer". Subscriptions are queries; devices sync deltas with each other without the cloud.
- **Permissions.** Per-collection/query read and write permissions in the auth token.
- **E2EE fit.** Transport encryption; data readable by Big Peer.
- **Lessons.** Delta-state CRDTs per field make mesh sync possible; data must be **evicted** explicitly or it grows;
  add-wins maps are the right default for dictionaries edited concurrently. Commercial, closed: a vendor risk of the
  Realm kind.

### 2.9 Jazz (Classic and 2.0)

- **Classic Jazz.** CoValues (CoMap, CoList, CoFeed, CoText) are per-session, append-only, **signed and encrypted**
  logs; permissions are Groups whose membership is itself a CoValue; the sync server stores ciphertext. Merge is
  client-side by timestamp. This was the closest existing system to teisync's private spaces.
- **Jazz 2.0 (beta, Dec 2026; Rust, MIT).** A rewrite: a relational database with SQLite on the server and S3 for
  large values; local-first clients keep a SQLite replica of rows their queries need; **the server is the authority**
  and checks permissions ([how Jazz works](https://jazz.tools/docs/how-jazz-works)). Its spec
  (`crates/jazz/SPEC/4_history_merging.md`) is the most precise public text on this design space:
  - "Core orders writes by its own seq, never by writer clocks": plain columns are **last arrival wins** at the
    server; a write carries its **base** (the row version it was made over), and a write whose base misses an
    accepted version that touched the same columns is flagged **"maybe conflicting"** (derived, never stored).
  - **Counters** travel as deltas from the base and are summed; **text** columns are three-way merged by the server.
  - **Content and deletion are separate layers**: an edit made over an image older than an accepted delete leaves
    the row deleted.
  - Each writer's commits must reach the authority in the order written (`INV-HIST-23`); retries are deduplicated.
  - Tables can keep full history or **latest-only** history.
- **Jazz 2.0 E2EE** (`E2EE_PROTOCOL.md`, [limits](https://jazz.tools/docs/e2ee/limits)): a **space** is one row plus
  the encrypted rows that name it; a members table decides who gets keys; a chain of key versions (newest opens all
  history); keys sealed to accounts with HPKE; XChaCha20-Poly1305 cells; Ed25519 signatures; opt-in **equality
  tokens** so the server can filter an encrypted column by exact value. Limits stated honestly: encrypted columns are
  **LWW only** (no counters or text yet); the server sees row ids, plain columns, membership and who wrote what;
  removal doesn't revoke what was read; offline writes keep using the old key until rotation.
- **Lessons.** (1) A Rust local-first engine with per-space E2EE, built by a team that shipped the previous
  generation, landed on: server sequence as the order, separate deletion layer, counters as deltas, opt-in exposed
  metadata. (2) Its E2EE limits (LWW only on encrypted data) are exactly the gap teisync must close with
  order-independent merges (§4.3). (3) Its SPEC-with-invariants style is worth copying.

### 2.10 LiveStore (event sourcing)

- **Data model.** An **event log** of named events with schema-checked args (`seqNum`, `parentSeqNum`, `name`,
  `args`); **materializers** fold events into a local SQLite database; queries are reactive SQL.
- **Sync.** Git-like push/pull: a client must pull before it pushes; local unpushed events are **rebased** on top
  of upstream; the sync backend defines the global total order. Pluggable backends (Cloudflare Durable Objects,
  Electric, others). A **`backendId`** generated when the backend is created lets clients detect a reset backend
  ([syncing docs](https://docs.livestore.dev/building-with-livestore/syncing/)).
- **Gaps (their docs).** No merge-conflict handling yet, no compaction yet, one log per database (no partitioning).
- **E2EE fit.** Good: events are opaque to the backend, which only orders them. Materializing needs plaintext, so it
  happens on devices.
- **Licence.** Apache-2.0.
- **Lessons.** Pure event sourcing is clean but the log grows forever, and materializers must stay deterministic for
  every event version ever written. Copy the `backendId` reset detection.

### 2.11 Couchbase Lite / Sync Gateway

- **Data model.** JSON documents with **revision trees** (`gen-digest` rev ids, as in CouchDB). Concurrent edits
  create branches; Couchbase Lite resolves them automatically (default: delete wins, then the longer branch) or with
  a custom resolver.
- **Partial replication and permissions.** A JavaScript **sync function** on Sync Gateway assigns each document to
  **channels** and grants users access to channels; clients replicate the channels they can see.
- **Protocol.** BLIP over WebSocket; per-replicator **checkpoints**; `_changes` feed by sequence.
- **Tombstones.** Deleted documents stay as tombstones until the **metadata purge interval** (Couchbase guidance:
  30 days by default for tombstones on Sync Gateway buckets). A device offline longer than that can **resurrect**
  purged documents on reconnect; their docs warn about it.
- **E2EE fit.** Not native; Couchbase Lite Enterprise offers field-level encryption of values.
- **Licence.** Couchbase Lite Community is Apache-2.0; Sync Gateway and Enterprise editions have commercial terms
  (check current terms before reuse).
- **Lessons.** Revision trees keep every conflict but push resolution to apps; channel fan-out via a sync function is
  flexible but hard to reason about; **tombstone purge shorter than the longest offline period resurrects deletes**.

### 2.12 Realm / Atlas Device Sync (end of life)

- **Data model.** An object database on device; **Flexible Sync** subscriptions are queries over designated
  "queryable fields"; permissions are rules on those fields.
- **Merge.** Operational transformation on an instruction log, with server-held history.
- **Failure modes.** **Client reset**: when server history is trimmed, the schema changes in a breaking way, or the
  server is restored, the client must discard or "recover" unsynced changes. Many apps lost data here.
- **End of life.** Deprecated September 2024; Device Sync and the Device SDKs reached end of life on 30 September
  2025; MongoDB lists PowerSync, Ditto and others as migration targets
  ([deprecation](https://www.mongodb.com/docs/atlas/device-sdks/deprecation)). MongoDB gave no technical post-mortem;
  it was a strategic decision.
- **Lessons.** (1) Don't build on a vendor's closed sync. (2) A design that can force "client reset, lose your
  pending changes" breaks the "never lose a write" promise: teisync's outbox must survive any server-side event.

### 2.13 Triplit

- **Data model.** A TypeScript "full-stack database": entities stored as attribute-level triples with HLC timestamps
  (`hybrid-clock.ts`); **property-level LWW**; relational queries with subscriptions; an outbox store on the client
  (`entity-store-with-outbox.ts`).
- **Ordering.** In the 1.x codebase the server **re-stamps accepted changes with its own HLC**
  (`server-entity-store.ts`: `applyChangesWithTimestamp(..., this.clock.next())`), i.e. arrival order at the server
  wins, the same conclusion as Jazz 2.0.
- **Permissions.** Server-enforced read and write rules on queries.
- **Status.** Supabase acquired it in October 2025 (a founder hire; not integrated into Supabase's platform)
  ([announcement](https://supabase.com/blog/triplit-joins-supabase)); last commit September 2025. AGPL-3.0.
- **Lessons.** A small team's full-stack sync DB is a business risk; query-level subscription sync is pleasant to use
  but server cost grows with live queries.

### 2.14 InstantDB

- **Data model.** A triple store (entity, attribute, value) inside Postgres (`server/resources/migrations`), with a
  Clojure server; InstaQL relational queries; client cache in IndexedDB; optimistic updates and rollback;
  presence and "streams".
- **Reactivity.** The server tails Postgres changes and invalidates subscribed queries, then re-runs them.
- **Permissions.** CEL-like rules evaluated per query and per write on the server.
- **E2EE fit.** None.
- **Licence.** Apache-2.0.
- **Lessons.** Re-running whole queries on invalidation is simple and correct but costs server CPU per live query;
  their codebase has dedicated hard-deletion sweepers and size accounting, the unglamorous parts any production
  sync service needs.

### 2.15 Ours: the earlier in-house design

Named mutations applied locally, pushed in order, a gap-free sequence per space assigned by the server, rebase of
pending mutations on accepted ones, HLC, deterministic simulation. Readable only. design.md already makes it the base
contract; nothing in this research contradicts that, and §4 refines it.

---

## 3. Comparison

| Engine | Data model | Merge | Order / cursor | Partial sync | Write path | E2EE fit | Licence | Status (Dec 2026) |
|---|---|---|---|---|---|---|---|---|
| PowerSync | Your DB → buckets → JSON rows in SQLite | Backend decides (row LWW) | Global `op_id`; per-bucket `after`; checkpoints with additive checksums | Sync rules → Sync Streams, shared buckets | Upload queue → your API | Poor | Clients MIT/Apache; service FSL | Active, commercial |
| ElectricSQL | Postgres → shapes | None (Postgres truth) | LSN offset + handle | Shapes (table + where) | Your API; `txid` match | Poor | Apache-2.0 | Read-path only; company pivoting |
| Replicache / Zero | KV (Replicache); Postgres → SQLite replica + IVM (Zero) | Server re-runs named mutators; client rebases | Cookie; `lastMutationID` per client | ZQL queries, CVR, TTL | Named mutators → app server | Poor | Apache-2.0 | Zero 1.x active |
| Firestore | Documents | Doc/field LWW by arrival | Resume token per target; existence filter | Queries + rules | Mutation queue | None | Closed | Active |
| Automerge | JSON CRDT doc | CRDT (MV-register, RGA, counter) | Hash DAG, heads | Per document | Local | Good | MIT | Active |
| Yjs / Loro | Shared types | Sequence CRDTs | State vector / version vector | Per document | Local | Good | MIT | Active |
| cr-sqlite | SQLite tables + clock tables | Per-column LWW by `col_version`, causal length deletes | `db_version` per site | Whole tables | Local | Fair | MIT | Slow |
| Ditto | CRDT documents | Register LWW, add-wins map, counter | Version vectors (mesh) | DQL subscriptions | Local + mesh | Fair (closed) | Closed | Active, commercial |
| Jazz 2.0 | Relational, SQLite + S3 | Server seq LWW, counter deltas, server text merge, deletion layer | Core seq; base per write | Live queries + policies | Commit → Core | Yes, LWW-only columns | MIT | Beta |
| LiveStore | Event log → SQLite | Rebase events; no conflict system yet | Backend total order, `seqNum` | One log per DB | Push events | Good | Apache-2.0 | Active |
| Couchbase | JSON docs, rev trees | Branches + resolver | `_changes` seq, checkpoints | Channels via sync function | Local + replicate | Partial (EE) | Mixed | Active |
| Realm Sync | Objects | OT with server history | Server history | Flexible Sync queries | Local | None | — | **Dead (Sept 2025)** |
| Triplit | Triples + HLC | Property LWW, server re-stamps | HLC | Query subscriptions | Outbox | Poor | AGPL-3.0 | Dormant |
| InstantDB | Triples in Postgres | Server LWW | Server tx | InstaQL + rules | Optimistic tx | None | Apache-2.0 | Active |

What the table says:
1. **Every engine that survived production with relational data is server-authoritative** for that data
   (PowerSync, Electric, Zero, Firestore, Jazz 2.0, Instant, Triplit 1.x). The active-active CRDT generation of
   Electric and Realm's OT are gone.
2. **Every engine that works with a blind server merges on devices** (Automerge, Yjs, Jazz Classic, LiveStore by
   order). None of them is relational and server-authoritative at the same time. teisync must be both, per space.
3. **Server sequence is the universal cursor.** Even CRDT systems need one for efficient resume; vector clocks only
   appear in mesh systems (Ditto) and document CRDTs.
4. **Nobody has a good answer for "offline for days, then a client reset".** Realm's client resets and Couchbase's
   tombstone purge are the two documented data-loss paths. teisync's §9 promise rules both out by design.

---

## 4. Recommendation for teisync

One sentence: **a per-space, server-sequenced log of signed, idempotent change sets made of order-independent field
operations, with optional server re-execution of named mutations where the server can read.** Below, each piece, with
where it comes from.

### 4.1 Data model

```
account ─┬─ device (keys, device_id)
         └─ member of ─► space (unit of sharing, keys, order, authority, quota)
                           └─ collection (declared in the schema)
                                └─ record (id, header, fields)
                                     └─ field (numeric tag, merge kind, value)
```

- **Space** is the unit of everything that must agree: membership and roles, encryption epoch, the server sequence,
  the history window, quotas, and the mode. Modes:
  - `private`: E2EE; server stores and orders ciphertext; devices merge (Jazz Classic, LiveStore, Automerge).
  - `readable`: server can read, validate and re-run named mutations (Replicache/Zero, our earlier design).
  - `server`: **server-owned**: the server (or the app backend through teisync's server API) is the only writer of
    record state; devices cache and send **intents** (§4.8). Social feed, posts, comments, like counts, Shop orders.
- **Collection**: declared once in the schema (design.md §3) with a numeric collection id, field list, load strategy,
  privacy override, write rules, retention.
- **Record ids: UUIDv7, 16 bytes, generated on the device, globally unique** (not unique per space), so a record can
  be moved or copied between spaces and the server can dedupe without coordination. The record keeps its id in its
  home space; "move to another space" is an engine operation = tombstone in the source with a `moved_to` pointer +
  create in the target with `moved_from` (needed for re-encryption under a different key; Jazz shows changing the
  space of an encrypted row breaks reads).
- **Record header** (always present, small): `collection`, `id`, `created_hlc`, `created_by_device`, `deleted`
  register, `schema_version_seen`. In `private` spaces only the header's `collection`, `id` and sizes are visible to
  the server, plus fields the schema marks **exposed** (design.md §3; Jazz's opt-in equality tokens are the same
  idea).
- **Fields** are addressed by **numeric tags**, never names (protobuf rule): renames are free and unknown tags from
  newer clients are stored and passed through untouched.

### 4.2 Merge kinds (all deterministic, commutative, associative, idempotent)

Every field op is a CRDT op, so devices converge **whatever order they apply changes in**. That is what makes private
spaces work (the server can't merge), keeps LAN and Bluetooth peer sync possible later (design.md §2), and makes the
simulation's convergence property checkable.

| Kind | State | Op | Rule | Source |
|---|---|---|---|---|
| `lww` (default) | `(value, stamp)` | `set(value)` | Highest `stamp = (hlc, device_id)` wins | cr-sqlite, Triplit, Ditto REGISTER |
| `max` / `min` | value | `set` | Keep max/min (high score, last-seen) | Grow-only register |
| `counter` | per-device `(inc, dec)` | `add(delta)` | Sum of all applied deltas; apply-once guaranteed by change id | PN-counter; Jazz counter deltas |
| `set` | OR-set: element → add-tags, remove-tags | `add(elem)`, `remove(elem, observed_tags)` | Add wins over concurrent remove | Ditto MAP add-wins; OR-set |
| `map` | per-key `lww` | `put(key, v)`, `del(key)` | Per key LWW | Automerge map key |
| `order` | fractional index string (`lww`) | `set(pos)` | LWW on position; ties by id | Figma/Replicache practice; cr-sqlite `fractindex-core` |
| `append` | an append-only child collection | `append(item)` | Union; items are records with their own ids | Jazz CoFeed, Matrix timelines |
| `ref` | `lww` of a record id | `set` | LWW; dangling refs tolerated | — |
| `immutable` | value | `init` | First accepted wins; later sets refused | — |
| `text` (optional feature) | Loro document bytes | Loro update | Loro merge | Loro (2.6) |
| `review` (modifier on `lww`) | all concurrent values | `set` | Keep concurrent values until a user picks one | Automerge conflicts, Couchbase branches |

- **Deletes are a separate layer** (Jazz `INV-HIST-11`): the header's `deleted` is its own `lww` register; field ops
  never change it. Default **delete wins** (an edit concurrent with a delete leaves the record deleted, and in Trash);
  per collection `edit_restores` flips it. Restoring is an explicit `restore` op with a newer stamp.
- **Large-scale appends** (location points, sensor samples, messages) are records in `append` collections batched into
  **chunk records** (e.g. 1 chunk = up to 1,000 points, written once, `immutable`), not one record per point. That keeps
  per-record overhead off high-volume data.
- **Money, stock, uniqueness** are not merge kinds: they belong in `readable` or `server` spaces as named mutations
  the server re-runs (design.md §9 already says this; Zero and Replicache prove it).

### 4.3 Clock and ordering

Two orders, each for one job:

1. **Merge order: HLC per change.** 64 bits: 48-bit Unix milliseconds + 16-bit logical counter; the tie-breaker is
   the 64-bit `device_id` (so a stamp is 16 bytes). Drift bound as in design.md §9 (server time in every response; a
   change stamped > 5 min ahead of the server is refused and re-stamped by the device). Used only inside `lww`,
   `order`, `map` and the delete register.
2. **Delivery order: a gap-free `u64` sequence per space, assigned by the server** at acceptance (our earlier design,
   LiveStore, Jazz Core seq, PowerSync `op_id`). It is the cursor, the unit of acknowledgement, the basis of
   checksums and compaction. Never used to decide a field value.

**Why not "last arrival wins" like Jazz 2.0 and Triplit 1.x?** Both moved merge order to the server's sequence. It is
simpler and immune to clock skew, and it would work for private spaces too (all members apply in seq order). We
still choose HLC for value decisions because: (a) our users stay **offline for days** and with arrival order a phone
that edited a field last Tuesday overwrites an edit made this morning on another phone the moment it reconnects;
(b) order-independent merges are required for future peer sync without the server; (c) the drift bound removes the
main HLC risk. We do copy Jazz's **base**: every change carries `base_seq` (the space sequence it was made over),
so the engine can flag "maybe conflicting" writes for `review` fields and for sync diagnostics without storing
conflicts.

**Per-device order.** Each device numbers its changes per space with `device_seq` (1, 2, 3…), like Replicache's
`lastMutationID`. The server keeps `last_device_seq` per (space, device): duplicates are answered from the dedupe
record, gaps are refused, and a writer's changes are accepted in the order written (Jazz `INV-HIST-23`).

### 4.4 Change format (the wire and storage unit)

One **change set** = one local transaction = one unit of acceptance, encryption and signature:

```
ChangeSet {
  change_id     UUIDv7          // idempotency key, globally unique
  space_id      UUIDv7
  device_id     u64
  device_seq    u64             // per (space, device), gap-free
  base_seq      u64             // space seq this was made over
  hlc           Hlc             // stamp for every op in the set
  schema        u32             // schema version of the writer
  mutation      Option<{name, version, args}>   // named mutation (readable/server spaces; optional in private)
  ops           [Op]            // the deterministic effect
  sig           Ed25519(device key)  // over the canonical encoding
}
Op = Create{coll, rec} | Set{rec, tag, value} | Add{rec, tag, delta} | SetAdd{...} | SetRemove{...}
   | Put{...} | Del{...} | Append{...} | Text{rec, tag, loro_update} | Delete{rec} | Restore{rec} | Move{rec, to_space}
```

- **Both generic ops and named mutations, in one envelope.** The **ops are the truth** for merging (deterministic,
  encryptable, replayable without app code: PowerSync's CRUD queue, cr-sqlite). The **named mutation is the intent**
  (Replicache, Zero, our earlier design): in `readable` and `server` spaces the server may re-run it and replace the ops
  with its own result; in `private` spaces it is carried inside the ciphertext for audit and for member-side
  validation, and the ops stand.
- **Encoding:** Protocol Buffers (design.md `proto`), canonical encoding for signatures (sorted, no unknown-field
  reordering), zstd. In `private` spaces the server sees an **envelope** `{change_id, space_id, device_id,
  device_seq, base_seq, epoch, exposed_metadata, size, sig}` and an AEAD ciphertext of `{hlc, schema, mutation, ops}`
  bound to the envelope as associated data.
- **Versioned names.** Mutations are `name@version`; the server keeps upcasters (design.md §9).

### 4.5 Outbox and rebase

- **Durability.** The local write, the change set and the outbox entry commit in **one SQLite transaction**
  (PowerSync `ps_crud`, Firestore mutation queue). Nothing is "pending in memory". The outbox is never dropped by any
  server event: no Realm-style client reset; when the server can't take a change, it moves to a visible "Couldn't
  sync" list with a reason (design.md §9).
- **Local state = confirmed base + pending overlay** (Jazz's sparse delta over origin, Replicache's rebase). Synced
  tables hold the merge state as of the last applied space seq; a pending overlay holds the effect of unconfirmed
  change sets; reads compose them.
- **Rebase.** When new remote changes arrive: apply them to the base; recompute overlay rows only for records they
  touched. Because field ops commute, **re-applying pending ops** is enough; there is no need to re-run app code.
  Exception: a named mutation the schema marks `rerun_on_rebase` (it reads state to decide, e.g. "append after the
  last item") is re-executed on the new base (Replicache), producing new ops for the same `change_id`.
- **Order of upload:** FIFO per space; spaces upload independently, so one blocked space never blocks another
  (avoids PowerSync's head-of-line blocking across the whole database). A change the server rejects permanently
  is removed from the queue and surfaced; its successors that depend on it (same record, `base` chain) are re-checked.
- **Acknowledgement** carries the assigned seq; the overlay entry is dropped only when the base has applied that seq
  (PowerSync write checkpoints, Zero `lastMutationIDChanges`), so the UI never flickers back to an old value.

### 4.6 Authority: how server rules coexist with E2EE spaces

| | `private` | `readable` | `server` |
|---|---|---|---|
| Who can read values | Members' devices | Server + permitted members (field visibility per role) | Server + whoever the stream allows |
| Server checks | Signature, membership, role per collection (from the cleartext envelope), size, quota, rate, `device_seq` order, exposed-metadata schema | All of `private` + write rules on values, uniqueness, named mutation re-run | Server is the only writer of state; checks intents |
| Who merges | Every device, deterministically | Server materializes; devices merge the same way | Server |
| Bad data from a member | Every device re-validates write rules on apply, refuses and reports (design.md §4) | Server refuses | n/a |
| Hooks for the app backend | Envelope events only (who wrote what, when, size) | Full outbox events and webhooks | Full |

Rules are expressed **once** in the schema and compiled to both sides: server-run in `readable`, device-run in
`private` (as design.md §3 already says). Things that need a server truth (payments, likes count, stock) never live
in a `private` space. A private record that must feed a server feature is **published as a copy** into a
`readable` or `server` space (cloud-sync §2 rule D), never by exposing the private space.

### 4.7 Partial sync: streams

Copy **PowerSync Sync Streams** (named, parameterised, subscribed by the client, prioritised) with **Zero's TTL**:

- A **stream** is declared on the server: `name`, parameters, which spaces/collections/records it yields, priority,
  and, for `readable`/`server` spaces, a filter in a small query language over plaintext and exposed fields.
- Default streams (auto-subscribed): "my spaces' `instant` and `pinned` collections". Explicit streams: `lazy` and
  `on_demand` collections, a feed, one post's comments.
- **Granularity by mode.** `private`: the server can only select by space, collection, record id, time-bucket and
  other exposed metadata, so a stream is "space S, collections C, optionally exposed bucket ≥ X". `readable` and
  `server`: arbitrary declared filters, materialised into **shared buckets** so many subscribers share one log
  (PowerSync's key scaling trick; avoid per-client server state like Zero's CVR in v1).
- **Cursor per (stream, bucket)**, not per query, so streams that overlap don't download twice.
- **TTL and eviction.** Unsubscribed stream data stays for a TTL (e.g. 7 days), then is evicted unless it has
  pending writes. Pinned data never evicts.
- **Limit buckets per connection** (PowerSync's 1,000) and design streams so a user resolves to tens, not
  thousands, of buckets.

### 4.8 Server-owned collections (offline social feed)

- **Records** (posts, comments, profiles) live in `server` spaces and are delivered through streams like any other
  record; devices cache them in the same store with an **eviction class** (`cache`), so a feed is readable offline.
- **Ranked feeds are lists, not logs.** A feed stream delivers a **window**: an ordered list of record ids with a
  `list_version`, plus the records not already cached. Refresh replaces the window; older pages are fetched on
  demand. Cached records are validated with a **Firestore-style existence filter** (count + Bloom filter of
  unchanged ids) instead of re-downloading the page.
- **Writes are intents** (named mutations): `post.like@1 {post_id}`, `comment.add@1 {post_id, text, client_id}`.
  They go into the same durable outbox; the device shows an **optimistic overlay** (liked = true, count + 1,
  comment marked "sending"); the server runs the mutation and the resulting record changes arrive through the
  stream, replacing the overlay (Replicache/Zero). Idempotent by `change_id`, so a retried like never double-counts.
- **Server-side app logic.** The app backend (any language) writes into `server` spaces through teisync's server
  API (a "server device" with its own key and `device_seq`), and receives intents through a webhook or an outbox
  table (Zero's custom mutators via the app's push endpoint; PowerSync's `uploadData` to your API). This is also how
  existing data in the app's own Postgres or MySQL gets in: a **connector** that maps rows to records (CDC via
  Postgres logical replication or MySQL binlog, as PowerSync and Electric do) is a later option; v1 is "teisync owns
  its storage, the backend writes through the API".

### 4.9 Bootstrap, checkpoints, checksums

- **Bootstrap = snapshot + tail.** A new device (or one whose cursor is below the compaction floor) downloads a
  **snapshot at seq S** in pages (hot set first, by priority, as PowerSync's `partial_checkpoint_complete`), then
  the log tail from S. Pages are immutable and cacheable (Electric's CDN-friendly chunks) for `server` spaces.
- **Checkpoints.** The server periodically sends `checkpoint{space, seq, checksum}`; the client exposes data to the UI
  only at checkpoint boundaries of each space (PowerSync: never a partial state), except the device's own writes,
  which show at once.
- **Checksums.** Per space (and per bucket), an **additive** 64-bit checksum over change hashes (PowerSync's wrapping
  sum, widened). Additive means compaction doesn't change it. In `private` spaces it covers ciphertext hashes, so a
  blind server still detects divergence (design.md §4).
- **Backend identity.** The server has a random `backend_epoch` created with its database; clients store it and
  treat a change as a server reset (LiveStore `backendId`), then re-push everything acknowledged after the server's
  latest seq (design.md §9 "server restored from a backup").

### 4.10 Tombstones and compaction

- A delete is a tombstone (header `deleted = true`, values dropped on devices after the trash period).
- **Tombstones are kept for at least the space's history window**, and the history window must exceed the longest
  supported offline period; a device whose cursor is older than the window **re-bootstraps but keeps and re-pushes
  its outbox** (its changes are ops with stamps, so they merge correctly into the snapshot). This closes Couchbase's
  resurrection bug and Realm's client reset.
- **Compaction:** `readable`/`server` spaces: the server folds the log below the floor into a snapshot (PowerSync
  `MOVE`/`CLEAR`, Jazz latest-only tables). `private` spaces: a member device builds an encrypted, signed snapshot at
  seq S and uploads it; the server verifies the signature and the checksum and trims below S (design.md §4).
- **Counter and set state** in snapshots is folded (counter → per-device totals; OR-set → live elements with their
  add tags), so history can be dropped without breaking later merges.

### 4.11 Protocol messages (v1)

One bidirectional stream (WebSocket; HTTP fallback with the same frames), Protocol Buffers frames with a
`proto_version` in the handshake.

| Direction | Message | Contents |
|---|---|---|
| C→S | `Hello` | `proto_version`, `min_proto`, client build, `device_id`, auth token (DPoP), `backend_epoch` known, per-space cursors |
| S→C | `Welcome` | chosen version, server time, `backend_epoch`, session limits (max buckets, frame size), resync hints |
| C→S | `Subscribe` / `Unsubscribe` | stream name, params, priority override, TTL |
| S→C | `StreamStatus` | resolved spaces/buckets per stream, errors (unknown stream, denied) |
| C→S | `Push` | change sets (ordered per space), request id |
| S→C | `PushResult` | per `change_id`: `accepted{seq}` / `rewritten{seq, server ops}` (named mutation re-run) / `rejected{code, reason, retryable}` / `duplicate{seq}` |
| S→C | `Changes` | space or bucket, `from_seq`, `to_seq`, change sets (envelopes + ciphertext in private spaces) |
| S→C | `SnapshotPage` | space/bucket, snapshot seq, page token, records, `has_more` |
| S→C | `Checkpoint` | per space/bucket `seq` + checksum; `complete` or `partial{priority}` |
| S→C | `Window` | feed stream: `list_version`, ordered ids, existence filter |
| C→S | `Fetch` | on-demand records or pages (lazy collections, older feed pages, snapshots) |
| both | `KeyEvent` | membership and key epochs (MLS commits/welcomes, sealed epoch keys), opaque to the server where E2EE |
| both | `Ephemeral` | presence and live location, sealed in private spaces, never stored |
| S→C | `Poke` | "space S has seq ≥ N" (also the silent-push payload) |
| both | `Ping` / `Pong` | keepalive, token expiry countdown (PowerSync `token_expires_in`) |
| S→C | `Error` | typed code, `must_resync{space}` (Electric's `must-refetch`), `upgrade_required` |
| both | `Blob*` | manifest, chunk put/get, resume (separate crate, same session) |

### 4.12 Schema evolution

- Additive by default: new collections, new field tags, new merge kinds on new fields, new mutation versions.
- Old clients keep unknown fields and records intact and pass them through (protobuf unknown fields; design.md §9).
- Changing a field's merge kind, or the space/encryption of existing data, is a **new field** plus a migration
  mutation, never an in-place change (Jazz E2EE schema-change rules; cr-sqlite alter ceremony).
- The handshake carries `schema` min/max (Zero `schemaVersions`), so the server can tell a too-old client to update
  instead of corrupting data.

---

## 5. Decisions that are expensive to change later

Decide these in S1 and freeze them behind a version number:

| Decision | Recommendation | Why it's expensive later |
|---|---|---|
| **Ids** | UUIDv7 (16 bytes) for records, spaces, changes; `u64` device ids; numeric field and collection tags | Ids are in every row, signature, ciphertext AAD and foreign key on every device |
| **Clock** | HLC 48-bit ms + 16-bit counter, tie-break `device_id`; drift bound; stamps per change set | Changing the merge key changes the outcome of past merges; all devices must agree |
| **Merge semantics per kind** | §4.2 table, with property tests from day one | A changed rule makes old and new devices diverge silently |
| **Change format** | §4.4 `ChangeSet` with canonical encoding | Signed and encrypted bytes can't be rewritten by the server; old logs must stay readable forever |
| **Wire versioning** | `proto_version` + `min_proto` in the handshake; never raise the minimum without an update gate; branch per version at the boundary (Zero's rule) | Apps in the field don't update; Zero needed 57 versions in about two years |
| **Space as the unit of order, keys and authority** | One seq, one key epoch chain, one mode per space | Splitting or merging spaces later means re-encrypting and re-sequencing |
| **Key model** | Per-space epoch keys; MLS for several members; envelope fields in the AEAD associated data | Ciphertext written today must stay decryptable; rotation rules affect every stored byte |
| **Outbox durability** | Same SQLite transaction as the write; journal file kept separate; never dropped by a server event | Data-loss bugs here are permanent and invisible |
| **Tombstone horizon vs offline window** | History window ≥ supported offline period; stale devices re-bootstrap and re-push | Getting it wrong resurrects deletes (Couchbase) or forces client resets (Realm) |
| **Exposed metadata in private spaces** | Opt-in per field, listed in a privacy manifest | Anything exposed once is on the server forever |

Cheap to change later (don't over-design now): stream query language, bucket strategy, compression dictionaries,
transport (WebSocket vs HTTP), CDC connectors for Postgres and MySQL, CVR-style per-client diffs, text CRDT choice.

**Server databases.** Keep the server's storage needs to a narrow trait: append to a space log with a unique
`(space, seq)` and `(space, device, device_seq)`, read a seq range, upsert materialised records (readable/server
spaces), store snapshots, dedupe records, bucket membership. Those map cleanly onto Postgres, MySQL and SQLite
(no Postgres-only features in the hot path; logical replication only in the optional CDC connector). PowerSync shows
the same split: source-database modules for Postgres, MySQL, SQL Server, MongoDB, separate from bucket storage.

---

## 6. Sources

Source code read (shallow clones, 2026-12-05):
- PowerSync: [powersync-service](https://github.com/powersync-ja/powersync-service) (`packages/service-core/src/util/protocol-types.ts`, `sync/BucketChecksumState.ts`, `util/checkpointing.ts`), [powersync-sqlite-core](https://github.com/powersync-ja/powersync-sqlite-core) (`crates/core/src/migrations.rs`, `sync/line.rs`, `sync/operations.rs`, `sync/checksum.rs`)
- ElectricSQL: [electric](https://github.com/electric-sql/electric) (`packages/sync-service/lib/electric/shapes/*`, `LIMITATIONS.md`, `packages/typescript-client`)
- Rocicorp: [mono](https://github.com/rocicorp/mono) (`packages/zero-protocol/src/{poke,push,protocol-version,custom-queries}.ts`, `packages/zero-cache/src/services/view-syncer/schema/cvr.ts`)
- cr-sqlite: [vlcn-io/cr-sqlite](https://github.com/vlcn-io/cr-sqlite) (`core/rs/core/src/bootstrap.rs`, `tableinfo.rs`)
- Jazz: [garden-co/jazz](https://github.com/garden-co/jazz) (`crates/jazz/SPEC/4_history_merging.md`, `8_sync_protocol.md`, `E2EE_PROTOCOL.md`, `crates/jazz-e2ee`)
- LiveStore: [livestorejs/livestore](https://github.com/livestorejs/livestore) (`docs/.../building-with-livestore/syncing.mdx`)
- Triplit: [aspen-cloud/triplit](https://github.com/aspen-cloud/triplit) (`packages/db/src/server-entity-store.ts`, `hybrid-clock.ts`)
- InstantDB: [instantdb/instant](https://github.com/instantdb/instant) (`server/`)

Documentation and posts:
- PowerSync: [consistency](https://docs.powersync.com/architecture/consistency), [sync streams](https://docs.powersync.com/usage/sync-streams), [licensing](https://www.powersync.com/legal/overview), [open edition](https://www.powersync.com/blog/powersync-open-edition-release)
- Electric: [Electric Next (2024)](https://electric-sql.com/blog/2024/07/17/electric-next), [HTTP API](https://electric-sql.com/docs/api/http)
- Replicache: [how it works](https://doc.replicache.dev/concepts/how-it-works); Zero: [docs](https://zero.rocicorp.dev/docs/introduction)
- Firestore: [offline data](https://firebase.google.com/docs/firestore/manage-data/enable-offline), [ExistenceFilter](https://cloud.google.com/java/docs/reference/google-cloud-firestore/3.11.0/com.google.firestore.v1.ExistenceFilter)
- Automerge: [docs](https://automerge.org/docs/hello/), [Automerge 3](https://automerge.org/blog/automerge-3/); Yjs: [docs](https://docs.yjs.dev/); Loro: [docs](https://loro.dev/docs)
- Ditto: [data types](https://docs.ditto.live/data-types/map), [consistency models](https://docs.ditto.live/sync/consistency-models), [delta-state CRDTs](https://www.ditto.com/blog/dittos-delta-state-crdts)
- Jazz: [how Jazz works](https://jazz.tools/docs/how-jazz-works), [E2EE limits](https://jazz.tools/docs/e2ee/limits)
- LiveStore: [syncing](https://docs.livestore.dev/building-with-livestore/syncing/)
- Couchbase: [Sync Gateway docs](https://docs.couchbase.com/sync-gateway/current/index.html), [Couchbase Lite conflict resolution](https://docs.couchbase.com/couchbase-lite/current/swift/conflict.html)
- Realm: [Atlas Device SDKs deprecation](https://www.mongodb.com/docs/atlas/device-sdks/deprecation), [community thread](https://www.mongodb.com/community/forums/t/device-sync-and-edge-server-are-deprecated/296035)
- Triplit: [joins Supabase](https://supabase.com/blog/triplit-joins-supabase)
- Corrosion (cr-sqlite in production): [superfly/corrosion](https://github.com/superfly/corrosion)
