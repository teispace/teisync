# teisync design

Status: **v2, the build contract** (2026-12-05). It merges the draft (v1) with the research in
[docs/research](research/):
[sync engines](research/sync-engines.md), [security](research/security.md), [files](research/files.md),
[storage, server and platforms](research/storage-server-platforms.md) and [SDKs](research/sdks.md).
Where this file and a research note disagree, this file wins. Sections marked **[frozen]** are expensive to
change once data exists: change them only with a new version number and a migration plan.

teisync is a local-first sync engine in Rust with optional end-to-end encryption. Any app can adopt it, as with
PowerSync. It is built for apps such as notes, tasks, chat, shared calendars, a social feed and live location,
from one person's private data up to large shared spaces. Nothing app-specific lives in the engine.

**How we build it:** phases B1–B7 are coded back to back with quick "it works" tests. Then phase H hardens it
(simulation, property tests, fuzzing, benchmarks, audit) while internal alpha users try it. Their data can be wiped
until 1.0. Only the **[frozen]** decisions get full care up front.

---

## 1. Promises (targets for 1.0; checked in phase H)

| Promise | Measure |
|---|---|
| Never loses an accepted write | Zero lost changes in deterministic simulation and production audits |
| Local first | Every read local; a local write applied in < 5 ms p95; works offline for any length of time |
| Live | A change on one online device visible on another in < 1 s p95 |
| Private when asked | Any space can be end-to-end encrypted; the server then stores and orders ciphertext only |
| Cheap and battery-kind | An idle device sends only a heartbeat on an open socket; pushes coalesced; no polling; zstd |
| Small and fast | Client library under 4 MB compressed per platform (Android and iOS: 5 MB); 100 MB database opens in < 150 ms |
| Compatible | Current protocol and the two before it; old clients never erase fields they don't know |
| Configurable | Modes, merge kinds, load, files, keys, recovery, databases, auth: configuration, not forks |
| Everywhere | iOS, iPadOS, macOS, Android, Windows, Linux, browser, Node/Deno/Bun; watches through their phone |
| Pluggable | Server storage on Postgres (first), MySQL, SQLite, or an ordered key-value store; blobs on any S3-compatible store or disk; any OIDC/JWT issuer |

---

## 2. Concepts

```
tenant (an app or organisation using one server)
└─ account (a person; from the app's auth)
   ├─ device (an install: keys, device_id)
   └─ member of ─► space (unit of sharing, order, keys, authority, quota)
                     └─ collection (declared in the schema: table-like or key-value)
                          └─ record (id, header, fields)  /  entry (key → value)
                               └─ field (numeric tag, merge kind, value)
```

- **Tenant:** one server hosts many apps or organisations. `tenant_id` leads every server key from day one
  **[frozen]**.
- **Space:** everything that must agree lives at space level: members and roles, the mode, the key epoch, the server
  sequence, the history window and quotas. A personal space is a space with one member, so there's no special case.
  Its id is derived, `SpaceId::personal(tenant, account)` = the first 16 bytes of
  `SHA-256("teisync/v1/personal" ‖ tenant ‖ account)` **[frozen]**, so a new install writes into it before it ever
  connects; a server with `personal_space` set creates it at the account's first handshake. The one space of a kind
  two accounts share (a direct-message thread, a shared ride) has a derived id too, `SpaceId::direct(tenant, kind,
  a, b)` = the first 16 bytes of `SHA-256("teisync/v1/direct" ‖ tenant ‖ kind ‖ 0 ‖ min(a, b) ‖ max(a, b))`
  **[frozen]**, so both sides name it without asking the server and two devices that open it at once meet in one
  space. Devices derive the account id the way the server does (`AccountId::derived(tenant, issuer, subject)`,
  **[frozen]**).
  Records can move between spaces (a project handed to another team); this is an engine operation (§4.6).
- **Space mode [frozen per space]:**

| Mode | Who can read values | Who merges | Use |
|---|---|---|---|
| `private` | Members' devices only (E2EE) | Every device, deterministically | Notes, journals, documents, medical ID, messages |
| `readable` | Server and permitted members (field visibility per role) | Server materialises; devices merge the same way | Shared data the server must check or act on (family calendar, team rosters, uniqueness, quotas) |
| `server` | Server, and whoever a stream allows | Server only; devices send intents | Social feed, posts, comments, likes, shop orders, catalogues |

- **Collection kinds:**
  - `table`: records with typed fields, indexes and queries. Stored as real SQLite tables on devices.
  - `kv`: a key-value map (`key: string|bytes → value`) with last-writer-wins per key, optional TTL, no schema per
    value. Used for settings, flags, preferences, small caches and app state. A kv collection syncs, encrypts and
    streams like any table. With `log = "latest"` it keeps only each key's latest entry, with a TTL for the
    collection (§5): last-known values.
  - `append`: high-volume append-only items (GPS points, sensor samples, messages), stored as immutable chunk
    records (up to 1,000 items each), not one record per item. An append collection with a `parent` (a table
    collection) holds **series** instead: each parent record (a ride) owns one series (its track) of numeric points,
    written in packed chunks numbered per parent, read back by key range, and deleted with the parent (§9b).

---

## 3. Identifiers and clock **[frozen]**

| Thing | Format |
|---|---|
| `TenantId`, `SpaceId`, `AccountId`, `RecordId` | 16 bytes. Space and record ids are UUIDv7, made on the device and globally unique, so records can move between spaces and dedupe needs no coordination. `AccountId` is assigned by the server from the auth subject |
| `DeviceId` | 16 bytes, random (UUIDv4) |
| `ChangeId` | 16 bytes, random (UUIDv4). It is the idempotency key, and random so private headers don't leak creation time |
| `CollectionId`, `FieldTag` | `u32`, declared in the schema. Never reused or renumbered; a field is retired, never recycled |
| `Hlc` | `u64`: 48-bit Unix milliseconds and a 16-bit logical counter. A stamp is `(hlc, device_id)`, and the device id breaks ties |
| `Seq` | `u64` per space, gap-free and commit-ordered, assigned by the server. It is the delivery order: the cursor, acknowledgement, checksum basis and compaction floor. It **never** decides a field value, except in `first_wins` fields (§4.2) |
| `Cursor` | Opaque bytes `{version, backend_epoch, seq}` per space or bucket. Devices store it without interpreting it |
| `DeviceSeq` | `u64` per (space, device): 1, 2, 3… The server rejects gaps and answers duplicates from its dedupe record |

**Clock drift:** the server returns its time on every response. Devices keep an offset. A change stamped more than
5 minutes ahead of the server is refused with `clock_ahead`, and the device re-stamps it. So one bad clock can't win
every edit forever.

**Why HLC and not "last arrival wins"** (as Jazz 2.0 and Triplit do): our users stay offline for days. With arrival
order, a phone that edited a field last Tuesday would overwrite this morning's edit from another phone the moment it
reconnects. An order-independent merge also keeps peer sync (LAN, Bluetooth) possible without a server.

---

## 4. Data and merge **[frozen]**

### 4.1 Values

`Value` = `null | bool | i64 | f64 | text | bytes | uuid | list<Value> | map<text, Value> | blob_ref`. The canonical
encoding is protobuf `ValueMsg` (§7). Records on the wire and in storage are **field maps keyed by `FieldTag`**, so
renames are free. Unknown tags from newer clients are stored and passed through untouched.

### 4.2 Merge kinds

Every field op is deterministic, commutative, associative and idempotent. So devices converge whatever order they
apply changes in, which is what lets a server that can't read the data still order it.

| Kind | Op | Rule |
|---|---|---|
| `lww` (default) | `set(v)` | Highest stamp `(hlc, device_id)` wins |
| `max` / `min` | `set(v)` | Keep the larger or smaller value (high scores, last seen). A total order: numbers exactly (integers and floats together), a null never wins, mixed kinds by kind, equal values to the newer stamp. `resettable = true` adds `reset(v)`: see below |
| `counter` | `add(delta)` | Sum of deltas, each change counted once (by change id) as the sum of everything it gave the field (a create's value, adds). The latest 64 changes keep their own delta, older ones fold into a total |
| `set` | `add(e)`, `remove(e, observed)` | OR-set: an add wins over a concurrent remove. Removed adds are remembered, so an add arriving after its remove stays removed |
| `map` | `put(k, v)`, `del(k)` | LWW per key |
| `map<max>` / `map<min>` | `put(k, v)` | Per key, the larger or smaller value, compared as `max` and `min` compare (read receipts, each member's best). Keys are put, never deleted. Same op and state encoding as `map` |
| `map<counter>` | `add(k, delta)` | Per key a `counter` (votes per option): each change counted once per key as the sum of everything it gave the key (a create's value, adds); the latest 64 changes per key keep their own delta, older ones fold into the key's total, so the state grows with keys × 64. Keys are never removed: see below |
| `map<set>` | `add(k, e)`, `remove(k, e, observed)` | Per key an OR-set, as `set` merges (reactions: the accounts per emoji). A key whose set is empty doesn't show. Keys are never removed: see below |
| `order` | `set(pos)` | Fractional index, LWW; ties broken by record id |
| `ref` | `set(id)` | LWW; dangling references tolerated and flagged. `strict = true`: in readable and server spaces the server refuses a write pointing it at no live record (`missing_ref`) |
| `immutable` | `init(v)` | Set once at create: the earliest stamp wins (two devices creating one derived-id record agree) |
| `first_wins` | `set(v)` | The first non-null write in the server's order (the lowest seq) wins: a username, a seat. A write still pending ranks after every sequenced one: see below |
| `text` (feature `text`) | Loro update | Loro merge, for collaborative text |
| `review` (modifier on `lww`) | `set(v)` | Keeps the concurrent values until a person picks one; a pick settles every value written before it, in any arrival order |
| kv entry | `put(key, v)`, `del(key)` | LWW per key, with an optional `expires_at` |

**Merge groups** (fields that change together: lat/lon, an amount and its currency, a birth date, time and place):
fields of a table collection that name one `merge_group` (lww or ref fields, not files or franking commitments, read
by the same members, in the same `access` group; at least two) merge as one write. The device store writes a group
whole: a transaction that writes part of it also writes the rest, with the values the device shows (null for one never
written; in the create when it creates the record), so every field of the group carries the change's one stamp and the
group's newest write wins for all of them. Concurrent edits never mix halves of two writes. A device that didn't hold
the record, and a backend's ops request, write the whole group or are refused. This adds no kind, op or encoding: each field still merges `lww` by itself, so devices and
servers on older schemas converge with newer ones, and every existing kind's behaviour and bytes are unchanged.

**Typed maps** (#158) add kinds without changing any: `map<max>` and `map<min>` reuse the `put` op and the `map`
field state on the wire and in storage, and every existing kind's behaviour and bytes are unchanged. A device whose
schema doesn't have the field keeps its state as it does any unknown tag's.

`map<counter>` (a `map<i64>`) and `map<set>` (a `map<set<…>>`) add an op each (`MapAdd`; `MapSetAdd` and
`MapSetRemove`: `OpMsg` fields 20–22) and a field state each (`MapCounter` and `MapSet`: `FieldStateMsg` fields 8
and 9), which hold the existing `Counter` and `Set` states keyed by map key. As with `map<max>`, keys are never
deleted. A create's value is a map of i64 (each key's delta) or a map of lists (each element added by the create). A
key never written reads as absent: 0 for a counter, an empty set. Devices and servers released before this skip the
ops and pass both ops and states through (§4.3), and a field's kind can't be switched to or from these (breaking in
`teisync schema check`). Existing kinds and their bytes are unchanged.

**Strict refs** (`strict = true` on a ref field, #158) merge exactly as `ref`; only acceptance changes. In a readable
or server space the server refuses a create or set (from a device or the backend) that points a strict ref at no live
record of its target collection: `invalid`, with a message starting `missing_ref`. A target created earlier in the
same push, or by the change itself, counts; one in Trash doesn't; null always goes through. Deleting a record strict
refs point at is allowed, and those references dangle as any `ref` may: when a delete and a new reference race, the
server's order decides which is refused. A change a device pushes again after a server restore (§6.5) isn't checked:
the server took it once, before the restore, and its target's change may come back after it. The device says which
changes those are, so a writer can skip the check by claiming a re-push: a strict ref is no access rule (#445). The
server can't read private spaces, so there a strict ref is a `ref` (and a strict ref can't be `server_encrypt`ed: the
server checks it in clear). Moving records to another space (leaving with one's records) leaves out strict refs to
records that stay behind. No kind, op or encoding is added; existing kinds are unchanged.

**Resettable `max` and `min`** (`resettable = true` on a `max` or `min` field, #158) add an op and a field state.
Every write is a `Reset` op carrying a generation and a value, and once one has written the field its state is
ranked: the value, its stamp and its generation, ordered by (generation, value, stamp), values compared as `max`
(`min`) compares them. A `set` writes at the generation the device shows and `reset(v)` at one more, so a reset beats
every value written before it, larger or not (a season's best starting over), and a set that hadn't seen it loses.
A plain `Set` or a create's value ranks at generation 0, as does the register the field held before its first reset,
so the order writes arrive in doesn't matter. A device writes such a field only on a record it holds (it writes at
the generation it can see). In readable and server spaces the server refuses a reset more than 65,536 generations
past the field's (`invalid`, `generation_skip`), so no write puts the field out of reach of later resets, and it fills in
the generation of the backend's writes (a `set` at the field's, a `reset` one past it). Devices and servers released
before this skip or refuse the op (§4.3), and the flag isn't turned on or off for an existing field. Existing kinds
and their bytes are unchanged.

**`first_wins`** (`merge = "first_wins"`, #158) is decided by the server's order, the one kind where a seq decides a
value (§3). The field state is a claim: the value, its stamp, the seq of its change and the change id
(`FieldStateMsg.claim`, field 7); the lowest seq wins, then the stamp, whatever order changes are applied in
(quarantine and redelivery included), and a null claims nothing. A write still pending on the device that made it
has no seq yet and ranks after every sequenced one, so it shows there tentatively. It travels as an ordinary `Set`
(or a create's value); every apply that knows the change's seq passes it (the server's fold, a device's confirmed
state), and a device's own change takes its seq when the server acknowledges it or the stream brings it. When a
device's own claim comes back sequenced and the field holds another change's value, or a change ordered before it
arrives later, the store notes a lost claim for the app (`Store::lost_claims`, `ChangeTags::lost_claims`). The server
orders private spaces without reading them, so it works there too. After a server restore (§6.5) claims go pending
and take their seqs again from the log read again. Devices and servers released before this can't load a schema
with the kind. Existing kinds and their bytes are unchanged.

**Deletes are their own layer:** a record header has a `deleted` LWW register that field ops never touch. By default
delete wins: an edit concurrent with a delete leaves the record in Trash. A collection can set `edit_restores`
instead. Restore is an explicit op with a newer stamp. Tombstones live at least as long as the history window (§6.5),
unless the collection's `retention_days` expires them sooner on the server; later writes to an expired record are
refused.

**Money, stock, points and uniqueness** are not merge kinds. They live in `readable` or `server` spaces as named
mutations that the server re-runs.

### 4.3 Change set **[frozen]**

One local transaction produces one **change set**. It is the unit of acceptance, encryption and signature.

```
ChangeSet {
  change_id   ChangeId
  space_id    SpaceId
  device_id   DeviceId
  device_seq  DeviceSeq
  base_seq    Seq                 // the space seq the device had applied when writing ("maybe conflicting" hints)
  hlc         Hlc                 // one stamp for every op in the set
  schema      u32                 // writer's schema version
  mutation    Option<{name, version, args}>   // named intent; the server re-runs it in readable/server spaces
  ops         [Op]                // the deterministic effect; the truth for merging
}
Op = Create{coll, rec, fields} | Set{rec, tag, v} | Add{rec, tag, delta} | SetAdd{rec, tag, e}
   | SetRemove{rec, tag, e, observed} | Put{rec, tag, k, v} | Del{rec, tag, k} | Append{coll, chunk}
   | Text{rec, tag, update} | Delete{rec} | Restore{rec} | Move{rec, to_space}
   | KvPut{coll, key, v, expires_at} | KvDel{coll, key} | DeleteSeries{coll, parent}
   | Reset{rec, tag, generation, v}                          // resettable max/min (§4.2): proto field 17
   | Redirect{coll, rec, to}   // a duplicate points to the record that stands for it (below): proto field 18
   | MapAdd{rec, tag, k, delta} | MapSetAdd{rec, tag, k, e}
   | MapSetRemove{rec, tag, k, e, observed}                  // map<counter>, map<set> (§4.2): proto fields 20–22
Append.chunk = items [Value] | series {parent RecordId, seq u64, points bytes}   // series: proto fields 4–6
```

- **Series chunks** (§9b): in an append collection with a parent, `Append` carries a series chunk: the parent
  record, the chunk's number in its series (1, 2, 3… as the writing device saw it) and the packed points, never
  items. A change set that adds chunks adds chunks of one series and nothing else, so the server can index it and
  drop it whole. `DeleteSeries` (proto field 16) deletes a series for good; deleting a parent record whose child
  collection says `on_delete = "cascade"` puts it in the same change set.

- **Ops are the truth** for merging: they replay without app code. The named mutation carries the intent:
  - `readable` and `server` spaces: the server may re-run it and replace the ops with its own (`rewritten`).
  - `private` spaces: it travels inside the ciphertext for audit and member-side validation, and the ops stand.
- **Mutations are deterministic:** no wall clock (they get the HLC), no randomness (ids come in the arguments), no
  I/O. Names are versioned (`task.finish@2`), and the server keeps upcasters for old versions.
- **Unknown ops and field states pass through** (§14.1 G2/G3; built by #158 part 4). An `OpMsg` whose `op` is a
  member this build doesn't declare (a newer op) is kept as an unknown op holding its encoded bytes, and a
  `FieldStateMsg` the same way as an unknown field state. Every apply skips an unknown op, and no op this build
  knows changes an unknown state (it reads as null), the same way on every device and on the server. Both are
  stored and passed on byte for byte, in changes and in snapshot pages. An `OpMsg` with a known op and fields it
  doesn't know besides is still that op, as before. Private spaces: the server holds sealed changes it can't read
  anyway, and devices let an unknown op through their rules checks, since they don't apply it. Readable and server
  spaces: a server can neither check an op it doesn't know nor fold it into the records its snapshots serve, so a
  plain push carrying one is refused for now (`unsupported`, retryable) until the server knows it; servers upgrade
  before devices write a new op. A change already in the log with one (a newer server took it) is sent on as it is,
  without it where a collection is restricted (it can't tell what the op reads). A build that adds an op or state
  re-reads the unknowns it stored, which hold the whole encoding. Devices released before this still refuse such
  a change.
- **Redirect** (`OpMsg` field 18, #159): marks record `rec` a duplicate of record `to` in the same space and
  collection (a table collection), such as one bike two devices created offline under different ids. `to` must be
  the smaller id: readable and server spaces refuse anything else (`invalid`), and every apply skips it. A record
  keeps the smallest target any redirect named (`RecordMsg.redirect_to`, field 9), so concurrent redirects agree in
  any order, with no stamps; a redirect isn't undone. Chains step down, so they end; reads follow at most 16 hops.
  Stored refs are never rewritten: reads resolve them. A device's `get` of a duplicate answers with the record its
  redirects lead to, marked `redirected_from`; lists and search leave duplicates out; `_redirect` on its table lets
  app SQL join through `COALESCE(_redirect, id)`. The server keeps `redirect_to` on materialised records: its read
  API and search leave duplicates out, a fetch by id brings the records a duplicate's redirects lead to, and a strict
  ref to a duplicate counts when the record it resolves to is live. The duplicate's fields aren't merged into the
  target: it is kept as it was, readable as it is, and a late write to it lands there. Writing one needs both the
  `update` and the `delete` permit on `rec` (it hides the record for good).

### 4.4 Device-side writes and the outbox **[frozen: durability]**

1. A write runs as one SQLite transaction. It applies the ops to the record tables, stamps the fields, appends the
   change set to the outbox, and emits change tags for live queries.
2. **Nothing is pending in memory.** No server event ever drops the outbox. A change the server permanently refuses
   moves to a visible "Couldn't sync" list with the reason.
3. **Local state = confirmed base + pending overlay.** When remote changes arrive, they are applied to the base, and
   pending ops for the touched records are re-applied. Ops commute, so no app code runs. Exception: a mutation marked
   `rerun_on_rebase` (one that reads state to decide) is re-run on the new base.
4. **Upload is FIFO per space,** and spaces upload independently, so one blocked space never blocks the others.
   Consecutive pending updates to the same record are squashed before upload.
5. An overlay entry is dropped only after the base has applied the seq the server assigned, so the UI never
   flickers back to an old value.

### 4.5 Server-side acceptance (per space, one transaction)

1. Lock the space and read its head seq. Concurrent pushes to the same space join one group commit.
2. For each change set, in order:
   - dedupe by `change_id` and `device_seq`;
   - check the signature (private spaces), membership, role and write rule, size, quota and rate;
   - readable and server spaces only: validate values and re-run the named mutation;
   - assign `seq = head + 1`;
   - write the change row, the materialised records (readable and server spaces), the dedupe row and outbox events.
3. Commit, then publish on the bus: the change itself when under 4 KB, otherwise a `Poke`.

**Today** (#164 part 1): group commit is per node. Each push joins its space's queue on the node it reached; whoever
takes the queue's turn runs every push waiting there (up to `[sync] max_push_changes` changes) as one pass under one
lock and one commit, judging each push as if it had taken the lock after the one before (its own device, membership,
rules policy and author binding), and answers each with its own results. A group holds one push per device (the
leader's own first), so a device's pushes keep their order and a change sent twice is judged against its first
answer. A change that waits for a field key, or doesn't fit the space's or account's bytes, holds back the rest of
its own push only. Pushes that touch too many stored bytes together for one pass (§8.4) run one by one. One push of
the group carries the commit's changes in seq order, so the commit is published once and no device reads a gap another
push would fill later. If the pass can't finish (a key to fetch,
the space stopped taking writes, a storage error), nothing was written and the pushes run one by one. Nodes still
take turns on the space's lock, each with its own group. `[sync] group_commit = false` turns it off. Metric:
`teisync_push_group` (pushes that shared each push's commit). Many devices liking one post no longer wait for a
lock take and a commit each: on SQLite the space took 145,000 to 234,000 likes a minute from 500 devices with a
mean lock wait under 0.2 ms, against 55,000 to 100,000 and 260 to 480 ms without it (`docs/benchmarks.md`). Ordering
per bucket (G8, §14.2) is not built: one post is one bucket, so it wouldn't help the hottest case, and the log's
single order is what devices' positions, checkpoints and checksums rely on.

### 4.6 Moving records between spaces

`Move` writes a tombstone with `moved_to` in the source space, and a create with `moved_from` in the target. In
private spaces the device re-encrypts the record under the target space's key. Blobs are shared, not re-uploaded
(§9). This powers "hand a project over with its history" and "move a private note into a family space".

---

## 5. Schema

Collections are declared once, in Rust (`collection!` macro) or as a TOML/JSON file loaded at run time. The runtime
form lets one engine binary serve any app. The schema produces:

- the device tables and indexes (SQLite);
- the server tables, for readable and server spaces (Postgres, MySQL and SQLite DDL);
- the wire field maps;
- typed APIs for the SDKs (§11);
- the privacy manifest (`teisync-codegen --privacy`): every field with its class, who sees it, whether the server encrypts it,
  what a private space exposes of it, and whether logs, events and exports may carry it (§5.1).

```toml
[collections.note]
id = 12
kind = "table"
load = "instant"            # instant | lazy | on_demand | pinned, or by recency (§6.3):
                            # { instant_within = "30d", by = "created", else = "lazy" }
privacy = "inherit"         # inherit | private (forced private inside a readable space)
write = "members"           # who may create/update/delete; server-run in readable, device-run in private
retention_days = 0          # days a deleted record stays in Trash on the server (§6.5); 0 = until emptied
history_days = 0            # days each device keeps a record's history for history and undo (§8b); 0 = none
visibility = "space"        # space | roles:[1, 2] | subject:<field>: who reads its records (§6.3.2)
[collections.note.fields]
title    = { tag = 1, type = "text", merge = "lww", max = 200 }
rating   = { tag = 2, type = "f64",  merge = "lww" }
opened   = { tag = 3, type = "i64",  merge = "max" }
tags     = { tag = 4, type = "set<text>", merge = "set" }
notebook = { tag = 5, type = "ref<notebook>", merge = "ref" }
created  = { tag = 6, type = "i64", merge = "immutable", exposed = "day_bucket" }  # exposed metadata, opt-in
review   = { tag = 9, type = "text", visibility = "roles:[1]" }  # field visibility: admins only (§6.3.2)
file     = { tag = 7, type = "blob", upload = "sealed", variants = { thumb = { max = 256, format = "webp" } }, max_bytes = 26214400, types = ["image/*", "application/pdf"], retain = "365d" }  # variants, upload policy and retention (§9)
seal     = { tag = 8, type = "bytes", franking = true }  # message franking commitment (§7.6), one per table
# with `signed = true` on the collection: sig = { tag = 14, type = "bytes", signature = true }  # its creator's signature (§7.8)
pages    = { tag = 10, type = "i64", aliases = ["page_count"] }  # renamed: the old name stays an alias (§5.2)
mood     = { tag = 11, type = "text", deprecated = "use rating" }    # still syncs; generated writes are deprecated
lat      = { tag = 12, type = "f64", merge_group = "place" }  # fields that change together merge as one write (§4.2)
lon      = { tag = 13, type = "f64", merge_group = "place" }
best     = { tag = 14, type = "i64", merge = "max", resettable = true }  # reset(v) starts it over (§4.2)
handle   = { tag = 15, type = "text", merge = "first_wins" }  # the server's order decides (§4.2)
[collections.note.indexes]
by_notebook = ["notebook", "created"]
# fts = ["title", "tags"] at the collection's top level: text fields devices index for full-text search (§14.2 B6)

[collections.profile]
id = 14
subject = "person"          # whose data a record is: an account, or any id the app gives a person (§5.1)
[collections.profile.fields]
person   = { tag = 1, type = "uuid", merge = "immutable" }
nickname = { tag = 2, type = "text", class = "c2" }                                  # c0 … c4 (§5.1)
birth    = { tag = 3, type = "text", class = "c3", server_encrypt = "subject_key" }  # or "space_key"

[collections.prefs]
id = 13
kind = "kv"

[collections.last_position] # a kv collection that keeps only each key's latest write
id = 15
kind = "kv"
log = "latest"              # history (default) | latest
ttl_ms = 86400000           # latest only: an entry lives this long after its write; absent = until replaced

[spaces.team]               # a space kind; sync = "rules": devices hold only what their streams select (§6.3.1)
sync = "rules"
write_roles = ["admin", "writer", "coach"] # roles that write its spaces (default admin and writer), by name or id;
                            # the server and members' devices both check it (§7.3)
roles = { coach = 4 }       # the app's own roles (ids from 4); 1 admin, 2 writer and 3 reader are in every kind

[collections.note.access]   # who creates, updates and deletes (below); read = [...] is visibility
create = ["admin", "writer", "coach"]
delete = ["admin"]
[collections.note.access.groups.review]
fields = ["review"]
update = ["admin", "coach"] # replaces the collection's list for these fields
# members = "external"      # its members come only from the app's identity service, through the membership feed (§8.1)

[streams.my_open_notes]     # a sync rule: compiled into shared buckets on the server
collection = "note"
where = { rating = { ge = 3.0 } }
by = { notebook = "param:notebook" }

[channels.location]         # ephemeral: never stored (§6.6)
max_bytes = 256             # payload limit before sealing; default 1024, at most 3072
per_second = 2              # per connection; a burst of twice that; default 5, at most 50
ttl_ms = 30000              # how long receivers keep a message; default 30000, at most 600000
```

**Latest kv collections** (`log = "latest"`) keep only each key's latest entry: last-known values, such as each
member's position on a family map. A write to one carries one key of it and nothing else (puts and deletes of that
key, no other ops), and devices and the server refuse one that doesn't (`invalid`), so the server can drop a change
once a newer one for its key arrives and a device opening the space reads one change per key instead of every put.
`ttl_ms` (at most ten years) bounds an entry's life: devices hide it `ttl_ms` after its write's stamp, or at its own
`expires_at` when that comes first. An import into a synced space writes such a collection one key per change. The
server keeps one change per key (§6.5, §8.2): the one with the highest stamp, as
devices merge, so a late write from a device that was offline is dropped at once rather than replacing a newer
value, and the retention pass drops a key's change once `ttl_ms` has passed since its stamp. A per-put `expires_at`
only shortens what devices show: a device behind may still hold an older entry for the key, which lapses on it no
later than the newer one, so dropping at the TTL never leaves it showing a value that should be gone. Private spaces
do the same by the key blinded in the sealed header (§7.2).

**Roles and access** (design §14.1 Rules, #166). Each member holds one role in a space: 1 admin, 2 writer, 3
reader in every kind, and the app's own roles a kind declares in `roles` (a name and an id from 4; a name means the
same id in every kind that declares it, and an id has one name). A kind that declares roles takes only those and
1-3 as members' roles (the admin API, the membership feed, and a private space's `Add`, `Invite` and `SetRole`
entries); one that declares none takes 1-3 from the admin API and the feed, as before. A collection's `access` table
says which roles `create`, `update` and `delete` its records, and a field group's `create` and `update` replace the
collection's for its fields; the lists narrow the kind's `write_roles`, which stays the gate for writing at all. A
list that isn't given lets every writing role, an empty one nobody. `Create` and `Append` create (a `Create`'s
grouped fields need the group's `create` too), except that a `Create` of a record that is already there writes over
it, so each of its fields needs `update` instead; `Set`, `Resolve`, `Add`, set, map and text ops and `KvPut` update;
`Delete`, `Restore`, `Move` out and `DeleteSeries` delete; `Redirect` needs both. A collection with `edit_restores`
takes no `delete` list
(any edit restores there). A change is refused whole (`forbidden`) unless one role its author holds may make every
op. `read` in a table is `visibility = "roles:[…]"` on the collection or the group's fields (§6.3.2). File uploads
take the kind's `write_roles` as changes do.
- **Expressions** (#166 part 2, `crates/schema/src/cel.rs`). `create_if`, `update_if` and `delete_if` on a table,
  and `create_if` and `update_if` on a field group (replacing the collection's for its fields), are CEL-syntax
  expressions an op must pass as well as the role list: `create_if = "has(new.signature) && size(new.work) > 0"`.
  They see one op: `op`, `role`, `record`, `new` (the values it writes, by field name) and `changed`; never the
  stored record, which the server and each device may hold at different points, not the account (devices know a
  private space's authors by identity key) and not the kind (a device may not know it yet). The subset: literals, lists and maps, arithmetic, comparisons,
  `in`, `&&`, `||` (left to right), `?:`, fields, indexing, `has`, `size`, `startsWith`, `endsWith`, `contains`; no
  macros, comprehensions or regular expressions. The schema compiles each to a versioned stack bytecode (`IR_VERSION`
  1, jumps only forward) that one interpreter runs on the server and on devices, within bounds: 1 KiB of source,
  512 instructions, 32 levels, a stack of 64 (checked when it compiles and loads) and a cost budget of 4096 per run,
  which charges what comparisons and built values read; the op's values are read in place, never copied. Any error
  refuses the op. A role change rotates whenever an expression reads `role`. `edit_restores` takes no `delete_if`.
- **Readable spaces.** The server checks each plain change against the author's role, the space's kind and the
  records it holds; a mutation with a handler is the handler's to judge. Devices push and the server's refusal
  goes to "Couldn't sync" (`forbidden`): the server is current on roles, a device may be a handshake behind.
- **Private spaces.** The server can't read the ops. It checks `write_roles`, and the collection a sealed header
  names against the space's **rules policy** for the change's epoch (§7.3, #166 part 3): an admin-signed list of the
  collections fewer roles may write than `write_roles` (a role counts when it is in one of the collection's or its
  groups' lists, or a collection list isn't given), blinded under the epoch, with those roles. Members' devices check every
  op of a sealed change against one role its author held from the change's epoch on (§7.3, `Log::held_since`) and
  the records they hold synced (with those the changes before it in the same run create), and refuse it otherwise,
  as for a writer that wasn't; they also refuse a header whose collection isn't the first op's. A device checks its
  own writes the same way before sealing, by its role in the space's log: a refused one goes to "Couldn't sync"
  (`forbidden`), since no server could refuse it. A role change that takes any right away starts a new epoch, as a
  demotion does.
- **Minimum rules version.** A space kind's `min_rules` (a schema `version`, at most the schema's own) is the oldest
  schema whose rules its spaces take. In private spaces an admin's device signs it into the rules policy, and it
  never goes down there: the server holds back sealed changes to the space from a session whose handshake schema is
  older (`upgrade_required`, retryable: that space waits, the device's others sync on), and a device whose schema is
  older neither seals nor opens there (`Client::private_state` says `NeedsUpdate`). Raising it needs care (§5.2).
- **Conformance.** The cases are data (`crates/schema/conformance/rules.toml`), run by the server and a device
  engine against it (`server/core/tests/rules_conformance.rs`), by devices opening sealed changes
  (`crates/client`) and by a device's own writes in a private space (`crates/store`).

Schema evolution is additive: new collections, new tags, new mutation versions. Changing a field's merge kind or
type means adding a new field and a migration mutation, never an in-place change. The handshake carries the schema
range, so the server tells a too-old client to update rather than letting it corrupt data. §5.2 says which changes
are safe and in what order to roll them out.

### 5.2 Schema evolution: what may change, and the rollout

Apps already installed keep the schema they were built with, and the server runs one schema. A server refuses a
device whose schema version is newer than its own (`upgrade_required`, and the device stops syncing until let in),
so the new schema goes to every server node first and the apps built with it ship after. Between the two the server
must take what the old apps write, and every device must merge it as the others do.

A worked migration (a field added, one renamed with an alias, one deprecated, a backfill, the rollout) is in
[schema-evolution.md](schema-evolution.md).

`teisync schema check <old> <new>` (`teisync_schema::evolution::check`) compares two versions: collections by id,
fields by tag (what the wire carries), and names where backends, device tables and generated code use them. It
reports each change as **compatible**, **needs care** (why, what to do, and the steps it adds to the rollout) or
**breaking**, prints the rollout, and exits 1 on a breaking change (`--strict`: on needing care too). Run it in the
app's CI against the schema of the last release.

| | Changes |
|---|---|
| Compatible | add a collection, field, index, channel or a collection's `subject` (a field with visibility, or the schema's first encrypted field, needs care); retire a field; add an alias; `deprecated`; `load`, `retention_days`, `class`, `variants`, `fts` (devices rebuild their search index); raise a `max`, a channel limit or a kv `ttl_ms` |
| Needs care | `server_encrypt` added (`[field_keys]` on every node first, §5.1); a kv `log` from `history` to `latest` (apps writing one key per change first; keys last written in other changes are written again, §6.5) or back; a shorter kv `ttl_ms`; visibility restricted, lifted or changed (§6.3.2); a stream added or changed (buckets built at start-up from a scan); `sync = false` to `true`; `write`, `write_roles`, `min_rules` (older apps stop sealing and opening in private spaces once an admin's device signs it), `members`, `on_delete`, `exposed`, `upload`; a field no longer retired; a lower `max` or channel limit; a channel removed; a field renamed keeping its old name in `aliases` (backends that read events, the read API or exports take the new name first); an alias dropped; a space kind from `rules` to `full` |
| Breaking | a collection or field removed (retire it instead); a collection's id or a field's tag changed or reused; a collection renamed, or a field renamed without its old name in `aliases`; a name or alias given to another field; a collection's `kind`, `privacy`, delete policy (`edit_restores`), series `parent` or `subject` changed; `sync = true` to `false`; a field's type, merge kind, `local` or `franking` changed; `server_encrypt` removed or moved to another key; a stream removed, or needing a parameter old apps don't pass; a space kind from `full` to `rules`; the version not raised |

**Renames and deprecations.** The wire carries tags, so a renamed field syncs with apps on the old schema as before;
names are what changes. A field lists its old names in `aliases` (lower_snake_case, unique among the collection's
names and aliases, never `id`, and never moved to another field later). The server and devices accept an alias
wherever a field is named on the way in (backends' JSON ops, device writes, imports of an export made before the
rename); reads, events and exports use the new name. A device renames an alias's column to the new name when it opens,
so the column keeps its values and indexes (its raw SQL then uses the new name). Generated code has the new name, and
a deprecated property and deprecated ops under each alias. Names on the way out change with the deploy, so backends
that read events, the read API or exports take the new name first: with the old name in `aliases` the checker reports
a rename as needing care, not breaking; dropping an alias needs care (only once no backend or app version in use names
the field by it, and a device that skipped every version with the alias gets a new, empty column). `deprecated = true`
(or the reason) marks a field's generated writes deprecated; it syncs as before until it is retired. Collections have
no aliases: renaming one stays breaking.

A breaking change is done another way: a new field (or collection) beside the old one, filled from it by a backfill
(through the admin API in readable and server spaces, by the app in private ones), with the old one retired once no
app version in use reads it. A rollout that adds or changes sync rules (streams, visibility) goes to every node at
once: each new rule's buckets are built once, at the first start-up that sees it, and a node still on the old schema
doesn't index writes into them; the rows of rules the schema no longer has are dropped afterwards
(`Server::retire_rules`). Two versions can't show everything: a tag or id that a version before the old one used and
dropped looks new, so retired fields stay in the file for good.

### 5.1 Field classes and server-side encryption

**`class`** says how sensitive a field's values are, and so where they may go besides the space itself:

| Class | Meaning | Logs | Events for the app's backend (§8.5) | Exports |
|---|---|---|---|---|
| `c0` | Public | yes | yes | yes |
| `c1` | Internal, not about a person | yes | yes | yes |
| `c2` | Personal | no | yes | yes |
| `c3` | Sensitive: harmful if exposed, or sensitive by law | no | no | yes |
| `c4` | Secret: keys, tokens, codes | no | no | no |
| none | The schema doesn't say | no | yes | yes |

teisync's own logs never carry field values of any class (security model); the Logs column is for the apps' redaction
lists. Exports here are the person's copy of a space (§8b), not the admin API's JSON-lines backup, which is lossless. A class can change in any schema version.

**`server_encrypt`** has the server seal a field's values in its database, in readable and server spaces. Devices send
and receive plain values, and private spaces ignore it (they are sealed end to end). The keys are held so that
destroying one makes every copy unreadable, database backups included:

- `space_key`: one key per space, destroyed with the space;
- `subject_key`: one key per subject, across the tenant's spaces. The collection's `subject` field names the subject:
  an account, or any id the app gives a person who has none. It is `immutable`, and the server refuses a change that
  names another subject for a record whose fields use the key (an earlier stamp would otherwise win), so a record's values never end up
  under two people's keys.

The server merges and delivers records without opening sealed values, so these are schema errors:

- `server_encrypt` with a merge kind that needs the value (`max`, `min`, `counter`, `set`, `map`, `order`). `lww`,
  `ref`, `immutable` and `review` decide by stamp;
- on a field that an index, a stream (`where`, `by`, `since`), `subject` or a visibility subject (§6.3.2) uses;
- on a file (seal the file itself), with `exposed` or `franking`, or in a collection the server doesn't read.

**What happens on the server** (`server/core/src/fields.rs`; key formats and backends in §7.7):

- A change is judged in clear, so access rules and mutation handlers see plain values. Its encrypted fields are then
  sealed, before it is stored or merged. The log, the materialised records (and so snapshots, windows and sync-rule
  pages) hold only sealed values. Nulls aren't sealed.
- Pulls, snapshots, windows, sync rules, the read API and the zip export open values on the way out, by their format: a node still on
  the schema from before a field was encrypted opens what newer nodes seal. The bus carries small changes in clear
  between nodes and stores nothing. The admin API's JSON-lines export is a backup of what is stored: sealed values stay
  sealed in it.
- **A mutation's arguments are dropped** from a change that writes to a collection with encrypted fields, or with
  visibility (§6.3.2): they repeat field values in a shape only the app knows. The handler gets them; the log and other devices get the name and
  version with null arguments. The ops are the truth (§4.3).
- **A refusal is remembered as its code only** when an app's mutation handler or access policy worded it, as those
  words may quote a value. The server keeps a refused change's code and message, to answer a push that comes again
  the same way, until the space is deleted or its history pruned. With a schema that has no `server_encrypt` field
  the app's words are kept too, in the clear, so they shouldn't quote what mustn't stay.
- Refused with `invalid`: an encrypted `subject_key` field on a record with no subject yet, a subject that isn't an
  id, another subject for a record that has one, and an op that doesn't fit an encrypted field (merging would skip
  it, but the log would keep its value).
- Without `[field_keys]`, a server doesn't start with a schema that has encrypted fields, and one embedding the core
  refuses changes that write them. At start the server opens a key made for that, so a wrong key directory or master
  key stops it before it stores anything.
- Every push reads from the database which key is in use, so a key destroyed or made again on another node is never
  sealed with. It never waits for the key service while it holds the space: it lets go, gets the key and starts over.
- When a key isn't available (the key service is down, or a key file is lost), the change that needs it and the
  device's later ones are answered `retry`, and so are reads of values sealed with it. They are never read as null:
  a device would take that for the value.
- A sealed value that can't be opened by anyone (damaged, or bytes a device wrote to look like one before the field was
  encrypted) reads as null and is logged, so it can't hold up the rest of the space.
- `[limits] max_change_bytes` counts a change as the device sent it; a space's stored bytes count what sealing adds
  (about 70 bytes a value, and padding to 32).

**Destroying a key (crypto-shredding).** `DELETE /v1/admin/subjects/{id}/key?tenant=…` destroys a subject's key,
erasing an account (§8.1) destroys its key as a subject (on any server with `[field_keys]`, whatever its schema), and
deleting a space destroys the space's key. From then on:

- every value it sealed reads as null, with the stamp it was written at: in the log, the records, and any backup of
  the database, whatever its age. The rest of the record stays;
- new values for the subject are refused for good (`not_found`), so a device that was offline can't bring them back.
  A null is accepted. `PUT` on the same path lets the subject have new values under a new key (the person came back);
  the old ones stay unreadable. A space created again under the same id gets a new key by itself;
- nothing is sealed with it, on any node. The node that destroyed it stops opening values at once, other nodes within
  60 seconds.

It doesn't reach:

- **devices**: they keep what they have synced. Delete the records as well; a delete syncs;
- **fields that aren't encrypted**, and values stored before their field was;
- **what an app puts elsewhere**: key-value, append and series data, files, a notification's `disclosed` fields, and
  share links (sealed by the device, opened with the key in the link);
- **copies of the keys**: a backup of the key directory or the key service (§7.7).

Key-value, append and series collections have no fields, so neither key applies to them. `server_encrypt` can be added
to a field (values already stored stay plain until written again); it can't be removed from one, only retired with it,
since the server opens old values by it.

---

## 6. Sync protocol

### 6.1 Transport and encoding **[frozen: versioning and field numbers]**

- One bidirectional session over **WebSocket**, with an **HTTP** fallback carrying the same frames (`POST /v1/push`,
  `GET /v1/pull`, `GET /v1/bootstrap`) for background tasks and restrictive networks.
- **Protocol Buffers** (`prost`), checked with `buf lint` and `buf breaking`. Every frame is wrapped in a
  `Frame { kind, body }`. Frames are compressed with zstd, using trained dictionaries per message type, versioned
  by id. Compression happens before encryption.
- The handshake carries `proto_version` and `min_proto`. The server branches per version at the boundary and
  supports the current version plus the two before it. The minimum is never raised without an update gate.

### 6.2 Messages (v1)

| Direction | Message | Purpose |
|---|---|---|
| C→S | `Hello` | `proto_version`, client build, device id, auth token, known `backend_epoch`, cursors; or the account feed's cursor (§6.3) |
| S→C | `Welcome` | chosen version, server time, `backend_epoch`, limits, spaces and roles; for the account feed, each space's heads, the next cursor, whether the list is partial, spaces left and a digest of the whole list (§6.3) |
| C→S | `Subscribe` / `Unsubscribe` | stream name, parameters, priority, TTL; for sync rules, the positions held per bucket |
| S→C | `StreamStatus` | resolved spaces and buckets per stream (and its `since` window), or an error |
| C→S | `Push` | change sets, ordered per space, and how many of them, first, go again after a restore (§6.5) |
| S→C | `PushResult` | per change: `accepted{seq}`, `rewritten{seq, ops}`, `duplicate{seq}` or `rejected{code, retryable}` |
| S→C | `Changes` | space or bucket, `from..to`, change sets (envelope and ciphertext in private spaces) |
| S→C | `SnapshotPage` | bootstrap page: snapshot seq, page token, records, the change each latest kv key keeps, `has_more`; for sync rules, a bucket's rows (§6.3.1) |
| S→C | `Checkpoint` | seq and checksum per space or bucket; `complete` or `partial{priority}` |
| S→C | `Window` | feed: `list_version`, ordered ids, existence filter |
| C→S | `Fetch` | on-demand records, older pages |
| both | `KeyEvent` | membership and key epochs (opaque to the server in private spaces) |
| both | `Ephemeral` | presence, typing, live location; sealed in private spaces; never stored; S→C `watchers` to a sender |
| C→S | `Watch` / `Unwatch` | this device shows an ephemeral channel (a map that is open), or no longer does |
| S→C | `Poke` | "space S has reached seq N" (also the silent-push payload) |
| both | `Ping` / `Pong` | keepalive (30 s; dropped at 75 s), token expiry countdown |
| C→S | `Refresh` | new token on the open socket |
| S→C | `Error` | stable code: `forbidden`, `invalid`, `too_large`, `clock_ahead`, `must_resync`, `upgrade_required`, `retry_after`, …; a removed device's `unauthorized` is marked `device_revoked` (§8b) |
| both | `Blob*` | negotiate, presign, commit (§9) |

### 6.3 Streams (partial sync)

- A **stream** is a named, parameterised subscription declared on the server, after PowerSync's Sync Streams. It
  names which spaces and collections it yields and, in readable and server spaces, a filter.
- **Auto-subscribed:** the `instant` and `pinned` collections of the account's spaces. **Explicit:** `lazy` and
  `on_demand` collections, feeds, one post's comments.
- In **private** spaces the server can only select by space, collection, record id and exposed metadata.
- Unsubscribed data stays for a TTL (default 7 days), then is evicted unless it has pending writes. Pinned data never
  leaves with time: `pin(space, collection, id)` (kept in `_ts_pin`) keeps a record through load by recency, the
  window TTL, a stream's `since` window and the TTL of an own write in a sync-rule space, until `unpin`, which evicts
  it at once if its time has passed. A pin never keeps what the account can no longer read (a bucket or space let go
  of), nor a record the server emptied from Trash. Pinning a record evicted for its age brings it back.
- **Load by recency** (#175). A table collection declared `load = { instant_within = "30d", by = "last_at",
  else = "lazy" }` (`by` a live `i64` field of Unix milliseconds; the window a whole number of hours or days, at
  least one day; `else` only `lazy` so far) keeps on a device only the records whose `by` is within the window: a
  chat list's last month, a rider's last 90 days. Older ones leave the device with their merge state and the chunks
  of their series (a ride's track); `_ts_evicted` keeps each one's id, `by` field and value, Trash state (followed as
  other devices delete and restore it), the highest seq of a change skipped since, and whether it is due. `Client::evicted(space, collection, limit)` lists them newest first,
  and `Client::open_record(space, collection, id)` (`get` for any other record) fetches one from
  `POST /v1/spaces/{space}/fetch` (§8.1); an opened record stays for the window TTL. A record stays while it is
  pinned, has a change waiting to upload, is held by a subscription or listed by a window, or has no `by` value.
  - **Where.** Readable and server spaces the device syncs in full (§6.3.1): their server can hand a record back.
    Not sync-rule spaces (their streams' `since` bounds them), restricted or `privacy = "private"` collections of
    those, nor local spaces. Private spaces too, by the month a record was made in (below).
  - **Private spaces** (#175 part 2). The server can't read a record there, so it hands back the sealed changes of
    the month a record was made in, by an opaque bucket, and the device makes the record again from them. A sealed
    change that touches a record of a collection loading by recency (a chunk or a series delete: its parent) carries
    a **months index** in its header's `ext[4]` (`MonthsIndexMsg`, §7.2): for each calendar month (UTC, counted from
    January 1970) of the UUIDv7 ids of the records of such collections it touches, that month blinded with the
    epoch's `blind` subkey, 16 bytes, ascending; ids that aren't UUIDv7 (derived, imported) add none, and a change over
    more than 1024 months carries none. Members refuse a bucket that is no month of a record of the body (unless the
    body holds an op they don't know); a month it leaves out keeps that record whole on every device. The server
    indexes each change under its buckets (`change_months`, §8.2) and serves them to members from
    `POST /v1/spaces/{space}/fetch` with `Fetch.month_buckets` (§8.1), in log order and by pages, `snapshot_seq` the
    head read first. A month's bucket differs in each epoch, so the device asks for a record's month under every
    epoch it holds a key of (at most 100 buckets a request, in the order of their bytes, the lowest `snapshot_seq` of
    the requests counting), opens
    the changes as it opens the log's (one that doesn't open is left out, as the log holds it in quarantine until it
    opens and then applies it to the record back here), and merges each record's ops, its series' chunks and deletes
    from scratch, each at the seq the log has it at (`first_wins` fields rank by it) and skipping what every device
    skips: the record is as one never let go of. A change of an answer that the log here has yet to bring isn't merged,
    as the log brings it to the record then back. The device keeps which changes it applied to the record that named its
    month (`_ts_owed`, noted as each applies, in the same transaction; not those that only hold its series' chunks,
    which a series delete drops, so an answer that leaves such a change out brings the record back without those
    chunks, and the device doesn't notice)
    and which one created it: an answer without one of them leaves the record evicted and not due, to be opened again
    later (still due when a change heard since is newer than the answer), and the `snapshot_seq` rule below holds as
    for readable spaces. More changes, or as many others, don't make up for a missing one. A change is known by a
    digest of its contents in all of this, never by its id, stamp or seq: those don't say what it holds. The digest is
    the SHA-256 of the sealed body, the bytes its device signed, as they came, so a device that learns new fields in an
    upgrade still finds the same one; for the device's own changes it is of the bytes it seals. So a change kept on
    the device replaces only itself in an answer. Of changes an answer gives under one id, a record takes those the
    device knows it by, or, of those that only hold chunks of its series, the one that comes first, as the log applies
    it. A record owed more than 256 changes (16 KB)
    isn't let go of; one evicted by then is due with each of the rest, all of them owed too, and stays once it is
    back.
    An evicted record counts as held when a member judges a change's write rules, except by the change that created
    it: its marker keeps that change's digest, and only a `Create` of that change is judged as a create, in an answer
    as in a log read again after a server restore. Any other `Create` writes over the record: an update. Every record
    held in a private space keeps the change that created it and is judged the same way, whether its collection loads
    by recency or not; for one held from before devices kept it, or from a snapshot, every `Create` is an update.
    Changes are judged a run at a time, in log order (a page of the log, an answer, or a space's quarantined changes
    that open together): a `Create` of a record that an earlier change of the run creates is an update. After a server
    restore an answer may lack what the restored log does: each change is asked for again once the log read again
    brings it, except the one that created the record, which always is. The device notes which of them a record came
    back without; such a change applies to that record when the log brings it (its author pushes it again), though not
    again to the others it touches, or to the marker (its date, its Trash state) if the record went again. Chunks of the
    series of a record that came back after a restore, whenever it went, apply too. One the restored log brings
    without the record's month is kept for the record like any other such change. What was kept for evicted records
    stays, as a device keeps what it applied to the records it holds; its `first_wins` claims are pending until the
    restored log brings it again. The server never prunes a private space's log (§6.5), so a
    record's changes stay; and at start and every hour it indexes the changes a node took without indexing them (a
    node without this build in a rolling deploy, or devices updated before the servers), reading only what each
    space's log gained since (§8.2): a record whose answer was short comes back once opened after. A record goes only
    once every change this device applied to it since its create named its month (`_ts_bucketed`): one written by a
    device whose schema didn't load the collection by recency yet, or one without a UUIDv7 id, stays whole. A change
    without its month for a record already evicted is kept on the device (`_ts_stash`) and merged in when the record
    is back, which then stays whole. A private space's snapshot never stores a record as evicted nor drops a marker. A
    new device still reads the whole log once. Upgrading servers before the apps avoids short answers until the
    back-fill runs.
  - **What the server learns** from the months index, listed in the privacy manifest as the collection's `exposed:
    blinded_created_month`. Within an epoch it can group the changes that touch records made in the same month, and
    count them. A bucket doesn't say which month it is, and without the epoch's key nobody can compute it. But the
    server can often work it out:
    - **For certain**, when the header names one of those records in the clear beside the bucket: a change that holds or
      deletes series chunks names their parent in its series index (§7.2), and one that writes a collection's franking
      field names the record in its franking slot (§7.6), whether or not the server tags that kind of space. A UUIDv7 id
      carries its time, so its month too.
    - **Often**, from the times: each change's `hlc` and arrival time are readable beside its buckets, and a record is
      usually created in the month its id says.
    From that it can tell which creation months later changes touch. After a rotation the buckets change, so a member
    removed with it can't compute later ones. A fetch shows which account asks for which buckets, and when. It asks for
    a month's buckets of several epochs together, which can tie them to each other; it names them in the order of their
    bytes, not of the calendar. That a change carries the index says it touches a collection that loads by recency. The
    index itself doesn't show a change's contents, which record it touches, or its collection beyond that and the
    blinded one in the header; a series index names its parent record and collection, and a franking slot its record.
  - **When.** A device evicts a record as soon as an arriving change shows it is past the window (so one following
    a log from its start keeps only the window), stores an old record of a bootstrap snapshot as evicted at once,
    and runs a full pass at most hourly as changes arrive (records age out without any write), when it opens, and when
    a handshake grants a space it didn't hold (its log may have come first).
  - **Merging.** A change to an evicted record is not applied: the server holds it, and the fetch brings the
    record back whole. The fetch answers with the state as of `snapshot_seq` (the space's head before the read); a
    device that skipped a change past it meanwhile doesn't take the answer (the record stays evicted and is fetched
    again), so nothing that arrived during a fetch is lost. The same goes for an answer older than what this device
    had applied when it let the record go. A readable or server space's answer holds the log up to `snapshot_seq` and
    no more: the server reads the records again when a change came in between (four reads at most). After
    a server restore (§6.5) the seqs skipped are of the old log and are forgotten: those of the new log count, a
    skipped change met again at a new seq among them, and an answer the old server sent is not taken. A change of its
    own the device pushes again leaves an evicted record evicted, and a whole snapshot drops the markers of records it
    doesn't name. The marker keeps the stamps that set its `by` value and its Trash state: a skipped write of `by`, a
    delete or a restore changes them only when newer, so a change read again after a restore (#385) undoes nothing.
    - **What a record from the server holds.** The device tells changes apart by id, for all records at once
      (`_ts_applied`). That doesn't say what a record holds whose state the server sent since: a fetch may be ahead of
      this device's log, and a restored server's state may lack changes the device applied before. A counter remembers
      only the ids of its latest 64 changes, so there one applied twice may count twice. So `_ts_base` keeps with
      each state the server sent (a fetch, a snapshot, a window, a bucket) which log it is from and the seq up to
      which it holds every change; logs are numbered on the device, one more after each restore, since a restored
      server gives the same seqs again. `_ts_applied` keeps the last log each change was met in. A change at or below
      that seq of that log is in the record and doesn't apply to it. One last met in an older log, which the log
      brings past that seq or a later log brings, applies to that record, and to no other it touches. Until the server
      takes it, a change of this device's own that a record came back without shows on top of it. A record the
      restored server didn't have takes its creation when that goes again.
    - **Own changes without an answer yet.** The state may hold a change of this device's own before the server answers
      for it, and a counter may have forgotten its id. For one the server may have taken, the device keeps how far it
      knew the log as it pushed it (`_ts_outbox.known`): a state as of there or before lacks it. One going again
      after a restore (`_ts_repush`) is also lacking where its seq in the old log is past the state, or the restored
      log has another change there: a restored server keeps the seqs of what its backup had. What a state lacks counts
      on top. While that isn't certain (the state is from further on, is a window's, or a second restore came before
      the answer), a counter that knows the change or may have forgotten it leaves it out. So of these changes a
      counter can be short, never over, until the log or the server's answer comes; then it is exact. The exception is
      a window that holds one already: it names no seq, so the change applies again when it comes, and counts twice
      ("What stays open"). When the server answers that it doesn't take a change for now (`rejected`, retryable), no
      state it sent so far holds the change (unless that went up before a restore too): it counts on top again at once.
    - **When it isn't known** whether the state holds a change this device met (a window names no seq; a database from
      before this was kept), the change applies again: that changes nothing the record holds, except in a counter that
      remembers 64 changes with larger ids and not this one, which leaves it out. So adds that a restore lost can stay
      missing from such a counter.
    - **What stays open.** A counter with more than 64 changes may count some twice when a state holds changes this
      device never met and can't tell so: a window read ahead of the log (it names no seq), also of this device's own
      changes, pushed and not yet answered; a snapshot whose later pages are read after a change comes in (the log
      after the snapshot's seq brings it); a server restored to a log that starts below a snapshot the device took; a
      fetch whose fourth read still finds a change past `snapshot_seq`; and a database from before this was kept,
      upgraded while a fetched record was ahead of its log. A record that a restored server's snapshot doesn't name
      stays with all it held before the restore while a change of this device's own to it is queued: what only the lost
      log had stays in it. And an answer names no server database: one a restored server gives before the device
      notices the restore (its next handshake) is taken as one of the old log, so a change the restore lost may not
      apply to that record when it goes again.
    - **A restore before the log caught up.** A record fetched ahead of the log holds changes this device never met,
      which the restored log may bring at any seq: it is let go of and fetched again.
    - **In a private space** the answer is changes, and the device takes only those it applied or keeps for the record
      (above), so the log brings each of the rest once.

    A write on this device to an evicted record goes to the outbox as usual and shows on top once the record is back.
    A change that writes `by` marks the record due: the device fetches due records in the background as changes
    arrive (a chat with a new message comes back unopened), as it does after a pin or a schema that drops the
    window, widens it or dates by another field; a space whose fetch fails waits for the next change, the others go
    on. A whole record that arrives otherwise (a snapshot, a window, a bucket) is an ordinary record again. Only a
    series' chunks leave a fetch's changes. Search (§14.2 B6) follows by its triggers.
  - **A schema that changes `load`** (dropped, added, another window or `by`): the device runs a full pass when it
    opens with it. A record is evicted while it has its marker, whatever the schema says by then: changes to it wait as
    above until it is back, so it never shows in part. Without `load` a device seals no months index, so in a private
    space others keep such a change for a record they evicted, and hold whole one they still have; it forgets which
    changes to the records it holds the server can hand back, so they stay whole if a later schema has `load` again, as
    do the private records a device held before the collection had `load`. An evicted record of a collection the
    schema no longer has isn't asked for; its marker waits for a schema that has the collection.
  - **Storage.** What stays of an evicted record is its marker (about 60 bytes, about 25 more in a private space)
    and the ids of the changes it applied (`_ts_applied`, kept for every change). A simulated five-year account (a
    ride a day with a 300-point track, `crates/store/tests/recent.rs`) used 0.41 MB after one year and 0.63 MB after
    five, against 0.82 MB and 3.2 MB keeping everything: about 150 bytes a year-old ride instead of 1.6 KB. The same
    account in a private space uses the same, and opening a four-year-old ride there downloads its month: about 30
    rides' changes and tracks.
- **Account feed** (G22): one cursor for all of an account's spaces, so a handshake stays the same size with hundreds
  of them, and archived spaces sleep.
  - The server keeps `changed_ms` on each space and membership, set in the same statement as every commit, status or
    parent change, key append and membership change, from the database's clock (not a trigger: MySQL triggers need
    extra privileges). `SyncStore::account_spaces_since(tenant, account, since)` lists the spaces that moved for the
    account: its own memberships (any state) whose row or space changed, the children of their spaces whose row or
    parent membership changed, and `space_departures`: who lost a space that was deleted, or a child that left its
    parent, which no row says any more (kept eight days). Its default keeps no feed, and the server answers as before.
  - `Hello.account_feed` asks for it with `Hello.account_cursor` (empty the first time) and no positions. `Welcome`
    then lists only the spaces that moved since the cursor (`partial`), each with the heads of its log and key log
    (`SpaceGrant.head_seq`, `key_seq`), the spaces the account left (`left`), the digest of its whole list
    (`spaces_digest`: the first 16 bytes of SHA-256 over its space ids in order, **[frozen]**) and the next cursor
    (`account_cursor`). The server sends no changes and no pokes for them; invitations that moved get a `KeyPoke`.
    A device without a cursor (its first handshake) sends its positions as before and gets the whole list, with
    heads and a cursor, and its changes after it (archived spaces excepted). A cursor of another database or account,
    or older than seven days, gets the whole list with heads and no changes: the device forgets it and connects
    again with positions. A `Welcome` sent again on an open session without the feed is a whole list.
  - The cursor is opaque to the device: version, `backend_epoch`, account, and the database's time at the handshake.
    The server reads from five minutes before it, so a commit still in flight at a handshake is listed next time.
  - The device merges a partial list into the grants it holds (the spaces left go, as any space the account lost,
    §8b), and in the same transaction notes the heads and keeps the cursor; then it pulls each space it is behind on,
    after a restart too. When the merged list doesn't match the digest, it forgets the cursor and connects again for
    the whole list. A device without a cursor (the first time, or after a server answered without the feed) says
    where it is in each space, as before.
  - Once connected, the server sends what moved between its reads and the connection's subscriptions as another
    partial `Welcome`, and on an open session the list sent again after a membership or status change is partial too.
  - **Archived spaces sleep:** a device doesn't pull them from a whole list, and the connection doesn't follow them
    live (they take no writes). A partial list that names one (it moved) has it pulled; `Client::wake_space` pulls one
    the app opens.
  - Measured (`server/bin/tests/feed_load.rs`, `docs/benchmarks.md`): with 500 spaces and 5 moved, `Hello` goes from
    5.9 KB to 373 B (the token and the cursor, the same for any count) and the reconnect from 32 KiB received to 1 KiB.

#### 6.3.1 Sync rules (partial replication)

A space kind declared `sync = "rules"` is never sent to devices whole. Each device holds only the records its
subscribed streams select for its account. Streams are declared with the schema (§5), so the rules live on the
server next to the data they filter:

```toml
[spaces.team]
sync = "rules"                     # full (default) | rules

[streams.my_open_tasks]
collection = "task"
kinds = ["team"]                   # space kinds it reads; empty: every readable or server space of the account
where = { status = "open" }        # static filters, ANDed: a value, a list (any of), or { ne | lt | le | gt | ge = v }
by = { owner = "account" }         # bucket keys: "account" (the subscriber) or "param:<name>" (from the device)
since = { field = "due", days = 90 } # optional: only records whose i64 ms field is within the last N days
who = "members"                    # members (default) | anyone (server spaces only)
```

- **Buckets.** A rule compiles into shared buckets. When a commit is accepted, the server checks each record the
  commit touched against the static filters, and its `by` fields' values name the buckets it is in: one per value,
  one per element of a set field. A subscriber's own key (its account and the parameters it passes) names exactly
  one bucket per space, so overlapping subscribers read one bucket and many devices share the work. The server keeps
  a row per (bucket, record): the sequence number of the commit that last put the record in or took it out, whether
  it is in, and the `since` field's value. Rows are written in the same transaction as the commit, so a bucket never
  disagrees with the log. Ids are derived **[frozen]**: `RuleId = SHA-256("teisync/v1/rule" ‖ the canonical
  definition)[..16]` over what decides membership, and `BucketId = SHA-256("teisync/v1/bucket" ‖ rule id ‖ the key
  values)[..16]`. A changed rule has new ids; its buckets are built from the materialised records at start-up
  (`build_rules`) and devices read them from the start. An operator retires an old rule's rows with `retire_rules`.
- **Moving in and out.** A record that stops matching (its status changes, its owner changes, it is deleted, it is
  moved to another space) gets a row saying "out" at that sequence number. A device reading the bucket is told to
  drop it, unless something else keeps it (below). A record that starts matching is sent whole.
- **Subscribing.** `Subscribe` carries the stream name, parameters and the positions the device holds per (space,
  bucket). The answer is `SnapshotPage` frames with the subscription id (rows: records in, `removed` ids, `reset`,
  `after`/`upto` positions in the page tokens), then a `StreamStatus` listing the buckets the subscription resolved
  to and the stream's `since` window. A device never names a bucket: the server derives it from the authenticated
  account and the parameters.
- **Positions and resume.** A position is `(seq, last key, base)` **[frozen: encoding, 8–36 bytes]**. A bucket is
  read in keyset order (sequence number, collection, record id), a page within the pull limits, through the index
  `(tenant, space, bucket, seq, coll, rec)`, so a read costs one range scan whatever the space's size. A device takes
  a page only if it starts at or before the position it holds (an overlapping page again is harmless), and never
  one that would skip ahead, so a lost or reordered frame cannot leave a hole. Reconnecting, the device sends its
  positions and gets only what changed after them. A subscription reads at most 4 pages per bucket per answer, then
  the device asks again from where it is.
- **Pruning and reset.** "Out" rows below the space's compaction floor are deleted. A device whose position is below
  the floor is sent a `reset`: the bucket's present records from the start, and it drops every record that
  subscription held there that the reset doesn't resend. A device that asks from the start for a bucket its connection
  was already sent (it asked again before the first answer arrived) is sent a `reset` too when the new answer's first
  page reaches past the point the first was read at: records deleted in between are in the first answer, and the first
  page of a read from the start doesn't name them (later pages do). A read that starts fresh pins its `base` (the head when it
  began), so later pages of the same read are never reset again while the floor moves; this avoids a reset loop on
  a busy space.
- **Live.** After each commit the gateway pokes each bucket the commit changed (`bucket topic`), never the space, and
  never sends a sync-rule space's change log: catch-up pulls and `Changes` are refused or skipped for it. A
  connection subscribed to a poked bucket reads it again from where that connection last left it, at most 4 pages
  at a time: with more to send, the bucket waits its turn behind the connection's others. A read that fails is tried
  again after 1 s, then twice as long each time; the fifth failure in a row closes the connection with `Retry`. The same
  goes for an ask that fails for a reason that may pass. A membership
  change re-resolves every sync-rule subscription of the connection, so a removed member's device drops what it held.
- **What keeps a record on the device.** A record stays while any subscription holds it, a window lists it, a local
  change to it is pending, or its space syncs in full. A space syncs in full on a device when the last handshake
  granted it and it doesn't sync by rules (private spaces always do): the device follows its log, which has moved
  past the record and wouldn't bring it back. Before its first pull such a space keeps records too, since that pull
  brings every one. A space read only through windows (a server space the account isn't a member of) keeps a record
  only while something above holds it. A space the account lost access to goes whole (§8b, "Spaces the account
  lost"). A device's own write in a sync-rule space is kept until the
  next `StreamStatus` (the server answers a subscription again once the space's outbox has drained), because the
  answer then holds it if a stream selects it; otherwise it goes. Unsubscribing keeps what only that subscription
  held for the TTL. Records that age out of a `since` window are evicted on the device by the same field.
- **Security.** A rule must never send a record the account can't read. The server checks, per subscribe and again
  on every re-read: the account is an active member of the space (or the stream says `who = "anyone"` and the space
  is a server space, where the stream is the grant); a `space` parameter naming a space the account can't read is
  answered `not found`, as if it didn't exist. Parameters select a bucket; they never grant access: `by = { owner =
  "param:owner" }` lets any member read any owner's bucket in spaces they belong to, and is meant for that. To
  restrict by person, key on `account`. Private spaces never sync by rules: the server can't read their fields.
- **Limits.** Filters are static tests on one field and key equality; anything that can't be an index lookup (a
  comparison between two fields, a join) is not expressible, by design. A subscription reads at most 64 spaces.
  `since` is evaluated on the device as time passes, and on the server at each read (rows older than the horizon
  are sent as "out"); a record whose field is in the future stays until it ages out. Changing a rule rebuilds its
  buckets at start-up from the materialised records, which costs a scan of that collection.

#### 6.3.2 Visibility (per record and per field)

In readable and server spaces a collection or a field can be visible to fewer than every member:

```toml
[collections.order]
visibility = "subject:buyer"         # space (default) | roles:[1, 2] | subject:<field>
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }  # the subject: a uuid or text account id, or a set or list of them
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }
```

- **Who sees what.** `roles:[…]` is the members holding one of those roles; `subject:<field>` is the accounts the
  record's field names (each element of a set). A field's visibility narrows its record's: a reader sees a field
  only if it sees the record and passes the field's rule, checked on the record as stored. Role ids are numbers
  (1 admin, 2 writer, 3 reader, others the app's).
- **Schema errors.** Visibility on a `privacy = "private"` collection or its fields (the server can't read them),
  on key-value or append collections, a subject field that isn't a live account-holding field, an empty role list,
  more than 8 distinct role lists in one collection, a stream over a `subject:` collection that doesn't key on the
  subject with `account`, a `who = "anyone"` stream over a restricted collection, a stream that filters, keys or
  windows on a field with visibility (its buckets would tell the hidden value), and a declared stream over a
  collection with fields visible by role (its bucket is the same for every role, so a role change wouldn't resend
  its rows; the visibility stream has a bucket per role class).
- **Buckets.** A *restricted* collection (any declaration other than `space`, on it or a field) never travels in its
  space's log: the change sets the server sends (pulls, live `Changes`, the handshake's catch-up) lose its ops, and
  bootstrap snapshots leave it out; the seqs stay, so a device's log position still moves on. Its records travel as
  sync-rule buckets of an implicit stream `@visible/<collection>`, one stream per *role class* (which of the
  collection's role lists hold the role) that may see the records, keyed by the subject field from `account` when
  records have subjects. A subscriber's role and account name exactly one bucket per space, so its rows never
  overlap. Rows of a restricted collection, from any stream, are cut to the reader's fields when read
  (`Collection::view`), and windows list such records only to members who see them, cut the same way. The record's
  header stays whole: its `created` and `updated` stamps (time and device, and so the accounts behind them, §8.1)
  show that a record changed, even when the change was to a field the reader can't see.
- **Narrowing and widening** use the frames of §6.3.1, with no `Evict` frame: a record whose subject changes gets an
  "out" row in the old subject's bucket (the device drops it) and is sent whole to the new one; a role that loses
  the collection resolves to no bucket there, and `StreamStatus` drops what the device held; a role that moves to
  another class reads that class's bucket from the start with `reset`, so fields it lost go. Open connections
  re-resolve their subscriptions and resend their windows on every membership signal, a role change included;
  offline devices do when they subscribe again. On a device, a restricted collection's records stay only while a
  subscription holds them, also in spaces that sync in full. Changing a declaration gives new buckets (the definition is in the rule id), built at start-up.
- **Reads.** The read API (§8.1) gives an account the same records and fields; the backend without `subject`, and
  the admin export, read everything (they are the app's own view). A device export holds what the device was sent.
- **Private spaces** sync in full and sealed, so the server can't enforce visibility there: a device refuses writes
  to restricted collections in a private space (`invalid`, from the grant's mode).
- **On the device.** Every store subscribes to each `@visible/<collection>` when it opens, so apps don't. A
  restricted collection's records stay only while a subscription holds them, also in spaces that sync in full: a
  bucket removal drops them, and a snapshot bootstrap leaves them alone (it never carries them). An own write to one
  is kept like an own write in a space that syncs by rules: after its ack (or when the log brings it back first,
  without its restricted ops, which then come from the outbox copy), until the next `StreamStatus`, which the
  device asks for once the space's queue drains. A write for another buyer therefore leaves the writer's device.
  When a schema update restricts a collection the device already synced, its old records go the same way: at the next
  `StreamStatus`, unless the subscription holds them (private spaces keep theirs). When an update lifts the
  restriction, the device ends the subscription and keeps what it held, for good in spaces that sync in full. The
  collection is back in the log from then on, but the changes the device already read came without its ops, and it
  skips changes it has applied: so each readable or server space it syncs in full and has read the log of is due a
  snapshot bootstrap (kept on the device until one ends). On its next connection it asks for one from the start at
  its applied seq (`PullSnapshot`, no new message), with the space's log and pushes waiting until the last page, and
  takes it like any bootstrap (§6.5) except that nothing goes: the log is there, so the snapshot only adds. Then it
  pulls the log after it. A server that can't send one refuses it, and the space goes on from its log. The server answers such a request in
  any readable or server space: the snapshot leaves out restricted collections and the key-value entries and series
  chunks that only the log carries, which the device already has.
- **Today** the server (#163 part 1) and devices (part 2) are in place; devices take a snapshot when a restriction
  is lifted (#275).

### 6.4 Server-owned data, for offline social features

- Posts, comments and profiles live in `server` spaces and are cached on devices with the eviction class `cache`.
  The feed therefore reads offline, with "loaded 2 h ago", a small offline banner and pull to refresh.
- A ranked feed is delivered as a `Window`: ordered ids, a `list_version`, and the records not already cached.
  **Existence filter:** with `Subscribe` the device says which versions it holds, as fingerprints (the first 8 bytes
  of SHA-256 of a record's encoded state) for a short list, or as a Bloom filter of them for a longer one (about
  10 bits a record, 1 % false positives; format frozen in `teisync_foundation::Bloom`). The server sends only
  records whose current version isn't held. A false positive would leave the device without a record, so every
  `Window` carries a checksum, the wrapping sum of the listed records' fingerprints: a device whose own sum differs
  asks once more with exact fingerprints, which can't be wrong that way. A mismatch costs a resend, never a stale
  record.
- **Versions** (#469): a device takes a window of a subscription only when its `list_version` isn't below the one it
  shows, so an answer that arrives late never replaces a newer one. The windows a reader may be sent one after the
  other (the one of the `key` parameter, else the account's, else everyone's) are published apart, so the server
  orders their versions: every publish gives the window the time in Unix milliseconds, or one more than it had, or one
  more than everyone's window of the stream has, whichever is highest. When a window goes with its space or its
  account, everyone's window of the stream goes above it, and so do the accounts' when it had a key of the app's (one
  update of every account's window of that stream). After a restore (§6.5) `new-epoch` raises every window to at least
  the time of the restore, above what the lost publishes gave. No version goes down. A window that is still below the
  one a device shows (two nodes' clocks differ, or an app-key window isn't compared with the accounts') is taken from
  its first publish after the time that one stands for. Windows from before this counted from 1: a migration moved them
  to the time of their last publish.
- **Queries** (`Query { stream, params, cursor }`, #164 part 2): a long list goes a page at a time. A page is a
  `Subscribe` whose parameters carry `@limit` (1 to 1000) and, after the first page, `@cursor`: the bytes of the
  page before's `Window.next_cursor` (proto field 8, empty on the last page). Parameter names starting with `@` are
  the protocol's. So each page is a subscription of its own, kept on the device as a window like any other: its
  records are cached under the same eviction class (`cache`, kept while a window lists them, then for the window
  TTL), it reads offline, its existence filter and checksum work as above, and pull to refresh asks for the same
  page again. A subscription without `@limit` or `@cursor` gets the whole list, as before. The server pages the
  windows the app's backend publishes: a cursor names the list version, the offset and the last record the page
  before listed (opaque to devices), so when the list is published again between two pages the next page goes on
  after that record, and when that record left the list the page is refused with `conflict` and the app loads the
  list from the first page. Sync-rule streams have no pages (refused `invalid`): they are read whole, by bucket. SDK: `Client::subscribe_page(stream, params,
  limit, cursor)` and `Window::next_cursor`; C ABI: `SubscribeRequest.limit`/`cursor` (fields 3, 4) and
  `Window.next_cursor` (9); Swift `subscribePage`, Kotlin `subscribePage`. Search over server spaces for members
  stays on the read API (`/v1/spaces/{space}/search/{collection}`, §8.1): a member's device already holds the
  spaces it reads in full and searches them itself (§14.2 B6).
- **Window providers** (#164 part 3): the app's backend can rank a stream when a device subscribes, instead of
  publishing its window ahead (`PUT /v1/admin/windows/{stream}`). `[window_provider]` names the streams, a URL and a
  secret; for a subscription with no published window for its key, the account or everyone, the server posts
  `{"type": "window.request", tenant, account, stream, params, limit, cursor}` (the app's parameters, without the
  protocol's `@` ones), signed as event webhooks are (Standard Webhooks headers, §8.5), within `timeout_ms`. The
  backend answers `{"space", "ids": [{"collection", "id"}], "next_cursor"}`, or `404` when it ranks no such stream
  for the subscriber. The answer is delivered as any window (only records the device doesn't hold in their current
  version, the existence filter, the checksum, restricted collections cut per reader), so a changed ranking sends
  the new order and only what changed. Like a published window, the answer is the grant: any readable or server
  space of the tenant, never a private one, at most 1000 records (and at most `limit` when the subscription pages)
  and a 1 KiB cursor. Its pages are the backend's: `limit` and `cursor` go to it, and its `next_cursor` back to the
  device as the window's. Every provided window has list version 1, so each answer replaces the one before and a
  window the backend publishes later (always a higher version) replaces it. Once that window is gone again, a device
  that showed it goes on showing it: the provider's answers are below it. A failure, a timeout or a bad answer is shown
  to the device as `retry` (logged without values). The gateway asks off the connection's loop, at most 4 windows
  a connection at once, so a slow backend holds up only those windows; the others wait their turn, in order (a
  device asks for all its subscriptions at once when it connects, and again when it leaves a space, as a partial
  `Welcome` of the account feed may say). Pull to refresh and a reconnect ask again;
  a publish of the stream and a membership change send published windows again but never call the backend (a
  publish would otherwise make every subscribed connection call it at once). For a live change the backend
  publishes a window of the stream, which reaches subscribed devices at once and comes first from then on.
  In-process providers implement `teisync_server_core::WindowProvider`.
- **Writes are intents** (`post.like@1`, `comment.add@1`). They go into the same durable outbox. The device shows an
  optimistic overlay: liked, count + 1, comment "sending". The server's result replaces it. Retries never
  double-count, because writes are idempotent by `change_id`.
- **The app's backend** writes through teisync's server API as a "server device" with its own key, and receives
  intents through webhooks or an outbox feed. It can be written in any language (§11.3).
- **Three tiers of server mutations** (G11, #167). A call is a named mutation on a change (`order.place@1`, §4.3);
  the server decides by its name and version:
  - **Generic schema ops:** a call without a handler in a readable space keeps the device's ops, checked like any
    member's write.
  - **Handlers** re-run the call at once (`teisync_server_core::IntentMap::on`, in process): the server logs the
    handler's ops under the call's change id and answers `rewritten{seq, ops}`. Shared WASM handlers, the same code
    on devices, are not built (#167).
  - **Async intents** (`IntentMap::queue`; the binary's `[[intents.queued]]`) need the backend's I/O (a payment,
    stock, an SMS). The server accepts the call at once (`accepted{seq}`: the device's guess, such as the order in
    state `queued`, stays) and writes an `intent.queued` event (§8.5) with `intent` (the call's change id, which the
    device holds as its write's id), `name`, `version` and `args` (as JSON; `args_omitted` past the events' values
    limit; `args_withheld` when the call's ops touch what events never carry in clear: a private, restricted or
    encrypted collection, a c3 or c4 field; never in private spaces, whose calls the server can't read). In a server
    space a queued call may only create new records of the collections its intent names (`creates`), setting only
    the fields it lists (`fields`, `collection.field`; none listed: any). Nothing else is taken from the device
    there, and anyone not banned may call (§7.3), so the device's values are claims: the backend never trusts a
    listed field, and a status or price is the backend's to write. The backend does the work
    and finishes the intent, `POST /v1/admin/spaces/{space}/intents/{intent}` `{"tenant", "ops", "failed"?}`
    (`Server::finish_intent`): its ops are written as the server device with an `intent.done` event, or
    `intent.failed` with `reason`, and reach devices like any change. The finish is logged under a change id derived
    from the intent's (`SHA-256("teisync/v1/intent-finish" ‖ intent)`, first 16 bytes as a UUIDv8), so a retried
    finish writes nothing and answers the first one's seq (`again: true`) while the space's dedupe record of it is
    kept. Only a call to a queued mutation can be finished (else `not_found`), so a mutation stays queued while its
    calls wait (a kill switch stops new ones). The wire is unchanged: there is no `queued` push outcome (see #167
    for that option).
- **A kill switch per mutation** (#167): the operator turns a mutation off for a tenant or every tenant, a version
  or every version, in the configuration (`[[intents.off]]`) or through the admin API (`PUT`/`DELETE
  /v1/admin/mutations/{name}`, `GET /v1/admin/mutations`; stored in `mutation_switches` on every backend; each node
  reads them again every `intents.reload_ms`, 2 s by default). The most specific switch wins (this tenant before
  every tenant, this version before every version). A call to a mutation that is off is refused before any handler
  runs: **for now** (`retryable`: `retry`, message `mutation_paused: <name>@<version>: <message>`; the device keeps it
  and pushes again after its growing pause, holding the space's later changes) or **for good** (`unsupported`,
  `mutation_disabled: …`, into the device's "Couldn't sync" list, where the app shows the message). Private
  spaces' calls are sealed, so no switch applies there.

### 6.5 Bootstrap, checkpoints, compaction

- **Bootstrap = snapshot + tail:** snapshot pages at seq S, hot data first by priority, then the log from S. Pages are
  immutable, so they can be cached by a CDN for server spaces. A server-built SQLite file for new devices of large
  readable spaces (#164) is not built: devices apply 60,000 to 110,000 records a second, the device database is four
  to five times the records' size (so the file would send more bytes than the pages), and it would tie the server
  to the device store's private layout, its migrations and each reader's visibility (`docs/benchmarks.md`, "A new
  device brings down a large space"). What costs a phone is a pull's round trip per page, which pipelining or larger
  pages for a device far behind would cut.
- **Checkpoints:** the UI shows remote data only at checkpoint boundaries, never half a space. A device's own writes
  show at once.
- **Checksums** are additive 64-bit sums per space and bucket. In private spaces they cover ciphertext hashes, so a
  blind server still detects divergence.
- **`backend_epoch`:** a random id created with the server database. If it changes (a restore from backup), devices
  re-push everything the server lost. **Today** (#184):
  - **Server:** after a restore, `teisync-server new-epoch` (with every node stopped) gives the database a new epoch
    and marks every stored device sequence as restored (`device_seqs.restored`, and `restored_ms` in `meta`);
    `migrate` does the same when it finds a database that holds device sequences and no epoch (one whose
    `backend_epoch` row was deleted). The database lost the changes pushed after its
    restore point, so it may expect a device seq the device no longer holds: a marked device's first change past
    its stored seq may skip the gap, once (`SpaceWrite::restored`, `CommitBatch::restored`); a device with no
    sequence in the space may too within 14 days of the restore. Its commit clears the mark. Changes at or below the stored seq are
    answered `duplicate`, by change id while the dedupe row is there and by device seq after.
  - **Device:** keeps each own change set the server accepted for 14 days, at most 32 MiB of them, newest first
    (`_ts_acked`; the outbox copy, so with the ops of restricted collections; trimmed once an hour), and an empty
    copy of each one the server refused for good, which took its turn in the device sequence: a server restored
    from before the refusal waits for that turn, and the empty copy takes it again ("Couldn't sync" keeps the change
    as the refusal listed it, and nothing is undone or applied again, whatever the restored server answers). It
    notes the epoch from every `Welcome`. When it changes, the device:
    - registers its signing key again, which the restored server may not have: nothing sealed goes up before the
      server answers that. A server that lost the registration and kept its epoch says so in its answer to a sealed
      change, and the device registers again then too, for that answer at most once in five minutes;
    - queues the kept change sets (`_ts_repush`) to go again, by device seq, ahead of its outbox, and pushes before
      it reads. A push says how many of its changes, from the first, go again (`Push.again`): those queued, and
      those of its outbox it pushed before the restore with no answer back (the old server may have taken them; one
      answered as refused for now wasn't taken, and an outbox change from before this was noted counts as pushed).
      The server doesn't refuse those for a strict ref at no live record (`missing_ref`, §4.2): it took them once,
      and devices push again each on its own, so a reference may come back before its target, or the target not at
      all. Every other check holds, and a new write is still checked. The device's count decides, since a server
      can't always tell it was restored (a backup from before any device sequence, with its epoch row deleted). So a
      writer can skip the check by claiming a re-push: a strict ref keeps honest devices consistent and is no access
      rule, as a member may also delete its target (#445). They are not "pending" to the app (`Store::pending`), which already saw them sync; the push queue
      is `Store::pending_within`. The server answers `duplicate` for those it still has and takes the rest back;
      private ones are sealed again with the current key (the server checks the writer's signature, not the epoch);
    - reads every space again from the start: its applied seqs go to 0, snapshots in progress are forgotten, and
      each sync-rule subscription reads its buckets again with a reset (what it held shows again as its pages come). From the log, what it holds stays and
      merges with what comes, and changes it has already applied are skipped by change id, so a counter counts
      each add once and a delete it saw stays (a record whose state came from the restored server takes those it
      lacks: §6.3, what a record from the server holds). `first_wins` claims go pending first and take the seq the new log
      gives their change, applied before or not. One whose dedupe row was pruned (`_ts_applied`, §8b) applies again
      and changes nothing: it has no counter in it. Changes held in quarantine came at the old log's seqs and are let
      go of: the log read again brings each the restored server has at its new seq (opened at the old one, a change
      would move the applied seq past what the read hasn't brought yet). Below the restored server's floor the space
      comes as a snapshot, which replaces the confirmed state: the space then forgets which changes it applied
      (`_ts_restored`), so what other devices push again applies once more on top, and its own queued changes show
      on top of the snapshot until the server takes them (an accepted one goes into the confirmed state, a
      `duplicate` is in it already);
    - a refused re-push is listed in "Couldn't sync". After a snapshot its effects leave with it (and only an
      empty copy is kept, for its turn); read from the log, they stay in the confirmed state, where the server
      accepted them once, and the whole change stays kept, so a later restore takes it back too. A mutation the server re-runs
      with other ops has those ops applied on top.
  - **Limits:** a change the server accepted after the restore point is lost if no device holds it any more: a
    device offline longer than 14 days across a restore, one past its 32 MiB, one that was wiped, and the server's
    own writes (admin API, mutations' rewrites aside). Deletes and removals among them come back from the deletion
    ledger (below). Private spaces' key logs are below the ledger.
    The epoch is the only sign of a restore: without `new-epoch` (or the deleted row) devices can't tell.
  - **Deletion ledger** (#184 part 2): with a file store (`[files]`), the server's own event feed `teisync.ledger`
    (a pull feed defined like a configuration's; `on_full = block`, so a ledger a million events behind holds the
    writes that would add to it back rather than miss one) takes every `record.deleted`, `member.changed`,
    `space.deleted`, `device.revoked` and `account.erased` event in the transaction of its write. A worker on each
    node writes them, a batch per object, to the file store under `ledger/<epoch>/` (`BlobStore::put`; an object's
    name has a digest of its lines, so none ever replaces one that holds others, and a replay takes a line that is there
    twice once), without an
    erased account's `subject`, then acknowledges them; the events of an object the store refuses go one to an
    object, so one that is always refused holds back only its space's later ones. A database restore doesn't roll the file store back, so the
    ledger outlives it. At start, after a restore the ledger wasn't applied for (`SyncStore::restore_state`,
    `set_ledger_replayed`; `new_epoch` keeps the epoch it replaced as `restored_from`), the server notes which ledger
    events the restored database holds (its own `teisync.ledger` outbox rows) before any task writes, reads the
    ledger (`BlobStore::list`) and, before it serves, applies again the lines it lacks: of the epoch it had, those
    its outbox doesn't hold (above the oldest it does); of other earlier epochs, those after its newest ledger event.
    Oldest first: accounts erased (erased again, their spaces with them), spaces deleted, memberships that ended
    (removed, banned, left) where the database has them going on (readable and server spaces: a private space's
    members are in its signed log), devices revoked, and the records the app's backend deleted (`source` other than
    `device`) after the restored log's head, where the record is there and alive: a server write stamped when the
    delete was first made, so a later write a device pushes again still wins. What can't be applied is logged and
    counted, and the server starts either way. Devices push their own deletes again. Trash expiry needs nothing: the
    next retention pass expires again, by the deletes' stamps. Limits: what happened in the seconds before a crash
    and wasn't in the ledger yet; memberships that began after the restore point, like other lost writes.
  - **Private spaces' key logs** (#184 part 2b, `crate::resync` in `teisync-client`). Only the server says it was
    restored, so a restore changes nothing a device verified:
    - **Pinned:** a device never drops a membership entry or an epoch key it verified, and never seals below the
      newest epoch it holds a key of. On a new backend epoch it reads each private space's key log again from 0,
      comparing every membership entry with its own, and seals nothing there until the server's log extends its
      own again. That includes a log it hadn't read up to the entry that names its account. For a space the
      account left (or was removed from) it asks nothing; if the account is let back in, it reads that log from 0
      the same way. So it does for a space a list dropped before it was back in step.
    - **Healed by relay:** when the server has the start of the device's log and not the rest, every member's
      device posts back the entries it holds past the server's, in order, whoever signed them (the server takes a
      `Member` entry another account signed from an active member, checked against its signer's account and card,
      with the signature, chain and rights checked by the log, at its next index only), then the epoch keys wrapped
      to it for the epochs the server lacked (the server takes another account's wrap only from its recipient), and
      its own certificate. Sealing resumes once the server has every entry.
    - **A fork fails closed:** when the server has another entry at an index the device has, the device keeps its log
      and seals nothing in the space until the server's branch passes three checks against the device's own
      verified log. Standing on the branch is followed entry by entry from what that log grants at its head: an
      account a trusted entry adds, invites, promotes or moves to a new identity (`Repin`) gets that standing, and
      none other; an identity the device saw move after the fork stands as the one it moved to.
      - Every branch entry after the fork is signed with that standing. An entry that changes who is in the space or
        with which role needs an admin by it. One that only touches its author's own keys or membership (`SetBox`,
        its own `BindPq`, `Rotate`, `Leave`, `Decline`) needs none, so a member that never saw its own removal
        doesn't lock the space for good by posting one. A `Follow` may come from whom the device's log of the parent
        space says held the parent epoch it names. So an admin the device saw removed, leave or lose the role can't
        sign a branch that brings it, or an account it controls, back.
      - The branch gives no account another standing than that: anyone the device saw removed (or leave) is out of
        it, and every member has the role the device's log gives it.
      - If the device saw anyone go, lose a right with a new epoch, or move its box key or identity (a device
        revoked) after the fork: each such move is on the branch again (a `SetBox` or `Repin` by that account), and
        an epoch started on the branch after the last entry that put one of them out, gave a role back, or moved
        again. Its key is one none of them, and no revoked device, holds.

      Any admin's device removes again, or gives the role back, on the branch (with a new epoch when the role loses
      a right); then devices take the branch as their log and read it again for its keys. The keys of the epochs the
      device's own branch started after the fork, and of epoch 0 when the logs differ from the first entry, are set
      aside (kept sealed at rest, never sealed with), so the branch's keys of those numbers count. In an MLS space, a
      group that took a commit of a lost epoch is then out of step, and the device joins again.

      An epoch due in a space that can't take one from the device yet (it hasn't read the server's log to its head, that
      log forks from its own, the account waits to be let back in, or it would take a commit to the space's MLS group)
      is started once the space is back in step. So is the move to the account's new box key there. Neither holds up the
      account's other spaces. How far the device is with the server's log is stored with the event that says so, so a
      restart loses no entry.

      Two devices of an account can start the same epoch, or the same space, when a restore loses the first start. The
      entries that start one (the first entry, `Rotate`, `Follow`) are therefore signed with a fresh random nonce, so
      the second start is another entry and shows as a fork. The signature format and its check don't change. A second
      wrap never replaces a key a device holds, also not after a restore: a revoked device keeps the account's signing
      key and could make one.
    - A server that fakes a restore and serves an older log gains nothing: devices keep sealing nothing until it has
      the removals they saw, with a new epoch. **The cost is availability:** a space stays locked (seals nothing, so
      its writes wait on the device) until it heals: until the server has the device's log again, or a branch it may
      take. It stays locked for good on a branch no admin can put right: one with an entry signed without that
      standing (nothing drops an entry the server keeps; an honest one is an admin's entry posted by an admin that
      never saw its own removal), or one that lacks a box move only its account can make again. That is the same
      cost as a server that never comes back: the members move the space to a new one. A whole handshake list that
      leaves out a space still reading its key log doesn't drop it (the account's membership may be on its way back);
      a refused key pull ends that, except one refused with `not_found`: for 14 days after a restore it could tell,
      the server answers so when nothing it has says what became of the account in the space, as the restore may have
      lost its addition. The device then keeps the space, what it holds of it and the changes waiting there, seals
      nothing, and asks again with each list, until a member's device has posted the addition back. An account that
      was removed or left has a membership that says so, of the space or its parent, and a space deleted or detached
      is on its account feed as one it lost (§6.3): it is refused with `forbidden` at once, as anyone is after the 14
      days; the next whole list then drops the space (§8b). A space kept so is in no list, so it is left out of the
      digest a partial list is checked with. Two more look like a lost addition and are kept until the 14 days are
      over: a space deleted after the restore that the restored server never had the account in, and a space made
      after the backup, the account's own too: a relay adds only to a log the server has the start of, so the space
      doesn't come back, and then its records go and the changes waiting there, and those the restore lost, are
      listed.
    - What goes back after the entries: each device's certificate (posted once the read settles, not while it
      reads, nor while events the device posted are still on their way to it: each post is an entry every device
      reads through) and the certificates it verified of accounts the log names, the key of each epoch as wrapped to
      its account, and from an admin's or the rotator's device the current epoch's key wrapped to every member (and,
      from the device that posted the entries, the history keys of the accounts they added). The server takes another
      account's certificate from an active member for an account the log names. Relays go in batches of 100 entries;
      a relayed `SetBox`, `BindPq`, `Repin` or `Attach` is checked against its signer's card and identity changes as
      on the server now.
    - **Limits:** what no remaining device verified stays lost: entries and wraps only a gone device held, the
      history keys of an account added after the restore point when the device that posts its addition back may not
      wrap them, and the account box (outside the key log). An entry whose check needs a card or identity change the
      restored server lost (a `SetBox` after a box rotation, a `Repin`) is refused until the account posts its card
      again, and the space stays sealed meanwhile (fail closed). A device learns of a restore from its handshake's
      `Welcome`: one that posts key events to a restored server before its first handshake with it may have them taken
      on the older log, and doesn't notice the restore in that space.
- **History window** (default 90 days, configurable) must be at least the longest supported offline period. A device
  older than the window re-bootstraps and **keeps and re-pushes its outbox**: no client reset, no resurrected
  deletes.
- **Compaction:** in readable and server spaces the server folds the log into a snapshot. In private spaces a member
  device builds an encrypted, signed snapshot, and the server checks its signature and checksum before trimming.
- **Today** (`[retention]`): readable and server spaces under a schema without series or `log = "history"` kv
  collections. The server's materialised records, and the change each latest kv key keeps, are the snapshot. A retention pass (every `interval_secs`, on any node) drops each space's
  changes stamped before `history_days` (90), at most `max_changes_per_space` (10 000) per pass, and raises the
  floor (`first_seq_since` finds the cut from the floor up, so a pass reads only what it drops). A device that pulls
  from below the floor gets `SnapshotPage`s on the whole-space scope instead of `Changes`: one page a request
  (`pull_rows` records and `pull_bytes` at most, or up to 8 MiB once the connection has shown to take them in time,
  while there is room for that (§8.4), empty collections skipped, tombstones included), each naming the snapshot's seq
  and the next position, which the device sends back in `Fetch.page_token` (`'S'`, seq, position) for the next. The
  device takes each page as its confirmed base with its outbox on top, so offline writes stay and are pushed again; a
  page that doesn't follow on is refused and the snapshot starts over, unless it is of a run that a later one took the
  place of, which goes on. Changes that arrive meanwhile start no other run. After the last page it drops the records no
  page named (Trash the server emptied) unless its outbox still changes them, sets its applied seq to the snapshot's and
  pulls the log after it. A brand-new device bootstraps the same way, and so does a device whose schema lifted a
  visibility restriction (§6.3.2), which asks for the snapshot itself. kv collections with `log = "latest"` (§5)
  take their turn in collection order as the change each key keeps (`SnapshotPage.kv_changes`, field 11, by key
  digest; a prune leaves those changes below the floor, §8.2), plain in readable and server spaces and sealed in
  private ones. The device opens them like pulled changes and merges them under its outbox without moving its
  applied seq (one it can't open waits in quarantine at seq 0), so an entry keeps its stamp, its `expires_at` and its
  TTL from the write; after the last page it drops the entries of those collections that no page named (their
  change lapsed and left) unless its outbox still writes them, and keeps them all while a change from the
  snapshot waits in quarantine. Both exports read those changes too. Metrics:
  `teisync_retention_*`, `teisync_snapshot_pages_total`, `teisync_snapshot_records_total` (records and kv entries).
  Private spaces keep their whole log until the member-built sealed snapshot lands. Series chunks (§9b) and kv
  collections that keep their history (`log = "history"`: the log is their history) live only in the log, so a
  schema with either turns retention off; an app that wants a bounded log for a kv collection declares it
  `log = "latest"` (without `ttl_ms`, an entry lives until replaced).
- **Trash expiry** (`retention_days` on a table collection, §5): in readable and server spaces, the same pass (any
  schema, and with `history_days = 0` too) expires the collection's records deleted more than that many days ago, by
  the stamp that deleted them (the deleting device's clock, as Trash counts on devices), at most
  `max_changes_per_space` per collection, space and pass; it reads the collection's Trash, which the setting keeps
  short. An expired record leaves the records, so no snapshot names it, and is remembered (`records_expired`): a
  later change that writes it (a late edit or restore from a device that was offline, or a create of the same id)
  is refused for good with `not_found`, since folding it into an empty record would bring back a partial one. A
  delete of it goes through. Every table collection is checked, so a schema that drops `retention_days` doesn't
  bring expired records back. The log is left alone: the
  record's history, its delete included, stays until `history_days`, so a device behind still learns of the delete.
  Private spaces are not expired (the server can't read a delete there); a deleted series' chunks already leave the
  log at once (§9b). Metric: `teisync_retention_expired_records_total`.
- **Latest kv entries** (kv collections with `log = "latest"`, §5): in every space (private ones by the blinded key
  of §7.2) a commit keeps one
  change per key, the one with the highest stamp, and drops the rest from the log and the space's byte count (gaps
  in the log are fine, as for deleted series). With `ttl_ms`, the same pass (any schema, and with `history_days = 0`
  too) drops a key's change once the TTL has passed since its stamp, at most `max_changes_per_space` per space and
  pass, so a device opening the space later downloads one change per live key. The change at the head is never
  dropped (a device moves its place in the log by the changes it gets, so a gap at the head would have it pull
  again and again): a late write that loses as the commit's last change stays in the log (devices merge it away)
  until a change follows it, when the next commit that writes such keys or the pass drops it, and a lapsed change
  at the head waits for the next change in the space. The pass runs for any schema with a latest collection. Devices hide a lapsed entry
  themselves, so the pass's interval only bounds how long the log holds it. Snapshot pages carry each key's change
  (above), so latest kv collections leave log retention on. A collection that was `log = "history"` and becomes
  `log = "latest"` has no index for the changes written before the switch, so before each prune the pass reads the
  changes it is about to drop and indexes those that write one key of a latest collection and are its newest, not
  lapsed (`SyncStore::kv_reindex`, highest stamp wins as in a commit); the prune then keeps them, and older ones go
  (#309). Only a change that writes one key and nothing else can be a key's (a newer write of the key drops it from
  the log): a key last written before the switch in a change that wrote several keys, or other ops too, is gone from
  bootstraps and exports once the window passes it, so write such keys again after the switch. In private spaces a sealed change written before the switch carries no `ext[3]`, so the server can't
  index it; private spaces have no floor, so it stays in the log and devices merge it by stamp; a member-built
  sealed snapshot will have to carry such keys itself. Metric:
  `teisync_retention_expired_kv_entries_total`.

### 6.6 Ephemeral channels: presence, typing, live location

A channel is declared in the schema (§5) with a size limit, a rate and a TTL. Messages on it go to the space's
connected members and are never stored, logged or replayed: a device that is offline misses them, by design.

- **Send:** `Client::send(space, channel, value, ttl_ms)`. Dropped while not live, since it would arrive stale. In a
  private space the engine seals it with the `ephemeral` subkey of the current epoch: `epoch (4, BE) ‖ nonce (24) ‖
  XChaCha20-Poly1305`, AAD `"teisync/v1/ephemeral" ‖ space ‖ epoch ‖ channel ‖ 0 ‖ device`, then `‖ seq (8, BE)`
  when the message has a `seq` (below). The server routes
  ciphertext it can't read; a removed member can't open the next epoch's messages.
- **Server:** the sender must be an active member and the channel declared; the payload must fit (sealed size in
  private spaces). The server stamps the sending device and account, so neither can be forged, and caps the TTL at
  the channel's. A token bucket per connection, space and channel enforces the rate; messages over it are dropped
  silently, as a radio drops a packet. A refusal comes back as an `Error` tagged with the message's space and fails
  that message only. Fan-out rides the space's bus topic, so it works across nodes.
- **Leave:** when a connection closes, the server sends an empty message with TTL 0 on every channel it spoke on,
  so presence disappears at once rather than at the TTL.
- **Order:** each message carries a `seq` the sending device picks: its clock in milliseconds, or one more than the
  last when that is ahead, one sequence for all its channels, shared by the socket and HTTP. A floor kept in the
  device store, raised a minute ahead at a time, keeps it rising across restarts even with the clock set back. A
  message the app stamped (`EphemeralOut::at_ms`, over HTTP) keeps that time, so a batch sent again after a
  failure doesn't overtake what was sent since. A receiver drops a message whose `seq` isn't above the last it kept
  from that device (account and device), and remembers that last `seq` for 5 minutes past its message, through a
  "left" and a reconnect, so a batch that overtakes the one before can't put an old position back. `0` means no
  order (older devices, and the server's "left"). The server passes it through. In private spaces the seal binds
  it, so a server can't raise a replayed message's order to hide the ones after; a message sealed without it (an
  older device) is opened as unordered. Devices from before the order can't open private messages that carry one.
- **From the background** (`POST /v1/ephemeral`; `Client::send_ephemeral_http(batch)`, C ABI 220): a device the
  system keeps in the background, where it can't hold a socket (live location from a phone in a pocket), posts a
  batch of at most 64 messages `{"messages": [{"space", "channel", "payload": "<hex>", "ttl_ms", "seq"}]}`. The token must
  be bound to a device (server-issued sessions are; others get `403`, a removed device `401`), since the server
  stamps the sending device. The SDK seals each message as on a socket. Only the newest message (highest `seq`,
  then latest in the batch) per space and channel in a batch that passes the checks goes, and only it counts against the channel's rate, held per account on
  the node and shared by its devices, whose ids the client picks (`per_second`, bursts of twice that). Devices key
  presence by account and device, so another account naming a device's id can't replace its presence. Each message gets an answer in order, `{"results": [{"status"}]}`: `sent`, `superseded`
  (a later one in the batch is on the same channel), `dropped` (over the rate) or `refused` with `kind` and
  `error`, checked as on a socket. No "left" message follows an HTTP sender: its presence lapses at its TTL.
- **Watchers** (the battery saver: a phone posts its location less often while nobody looks):
  `Client::watch(space, channel)` returns a guard; while one is held the device tells the server `Watch` on every
  connection (`Unwatch` when the last guard goes; C ABI 221 and 222, counted per call). The server checks the
  channel is declared and the account an active member (a watch refused for want of membership is tried again for a
  minute, so one sent just after an invite is accepted counts), and keeps `device/connection` in the bus's watcher
  set for the channel (`Bus::watch`: a Valkey sorted set scored by expiry, or memory on one node), refreshed every
  2 s and lapsing after 5 s; it leaves the set when the connection closes or the member is removed. Devices count
  once however many connections they watch from. A connection that spoke on a channel in the last 5 minutes hears
  how many *other* devices watch it when it first speaks there and whenever the count changes (checked every 2 s),
  as an `Ephemeral` with `watchers` set, the receiving device's own id and no payload, so an older device drops it
  as its own. A connection watches, and hears counts for, at most 64 channels. The HTTP answer carries `watchers`
  per message. The device keeps the last count, `Client::watchers(space, channel)` (C ABI 223), from the connection
  while live and from HTTP answers otherwise, and forgets it when the connection drops; it reaches a sender on a
  connection within 5 s, and one in the background with its next post.
- **Receive:** `Client::ephemeral()` streams other devices' messages (a device never hears itself);
  `Client::presence(space, channel)` gives each device's latest unexpired message. Presence clears when the
  connection drops, since it can no longer be kept current.
- **Limits:** a sealed, framed message stays under the bus's 4 KiB inline limit, hence the 3 KiB cap.
- **Share links:** a share link may follow a channel (its live part, §14.2 B4): the sending device attaches copies
  sealed for the link's holders, who follow without an account and count as watchers.

### 6.7 Sealed notices: payloads an app relays

An app sometimes needs to send a space's members something outside sync: an alert pushed through its own backend,
which must not read it. `Client::seal_for_space(space, purpose, context, plaintext)` seals it for the members of a
private space; `Client::open_sealed(space, purpose, context, sealed)` opens it and names the sender. Both are local:
the app carries the bytes.

```text
epoch (4, BE) ‖ sender kid (16) ‖ nonce (24) ‖ XChaCha20-Poly1305(notify subkey, nonce, plaintext, aad) ‖ sig (64)
aad = label ‖ space (16) ‖ epoch (4) ‖ sender kid (16) ‖ context
sig = Ed25519(sender's AIK, "teisync/v1/sig/" ‖ sign label ‖ 0 ‖ aad ‖ nonce ‖ ciphertext)
```

- **Purpose:** the app's label (`myapp/v1/alert`; `teisync/` is reserved) and a signature label (`notice` unless an
  existing format needs another; the engine's own labels are refused). The context says what it is about (a kind,
  an alert id) and is bound as it is, so the app encodes several fields unambiguously.
- **Members only:** sealed under the current epoch, so a member removed before can't open it; opened with the key of
  the epoch it names (`NOT_FOUND` without it). The sender must be a member now, by the membership log on the device
  (`FORBIDDEN` otherwise): an account removed from the space can't send with an old epoch's key, and the
  signature keeps one member from speaking for another. Any other change fails to open (`CORRUPT`).
- **Limits:** 64 KiB of plaintext, 1 KiB of context, 124 bytes of overhead.
- **Notice keys:** a notice needs only the epoch's `notify` subkey. `Client::notice_keys(space, max_epochs)` exports
  it for the newest epochs the device holds (`NoticeKey`: space ‖ epoch ‖ subkey, 52 bytes), and
  `keys::open_notice_with(notice_key, sender, purpose, context, sealed)` opens with it, offline and without the
  client: for an app's notification extension, which runs apart from the app's database. A notice key opens notices
  of its space and epoch and nothing else (records, files and key wraps use other subkeys, and HKDF doesn't run
  backwards). The app exports again when the space's keys or members change, passes the sender's identity from
  `Client::members`, and deletes the keys when the account leaves.
- **Notice bundles:** for a push, `Client::notice_bundle(spaces, max_epochs)` packs each private space's notice keys
  with the identities whose notices `open_sealed` accepts (members, and a parent's members known by certificate),
  and marks the other spaces as carrying their payload as given; `open_push(bundle, push, purpose, context)` opens
  the push's JSON (APNs `userInfo`, FCM `data`, a Web Push body) with nothing else. A notification extension runs it
  on a throwaway in-memory engine (C ABI `METHOD_OPEN_PUSH` with a bundle), so it never opens the app's database. The
  bundle is a snapshot: a newer epoch fails `NOT_FOUND` until the app exports again after a sync, and a member
  removed since still counts for the epochs it held.

---

## 7. Security **[frozen: envelope, key ids, key hierarchy]**

### 7.1 Key hierarchy

```
Account Root Key ARK: 32 random bytes per account; never derived from a password
├─ HKDF → AIK  Ed25519  account identity: certifies devices and recovery records
├─ HKDF → ABK  X25519   account box: HPKE recipient for invites and epoch keys
│  HKDF → ABK-PQ ML-KEM-768 next to it ("abk-pq"), for hybrid wraps (§7.3)
│        (after a device is revoked: a random box key, generation n, sealed to each remaining device; its
│         ML-KEM-768 key derives from the same seed, "box-pq")
└─ HKDF → AVK  32 B     wraps the account's key-ring backup
Device (this install only): DSK Ed25519 (signs changes), DBK X25519 (HPKE recipient) and its ML-KEM-768 key
   (from the DBK seed, "dbk-pq"), sealed at rest by the Secure Enclave or Android Keystore; plus a random 32 B key
   for the local database. ML-KEM keys derive from seeds already kept, so the key store holds nothing new.
Space: epoch key EK[n], 32 random bytes in phase 1, or the MLS exporter output in phase 2
   HKDF(EK[n], "teisync/v1/change" | "snapshot" | "ephemeral" | "notify" | "wrap" | "prev" | "child")
File: random 32 B file key per blob, carried inside the encrypted change
```

- Every ciphertext names its key: `key_id = (space_id, epoch)`, or `kid` (16 bytes of the public key's SHA-256).
- Every HKDF `info` and AEAD associated data starts with `teisync/v1/<purpose>`.
- Secrets are zeroised and never cross the FFI as bytes, except to the host's `KeyStore` port.

### 7.2 Sealed change (private spaces)

```
SealedChange
  header (cleartext, authenticated): v, suite, space_id, epoch, change_id, device_id, device_seq, hlc,
         collection (blinded: HMAC(space key, name)[..16]), prev_hash (per-device hash chain),
         exposed (opt-in metadata), size_class, ext (map<u32, bytes>: ext[1] = franking (§7.6),
         ext[2] = the series index, ext[3] = the kv index, ext[4] = the blinded months index)
  nonce 24 B
  ciphertext = XChaCha20-Poly1305(change key, nonce, pad(zstd(ChangeSet body)), aad = header)
  sig = Ed25519(device key, header ‖ nonce ‖ ciphertext)
  stamps (map<u32, bytes>, not signed, set by the server on accept: stamps[1] = the franking tag, §7.6)
```

The server verifies the signature and membership without any key, then stores and orders the ciphertext. Record ids,
values and mutation names stay inside the ciphertext, with two exceptions. The **franking slot** (`ext[1]`, only when
the change writes a collection's franking field, §7.6) names the franked record, beside the sender's commitment. The
**series index** (`SeriesIndexMsg` in `ext[2]`, only when the change touches series) names the series a change holds
chunks of (collection id, parent id, first chunk number) and the series it deletes. The server needs it to drop a
deleted series' chunks and refuse late ones
(§9b). It is authenticated with the header, and every member checks it against the decrypted body and refuses a
change whose index disagrees, so a device can't hide chunks from a delete or delete what it didn't name. It shows
the server which parent ids have series and how many chunks, not what is in them. The **kv index** (`KvIndexMsg` in
`ext[3]`, only when the change writes one key of a kv collection with `log = "latest"`, §5) names the collection and
the key blinded for the epoch, `HMAC(blind subkey, "teisync/v1/kv-key" ‖ collection (4, BE) ‖ key)[..16]`, so the
server keeps one change per key without reading keys or values; members refuse a change whose body doesn't write that
key. It shows the server which changes write the same key within an epoch; after a rotation keys blind anew, so a key
may keep one older change per epoch until its TTL (devices merge by stamp). As with the series index, the server acts
on it before any member opens the change: a writer whose index names a key its body doesn't write can have the
server drop that key's change. Members then refuse the change and know which device sent it. Any writer of the space
can replace a key by writing it, so this gives a writer nothing new except getting past a collection's write rule,
which in private spaces devices check. The **months index** (`MonthsIndexMsg` in `ext[4]`, only when the change
touches a record of a collection that loads by recency, §6.3) lists, for each creation month of the UUIDv7 ids of the
records of those collections the change touches, `HMAC(blind subkey, "teisync/v1/month" ‖ month (4, BE))[..16]`
with the epoch's `blind` subkey (the kv index's key, no new key): the server groups a month's changes. The bucket
doesn't reveal the month, but the server can often infer it from the times of the changes under it (§6.3); members
refuse a bucket that is no month of the body's records. Buckets are per epoch, like the kv index's blinded keys: a
rotation blinds anew, and a member asks for a month under every epoch it holds a key of. Readable spaces use the same
envelope without encryption, still signed.

### 7.3 Membership and rotation

- Membership is a **signed, ordered sub-log** in the space. The server enforces it but can't author it.
- Phase 1 wraps epoch keys to each member account's ABK with HPKE (RFC 9180). Removing a member creates a new epoch.
  Old data is not re-encrypted.
- A backward key chain gives new members history, if the space's policy allows.
- **Lock everything** (#151, `Client::rotate_account`): a compromised device kept the ARK, so revoking it (below)
  can't take the AIK away. The account moves to a **new ARK** (a new AIK, ABK and AVK; the key hierarchy is
  unchanged):
  1. The device makes the new ARK and an `IdentityChange`: an `IdentityLink` (old AIK and new AIK, each signing
     the pair under its own purpose, `identity-old` and `identity-new`) and, for each device the user keeps, the
     new ARK sealed to that device's own box key (DBK; hybrid when its certificate carries an ML-KEM key; purpose
     `repin`, context device ‖ new AIK). Ask the user to prove who they are first (the identity provider's
     step-up).
  2. `PUT /v1/account/identity` (the change and the new card): the server checks the link starts at the pinned
     identity and the card is the new one, then in one transaction re-pins the account, stores the card, deletes
     every recovery envelope and passkey wrap (each sealed the old ARK), removes every device not kept (ending
     their sessions) and records the change. `GET /v1/account/identity` serves the latest one, so a kept device
     opens its grant (`Client::adopt_account_change`) and a device that stopped half way finishes.
  3. In every private space the account is in, it posts `Repin { chain, boxk }` signed by the new AIK: the
     member (or invitee) entry moves from the chain's first identity to its last, with the new box key and its role,
     and the space owes a rotation as after `SetBox`; the account then starts it (`Rotate`, wrapped to the new box
     key). The server takes a `Repin` only along changes it recorded for that account, and only with the box key
     of its card; members check the chain's signatures and see the move (`Client::identity_changes`) as a
     key-change notice of the same account.
  4. The device's keyring moves to the new ARK (device seeds and epoch keys sealed under the new AVK; old epoch
     wraps open with the old ARK, kept sealed beside them, so history stays readable), and the client stops: the
     host keeps the new ARK and opens it again. A recovery code and passkey wraps are saved again afterwards.

  *Threat model.* The adversary holds the old ARK and every key it opened. It can't sign as the account (the server
  pins the new AIK and a member log takes only a chain the server recorded), it gets no new epoch key (each goes to
  the new box key), and it can't open a kept device's grant (sealed to that device's own key). Limits: the identity
  provider must also stop its sign-in, or it can't re-pin but can still pull what an account session may (sealed);
  members see an identity change, not why; a server colluding with the old key could serve a link the old key
  signed to a key of its own, which the account's own devices would not adopt (the grants don't open) but members
  would follow, so apps should show the key-change notice. The server still maps an earlier identity to its account
  (recorded changes), so wraps and removals naming it before a space hears of the move go through.
- **Start fresh** (#151, `teisync::reset_account`): every device and the recovery code are lost, so nothing can
  sign for the old AIK. The device makes a new ARK and sends only its card (`PUT /v1/account/reset`). On the
  account's sign-in alone (apps ask the identity provider for a step-up first), the server does the following in
  one transaction:
  - re-pins the account and stores the card;
  - deletes every recovery envelope, passkey wrap and the account box;
  - removes every device and ends its sessions;
  - records the change as unsigned.

  It then puts a `ResetNotice` (the old AIK and the new card; a key-log record that isn't a `KeyPayload`, like an
  invite claim) in each private space the account is in or invited to. Members' devices keep the notice when the
  log names the old AIK and the card verifies, and show it (`Client::identity_changes`, `signed` false). They never
  act on it alone: the old AIK signed nothing, so it proves only that the server says so. The log still names the
  old AIK until an admin who confirmed the change with the account's owner, outside the app, removes it and adds
  the new card. The account then gets new epochs, and the space's history only if the space hands history to new
  members. Until then the new identity reads nothing there. `GET /v1/account/identity` serves nothing after a fresh
  start. A user who later finds a device with the old ARK can still post a signed `Repin` (the link needs both
  keys).

  *Threat model.* Anyone holding the account's sign-in can start it fresh. That costs the owner availability (their
  devices and recovery are gone) but no secrecy: no member adds the new card without the admin's out-of-band check,
  and the new keys open nothing sealed before. A server that forges a notice gains nothing either, for the same
  reason.
- **Revoking a device** (`Client::revoke_device`) moves the account's keys on, so the device reads nothing
  written afterwards. Every device of an account holds the ARK, and the ABK derives from it, so a new epoch
  wrapped to the ABK would still open on the revoked device. Instead:
  1. The server removes the device (`DELETE /v1/devices/{id}`).
  2. The revoking device makes a **random box key** (generation n+1, not derived from the ARK) and posts an
     `AccountBox` (`PUT /v1/account/box`, with the new card): every generation's seed so far, HPKE-sealed to each
     active device's own box key (DBK, from the certificates `GET /v1/devices` lists), signed by the AIK. The
     server checks the signature against the pinned identity, that the card names the same box key, and that the
     generation doesn't go down; from then on a card with another box key doesn't replace it.
  3. In every private space the account is in, it posts `SetBox` (its own member entry; the server takes only the
     box key the account published) and, as a member, `Rotate` with the new epoch key wrapped to every member and
     invitee at the box key the log names. A member that isn't an admin may rotate only right after its own
     `SetBox`, and only an admin or the epoch's rotator may hand out its key (devices and the server check both).
     Invitees only move their box.
  4. The posting device holds the space until its events are applied (as for a removal, #64, #66), so it seals
     nothing more with the old epoch. A remaining device seals with the old epoch until the rotation reaches it,
     as after any rotation.
- **A device removed by someone else** (the app's backend, `DELETE /v1/admin/accounts/{subject}/devices/{id}`,
  or a device leaving itself) gets the same treatment from the account's remaining devices. On removal the server
  closes the account's other live connections (reason `devices`, retry). After every (re)connect a device reads
  `GET /v1/devices` and the account box. It runs steps 2 to 4 itself when a device listed as removed can still
  open the box: there is no random box yet, or the current one has a grant for the removed device. A device behind
  on the box (a new one waiting for its grant) leaves this to the others. The new box leaves the removed device
  out, so this happens once per removal, and devices racing to do it converge on one box (`publish_or_adopt`). A
  device that was offline checks when it next connects. No wire change: the trigger is the reconnect, not a new
  message.

  Devices keep every box generation and every epoch key, so history stays readable. A device that sees a wrap to
  a box key it doesn't hold parks it and fetches the account box (`GET /v1/account/box`); a device that joined
  after the box moved (with a recovery code, say) has no grant yet, and another device of the account adds one
  (same generation) when it sees the new device's certificate. A failed or interrupted revoke is finished by the
  background task: the box key is kept as pending until the server has it, and a space whose log names an older
  box is rekeyed.

  *Threat model.* The adversary is the revoked device, keeping everything it had: the ARK, every key it opened,
  its device keys, and every ciphertext the server holds. Data sealed under an epoch started by the revocation is
  safe from it: that epoch's key is wrapped only to other accounts' box keys and to this account's new box key,
  whose seed is sealed only to devices it isn't. The server sees seeds and keys only sealed. Limits: (a) it holds
  the AIK, so it must also lose its sign-in: removing the device ends its server sessions (§8.3), and the identity
  provider must stop it too. One that can still sign in as the account can register a new device certificate, which the next grant would include, or
  publish a box key of its own; only a new ARK ("lock everything", above) removes the AIK. (b)
  Writes a remaining device seals before the rotation reaches it use the old epoch. (c) The server can withhold a
  grant or a rotation (availability, not secrecy), and a server colluding with the revoked device can replay its
  old AIK signatures; members can't tell a box move from the account's own. (d) A recovery code restores the ARK
  only; box keys made after the code was saved come from another device of the account.
- **Hybrid post-quantum wraps** (#125). A recorded HPKE wrap opens for anyone who later breaks X25519, so keys are
  wrapped with a hybrid KEM once the recipient has published an ML-KEM-768 key: X25519 and ML-KEM-768 (FIPS 203,
  libcrux's formally verified implementation), both shared secrets through
  `HKDF-SHA256(salt = SHA-256("teisync/v2/hybrid-kem" ‖ ct_X ‖ pk_X ‖ SHA-256(ct_M) ‖ SHA-256(pk_M)),
  ikm = ss_M ‖ ss_X, info = "teisync/v1/" ‖ purpose ‖ context)`, then XChaCha20-Poly1305. The key is safe while
  either KEM holds; unlike X-Wing the ML-KEM ciphertext and key are bound too.
  - **Formats.** A `Wrap` is format 1 (classic HPKE, `Sealed`) or format 2 (hybrid, `HybridSealed`). Device
    certificates, account cards, signed wraps and account boxes have a format 2 that signs the ML-KEM key or the
    `Wrap` under its own signature purpose (`…-v2`); their bytes start with an 8-byte prefix where format 1 had
    none (key events use new `KeyPayload` tags). Every format-1 object still reads, verifies and opens. Devices
    write format 2 only; a wrap inside is hybrid exactly when the recipient published an ML-KEM key, and there is
    no way to ask for a classic one to such a recipient.
  - **Publishing.** A device's certificate carries its ML-KEM key; account box grants to a device are hybrid when
    its listed certificate has one (re-registering replaces the stored certificate), classic otherwise. An
    account's card carries its box's ML-KEM key, and a membership entry `BindPq { account, boxk, pq }` binds it to
    the box key in each space: signed by the account (it must match its card; the server checks), or by an admin
    from the card when it adds or invites the account. A device whose space log names its box without one posts
    `BindPq` and, as a member, starts an epoch (as after `SetBox`), so the epoch whose key went out classic ends.
  - **Downgrades.** A box key's binding can't be replaced, and the log is signed and hash-chained, so the server
    can't take one out. Once bound, a classic wrap to that box is refused by members and by the server. A device
    that registered its ML-KEM key refuses a classic account box grant (another device re-grants it hybrid). A
    hybrid wrap can't be turned into a classic one: the signature covers the format, and the combined key needs
    the ML-KEM secret. Limits: the server can serve an older format-1 card of an account, or withhold a `BindPq`
    from a member that wraps, which then wraps classic; once the binding is in the log that wrap is refused, so
    this costs availability, not secrecy. Device links and recovery contacts' answers (§7.4) seal to the new
    device's ML-KEM key too (#129).
  - **Sizes.** ML-KEM-768 public key 1184 B, ciphertext 1088 B. A wrap of a 32-byte key: 113 B classic, 1203 B
    hybrid. A signed epoch wrap: about 260 B classic, 1350 B hybrid, so 1090 B more per member per epoch; an
    account box grant 1090 B more per device; a card 129 B in format 1, 1323 B in format 2; a device certificate
    1194 B more; a `BindPq` entry about 1.4 KB per member per space, once per box key. All fit the 3 KiB key event
    limit. The 48 KiB account box holds about 35 devices with hybrid grants (each grant also carries 32 B per box
    generation).
- **Invitations** need an answer. An admin signs `Invite` (account, box key, role) and wraps keys to the invitee
  at once, so no admin has to be online later. The invitee signs `Accept` or `Decline`; an admin can take an
  invitation back with `Remove`. The server mirrors it as an invited membership: the invitee pulls the key log,
  and gets no data and can't write until it accepts. With history the invitee gets every epoch key; without, the
  invitation starts a new epoch, and the invitee gets only that key. A rotation also wraps the new key to open
  invitees.
- **Leaving, roles and deleting** (#127). A member leaves with a `Leave` it signs itself; the server mirrors it as
  left and stops serving the account at once, and the leaver's devices drop the space (§8b, "Spaces the account
  lost"). The leaver can't start the next epoch (it would know the key), so
  the log waits: until a `Rotate` follows, any remaining member, admin or not, may post one and wrap its key to
  the members and open invitees (it becomes that epoch's rotator), and no device seals anything new with the
  current key, which the leaver still holds. Every remaining member's device does this on its own; the first post
  wins and the others' stale index is a `409` they drop. This is MLS's split (a member proposes its own removal,
  another commits it) without MLS: the log entry is the proposal, the rotation the commit. An admin's `Remove`
  leaves the same wait until its rotation, which the admin posts in the same batch. A space keeps an admin: an
  admin hands the role over with `SetRole`, the last admin can't leave or step down while others remain, and the
  last member deletes the space instead of leaving. A `SetRole` that takes writing away (from a role in the space
  kind's `write_roles` to one outside them) comes with a `Rotate` in the same batch, as a removal does (below).
  **Deleting** is an admin's `Delete`, the log's last entry
  (nothing applies after it), posted to `POST /v1/spaces/{id}/delete`: the server replays the log, appends the
  entry and sends it to the members' connections, then erases the space (records, changes, key log, members,
  windows, file references; files go to garbage collection) and has open connections leave it. A retry with the
  same entry finishes an erase that failed part way. The server can't forge any of these (each is signed by an
  account the log allows), but it can always drop a space it stores: members offline at the delete see only that
  the space is gone, without the signed entry.
- **Invite codes** (#127). An admin can invite someone without knowing their account: its device makes a code of
  80 random bits (`XXXX-XXXX-XXXX-XXXX`, Crockford base32) and derives from it an **id** and an **invite key**
  (one-way, so the id says nothing of the key). It files the id, an **offer** (space, role, history) sealed under
  the invite key, and the invite key sealed under the space's newest epoch key it holds (the **escrow**, so any
  admin device can finish the job) with `POST /v1/spaces/{id}/invites`, open for a minute to 7 days, at most 20 per
  space. The invitee's device claims it (`POST /v1/invites/{id}/claim`) with the account's card and a MAC under the
  invite key over the id and the card; the server takes the first account's claim only, checks the card is the
  caller's own, answers with the sealed offer (the device opens it with the code), and puts the claim in the
  space's key log as a record that isn't a `KeyPayload` and has no member index, so every admin device hears of it,
  also later when it was offline. An admin device opens the escrow, checks the MAC and the offer, and invites the
  card with the usual signed `Invite` entry (two admin devices racing: the first post wins); the invitee then
  accepts as for any invitation. The server never sees the code or the invite key, can't redirect a claim to
  another card (the MAC fails), and writes nothing into the log a device would act on without that check. Neither
  side shows an account id. Claims have their own rate limit (`[limits.invite]`); guessing a code is out of reach
  anyway (2^80). Admins list (`GET`) and revoke (`DELETE /v1/spaces/{id}/invites/{invite}`) open ones; a revoked
  code is refused, but a claim already in the log still reaches admin devices.
- **Delivery (phase 1).** Each private space has a **key log** with its own seq, separate from changes. Its events
  are `KeyPayload`s, each signed by an account identity: a membership entry (public: the server replays it and
  mirrors it into the space's members, so it enforces the log without writing it), a member device's certificate,
  or an epoch key HPKE-wrapped to one account and signed by the admin who wrapped it (an unsigned wrap could come
  from anyone). Members post batches over HTTP (`POST /v1/spaces/{id}/keys`, one transaction, so a removal, its
  rotation and the new wraps land together; a stale log index answers `409`). A wrap reaches only its account's
  sessions; every receiver gets each event with `prev`, the seq it follows for that receiver, so a gap it can't
  explain triggers `PullKeys`. Accounts publish a signed **card** (AIK + ABK) when they register a device, and
  members look cards up by account (`GET /v1/accounts/{id}/card`). Any signed-in account can create a private
  space (`POST /v1/spaces`) as its first admin; the admin API can still create one for an app's backend.
- **Opening a space the server made private** (#139, `Client::open_private_space`): a personal space with
  `[personal_space] mode = "private"`, or a private space the admin API made with this account as admin, has no key
  log until a device starts it. The call marks the space private on the device, so writes made before the first
  connection wait sealed instead of going up plain, and stores a pending start beside the space's keyring state,
  resumed on every open. The device's key task posts the log's first events once a handshake lists the space as
  private with this account as admin; a `409` means another device of the account started it first, and its log
  comes on the sync connection. A space's mode stays fixed: the call never migrates a readable space or re-seals
  what was written plain, and refuses one the device already knows is readable (apps copy records into a new
  private space themselves). A space opened before the device knew is plain again at the handshake that lists it
  readable, unless writes made while it was private wait: those never go up plain and stay until the app discards
  them. `Client::private_state` is the progress, a query: not opened, waiting, private, or failed (the server keeps
  the space readable; the account isn't its admin and no log exists; the handshake didn't list the space).
- **Write rights on devices** (#246). The server checks a sealed change's author may write; a server that colludes
  with someone who may not would deliver it anyway, so members' devices check too, with no change to the envelope.
  A device opens a change sealed under epoch E only if the account that certified its device (kept beside the
  device's signing key) held a role in the space kind's `write_roles` (schema §5, default admin and writer) at some
  entry of the log from E's `Rotate` on, following `Repin` to the account's new identity (`Log::held_since`). A
  server took the change while its author could write, in epoch E or a later one, so this never refuses valid
  history. A change that fails is quarantined like one without its key, and opens if the device's log was behind
  (a promotion it hadn't seen). A removal and a demotion each start a new epoch, so a removed or demoted member
  can only add changes under epochs in which it could still write, and a reader none while it stays one (once
  promoted, under any epoch up to the promotion's: its device may still seal with an older key). A revoked device
  whose account stays a writer is bounded the same way: it lacks the keys of epochs after the revocation. The
  server refuses changes from roles outside `write_roles` in private spaces up front, so it and devices agree. Where
  a collection has an `access` table (§5), each op also needs a role its author held from E on that may make it, and
  a `SetRole` that takes any right away comes with a `Rotate`.
  Limits: the kind a device checks against is the one the server lists at the handshake; a device certified
  before devices kept the certifying account is checked as before, on its certificate alone.
- **Rules policy** (#166 part 3). What the server enforces of a space kind's rules (§5) without reading a change is a
  key event, `KeyPayload::Policy` (a new wire tag after the others, so devices from before skip it and their logs
  keep verifying; it is not in the membership log's hash chain): `{ space, version, epoch, rules, min_rules,
  writes: [(collection blinded under the epoch, roles)] }`, signed by an admin's identity (purpose `rules-policy`).
  `version` numbers policies across the space; `rules` is the signer's schema version; `writes` lists the
  collections fewer roles may write than `write_roles`, sorted, at most 128.
  - **Taken** by the server and by members' devices only from an account that is an admin by the log where the policy
    comes, for an epoch the log has reached, with a number above every one held and a `min_rules` not below the
    one held: no downgrade. The server stores none at or below the number it holds, or with a lower minimum, and
    answers `409`: only an admin signs one, so that is a device behind on the log (another admin's came first), which
    syncs and builds it again. The append checks no other policy was stored since it read the newest
    (`KeyBatch::policy_after`), so two admins racing never get the same number in. It is a key event for every member
    (key kind 6, read with `key_event_last`; a node keeps what it read per space by the key log's head).
  - **Enforced**: a sealed change under epoch E answers to E's newest policy. When it lists the collection the header
    names, the author's role must be among its roles (`forbidden` otherwise); an unlisted collection, or an epoch
    with no policy, falls back to `write_roles`. The header names the first op's collection only, so a change that
    starts in an open collection gets past the server, and members' devices refuse it (they check every op, and a
    header whose collection isn't the first op's). A sealed change from a session older than the newest policy's
    `min_rules` waits (`upgrade_required`, retryable).
  - **Signed** by admins' devices on their own: each epoch whose key the device holds and that has no policy (and
    something to list), newest first, 16 per batch; an epoch whose policy came from older rules than the device's
    schema and lists something else; and the newest epoch again when the kind's `min_rules` is above the space's.
    A device on an older schema than the space's minimum signs nothing; one on an older schema than a policy's
    `rules` never replaces it, so two admin devices don't take turns. An admin that starts an epoch puts the new
    epoch's policy in the same batch as the `Rotate`, once the space has any policy (a server from before policies
    refuses a batch with one, so the first goes alone).
  - **The rotation window.** The blinding is per epoch, so a policy speaks for one epoch only. When a member who isn't
    an admin starts an epoch (after a `Leave`, a `SetBox` or a `Follow`), that epoch has no policy until an admin's
    device is online and signs one: until then the server checks only `write_roles` there, and a writer can get a
    change past the server that the policy would have refused. Members' devices refuse it either way (they check the
    full rules), so the window is about what the server stores and relays, not what members accept. An admin's
    device signs every epoch it holds a key of that lacks one, older ones included, so once it has run, a change
    sealed later under any of those epochs is checked too; changes the server took in the window stay. A
    per-space blinding key in a new header slot would close the window but needs a key for members who joined
    without history (left for a later issue).
  - *Threat model.* The server learns which blinded collections are restricted and to which roles, per epoch (it
    already sees roles and blinded collections). A server can withhold a policy (it then enforces less; devices still
    check). A removed admin, with a colluding server, could have devices take a policy it signed before its removal
    with a higher number, raising the minimum (availability, not secrecy): the server alone takes a policy only from
    a current admin.
- **Parent spaces** (#165, `Client::attach_space`, `Client::detach_space`). A private space can be put under another
  private space: the parent's members are then members of it, with their role there (§8.1), and open it without a
  wrap each. A family's bikes work this way.
  - **One wrap per epoch for the whole parent.** A child's epoch key is sealed once as a `ChildWrap`:
    `XChaCha20-Poly1305(HKDF(EK_parent, "teisync/v1/child"), EK_child)`, with both spaces and epochs as associated
    data, signed by the member that made it. Whoever holds the parent's epoch key opens every child under it. So an
    account that joins a family gets the family's keys, and with them every bike: nothing is posted to any bike. It
    reads a bike's past as far as it got the family's. A `ChildWrap` is about 250 bytes. It is symmetric, so it is as
    safe against a quantum computer as the hybrid wrap that brought the parent's key.
  - **In the child's log.** `Attach { parent, parent_epoch }`, by an admin of the child who may write in the parent,
    comes with the keys of the epochs so far. `Detach`, by an admin, waits for a rotation as a `Leave` does, and is
    posted with it: the new key goes only to the child's own members. The log keeps the child's own members and
    admins, and only they change it. It doesn't list the parent's.
  - **Following the parent.** While a space has a parent, its epochs start with `Follow { epoch, parent_epoch }`
    instead of `Rotate`. When the parent starts a new epoch (someone left the family), its children are due one too.
    Any member of the parent may start it, as any remaining member may after a `Leave`; the first post wins. Until
    then no device that is in the parent seals anything in the child: whoever left holds its key.
  - **Who started an epoch is checked against the parent's log.** A child's log can't say who is in the parent, so it
    records the author of a `Follow`, and the server and every device in the parent check that it was a member of the
    parent in that epoch. A `Follow` by anyone else brings no key: devices in a space under a parent seal only with the
    key of the log's newest epoch, so they wait, and one of them starts another.
  - **Members outside the parent.** A workshop that is only in one bike doesn't see the family's log. It takes epoch
    keys only as direct wraps from an admin of the bike, as before. When a member of the family started the epoch, an
    admin's device posts `HandOut { epoch }` with those wraps, on its own; until then the workshop's writes wait. If
    every admin of the bike has left the family, they detach it.
  - **Certificates.** Members of the parent check each other's devices by the certificates posted in the parent. Each
    device also posts its certificate once in every child it is in, so members from outside the parent, and whoever
    the child goes to later (a buyer), can check what it wrote there. That is one certificate per device per child,
    posted by the background task; keys still cost nothing per child.
  - **A member who left the parent** but is in the child's own log keeps the child, as a member from outside the
    parent: its copy of the parent's log stops where it left, so it no longer counts.
  - **The server** mirrors `Attach` and `Detach` into the space's `parent`. It takes an entry that puts a space under
    the parent only at the parent's newest epoch (else 409), and only with the new key sealed for the parent's
    members. A private parent with children can't be deleted by its members or the admin API (409): the children's
    admins detach them first. Erasing the parent's only account deletes it anyway, with the children nobody else is
    in; an admin of a child left behind detaches it before its members change.

  *Threat model.* The adversary is an account that left the parent, with every key it held, and the server helping.
  Data sealed in a child after it follows the parent is safe from it, and in the parent's own devices that is all
  data sealed after they heard of the removal. Limits: (a) a member outside the parent may seal under the child's old
  epoch until the `Follow` reaches it, as after any rotation; (b) such a member can't check which accounts of the
  parent may write, so with a colluding server an account that holds the child's current key could add changes only
  that member's devices take (#282); (c) the server can withhold a `Follow` or a `HandOut` (availability, not secrecy).

  *Compatibility.* Additive: four new log entries, one new key event and one HKDF purpose. A space that never had a
  parent writes the bytes it wrote before. A version from before this can't read the log of a space that has one.
- **On the device** the keyring lives in the local database: epoch keys and device seeds sealed under the AVK, the
  membership log and member devices' keys. The host supplies the ARK at open; it is never stored.
- Phase 2 adds MLS (OpenMLS) for large or chatty groups, by deriving epoch keys from the MLS exporter. **No data
  migration**: only how keys reach devices changes.
- **Group keys** (#186, phase 2 groundwork; details in `docs/research/mls-phase2.md` §7). A membership entry
  `SetGroupKeys { keys: hpke | mls(suite) }` by an admin, followed by that admin's `Rotate`, switches how the space's
  keys travel from that epoch on; switching back is the same entry and a phase-1 rotation. In an MLS space any member
  may `Rotate`, and the epoch's key comes from the MLS commit posted with it, a new key event (`KeyPayload::Mls`: a
  commit, a welcome or a group info, MLS bytes opaque to the server, signed by the posting account under
  `mls-event`). `EK[n]` there is `HKDF(salt = EK[a].subkey("mls"), ikm = MLS-Exporter("teisync/v1/epoch",
  space_id ‖ n, 32), info = "teisync/v1/epoch" ‖ space_id ‖ n)`, with `EK[a]` the space's newest phase-1 epoch key
  before `n` (an admin's phase-1 rotation of an MLS space, with hybrid wraps, renews it). Members check every commit
  against the log: the membership log leads and MLS follows. *Compatibility:* additive (a new entry, a new key event,
  one HKDF purpose); a space that never switches writes the bytes it wrote before, and a version from before this
  can't read the log of a space that switched.
- **MLS on devices** (#186; `docs/research/mls-phase2.md` §8). The group runs on mls-rs with the classic suite
  `0x0003`, plus the scheduled phase-1 rotation (every 7 days by default) as the post-quantum anchor. Leaves are
  devices: a leaf's credential is a format-1 certificate of the device by its account. A device posts a key package
  (`KeyPayload::Mls`, kind `KeyPackage`, signed by its account; from a member, in a phase-1 space about to switch
  or an MLS space it isn't in yet), so whoever commits next can add it. The ratchet tree travels apart from
  the key log: the epoch's committer stores it on the server (`PUT /v1/spaces/{space}/mls/tree/{epoch}`; the server
  checks only that the poster started that MLS epoch, and keeps the newest 16), and a joiner fetches the tree of its
  welcome's epoch (`GET`); a device whose tree is gone joins by an external commit from the newest group info.
  The automatic switch (an admin's device moving a space above 200 members to MLS) is off unless the app turns it
  on: `Config::group_keys` in Rust, `OpenRequest.auto_mls` (field 12) on the C ABI, `autoMls` in Swift and Kotlin.
  *Compatibility:* additive (a key event kind, two HTTP routes, a server table, an `OpenRequest` field); without the
  `mls` feature nothing changes.
- **Revoked devices in MLS spaces** (#186). A revoked device keeps the ARK, so it could still sign a key package or
  an external commit for its own leaf, and only its account's devices knew it was revoked. In each MLS space the
  revoking account posts a membership entry `RevokeDevices { devices }` (postcard tag 17; 1 to 32 device ids, each
  revoked once, by a member about its own devices, only in an MLS space) with the epoch whose commit takes them out;
  a device that missed it posts it later with its next commit. From that entry on every member's device treats those
  devices as no devices of the group: each commit must remove their leaves, no add or external commit brings them
  back, and their key packages are dropped; the log owes a new epoch, which any member may start. A device named
  there never joins again by itself. The server takes the entry from the account itself only when every device it
  names is one the server revoked for the signer's account, also when a member relays it, so a revoked device that
  can still sign in (or a member relaying an entry signed with a stolen root key) can't put the account's active
  devices out. Checks of others' commits use only what the log says;
  what an account's devices know of their own revocations before the entry lands decides what they commit and
  which commits they take (one sent by such a device they refuse if it takes out another of the account's devices),
  not which leaves others' commits may keep, so they don't fall out of step meanwhile. *Threat model:* this closes the revoked device's own id. One that can
  still sign in as the account (or a colluding server) can still certify a new device id and post its key package,
  as in phase 1 (limit (a) of "Revoking a device"), and post an external commit that every device refuses but
  that still takes the epoch it names until the devices join again (availability); only a new ARK removes the AIK.
  *Compatibility:* additive; the
  entry appears only in MLS spaces, which builds without MLS can't read anyway.

### 7.4 Recovery

Every method is an envelope around the ARK, signed by the AIK. Apps choose which to offer:

- recovery code (128 bits or more);
- passkey PRF (never the only method);
- link from a trusted device (QR code plus a short check code);
- security key;
- trusted contacts (optional Shamir sharing);
- escrow (optional plug-in);
- emergency access after a waiting period the owner can veto.

The server keeps one envelope per account and method (`PUT`/`GET /v1/recovery/{method}`, bearer token). It checks
that the account's pinned identity signed the envelope, and can't open it. The SDK ships the recovery code:
`Client::save_recovery(&code)` on a signed-in device and `teisync::recover(url, token, &code)` on a new one.

**Passkey PRF.** One wrap per passkey, keyed by credential: `ref = SHA-256("teisync/v1/passkey-ref" ‖ credential_id)`.
The device asks the passkey for its PRF output on the fixed input `SHA-256("teisync/v1/passkey-prf-input")`
(WebAuthn `prf.eval.first`) and seals the ARK under
`HKDF(prf, "passkey", salt ‖ ref ‖ AIK)` with XChaCha20-Poly1305, the associated data binding the format version,
the AIK and the ref; the body is signed by the AIK (`PasskeyWrap`, version 1). A wrap therefore opens only with
that credential's PRF output and can't be moved to another credential or account. The server stores it as the
method `passkey-<first 12 bytes of ref in hex>` and checks that the pinned identity signed it and that it names the
credential in the path: `PUT`/`GET`/`DELETE /v1/recovery/passkeys/{ref}` and `GET /v1/recovery/passkeys` (the refs
held). At most 16 per account, counted and written in one transaction (`SyncStore::recovery_put_capped`); the
generic route refuses `passkey-*` methods. Puts and deletes are audited (`recovery.set`, `recovery.delete`, the ref
only). Re-pinning an account identity (ARK rotation, later work) must delete every recovery row of the account in
the same transaction, wraps included. The SDK: `Client::save_passkey_wrap(credential_id, &prf)`,
`Client::passkey_wraps()` (refs), `Client::delete_passkey_wrap(&ref)` and
`teisync::recover_with_passkey(url, token, credential_id, &prf)`. Never the only method: a PRF output differs between
authenticators that don't sync the passkey's PRF secret, so apps keep the code and device link beside it.

A new device asks first whether the account has keys at all (`GET /v1/account/keys`,
`teisync::account_has_keys(url, token)`): true once any device of the account registered its card. It needs no key
and reveals nothing else, so the app can offer "recover or link" or "create a key" without probing with a made-up
code.

**Link from a trusted device** is relayed live rather than stored. Both devices sign in as the account; the server
relays and checks each step, and never sees a key (`/v1/links`, bearer token).

1. The new device N makes a fresh X25519 box key with its ML-KEM-768 key (from the same seed, as a device's DBK)
   and a 32-byte nonce, and opens a request: a random 16-byte id, both public keys and a commitment
   `H("teisync/v2/link-commit" ‖ id ‖ pub_N ‖ H(pq_N) ‖ nonce_N)`. It shows the payload
   `teisync-link:2:<id>:<pub_N>:<H(pq_N)>` as a QR code.
2. A trusted device T (one holding the ARK) lists open requests or scans the QR code, and posts a nonce of its own.
   A scanned payload must name the keys the server lists.
3. N reveals its nonce. The server checks it against the commitment, and so does T; a wrong one ends the request.
4. Both show six digits from `H("teisync/v1/link-code" ‖ H("teisync/v2/link" ‖ id ‖ pub_N ‖ H(pq_N) ‖ nonce_N ‖
   nonce_T))`, and the user confirms on T that they match.
5. T posts an answer (format 2): the ARK in a hybrid wrap (§7.3) to `pub_N` and `pq_N`, purpose `device-link`, with
   the transcript hash as context, signed by the AIK under `device-link-v2`. The server takes it only when the
   signature is the account's pinned identity's, for that request's transcript, and the wrap is hybrid.
6. N opens it and derives the account keys. It checks that the AIK they derive signed the answer, and ends the
   request. N refuses a classic answer.

*Format 1.* A device made before #129 sends no ML-KEM key. Its request runs as before: the commitment
`H("teisync/v1/link-commit" ‖ id ‖ pub_N ‖ nonce_N)`, the payload `teisync-link:1:<id>:<pub_N>`, the code from
`H("teisync/v1/link" ‖ id ‖ pub_N ‖ nonce_N ‖ nonce_T)`, and an answer HPKE-sealed to `pub_N` and signed under
`device-link` (format 1, no prefix). A format-2 answer starts with the 8-byte prefix of §7.3. The server stores the
ML-KEM key with the request (`pq`, 1184 bytes; `null` in a listing without one) and takes answers up to 2 KiB (a
hybrid one is about 1.4 KB). A server that drops `pq` from the listing changes the transcript, so the codes don't
match, and N would refuse the classic answer anyway. A trusted device made before #129 can't link a new one: it
doesn't know the format-2 commitment, so it reports a mismatch; update it first. Servers upgrade before devices
send `pq` (an older server refuses the field).

Box keys made after a revocation (§7.3) reach N from another device of the account, once N announces itself.

**Moving to a new phone** (#126) is a link followed by a hand-over, with no new wire message. When T begins answering
a request it notes the account's active devices (N can't register before it has the keys). After approving, T calls
`Client::hand_over(approval, wait)`. It refuses an approval only begun. It closes T's outbox, after checking under the
same lock that it is empty, so nothing written later is lost: writes that would sync are refused until the hand-over
fails, or for good. It waits for the one active device of the account that T didn't note (N signing in), and refuses
rather than guess when more than one joined (another device recovered meanwhile: the user revokes the one that isn't
N). It grants N the account box's current key when the box on the server has no grant for N yet, so N reads every
space's history even when the box moved after a revocation. Then it removes T itself (`DELETE /v1/devices/{T}`) and
stops. The server closes the account's other connections (`devices`), so N moves the account's keys on as after any
removal (§7.3, "a device removed by someone else"); a remaining device that sees a newer box than its own takes its
grant before it checks. T watches for the new box without a grant for it and reports whether it saw it. The app wipes
T. The link names N's ephemeral link key, not its device, so T tells N from another device of the account only by when
it joined; binding the link to N's device key would change the link. With the old phone lost, the new one gets the ARK
from a recovery code, a passkey or recovery contacts and revokes the lost phone (`Client::revoke_device`); with all of
them gone too, "start fresh" (§7.3) is the last resort. The C ABI has `METHOD_HAND_OVER` (510); Swift and Kotlin have
`handOver`.

Each step is written once and in order. A request lapses after five minutes, an account has at most three open, and
the request, the approval and every cancel go to the audit log (`device.link.request`, `.approve`, `.cancel`).
Rust: `teisync::link_request` on N; `Client::link_requests`, `link_begin`, `link_approve` and `link_deny` on T.
The C ABI, Swift and Kotlin have the same methods.

*Threat model.* The adversary is the server, or anyone who can sign in as the account but doesn't hold the ARK.

- **A key swap.** To get the ARK, a server in the middle has to swap in its own box key. Then the two devices see
  different transcripts. N fixes its nonce (through the commitment) before it sees T's, and T's is fixed before N
  reveals, so the swap matches the codes with probability 10⁻⁶ per request. A scanned QR code checks `pub_N`
  directly.
- **Approval needs the user.** Someone who signs in without the ARK can open requests, but a trusted device hands
  the ARK over only after the user confirms the codes. The user must compare with the device in their hand, never
  with digits read out by someone else.
- **Denial of service.** A token holder can post a nonce first (write-once) and stall a request, or deny it.
- **Who sees what.** The server sees public keys, nonces and the sealed answer, never a key. N's secrets stay in
  memory and are gone when the request ends.
- **A recording.** Someone who records the exchange and later breaks X25519 still needs the ML-KEM-768 secret to
  open the answer (format 2); a format-1 answer, from a device without an ML-KEM key, gives the ARK to them.

**Trusted contacts** split the ARK among 2 to 8 other accounts, any `t` of whom (2 ≤ `t` ≤ `n`) give it back; fewer
learn nothing about it. Shamir sharing over GF(2⁸) (the AES field) splits the 32 ARK bytes. Each contact's share is a
hybrid wrap (§7.3) to the box key on that contact's card, with purpose `recovery-share` and context
`owner AIK ‖ contact AIK ‖ x ‖ t`. The set (`ContactSet`: owner, threshold, one entry per contact, created time) is
signed by the AIK. The server keeps it as the recovery method `contacts`
(`PUT`/`GET`/`DELETE /v1/recovery/contacts`; the generic route refuses that method). It takes the set only when the
pinned identity signed it and every contact is another registered account, at most 16 KiB. Re-pinning deletes it
with the other recovery rows.

Getting the ARK back runs the link exchange once per contact, between the owner's new device N and the contact's
client C (`/v1/recovery/asks`, each with its own bearer token):

1. N fetches the set and, while on a call with a contact, opens an ask to that contact's AIK: a random id, a fresh
   box key with its ML-KEM key, and the commitment, as in a link.
2. C lists asks to it, posts its nonce, and gets the ask with the owner's set. Only the contact asked may challenge
   and answer, and only the owner may reveal.
3. N reveals its nonce. The server and C check it against the commitment.
4. Both show the six-digit code. The owner reads it out on the call, and the contact approves only when it matches
   the code on their own screen.
5. C opens its share from the set (with the root box key, or a later box key its ring holds). It posts a
   `ShareAnswer`: the share in a hybrid wrap to `pub_N` and `pq_N` with purpose `recovery-share-answer` and context
   `transcript ‖ owner AIK`, signed by C's AIK over the transcript under `recovery-share-answer-v2` (format 2). The
   server takes it only when that signature is the contact's pinned identity's and the wrap is hybrid. An ask from
   a device without an ML-KEM key gets a format-1 answer (HPKE, signed under `recovery-share-answer`), as a link
   does; N refuses a classic answer. As with a trusted device, a contact whose client predates #129 can't answer
   a new device's ask (it reports a commitment mismatch): the owner asks the contact to update first, or asks
   another contact.
6. N opens each answer, checks it came from the contact it asked, and with `t` shares rebuilds the ARK. It keeps the
   ARK only if the AIK it derives is the set's owner.

An ask lapses after ten minutes, an account has at most eight open, and each step is written once. The ask, every
answer and every end go to the audit log (`recovery.contacts.ask`, `.answer`, `.cancel`). Rust:
`Client::save_recovery_contacts(cards, t)`, `recovery_contacts`, `delete_recovery_contacts`, and on the contact's
side `recovery_asks`, `recovery_ask_begin`, `recovery_ask_approve` and `recovery_ask_deny`.
`teisync::contact_recovery(url, token)` gives N a `ContactRecovery` (`ask`, `code`, `collect`, `finish`). The C ABI,
Swift and Kotlin have the same methods.

*Threat model.* The same as a link, per share, with these additions:

- **Collusion.** Fewer than `t` contacts, together with the server, learn nothing about the ARK. `t` colluding
  contacts can rebuild it, and that is the trust the owner places in them.
- **The server, or anyone holding the owner's token,** can open asks. A contact gives a share only after the owner,
  on a call the contact recognises, reads the matching code. A contact must never approve on a code sent through the
  app itself.
- **A contact who loses their own keys** (start fresh) can no longer open their share. The owner should save the
  set again with current cards.
- **Who sees what.** The server sees the set: who the contacts are, the threshold, and wraps it can't open. A contact
  learns it was listed only when an ask arrives. It then sees the set too, the other contacts' identities included,
  but none of their shares.

### 7.5 At rest and in transit

- **Device database:** SQLite3 Multiple Ciphers (sqlite3mc) in SQLCipher-v4-compatible mode, with a raw 32-byte key
  from the KeyStore port **[frozen: cipher, page_size 4096, incremental auto_vacuum]**. B1 starts on plain bundled
  SQLite behind the `cipher` feature, which B4 turns on.
- **Transport:** TLS 1.3 only. Tokens are sent in `Hello`, never in URLs. DPoP binding is optional. rustls on
  aws-lc-rs everywhere (SDK and server; `ring` is gone from the build): the key exchange offers the hybrid
  post-quantum group X25519MLKEM768 first and X25519 beside it, so a recorded session can't be opened later by a
  quantum computer, and a server without it costs no extra round trip. The server terminates TLS itself when
  `[tls]` is set (certificate files reloaded while running; handshakes off the accept path, 1024 at once, 10 s
  each); otherwise the proxy in front does, and should be configured the same way.
- **Server:** private spaces are ciphertext. Readable spaces rely on the database's own encryption at rest, except the
  fields the schema marks `server_encrypt` (§5.1), which the server seals itself.

### 7.6 Message franking

A recipient of an end-to-end encrypted message can report it, and the operator can check that the reported text
is what that account sent in that space, without the server reading any message (Facebook's message franking; the
shape the IETF MIMI work proposes for MLS).

- **Sender.** The collection has a franking field (`commitment = { tag = 3, type = "bytes", franking = true }`; at
  most one per table collection). The app writes a fresh opening key `k` (32 random bytes,
  `teisync::franking::opening_key`) into the encrypted record and `c = HMAC-SHA256(k, plaintext)`
  (`teisync::franking::commitment`) into the franking field. Sealing a change that writes the field puts
  `record ‖ c` (16 + 32 bytes) in the header's `ext[1]`, authenticated with the header.
- **Server.** For private spaces of the kinds in `[franking] space_kinds` (off by default), it computes on accept

  ```
  tag = HMAC-SHA256(secret, "teisync/franking/v1\n" ‖ c ‖ space ‖ sender ‖ record)
  ```

  with the ids as their 16 raw bytes and `sender` the account of the device that pushed the change, and stamps it
  on the change (`stamps[1]`). The tag is stored with the change (after the sealed change in the body), served
  with it on every pull, and put in the change's `change.accepted` event (`record`, `franking.commitment`,
  `franking.tag`, hex). A slot that isn't 48 bytes is refused (`invalid`); stamps a device sends are dropped. The
  secret (32 to 256 bytes, `TEISYNC_FRANKING_SECRET` by default) is shared with the operator's backend only.
- **Recipient.** Opening checks that the body writes `c` to that record, so a sender can't tag one text and show
  another. The device keeps the commitment and tag by record (`Client::franking(space, record)`). The app should
  also check `c` against the text and `k` it shows; a message without a tag can't be proven.
- **Report.** The reporter's app sends the operator's backend the plaintext, `k`, `c`, the tag, and the space,
  sender and record ids. The backend checks, in constant time, `HMAC-SHA256(k, plaintext) = c` and the tag
  formula above with its copy of the secret. Both must hold. Test vectors (`crates/crypto/src/franking.rs`):
  secret `"s" × 32` (ASCII), `k = 00 01 … 1f`, plaintext `"see you at the pass"`, space
  `0193f6a2-7c1e-7d3a-9b1f-2c4d5e6f7a8b`, sender `…7a01`, record `…7a02` (same prefix) give
  `c = 99771cf5e0638b671b0be359e18c93c784bd0cd0a1c56876e3273cfb4b82802e` and
  `tag = 4d58696415d7d6ca953fb537d80e716f06be79785bc17478b95fbc4713f04862`.
- **What it shows.** The server learns which records are franked and their commitments, which say nothing of the
  text without `k`. Tags of changes dropped by log retention (§6.5) are gone with them. Rotating the secret makes
  older tags unverifiable unless the backend keeps the old secret for them.

---

### 7.7 Server-side field encryption: keys and formats

In readable and server spaces the server can seal chosen fields in its own database, with keys it can destroy (the
schema's `server_encrypt`, #171). It protects what the server stores (the database, its backups, a stolen disk), not
the data from the server, which holds the keys while it runs. Private spaces (§7.2) are the way to keep data from the
server. Formats: `teisync_crypto::field`. Key backends: `server/fieldkeys`.

- **Keys.** One per scope: a space, or a subject (a person) across a tenant's spaces. A key's name is
  `tenant (16) ‖ scope code (1: 1 space, 2 subject) ‖ scope id (16) ‖ generation (4)`. Generations count from 1; a new
  one is made only after the one before was destroyed.
- **A sealed value** is `"tsf" 0x01 ‖ scope code ‖ scope id ‖ generation ‖ nonce (24) ‖ ciphertext`, with
  `XChaCha20-Poly1305(HKDF(key, "teisync/v1/field/value"), nonce, padded value)`. The nonce is random. The associated
  data is `"teisync/v1/field/value" ‖ key name ‖ space ‖ collection ‖ record ‖ field tag`, so a value copied to another
  place doesn't open. Values are padded to a multiple of 32 bytes.
- **What a destroy removes is never in the sync database**, since a database backup would bring it back. A
  `FieldCipher` makes, opens and destroys keys somewhere else:

  | Backend | Where a key lives | A destroy |
  |---|---|---|
  | `KeyDir` (local) | a file per key in a directory, sealed under a master key the operator holds (`HKDF(master, "teisync/v1/field/wrap")`, the key's name as associated data) | leaves a mark, then deletes the file; the mark stays, so the key is never made again |
  | `KeyDir` + `AwsKms` (`store = "aws_kms"`) | as `KeyDir`, each file sealed by a symmetric AWS KMS key (`Encrypt`, with a hash of the key's name as the encryption context) instead of a master key. A KMS key per subject would cost and wait too much to destroy | as `KeyDir` |
  | `OpenBao` (`store = "openbao"`) | the sync database keeps the key wrapped by a transit key of its own (`aes256-gcm96`, the key's name as associated data), which never leaves OpenBao or Vault | makes an empty `<name>-destroyed` transit key as the mark, then deletes the transit key |

- **What bounds a destroy:** a backup of the key directory (or a snapshot of OpenBao) holds keys; after restoring
  one, `teisync-server destroy-field-keys` destroys again what the database marks destroyed. Back it up apart from the database, and keep
  those copies only as long as a destroyed key may linger. Losing the directory loses every encrypted field.
- A key that is missing without a mark is an error, never taken for destroyed: the server was started with the wrong
  directory, or with an old copy of it. A file marks the directory itself, so nothing is made or destroyed in the empty
  mount point of a volume that went away.

### 7.8 Signed records

A record can carry its author's signature for as long as it lives: through snapshots and compaction, a move to
another space, an export and a local copy. A workshop's service entry still shows who wrote it after the bike is sold
(#168, Teiride G12). Formats: `teisync_crypto::signed`. On devices: `teisync_client::signed`, `Client::verify_record`.

- **Schema.** A table collection sets `signed = true` and declares one live `bytes` field with `signature = true`
  (merge `immutable`, the default for it; not `local`, `franking`, `exposed`, `server_encrypt`, in a `merge_group`, or
  with its own visibility). A signature field is only in a signed collection. Evolution: turning `signed` on or off
  needs care (`collection_signed_changed`); a field never becomes or stops being the signature in place
  (`field_signature_changed`, breaking).
- **Signing.** When a device creates a record of a signed collection, the store signs in the same write and puts the
  bundle in the signature field, part of the create. No new op, field state or wire variant: it is a `bytes` value.
  Apps never write that field, in a create or after (`invalid`), and a device without keys (no `Config::account`)
  can't create there (`invalid`). Copies the store makes (a move's create, an import, a copy to a local space) carry
  the bundle as it is and sign nothing.
- **What is signed** (the canonical record): the collection id, the record id, the create's time (its HLC's
  milliseconds) and, for each field the create wrote that a signature covers, the value the record shows right after
  the create (a set's elements once, in their canonical order; a counter's total). Each value is its canonical
  encoding, protobuf `ValueMsg` (maps sorted by key). A signature covers every synced field of the record other than
  itself, except `local` fields, fields with their own visibility or a restricted `read` group, `server_encrypt` fields
  and sensitive or secret ones (`c3`, `c4`, §5.1): `Field::signable`. The bundle carries the signed values in clear to
  every reader of the record and to events for the app's backend, so those would show a reader a value hidden from it,
  or put a sealed or sensitive value where it may not go. The space is not signed, so a moved record keeps its
  signature.

  ```
  body   = postcard { collection u32, record (16), signed_ms u64, fields [(tag u32, ValueMsg bytes)] sorted by tag }
  sig    = Ed25519(device signing key, "teisync/v1/sig/signed-record" ‖ 0 ‖ body)
  bundle = "tsr" 0x01 ‖ postcard { body bytes, device certificate bytes (§7.3), sig }
  ```

  Test vector (`crates/crypto/src/signed.rs`): account root `01 × 32`, device seeds `02 × 32` (signing) and
  `03 × 32` (box), device `04 × 16` certified at `1700000000000`, record `05 × 16` of collection 7 signed at
  `1700000000123` with tag 1 = `10 07` and tag 2 = `2a 02 68 69` give
  `body = 0705050505050505050505050505050505fbd095ffbc31020102100702042a026869` and
  `sig = 60ca1cba5e657eb41238d3be4c9671010f3b9b25010a3d1b26cea1c1763ce1d36c5c976b830db105e803dc1bea484d2387878c3541f7cff0e4911c13439d480e`.
- **Later edits** don't sign again. A signature vouches for what its author created. Re-signing would replace the
  workshop's signature with the owner's, and the server can't refuse edits in private spaces. The check compares the
  signed values with the record as it is.
- **Checking** (any device, no key, no network). The certificate in the bundle must verify under the account identity
  it names, the signature under the certified device key, and the bundle must name this record and collection. Then:
  `intact` when every signed field still holds its signed value, `edited` (with the changed fields) when one changed,
  `invalid` when any step fails, and `unsigned` when the collection isn't signed or the record has no bundle (created
  before the collection was signed, by an app on an older schema, or by the app's backend). Turning signing off
  retires the signature field (a live one needs `signed = true`). Only `intact` verifies.
  The result names the device and the account identity that certified it, the time and the signed values. Whether that
  identity is the workshop is the app's check, against an account card it trusts. A tenant attestation key for verified
  businesses is #168 part 2.
- **Only the create writes it.** The signature field must hold the stamp of the record's create; otherwise the check
  says `invalid`. A writer of the space can't forge another's signature, but a modified client can write the field
  with an earlier stamp (it merges `immutable`) to take a signature away or put one back: readers then see `invalid`,
  never `unsigned` or `intact`. One that creates the record again, with an earlier stamp and a bundle of its own over the
  same values, does read `intact`, but under its own identity: apps trust a signature by whose it is.
- **Limits.** The server checks nothing: it can't read private spaces, and in readable ones a bundle is a `bytes`
  value. A bundle is about 1.5 KB plus the signed values, since a certificate carries its ML-KEM key. Revoking the device
  or moving the account to a new root key later doesn't touch past signatures: a signature says what the device signed
  at its time. A record two devices create with one derived id keeps the earliest create's bundle (`immutable`), and
  the other create's values show as `edited` where they won.

---

## 8. Server

### 8.1 Shape

```
teisync-server (one binary; roles: api, gateway, worker; any mix per node)
 ├─ server-core    push / pull / bootstrap / streams logic, generic over SyncStore + Bus + BlobStore (no HTTP types)
 ├─ server-http    axum routes, WebSocket gateway, auth middleware, admin API, health, metrics
 ├─ auth           JWT/JWKS (any OIDC issuer), static keys for development, optional DPoP; tenant config
 ├─ storage        SyncStore trait + conformance suite;
 │                 backends: postgres (first), mysql, sqlite (self-host, tests), kv (any ordered transactional KV)
 ├─ bus            Bus trait: memory (single node), valkey (default cluster), nats
 └─ blobstore      BlobStore trait: S3-compatible, filesystem
```

- Nodes are stateless with no sticky sessions. Each socket has a queue bounded in frames and bytes; a device that
  leaves it full is closed as too slow and catches up by pulling when it reconnects (§8.4). A connection that falls
  behind on the bus gets a `Poke` instead of the events it lost.
- **Access changes reach open connections.** Each connection follows its account's bus topic, which carries the
  account's key events and signals: a membership change (admin API, key events, a new space) makes the account's
  connections on every node join or leave the space's topic at once, and removing a device closes its connections
  and refuses its next handshake. A connection that lost account events re-reads its spaces from storage.
- **Open devices hear about their spaces.** When an account joins or leaves a space, or its role or a space's
  status changes, its connections get a new `Welcome` with the whole list of spaces (the same message as at the
  handshake; changes close together cost one message, at most one a second). So `Client::spaces` is right without reconnecting,
  and a device drops a space it no longer has at once (§8b, "Spaces the account lost").
- Server code uses static dispatch (`ServerCore<S: SyncStore, B: Bus>`). `main` picks the concrete types from the
  configuration.
- **Observability:** `tracing` with OpenTelemetry and Prometheus metrics. Never field values. Never ids as metric
  labels. Today: `/metrics` (OpenMetrics text) on a separate listener; `/healthz` (process) and `/readyz` (storage
  answers and not draining; the bus is reported, not required, so a Valkey outage takes no node out of its load
  balancer) on both listeners, and `teisync-server probe [addr]` asks `/readyz` for container health checks in
  the distroless image (nonroot, read-only, amd64 and arm64); connections, frames, requests and their latency, pushed changes by outcome,
  bus lag and publish failures, storage latency and failures per call (`MeteredStore` wraps any backend), errors
  sent to clients by kind, HTTP requests by route template, file transfers, the database's size (sampled
  through `SyncStore::storage_size`: catalog statistics on Postgres and MySQL, counts on SQLite), and push
  notifications (queued, each push by sender, class and outcome, send and delivery latency, give-ups, and the
  backlog and scheduled timers sampled through `SyncStore::notify_stats`). Each connection
  logs inside a `conn{id}` span and each HTTP request inside `http{request_id}` (the client's `x-request-id` when
  sane, echoed back). Logs are text or JSON lines. What logs and spans may carry goes by field class (security model
  §6.9).
- **Timeouts and shutdown:** a sync connection must say `Hello` within 10 s and is closed after 90 s with nothing
  from the device; an HTTP API request has 30 s; a TCP connection with no bytes either way closes after 120 s. On
  SIGTERM the server reports not ready, optionally waits for load balancers, stops accepting, sends every device
  `Error { kind: retry, retry_after_ms }` (spread over 0.5 to 3 s) and WebSocket close code 1012, and waits up to
  25 s for connections and requests to finish. All of it is configurable (`[timeouts]`, `[shutdown]`).
- **Admin API** (`/v1/admin`, bearer token): create spaces, set members, write as the server, publish windows,
  plus list spaces and members a page at a time, export a space as JSON lines (space, members, changes up to the
  head, records, then an `end` line with counts; bodies in base64) or, with `?format=zip`, a readable or server
  space as the person's readable copy (§8b; 409 for a private space), delete a space (one transaction across every
  table, then the files no other space holds; open connections leave it at once), and empty Trash (tombstones
  whose deleting change is older than N days and still in the log). It also reads a series by range
  (`GET /v1/admin/spaces/{space}/series/{collection}/{parent}?from=…&to=…&limit=…`, §9b) and appends a chunk to one
  (`POST` on the same path). Every change, every export, every records read answered and every series read or
  append goes to the audit log (`admin_audit`, both backends) with the request id; `GET /v1/admin/audit` pages it.
  The log records what was done and where, never record values. A member's delete of a private space (§7.3) is
  recorded too, as `space.delete` with `"by": "member"` and the account, and writes the same `space.deleted` event
  as the admin API.
- **Space status** (§14.1 G9): `PUT /v1/admin/spaces/{space}/status` with `{"tenant", "status"}`, where `status` is
  `active`, `read_only`, `frozen`, `archived` or `deleting`. Audited as `space.status`, with a `space.status` event
  (`status`, `before`).

  | Status | Meaning |
  |---|---|
  | `active` | Takes writes |
  | `read_only` | Readable, no writes |
  | `frozen` | Locked by the app's backend, for now |
  | `archived` | Kept for history |
  | `deleting` | Will be deleted: the backend deletes it once its grace period ends, or makes it active again |

  Only an `active` space takes writes to its data: changes, files, the admin API's own writes, and notifications
  sent by members. Members still read it in every status, and its membership still changes (a member can be removed
  from an archived space, and its key log goes on). The statuses other than `active` are enforced alike; which one
  it is tells the app what to show. A device keeps the changes and files it made meanwhile: the
  server refuses them for now, not for good, and they go up when the space is active again. A file can be released in
  any status.
- **Member states and expiry** (§14.1 G9). A membership is `invited` (private spaces), `requested`, `active`, `left`,
  `removed` or `banned`.
  - **Asking to join.** A signed-in account asks to join a readable or server space with
    `POST /v1/spaces/{space}/requests` (`Client::ask_to_join`; 202, or 200 when it is in already). That stores a
    `requested` membership without a role: it reads and writes nothing, and the backend hears of it as `member.changed`
    and decides through `PUT …/members`. A private space takes invitations and invite codes instead.
  - **Banned** is removed and kept out: the account can't ask again, and a ban in a child keeps a member of the parent
    out of it, and it can't call a server space's mutations or read its streams for anyone. The admin API sets
    `"state"` on a member: `active`, `removed`, `requested` or `banned`. Asking and expiring change a membership only
    if it is still as read (`SpaceUpdate::expect`), so they never undo an approval, a ban or an extension.
  - **Expiry.** `"expires_ms"` on an active member in `PUT …/members` ends the membership then (a support grant, a trip
    circle); `null` takes it off, and a change of state drops it. Every node checks every 2 s and removes what has
    passed, with a `member.changed` event whose `cause` is `expired`, and the account's connections leave the space.
    `GET …/members` shows it. Private spaces have no expiry: their members are in a signed log the server can't write.
- **External membership** (§14.1 G9). A space kind declared `members = "external"` takes its members only from an
  authority outside teisync (an organisation's identity service). It posts a [CloudEvents](https://cloudevents.io)
  batch to `POST /v1/admin/membership/events` (admin token): each event of `type` `teisync.member.set`, `subject` the
  space, a `sequence` 1, 2, 3… per `source` and space, and `data` `{"tenant", "subject", "issuer"?, "role", "state"
  (active, removed, banned), "expires_ms"?}`.
  - **Ordered and idempotent.** An event applies only as the next of its stream, in the transaction that sets the
    membership (`membership_feeds` keeps the last number). One applied before answers `duplicate`; one past the next
    answers `out_of_order` with the `expected` number, and the authority sends from there. One in its place that
    can't apply (an unknown subject, a bad role) is refused and still takes its place. Other streams go on.
  - **Nobody else.** For these spaces `PUT …/members` answers 409, creating one with members 400, and asking to join
    403, and so do giving them a parent (409) and making one private (400). Erasing an account only ends its
    membership of them, never deletes them. Each change writes `member.changed` with `cause: "external"`, and the batch
    is audited as `members.feed`.
- **Parent spaces** (§14.1 G9/G22). A space can have one parent (`parent` when the admin API creates it, or
  `PUT /v1/admin/spaces/{space}/parent` with `{"tenant", "parent"}`, `null` for none; audited as `space.parent`, with
  a `space.parent` event carrying the new `parent`).
  - **Members.** The parent's active members are active members of the space, with the role number they have in the
    parent. A member's own active row in the space wins, which is how one gets another role there. Any other row of
    its own (left, removed) doesn't keep a member of the parent out. Invitations aren't inherited, and a space's own
    members aren't members of its parent.
  - **Nothing is copied.** Storage works it out on each read (`membership`, `members`, `account_spaces`), so joining a
    family with fifty bikes is one row, and it can't go stale. `GET …/members` and the export list a space's own
    members.
  - **Live.** A membership change in a parent, and a new or cleared parent, make the connections of those concerned
    join or leave the children at once. Events report the change that was made (`member.changed` in the parent,
    `space.parent`), not one per child.
  - **One level.** A parent has no parent itself, so a membership check stays at most two lookups. Storage refuses
    anything else, and a parent that doesn't exist.
  - **Deleting** a parent leaves its children without one, with their own members only. Erasing an account deletes
    the children nobody else is in with the parent.
  - **Quotas.** Spaces an account is in only through a parent don't count towards how many it may make.
  - **Upgrade.** A `parent` stored before this only named another space, unchecked. The migration clears it, so no
    space opens to anyone by upgrading; set it again.
  - **Private spaces** get a parent from an admin's device (§7.3), never from the admin API: the server has no key to
    wrap theirs with. Their parent is private too.
- **Authors** (G1, §14.1; #156). A record's `created_by` and `updated_by` are the accounts of the devices of its
  `created` and `updated` stamps. `updated_by` is the account of the newest stamp of any op applied to the record,
  whether or not that op won its field: the last writer. Nothing new travels in a change or a record:
  - **Readable and server spaces:** the server binds a device to the session's account in a space when it first
    logs a change of the device's there (`space_authors`). It refuses changes from a device bound to another account
    in that space or any other of the tenant, and from the server's own device id. A device that wrote in a space
    before the server kept bindings is bound there only when its registered certificate is the account's; otherwise
    its records name no author. Erasing an account points its bindings at the nil account: its records name no
    author, and its device ids stay taken. Members list the bindings at `GET /v1/spaces/{space}/authors`
    (`{"authors": [{"device", "account"}], "next"}`); devices ask for those they lack after changes arrive, keep
    them, ask again about a device the server didn't know once it writes again, and name their own writes at once.
  - **Private spaces:** the identity key whose device certificate the reader verified in the key log; the server's
    account ids aren't attested there. The sealed header names the device already, so the server learns nothing.
  - Devices show them on rows (C ABI `Row.created_by`, `Row.updated_by`: 16 bytes for an account, 32 for an
    identity) and in export lines; the read API and the server's exports show account ids.
  - **Leaving with one's records** (`Client::leave_with`, C ABI 330). A device operation, not a wire op:
    - It moves the live records of `from` whose `created_by` is this account to `to`, about 200 records at a time
      and in changes that fit the server's limits (§8.4). Each becomes a create with the same id and its values as
      merged (other members' edits included), and a `Move` tombstone in `from` names `to` (§4.6).
    - A record goes with those its strict refs lead to (through redirects too, §4.3) or after them, so refs between
      moved records come along; only a ref that leads to no live record in `to` is left out (§4.2).
    - Records others created stay, and so do kv entries and series chunks. Only records the device holds move.
    - A record `to` already has gets only the values it lacks, so a call cut short finishes on the next one without
      writing anything twice. A register tells by its stamp which side wrote last. For counters and sets the devices
      of the account keep what the move's changes brought to each record, and only what `from` counted, added or took
      away beyond that goes over: what anyone does to the copy stays. A copy that was put in Trash stays there and
      its record leaves `from` all the same, unless the record was written in `from` later; a record that once moved
      from `to` to `from`, by way of other spaces or not, comes out of Trash with what it has in `from`. An element
      `from` has never heard of stays, as another device may have copied it before its change in `from` went out; a
      count has no such mark, so one that arrives in the copy first is taken back off it. A copy nothing is kept about
      (an older build made it, a snapshot brought it, or the record came back to `to` and another device copied it
      there) is brought up to date as older builds did, in every round: its counts become those of `from`, also where
      someone counted on the copy, and it gets the elements it lacks, but none is taken out. The rest holds for a call
      an older build began, too: it wrote null for a strict ref to a record of a later change, and the next call writes
      the ref, unless someone cleared the field in `to` since.
    - Nothing is written before the device is connected and has read both logs up to the head the handshake listed:
      a copy made without what the account's other devices moved and wrote would win over it. What a copy already in
      `to` lacks goes with the stamp it has in `from`, so a later edit in `to` that this device hasn't heard of yet
      still wins.
    - The copies go first, and the server takes them, before the tombstones; a refused copy (the leaver may not
      write `to`, or one record is too large for a change) stops it with the records still in `from`. A refusal stops
      later calls only while its records are missing in `to`.
    - The app may go on writing in `from`. A record gets its tombstone only while copying it again would add nothing,
      both looked at under one lock, so what was edited since is copied again and what is new comes along, in up to 20
      rounds; what was written to a record after it left is brought over too (fields and map keys, not counters and
      sets). An app that keeps writing faster than that stops the call with work left (`pending`).
    - It then leaves `from` when it is private and nothing was refused. The check that nothing of the account's own is
      left there also closes the space to writes on this device until it is out. What another device of the account
      writes there and this one hasn't heard of by then stays behind, or is refused and shown on that device. A field
      set in `from` before the record was copied that arrives after loses to the copy, whose write is the later one
      (counts and set elements do go over). A readable space's membership belongs to the app's backend.
    - Once the server is asked to take the account out, `from` stays closed on this device until the outcome is known:
      the answer, or, when none comes (a timeout, a cancelled call, a broken connection, a restart), the server's next
      list of the account's spaces, for which the device connects anew. A request that never went out (no connection
      could be made) or was refused opens it at once. Of two calls at once one asks, and the other waits for it.
    - A change that is refused because it points a strict ref at a record of a change still waiting goes again behind
      that one: a part of a move or an import, what the app wrote under its records, and what it wrote under those.
      Where two parts point at each other, or one at a later one, they are cut into changes anew, together and in the
      order of their refs. Nothing goes again more than 16 times: it is listed under "Couldn't sync" then. The refused
      change is undone and what goes in its place written in one transaction, so a move never finds half of it. What
      goes again has a new change id, as the server has answered the old one. So an app that keeps the id a write
      returned matches by record, or reads the pending changes and "Couldn't sync" afresh before it acts on ids.
    - Files attached to moved records stay held by `from` alone: once out of it, the leaver can't download them until
      `to` holds them, which nothing does yet.
- **Read API.** Readable and server spaces' records, one collection a page at a time, decoded by the schema, for
  callers that aren't syncing devices. Two routes:
  - **Members:** `GET /v1/spaces/{space}/records/{collection}?after=…&limit=…&deleted=…`, with the account's own
    token and under the HTTP rate limit. It serves the app and anything acting with the user's token, such as an
    on-device AI or MCP tool.
  - **The app's backend:** `GET /v1/admin/spaces/{space}/records/{collection}?tenant=…&…[&subject=…&issuer=…]`,
    with the admin token, for admin, support, export, and server-side AI or MCP tools. Each read is audited as
    `records.read` with the collection, the count and the account read for, never values or the subject.
  - **Fetch by id** (#175, §6.3 load by recency): `POST /v1/spaces/{space}/fetch` with a protobuf `Fetch` naming at
    most 100 records, answered with a protobuf `SnapshotPage`: each record's whole merge state (`plain`, Trash
    included), `removed` for those the server doesn't have or won't show the caller, `snapshot_seq` the space's head
    before they were read, and in `kv_changes` the changes holding the chunks of the series they own. A record
    comes with its whole series or not at all, the ones its redirects lead to as well. At 8 MiB the answer stops with
    `has_more`: records in neither list are to be asked for again (only the first, with those, may go past the 8 MiB). The members'
    route's checks and refusals; devices take back what they evicted for its age with it. In a private space it
    takes `month_buckets` instead of records (at most 100, each 16 bytes: a month blinded with an epoch's key, as in
    a sealed header's months index, §7.2) and answers with one page of the sealed changes whose months index names one
    of them, in `SnapshotPage.changes` (field 12) in log order, after the seq in `page_token` (8 bytes, big-endian), at
    most `limit` (500) and 4 MiB, `has_more` and `next_page_token` for the next page, and `snapshot_seq` the head
    read first. Only a member who may read the space; records of a private space are refused (409), buckets of
    another space too (400).
  - **Search** (#185, §14.2 B6): `GET /v1/spaces/{space}/search/{collection}?q=…&limit=…` and
    `GET /v1/admin/spaces/{space}/search/{collection}?tenant=…&q=…[&subject=…&issuer=…]`, with the same readers,
    checks and refusals as the routes above: the records holding every word of `q` in the collection's `fts`
    fields, best first, `{"collection", "as_of", "hits": [{"score", "record"}]}` (at most `limit` and 8 MiB of
    records, so a list may be short though more match); 400 for a collection the server
    searches nothing of. Admin searches are audited as `records.search`, without the search text.

  Who sees what:
  - **An account** (its own token, or the backend's read with `subject`, *on behalf of* it) must pass
    `Access::can_read` (an active member by default). It then sees only the records `Access::can_read_record` lets
    through. The default lets every record through; apps override it for rules per collection or per record (an
    owner field). This is row-level security as an `Access` hook, the same on every backend, with no SQL policies.
  - **The backend without `subject`** reads every record.

  What each route answers:
  - **Collections:** `collection` is a schema name or id. Only table and append collections can be read: key-value
    and series data live in the log (400). An unknown space or collection is 404.
  - **Pages:** pages are in record id order, 100 records by default and at most 1000. `next` is the cursor. A page
    may come back short while `next` is set, when records were left out or are large (§8.4). Tombstones come only with `deleted=true`.
  - **Records:** each record is `{"id", "seq", "deleted", "created_ms", "updated_ms", "created_by", "updated_by",
    "fields"}`, with fields by name and values as the admin API writes them. `created_by` and `updated_by` are the
    accounts behind the create stamp and the newest stamp (below), `null` when unknown.
  - **Refusals:** a private space is 409, since its records are sealed, and so is a collection the schema marks
    `privacy = "private"`. A space that syncs by rules is 403 for an account, because its streams decide what each
    member holds; the backend can still read it whole.

  Visibility (§6.3.2) applies to an account's read: it gets only the records its role and the records' subjects let
  it see, without the fields it may not see. The backend without `subject` reads everything.
- **Repairing memberships** (`teisync-server repair-members [--dry-run] [config.toml]`, a one-off command). Before
  2026-12-05 the admin API derived account ids from the issuer and subject even for `subject_is_account` issuers,
  so a member added by subject there pointed at an account nobody signs in as. The command reads each such
  tenant's spaces and members. The derivation is one-way, so it derives forward from every account the server
  knows: those with a pinned identity and those that are members of a space. It tries the forms a backend writes
  an id in (hyphenated or not, lower or upper case). A member whose account has no identity and whose id is the
  derivation of exactly one known account is re-mapped. The right account gets the role and state, unless it
  already has a membership of that space (kept as it is), and the wrong id is removed. Both go in one write with
  `member.changed` events and a `members.repair` audit entry. Removed members are skipped, so a second run
  changes nothing. Suspects that trace to no known account are only counted. The command prints a JSON line
  per change and a summary; `--dry-run` writes nothing.
- **Account erasure** (`DELETE /v1/admin/accounts/{subject}?issuer=…[&tenant=…]`), which the app's backend calls
  once its own deletion is final (after its grace period). The subject maps to the account the same way tokens do
  (`subject_is_account` included); without `tenant`, every tenant that trusts the issuer. In order:
  - when the schema has `subject_key` fields, the account's key as a subject is destroyed (§5.1), in shared spaces
    too;
  - every space where no one else is an active or invited member is deleted as above, with its records, log, key
    log and files;
  - in shared spaces the account's membership ends (removed) and what it wrote stays with the space;
  - then, in one transaction, everything kept about the account itself goes: pinned identity, devices, card,
    recovery envelopes, sessions, device links, file quota and the windows published for it. Files it committed
    that shared spaces still hold no longer name it. The `account.erased` event (`account`, `subject`) is written
    in the same transaction;
  - its open connections close on every node.

  The reply is 204 when something was erased and 404 when nothing was (already erased, or never seen), and the
  backend treats both as done. The steps are idempotent, so a repeat after a failure picks up where it stopped. The
  audit log names the account id, never the subject. Private spaces it shared keep their members' sealed data;
  their remaining members rotate the epoch as after any removal (§7.3).

### 8.2 Storage trait

The trait is narrow and batch-oriented, with no SQL assumptions. One space write is: lock, read head and dedupe, then
one commit that assigns `head+1..=head+n` **[frozen: trait surface for third-party adapters]**.

```rust
pub trait SyncStore: Send + Sync + 'static {
    type Write<'a>: SpaceWrite + Send + 'a where Self: 'a;
    fn caps(&self) -> &StoreCaps;
    async fn begin_write(&self, t: TenantId, s: SpaceId) -> Result<Self::Write<'_>, StoreError>;
    async fn changes_after(&self, t: TenantId, s: SpaceId, after: Seq, limit: Limit) -> Result<ChangePage, StoreError>;
    async fn space_head(&self, t: TenantId, s: SpaceId) -> Result<SpaceHead, StoreError>;
    async fn snapshot_page(&self, t: TenantId, s: SpaceId, page: PageToken) -> Result<SnapshotPage, StoreError>;
    async fn membership(&self, t: TenantId, s: SpaceId, a: AccountId) -> Result<Option<Member>, StoreError>;
    async fn outbox_lease(&self, feed: &FeedId, now_ms: i64, lease_ms: i64, limit: u32) -> Result<Vec<OutboxEvent>, StoreError>;
    async fn prune(&self, t: TenantId, s: SpaceId, before: Seq) -> Result<u64, StoreError>;
    async fn series_chunks(&self, t: TenantId, s: SpaceId, series: SeriesKey, after: Option<(u64, Seq)>, limit: u32)
        -> Result<Vec<SeriesChunkRow>, StoreError>;
    async fn months_behind(&self, t: TenantId, after: Option<SpaceId>, limit: u32)
        -> Result<Vec<MonthsBehind>, StoreError>;
    async fn index_months(&self, t: TenantId, behind: &MonthsBehind, through: Seq, rows: &[(Seq, [u8; 16])])
        -> Result<Option<u64>, StoreError>;
    async fn month_changes(&self, t: TenantId, s: SpaceId, months: &[[u8; 16]], after: Seq, limit: Limit)
        -> Result<ChangePage, StoreError>;
    async fn migrate(&self, schema: &ServerSchema) -> Result<(), StoreError>;
}
pub trait SpaceWrite {
    fn head(&self) -> Seq;
    async fn known_changes(&mut self, ids: &[ChangeId]) -> Result<Vec<StoredResult>, StoreError>;
    async fn series_deleted(&mut self, series: &[SeriesKey]) -> Result<Vec<SeriesKey>, StoreError>;
    async fn read_records(&mut self, keys: &[RecordKey]) -> Result<Vec<Option<RecordRow>>, StoreError>;
    async fn commit(self, batch: CommitBatch) -> Result<CommitOutcome, StoreError>;
}
```

| Backend | Head seq | Notes |
|---|---|---|
| Postgres (`tokio-postgres` + deadpool) | `UPDATE spaces SET seq = seq + n … RETURNING` (the row lock orders commits) | Monthly range partitions on `changes`; first-class |
| MySQL 8.0.19+ (`mysql_async`) | `UPDATE … SET seq = LAST_INSERT_ID(seq + n)` under READ COMMITTED; the OK packet returns it | Same tables; multi-row `VALUES` in chunks instead of arrays; MariaDB unsupported (row-alias upserts) |
| SQLite (`rusqlite`) | single writer | Small self-hosts, tests, the simulator |
| **Ordered KV** (`OrderedKv` trait) | `seq` key read and written inside the transaction | One generic adapter maps tables to key ranges (`tenant/space/changes/seq` …). FoundationDB and TiKV for scale; fjall or RocksDB embedded. Needs serialisable transactions and range scans. Redis/Valkey and DynamoDB only with their limits documented |

Lost lock conflicts. Two transactions that lock the same rows in different orders deadlock, and the database rolls
one back (MySQL 1213, Postgres `40P01`; a Postgres serialisation failure, `40001`, is treated the same). The
Postgres and MySQL backends run each of their own transactions through `teisync_storage::retry_conflicts`: up to 3
attempts, waiting 10 to 20 ms before the second and 20 to 40 ms before the third (drawn at random, so the two sides
don't collide again in step). Only a whole transaction the method opens and commits itself, or a single statement,
is run again, and none of them does anything outside the database. A `SpaceWrite` is never run again: its caller
holds it open and has read from it, so a lost conflict there goes up as before. Neither is a lock wait timeout
(MySQL 1205): it has already waited `innodb_lock_wait_timeout` behind a lock held that long. `outbox_ack` and
`outbox_fail` aren't either: they update in chunks outside a transaction, and running the chunks again would count
rows twice. After the last attempt the error goes up as it came, `retry`, so the client backs off as before. SQLite
runs one write at a time and never deadlocks. `teisync_storage_retries_total{op}` counts re-runs and
`teisync_storage_retries_exhausted_total{op}` the ones that still lost.

Series (§9b) add two tables: `series` (tenant, space, collection, parent, chunk number, change seq, bytes) indexes
each change that holds chunks of one series, and `series_deleted` remembers deleted series. A commit's
`NewChange.series` fills the first; `CommitBatch.series_deleted`, applied after the entries, deletes the indexed
changes from `changes`, subtracts their bytes from the space and records the series. Prune drops index rows below
the floor; deleting a space empties both. Trash expiry (§6.5) adds `records_expired` (tenant, space, collection,
record): `trash_page` reads a collection's tombstones, `trash_expire` deletes the ones nothing wrote since and
records them, and `SpaceWrite::expired` says which records a push writes have expired.

kv collections with `log = "latest"` (§5) add `kv_latest` (tenant, space, collection, a 16-byte digest of the key,
the change kept, its stamp, bytes and when it lapses). `NewChange.kv` names the key (`SHA-256("teisync/v1/kv-key" ‖
collection (4, BE) ‖ key)`, first 16 bytes) and the lapse time; a commit keeps the change with the highest stamp
per key (`plan_kv`, the same on every backend) and deletes the others from `changes`, subtracting their bytes,
except the head, which `kv_stale` (tenant, space, change, bytes) remembers until a change follows it. `kv_expire`
drops lapsed keys' changes and stale ones below the head under the space's lock, the soonest first. Prune leaves
each key's kept change and its index row, below the floor too, with its bytes (a bootstrap snapshot sends them,
§6.5; a newer write of the key or its lapse still drops them), finding them by an index on the change;
`kv_page` reads a collection's kept changes by key
digest, a page at a time. `kv_reindex` indexes changes already in the log (a collection switched to `latest`):
under the space's lock, each becomes its key's kept change when it is still there, isn't a losing head, and its
stamp beats the indexed one (`reindex_plan`). Deleting a space empties it.

Load by recency in private spaces (§6.3) adds `change_months` (tenant, space, bucket, change seq), filled by a
commit's `NewChange.months`, and `spaces.months_seq`, the mark of its back-fill: every change up to it is indexed or
carries no months index. A pass (each node's, at start and every hour) lists the private spaces whose head is past
their mark (`months_behind`), reads their log from the mark, and `index_months` adds the missing rows and moves the
mark over what was read, in one transaction. No change is missed:

- Only the back-fill moves the mark, and only over changes it read. A commit leaves it alone, so what a node without
  this build takes stays above it, for the next pass of any node with it.
- Seqs are given and committed under the space's row lock, so once a head is read nothing is stored at or below it
  later, and there is no gap an open transaction could still fill.
- The mark moves only from the value the pass started at, so a crash leaves it at the last step's end, and of two nodes
  at one mark one goes on and the other stops. A step reads at most 64 changes and 4 MiB.
- It is a column of the space's row: any build's delete drops it, a space made anew starts from 0 (a step also checks
  the space's creation time and head), and a restored backup brings back the mark that goes with its log. A space's
  mode never changes.

Server-side field encryption (§7.7) adds `field_keys` (tenant, scope, generation, what the key service needs to open
the key, when it was made, when it was destroyed). `field_key_put` adds a generation once, `field_keys` reads a
scope's, and `field_keys_shred` marks them destroyed and forgets what opened them; a scope that had no key gets a
destroyed first generation, so a server about to make one loses. Rows are never deleted, not with the space or the
account either: they are the record that a key is gone. A restored backup may say a destroyed key is in use; the key
service then says it isn't. `field_keys_shredded` lists the destroyed ones, to destroy again when the key service is
the one that was restored.

Change bodies and records are stored as postcard of the engine types, so an op or field state that a newer server
build stored as what it is doesn't decode on an older build: that node reports the row as corrupt. §4.3's "a
change already in the log with one … is sent on as it is" therefore holds between devices and one server build,
not across a deployment's nodes: every node of a deployment runs a build that knows an op before devices write it
([operations](operations.md#upgrades-and-migrations)). A build reads what an earlier build stored as unknown
(`Op::Unknown`, `FieldState::Unknown`) as the op or state it now knows, as it loads changes and records.

Change capture from an app's existing database (Postgres logical replication, MySQL binlog) comes later, as optional
`source-*` connectors that turn row events into server mutations.

### 8.3 Auth and tenancy

- **Tokens:** any OIDC or JWT issuer. Keys are fetched from its JWKS and cached. Each tenant configures its
  issuers (one or more, say Apple and Google), audiences and claim mapping (`sub` → account). The same subject at
  two issuers is two accounts.
  - **External access tokens** (an app's own identity service, `[[tenants]]`): checked in this order, every
    refusal before a key is looked up when it can be: size (16 KiB); `iss` picks the tenant (and `tenant_claim`,
    when set, must name it); header rules: `alg` in `algorithms` (pin it, say `EdDSA`; `none` and HMAC against a
    JWKS never pass), `kid` present when `require_kid`, `typ` in `token_types` (`at+jwt`, RFC 9068, so an ID token
    can't stand in for an access token); the signature with the key the `kid` names; `iss`, `aud` (one of the
    tenant's), `exp`, `nbf` and `iat` against the server's clock with `leeway_secs` (60 s); `sub` and every
    `required_claims` entry present; the device claim, when mapped, a UUID that must match `Hello`. Keys come only
    from configuration: a header that carries or points to a key (`jwk`, `jku`, `x5c`, `x5u`) is refused, even with
    the right key in it (RFC 8725 §3.10), and so is `crit` (no extensions are implemented, RFC 7515 §4.1.11). `sub` maps to
    the account by the frozen derivation, or is the account id itself (`subject_is_account`, allowed only for a
    tenant's sole issuer, so one issuer can't name another's accounts).
  - **Provider adapters** (#191): `audience_claim` for issuers whose access tokens carry no `aud` (Cognito's
    `client_id`, Clerk's `azp`), `claim_values` for exact claim values (Cognito `token_use`, Keycloak `typ`,
    Supabase `role`), `roles_claim` (a name or an RFC 6901 pointer) into `Principal::roles`, informational for now.
    Keys from one source per entry: a JWKS URL, OpenID Connect discovery (`jwks_uri` from the issuer's
    `.well-known/openid-configuration`, which must name the issuer exactly; read on every key refresh),
    Google's X.509 certificate map (Firebase; RSA only, the certificates' dates unchecked) or static keys; all
    fetched kinds share the JWKS cache rules below. Tested entries per provider are in `examples/auth/`.
  - **JWKS cache:** per issuer, keys by `kid`. Fresh: answered from memory. Stale (past `max-age`, clamped to
    60 s–24 h, or `jwks_refresh_secs`): still answered from memory while one background refresh runs, so no
    request waits on the issuer for a routine refresh. An unknown `kid` (rotation) waits for a refetch, at most
    one per issuer every 30 s, so forged key ids can't hammer the issuer. When refreshes fail the last good set
    serves for `jwks_max_stale_secs` (24 h) past its cache time, then tokens are refused as `retry`: fail closed.
    Bounded: 256 KiB and 64 keys per document, 10 s per fetch, no redirects, `https` only (loopback `http` for
    tests); a broken response never replaces a good set. Nothing here runs on devices: token checks cost a
    device no wakeup.
- **Sessions** (optional, `[sessions]`): so an app needs no auth backend, a device exchanges an issuer's ID token
  once (`POST /v1/auth/exchange`) for a server-signed access token (EdDSA, about 15 minutes, `sub` = the account) and
  an opaque refresh token (about 60 days). Refreshing (`/v1/auth/refresh`) rotates it; a rotated token used again
  ends its whole family (theft detection, as in OAuth 2.0 Security BCP §4.14); `/v1/auth/logout` ends it. The server
  stores only SHA-256 of a refresh token's random part. A session token can't be exchanged for another.
  - **Grace window:** a rotated token's successor is an HMAC of it under a key derived from the session key, so a
    device that lost the answer and sends the old token again within 30 s, while the successor is unused, gets the
    same pair back. Later, or after the successor was used, reuse ends the family as above.
  - **The app's backend removes a device** with `DELETE /v1/admin/accounts/{subject}/devices/{device}?issuer=…&tenant=…`
    (the addressing of account erasure): the same as below, audited as `device_removed`; `204` when removed, `404`
    when the account or device is unknown or already gone, so callers retry anything else. A registered device
    stays removed: a token bound to it is refused on every route from then on, even before it expires (a device
    that never registered a key loses its sessions, and its current access token lapses when it expires).
  - **Removing a device** (`DELETE /v1/devices/{id}`) ends every session bound to it and closes its connections;
    a removed registered device can't refresh or sign in bound to its id again. A member removed from a space leaves
    its live topic at once on every open connection, and the presence it shared there clears.
- **API keys for server devices** (#191): `tsk_<key id>_<secret>` (256 random bits), made, listed, rotated and
  revoked through `/v1/admin/api-keys`, shown once. A key signs in as one tenant's account and device (its `Hello`
  must name that device) on sync and over HTTP; the account's memberships are its space scope, and `read_only`
  limits it to reading frames on sync and to HTTP routes marked as reads. Storage keeps the key id and SHA-256 of the
  secret (`api_keys`; migration 0035 on Postgres and SQLite, 0031 on MySQL), erased with the account. Revoking or
  rotating sends the device a `Reauthenticate` signal: its connections close and sign in again under the key as it
  is now; a key's connections re-sign in hourly regardless. The session exchange takes issuer tokens only, so no
  session outlives a key.
- **Support access** (#191, RFC 8693): the app's backend (admin token) asks to act for a user
  (`/v1/admin/support/requests`: operator, reason, read-only by default, 1 h by default and at most 24 h); the user
  decides on a device with their own sign-in (`GET /v1/support/requests`, `POST …/{id}/approve|deny|revoke`; SDK
  `support_requests`, `approve_support`, `deny_support`, `revoke_support`, C ABI 320 to 323). After approval the
  backend exchanges the request token (`tsr_…`) at `POST /v1/admin/support/token` (grant `token-exchange`, subject
  token type `urn:teisync:params:oauth:token-type:support-request`) for an opaque access token (`tss_…`) acting as
  the user's account and a fresh device of it, until the window ends; `Principal::credential` says `Support { operator }`.
  Over HTTP only the account's data routes take it (the read API and files): never keys, recovery, identity,
  devices, links or contacts, so even write access can't take the account's keys or remove its devices.
  Storage keeps one row per request (`support_requests`; migration 0036 on Postgres and SQLite, 0032 on MySQL), its
  tokens only as SHA-256, and its last use (at most once a minute); every change is one transaction through
  `SupportRequest::apply`. Revoking refuses the token at once and closes its connections (`Reauthenticate`).
- **Spaces and roles** are teisync data. The app's backend can create spaces and manage members through the server
  API.
- Rate limits and quotas apply per tenant, account, device and space. Today (`[limits]`, all with safe defaults):
  GCRA buckets (`governor`, timed by the server's clock) per client address, connection, device, account and
  tenant for pushes, pulls, subscriptions, connects (the WebSocket upgrade per address, `Hello` per device, account
  and tenant), API routes (per address for every route, signed in or not; the other scopes once signed in), the
  admin API (per address), invite-code claims (`[limits.invite]`, one a second per account by default),
  notifications and share-link reads. A request is judged narrowest first (connection, device, account, address,
  tenant) and refused at the first dry bucket, so a client refused at its own scope never drains a bucket others
  share (a request refused at a wider scope has spent its narrower tokens). `[[limits.tenant]]` gives a tenant its
  own rates (every scope but the address). The address is the TCP peer's, or behind `trusted_proxies` the first
  untrusted hop of `X-Forwarded-For` from the right (a hop that doesn't parse stops the walk at the trusted hop
  before it); IPv6 counts per /64; a device counts within its account (so naming another's device id in `Hello`
  drains nothing of theirs); the address scope is off by default, as
  behind an untrusted proxy every request has one address. **Cluster-wide:** with a Valkey bus (and `cluster`, on by
  default), a request the node lets through is judged again against shared buckets of the same scopes but the
  connection, all or none, by one Lua GCRA script (Valkey's `TIME` is the clock; a key lapses once its bucket is
  full again). The node's buckets have the same rates, so they only spare Valkey a call it would refuse. When
  Valkey fails or takes longer than `cluster_timeout_ms` (50 ms), the node's judgement stands and Valkey is left
  alone for 5 s: limits then hold per node, logged once per pause and counted per request in
  `teisync_rate_limit_fallback_total` (never silently open, never an outage of the API). Refusals are counted in
  `teisync_limited_total{op, scope}` and `teisync_rate_limited_total{scope, route}`. Also: the largest frame and change; the spaces an account may create; the file bytes a tenant, a space and an account store (§9; the app's backend
  sets an account its own file quota from its plan through `PUT /v1/admin/accounts/{account}/quota`).
  **Space limits** are a space's plan, set by the app's backend through `PUT /v1/admin/spaces/{space}/limits`
  (`{"tenant", "bytes", "records": {"<collection>": n}}`, replaced whole; `GET` reads them with the bytes stored).
  `bytes` caps the bytes of changes the space stores, in any mode (with `max_private_space_bytes` the smaller
  wins): a push past it waits on the device, nothing lost. `records` caps a table collection's live records in a
  readable or server space (a private space can be held to bytes only, as the server can't count its records): a
  change that would take a collection past its cap is refused for good with `quota` and a message starting
  `limit_reached`, while changes that delete records, or keep the count, always go through, even past a lowered cap.
  Records already stored stay. The backend's own writes (`/changes`) are not limited, but they count.
  **Account limits** are caps summed across the spaces that count toward an account (#265). Each space counts toward
  at most one account, stored on the space: the account that made it from a device, the account of a personal space,
  the one the admin API names (`"account"` when it creates a space; a child space without one takes its parent's),
  and, for spaces from before, the space's only active admin. Role changes move nothing. `PUT
  /v1/admin/spaces/{space}/account` (`{"tenant", "account"}`, `null` for none) moves a space and what it holds. The
  backend sets the caps through `PUT /v1/admin/accounts/{account}/limits` (`{"tenant", "bytes", "spaces", "records":
  {"<collection>": n}}`, replaced whole; `GET` reads them with what the spaces hold, `used`). `bytes` caps the change
  bytes of the account's spaces together, in any mode: a push past it waits on the device. `records` caps a table
  collection's live records across its readable and server spaces: past it, a change is refused for good (`quota`,
  `limit_reached`), as for a space. `spaces` caps how many spaces count toward it when a device makes a private
  space (`quota`, `limit_reached`); the admin API and the personal space aren't held to it. A space's own cap and
  its account's both apply. Storage keeps running totals per account (bytes, spaces, live records per collection)
  in the same transaction as each space's own counters (commit, prune, kv expiry, space creation, move and
  deletion). Every write to an account's totals first locks one row of them, after the space's lock, so there's no
  deadlock and no global lock. A push takes that lock when it judges only if the account has limits, so two spaces
  of one account can't both pass a cap. `POST /v1/admin/accounts/{account}/usage/rebuild` counts the totals again
  from the spaces. Refusals are counted in `teisync_plan_limited_total{scope, limit}`.
  A refused sync request (or `Hello`) gets `Error { kind: quota, retry_after_ms }` and the device closes and waits at
  least that long; a refused HTTP request gets `429` with `Retry-After` and `retry_after_ms` in its body, which the
  SDK keeps (`Error::retry_after`) and the bindings pass on (client.v1 `Error.retry_after_ms`, field 3). A refused
  WebSocket upgrade is a `429` the engine treats as a failed connect (its backoff). Too large a change is rejected
  for good (`too_large`) and the device's other changes go on.

### 8.4 Bounds and back-pressure

Nothing a device or a peer does grows a node's memory without limit. Every queue and buffer has a bound, and what
happens at the bound is explicit: the sender waits (back-pressure), the work is paged, the request is refused with
an existing error kind, or the connection closes with a reason and a metric. Streams and pages are preferred to
buffers.

| Where | Default | At the bound | Setting |
|---|---|---|---|
| A connection's outbound queue | 256 frames and 8 MiB | The connection waits up to 15 s for room; then it closes with WebSocket 1013 and `teisync_connections_closed_total{reason="slow"}`. The device reconnects and pulls | `[connection] send_queue_frames`, `send_queue_bytes`, `slow_send_secs` |
| One socket write | 15 s | Same as above (a device whose TCP window stays shut) | `[connection] slow_send_secs` |
| A connection's inbound queue | 8 frames | The server stops reading the socket: the device waits on TCP | `[connection] receive_queue_frames` |
| Live subscriptions (windows) per connection | 128 | `StreamError { kind: quota }` for the new one; the others go on | `[connection] max_subscriptions` |
| Fingerprints a `Subscribe` may name (`have`) | 1000 (a window's size) | The rest are ignored: those records are sent again | fixed |
| Bus fan-out per topic and node (memory and Valkey) | 1024 events | A subscriber that far behind gets `Lagged` and pokes its device, which pulls from storage; the publisher never waits | `[bus] capacity` |
| A connection's bus and window forwarders | as the outbound queue (frames) | The forwarder waits, so the bus channel above lags instead | `[connection] send_queue_frames` |
| Changes per push (server) | 1000 | The first 1000 are judged in one transaction; the rest are answered `rejected { kind: quota, retryable }` and the device sends them again after its pause | `[sync] max_push_changes` |
| Stored records one push writes (readable and server spaces) | 8 MiB, sized in the database before any is read. Of the records it only points strict refs at, the stored columns are read and not the body, except of rows of 1 KiB or less; one the push writes too is read whole | The changes up to there are judged; the rest are answered `rejected { kind: quota, retryable }` and come in the next push, at once. The first change goes alone up to the limit below, its records read 8 MiB at a time | `[sync] max_push_stored_bytes` |
| Stored records one change writes (a device's, a handler's, the backend's) | 64 MiB, sized before any is read | `rejected { kind: too_large }` for good (`400` for the backend); the device's other changes go on. The app writes fewer records in a transaction. Records it only points strict refs at don't count | `[sync] max_change_stored_bytes` |
| What one commit writes (changes, with what calls' handlers wrote, and the records they leave) | 16 MiB, and 4 MiB a record | A push past it goes a smaller part at a time; a change that is past it alone is `rejected { kind: too_large }` for good | fixed |
| The events a push's changes make | 16 MiB in one commit | The push goes a part at a time; one change's events always go | fixed |
| A pull page (changes, key events, and a snapshot's records) | 500 rows and 1 MiB; a snapshot's up to 8 MiB: what the device's link takes in a quarter of `slow_send_secs`, as the page before it showed, while the memory for reads has room for it at once | Paged: a partial page ends with a `Poke` at the head, so the device pulls again. A single larger change still goes, alone | `[sync] pull_rows`, `pull_bytes` |
| A page of stored rows a read of the HTTP API returns (records, feed events, search hits) | 8 MiB of bodies, and at least one row | A short page; the caller asks for the rest (a search names only its best hits) | fixed |
| A page or a window sent to a device | 16 MiB as a frame before compression, the most a device takes | A page of several rows (changes, a snapshot, a bucket) is cut where the frame is full, and the rest follows; a window is refused with `StreamError { kind: too_large }`, and a smaller one published later arrives on its own. Records the device already holds don't count | fixed |
| Memory for reads, per node | 512 MiB: three quarters for accounts, one for the admin API and exports; 64 MiB per account | A read waits its turn up to 10 s and is then refused, for 5 to 15 s: `Error { kind: quota, retry_after_ms }` over sync, `429` (the account's share) or `503` (the node's) with `Retry-After` over HTTP (`teisync_read_refused_total{scope}`) | `[limits] read_memory_bytes`, `account_read_memory_bytes`, `read_wait_ms` |
| Answers an account's clients haven't taken yet | 17 MiB: two full pages | Its next large read waits its turn as above, however much of its share is free. Pages a device pulls (`pull_bytes`), the admin API and exports aren't held up | fixed |
| Sending the answer of a read over HTTP | 60 s for each started 8 MiB of it, however steadily the client takes it | The connection closes. File downloads and exports have no such time | fixed |
| Account-feed margin | 5 minutes | A handshake lists what moved since this long before the device's cursor (§6.3); it must outlast any write transaction | `[sync] feed_margin_ms` |
| An inbound frame | 8 MiB (64 KiB to 16 MiB) | The WebSocket closes (the frame is never decoded) | `[limits] max_frame_bytes` |
| A change | 1 MiB | `rejected { kind: too_large }` for good; the device's other changes go on | `[limits] max_change_bytes` |
| Ops in a change (a device's, a handler's, the backend's) | 10,000 | `rejected { kind: too_large }` for good (`400` for the backend), before a record is read; the device's other changes go on | `[limits] max_change_ops` |
| A JSON request body (admin, keys, devices, files, sessions) | 4 MiB | `413 Payload Too Large` before the body is read whole | `[limits] max_body_bytes` |
| File bytes through the `fs` store | the size the URL was signed for | `413`; uploads stream to a temporary file (a chunk or manifest must hash to its address, else `400`) and downloads stream from disk 64 KiB at a time, from a `Range` when asked, so no file is held in memory | per URL |
| Files one garbage-collection round looks at | 100, leased for 10 minutes | The next round takes the rest at once; a node that stops leaves its lease to lapse and another retries | fixed |
| Objects per file request | 1000 | `400` | fixed |
| Ephemeral rate buckets per connection | one per space and declared channel | Bounded by the schema: an undeclared channel is refused | schema |
| Rate buckets (address, device, account, tenant) | one per active key, operation and scope | Forgotten once full again (swept every 10 s), so memory follows active clients; in Valkey each key lapses once full | `[limits]` |
| A cluster-wide rate check | 50 ms | The node's own buckets judge the request; Valkey is left alone for 5 s (`teisync_rate_limit_fallback_total`) | `[limits] cluster_timeout_ms` |

**Memory for reads.** A read reserves room before it asks the database: three times what its page may hold (the rows
as stored, decoded, and the answer), or for a window the records of a whole frame, decoded and encoded. Once the answer
is made the room shrinks to its size, and goes back when the socket has taken it, 256 KiB at a time, or the request is
given up. So what a node holds for answers follows neither how many are asked for at once nor how slowly they are read.

- An account's reads, on all its devices and requests, share its part; a read past it waits for the account's own
  earlier ones and holds nobody else up. A pull and a larger read of one account pass each other when both fit its part.
  Accounts take turns, a read each: one whose read got room or gave up goes to the back of the line, so a read comes to
  the front before its wait ends, whatever others ask for. There it gets the memory as it comes back, and is refused
  only when too little does. The admin API's part is its own, so neither it nor the accounts can starve the other.
- An eighth of the accounts' part (48 MiB) is only for the pages a sync connection pulls (changes, key events, a
  snapshot's records: 3 MiB each), which have a line of their own: a device catches up while windows and pages of the
  HTTP API fill the rest. While one of those waits, pulls keep to that eighth. A page of a snapshot trades its 3 MiB for
  24 MiB, and holds up to 8 MiB of records instead of 1 MiB, when the device's link is known to take that in time,
  nobody waits and those are free at once.
- An answer over HTTP has 60 s to go out for each started 8 MiB, after which its connection closes and its room goes
  back. The SDK gives up on a request after 60 s in all, so no app that uses it loses an answer to this. A download of
  a file or an export takes as long as it takes.
- Nobody holds room while waiting for somebody who may need some: a read reserves once, before its first query, and
  holds neither other room nor a database connection while it waits. A window waits beside its connection, one of a
  connection at a time, so what else the device sends is answered meanwhile. When that has to wait itself (a pull for
  its room, a message for a device that takes them slowly), the window steps aside: room that came goes back, and it
  keeps its place in line.
- A handshake's catch-up, a stream's pages and an export are read and sent a page at a time, each in room of its own. A
  device refused on the way comes back after the wait and goes on from the last page it got. A live update that can't be
  read, for want of room or for another reason, is tried again after 1, 2, 4 and 8 s, from the last page sent; then its
  connection closes, so nothing is missed silently. The same goes for a device's ask for a stream. A window waits for
  its room up to 5 min, longer than answers over HTTP may keep it out, before its connection closes. A catch-up or a
  stream that goes on for longer than a second asks storage, once a second at most, whether the device is still its
  account's (and a stream, whether the account's place in the space is what it was), and ends when it isn't, the token
  expires or the server shuts down.
- A fetch by id whose first record's series don't fit an answer sends them in parts of one message, after its length:
  an answer cut short is an error to the device, never a record without the rest of its series.
- A single record larger than a page counts in full once it is read, and other reads wait for it. Background work
  (retention, back-fills, the search build, event delivery) holds a page per task and is not counted, nor are live
  changes waiting in a connection's queue (4 KiB each at most).
- What a push or a write of the backend holds under its space's lock is not counted either and comes on top of the
  memory for reads: the stored records it changes, read 8 MiB at a time, and what its commit and events take (the table
  above), for at most `[storage] max_connections` writes at once.

On the device (the engine and the Rust SDK; the bindings sit on top of them):

| Where | Default | At the bound |
|---|---|---|
| One push from the outbox | 100 changes and 1 MiB of stored bodies | The rest wait for the next push; a single larger change goes alone. The batch stays well under the server's frame limit |
| Ops in one write | 10,000 | The write fails with `too_large` and changes nothing. A move, an import or a copy of more, or of more than 1 MiB as sealed, goes as several changes, each record after those its strict refs lead to, through redirects too (§4.3). If writing one of them fails, those before it stay written, and calling again writes the rest. Records that point at each other in a circle go in one; a circle of more is written in steps where a later set does the same as the create, and refused whole where not (an `immutable` ref, write rules on the collection). A record, or such a circle, that is too large in bytes goes as it is and the server refuses it with `too_large`: its records stay in the source and the target keeps what it had, except that `move_records` leaves records new to the target live in neither space |
| Writes waiting for the background task | one flag per space | Coalesced: "this space has something to push" |
| Ephemeral messages waiting for the background task | the newest per space and channel, 64 channels | A newer message replaces the waiting one; past 64 channels a message is dropped (it would arrive stale anyway) |
| A frame waiting for the connection | 30 s | The connection counts as gone; the engine reconnects with backoff |
| An inbound frame (`WsTransport`) | 16 MiB (the protocol's limit) | Refused as it arrives; the connection drops |
| `Client::changes()` and `Client::ephemeral()` | 256 events per receiver | A receiver further behind gets `Lagged` and goes on from the oldest kept; with no receivers nothing is kept |
| Presence | the latest unexpired message per device, space and channel | Expired messages are dropped as new ones arrive |
| A file chunk or manifest being downloaded | 8 MiB | Refused (no stored object is larger); direct files stream to disk and stop past their size |

### 8.5 Events for the app's backend

Apps run teisync beside their own backend (accounts, business logic). The backend learns what happened in teisync
from **events**, so it can notify, index, moderate, count and audit.

- **Durable outbox.** Every accepted change, membership change (role and state, from the admin API or a private
  space's key log), device registered or removed, and space created or deleted writes its events to the `outbox`
  table **in the same transaction** as the write. An event is never lost and never written for a write that rolled
  back (a refused change, a failed commit, a full `block` feed). A retried push that was already accepted emits
  nothing new.
- **Feeds.** A feed is one consumer: a signed webhook endpoint or a backend that pulls. Feeds are registered in
  storage (`event_feeds`) with a JSON definition and filters: tenant, event kinds (`record.*` matches a prefix),
  space kinds, spaces (ids; up to 100; only with a tenant, as space ids are per tenant) and collections. A space or
  space-kind filter leaves out events about no space.
  A definition with a newer field doesn't parse on an older server, which skips that feed: upgrade every node before
  using one. Each feed gets its own row per event it takes, with its own delivery state
  (`pending`, `delivered`, `dead`), so a slow consumer never holds up another.
- **Content.** Each event is JSON: a unique `id` (UUIDv7, the same across feeds; consumers de-duplicate by it),
  `kind`, `at_ms`, `source` (`device`, `admin`, `server`), `tenant`, `space`, `space_kind`, `space_mode`,
  `collection`, `record` (or a kv entry's `key`), `change`, the actor's `account` and `device`, and `seq` (the
  change's, else the space's head). Kinds: `record.changed`, `record.deleted`, `entry.changed`, `entry.deleted`,
  `change.accepted`, `member.changed` (`member`: account, role, state; `by`: the account that made the change,
  beside the member, when an account did: a member's signed entry in a private space, or the erased account;
  absent for the admin API; `cause: "account.erased"` when an erasure ended it, `"expired"` when its expiry did, `"external"` from the membership feed), `space.created`, `space.status`
  (`status`, and the one `before`), `space.parent` (`parent`, absent for none), `space.deleted`
  (`cause`: `admin`, `member` (an admin of a private space, on its signed word) or `account.erased` (the only
  account in it was erased); `by` for the last two), `device.registered`, `device.revoked` (the
  device's `account` and `device`; `source: "admin"` when the app's backend removed it),
  `account.erased` (`account`, `subject`; §8.1), `intent.queued`, `intent.done` and `intent.failed` (§6.4: `intent`,
  `name`, `version`; `args` when queued, `reason` when failed), `file.added`, `file.released`, `file.removed` (§9; `blob` and `size` only), `notify.sent` and `notify.failed` (§14.2 B6: per recipient and platform once its pushes are final; `notice`, `recipient`, `platform`, `class`, `targets`, `tries`, and for a failure `reason`: `gone`, `refused`, `gave_up`, `no_sender`, or `no_targets` with no platform; `source` `device`, `admin`, or `server` for a scheduled one firing; never the payload, the disclosed fields or a token). Field values (`fields`: the record as of the commit) are included only in readable and server spaces, only for
  collections the feed lists in `values`, never for a collection marked `privacy = "private"`, and not over the size
  limit (`fields_omitted` says so). Fields of class `c3` or `c4` and fields the server encrypts are left out and named
  in `fields_withheld`, since the outbox keeps events in clear (§5.1). **Private spaces emit metadata only** (`change.accepted`: who, where, which
  seq; a franked message adds its `record` and `franking` commitment and tag, §7.6), since the server can't read
  them.
- **Order and leases.** Within a space, outbox positions follow the commit order (the space lock is held while they
  are allocated). A consumer *leases* due events of a feed in position order; a lease skips every event that has an
  earlier pending event of its space that is not due (leased elsewhere, or waiting for a retry). So any number of
  nodes or consumers deliver one space's events in order, never two at once. Leases of one feed are serialised by
  its `event_feeds` row.
- **Bounded storage.** Each feed holds at most `max_pending` undelivered events (a server default, or per feed).
  The server reads the backlog every few seconds; a full feed either misses new events (`on_full = "drop"`, the
  default: counted, logged and exported as a metric) or makes the writes that would emit to it fail with `retry`
  until it drains (`"block"`: nothing missed, devices wait). Delivered events are kept for a retention period, then
  purged; dead ones longer. Deleting a space deletes its pending events with it (deletion is total) and writes
  `space.deleted`.
- **Storage contract.** `create_space_with`, `device_register`, `device_revoke`, `space_delete`, `blob_attach`,
  `blob_release`, `blob_purge`, key appends and commits take the events to write. `outbox_lease`, `outbox_ack`, `outbox_fail` (retry at a time, or dead),
  `outbox_requeue`, `outbox_redo` (dead letters by position, or a replay of delivered ones too, by position range and
  time, a page at a time), `outbox_discard`, `outbox_purge`, `outbox_read` and `outbox_stats` run delivery; `feed_put`, `feed_delete` and
  `feeds` keep the registry. Every backend runs the same conformance cases, including concurrent leases.
- **Webhooks.** Every node runs an event worker. For each webhook feed it leases up to `batch` due events, posts
  them as `{"events": [...]}` (each with its `seq`) and acknowledges them on a 2xx. The post carries
  `teisync-feed: <name>` and the [Standard Webhooks](https://www.standardwebhooks.com) headers, so any of that
  standard's libraries verifies it: `webhook-id` (a digest of the feed and the events' positions, the same on every
  retry of the same events), `webhook-timestamp` and `webhook-signature: v1,<base64 HMAC-SHA256 of
  "<id>.<timestamp>.<raw body>">`. Its key is the decoded base64 of a `whsec_…` secret, or else the secret's bytes
  (give the library `whsec_` and the secret in base64); secrets the server generates are `whsec_` and 32 random
  bytes. The library checks it in constant time and refuses an old timestamp (replay). **Rotation:** after a
  rotation the old secret keeps signing beside the new one for its window (admin API: `keep_old_secs`, a day by
  default, at most 30; configuration: `old_secret` while it is listed), so `webhook-signature` holds one
  space-separated `v1,…` per live secret, the current one first, and a receiver moves to the new secret at its own
  pace; at most four old secrets sign. Feed definitions with these fields don't parse on a server older than this
  one, which then skips the feed: upgrade every node before rotating or turning the older header off. The older
  `teisync-signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">` is still sent, with the current
  secret only (its receivers expect one `v1`, so for them a rotation is a cut), but it is **deprecated**: a feed turns
  it off with `teisync_signature = false`; the default flips to off in the next minor release and the header goes in
  2.0. Anything but a
  2xx (or no answer within `timeout_secs`) fails the whole post: each event is retried after 1 s, doubling, with
  jitter, up to `max_backoff_secs` (a `Retry-After` is honoured), and after `max_attempts` it becomes a dead letter.
  After a failure the feed sends one event at a time until one goes through, so a broken receiver costs one request
  per backoff. A post that went through but whose acknowledgement was lost is sent again when its lease ends:
  delivery is **at least once**, and receivers de-duplicate by `id`. A feed with `format = "cloudevents"` posts a
  [CloudEvents 1.0](https://cloudevents.io) batch instead (`application/cloudevents-batch+json`, an array): each
  element has `specversion` `1.0`, the event's `id`, `type` `teisync.<kind>`, `source` `/teisync/tenants/<tenant>`,
  `subject` the space when there is one, `time` (RFC 3339) and the teisync event, with its `seq`, as `data`. For
  receivers that don't take batches (Knative, Eventarc), `format = "cloudevents_structured"` posts one such event
  per request (`application/cloudevents+json`) and `"cloudevents_binary"` one per request in binary mode: the
  attributes as `ce-specversion`, `ce-id`, `ce-source`, `ce-type`, `ce-subject` and `ce-time` headers and the
  teisync event as the `application/json` body. The signatures cover the body, which holds every value the `ce-*`
  headers repeat: verify, then read the body. The headers and signatures are the same. Each lease's events go out
  up to 16 posts at once, one space's at a time and in order, none started too late to end within the lease.
- **Retention and alerts.** The worker reloads the feeds and counts their backlogs every `poll_ms` (at least 200 ms,
  at most 5 s), deletes delivered events after `retain_delivered_secs` and dead letters after `retain_dead_secs`,
  and warns when a feed fills, misses events, gains dead letters or holds an event older than `alert_after_secs`.
  Metrics, labelled by feed name (operator-chosen, a handful): `teisync_events_pending`, `teisync_events_dead`,
  `teisync_events_oldest_pending_seconds`, `teisync_events_delivered_total`,
  `teisync_events_delivery_failures_total`, `teisync_events_dead_lettered_total`, `teisync_events_dropped_total` and
  `teisync_event_delivery_seconds`.
- **Admin and pull API** (`/v1/admin/events`, the admin token). `GET feeds` lists every feed with its backlog
  (`pending`, `delivered`, `dead`, `oldest_pending_ms`, `full`, `dropped`); secrets are never shown. `PUT
  feeds/{name}` creates or replaces a feed (a webhook given no secret keeps its old one, or gets a new one, shown
  in that answer only); `DELETE feeds/{name}` removes it with its events. Feeds from the configuration file are
  read-only here (409). `POST feeds/{name}/rotate {"secret"?, "keep_old_secs"?}` gives a webhook a new secret
  (generated unless given, and then shown in that answer only); the current one signs beside it for
  `keep_old_secs` (0: a clean cut that also ends earlier rotations' windows, for a leaked secret). `PUT` with a new secret is a clean cut; without one (or the same) it keeps the
  rotation. A feed's listing shows each old secret's `until_ms`, never the secret. A backend pulls a `pull` feed in one of two ways:
  - **Cursor:** `GET {name}?after=&limit=` returns pending events in position order with `next`; the backend
    handles them and `POST {name}/ack {"events": [pos, …]}`. Acknowledged events leave the pending list, so reading
    again from the start never skips one that committed late.
  - **Leases**, for several consumers at once: `POST {name}/lease {"limit", "lease_secs"}` hands out due events
    the same way the worker does (one space's in order, never to two consumers at once); events not acknowledged
    within the lease come again with `attempts` raised.

  Either way delivery is at least once and `id` de-duplicates. **Dead letters** (an API; there is no UI): `GET
  {name}?state=dead` (or `delivered`) lists a feed's dead letters with their `pos` and `last_error`; `POST
  {name}/redeliver` makes them all pending again, or with `{"events": [pos, …]}` the listed ones; `POST
  {name}/discard {"events": [pos, …]}` (or `{"all": true}`) deletes them. **Replay** (webhook and pull feeds alike):
  `POST {name}/replay {"after"?, "until"?, "since_ms"?, "limit"?}` makes the feed's delivered events and dead letters
  positioned after `after`, up to `until` and created at or after `since_ms` (an event's `at_ms`) pending again, with
  no attempts, in position order: at most `limit` (10,000) and no more than the feed's free room (`max_pending`
  less what is pending, as last counted; a full feed answers 409), so a replay doesn't drop new events or hold up
  writes; `next` says where to go on. A replayed event isn't due while a later event of its space is out (leased, or
  waiting for a retry), so one space's events still never go to two consumers at once. Only what retention still keeps can be replayed. A webhook receiver knows its events' `at_ms`;
  positions show in the admin listing and the pull API (webhook posts leave them out: they count the whole server's
  events). Each space's events are still delivered in position order, so a replayed one goes before that space's
  later pending ones. Feed changes, redeliveries, discards and replays are in the audit log (without secrets); reads
  and acknowledgements are delivery and aren't.
- **Configuration.** `[events]` holds the worker's settings and `[[events.feeds]]` the feeds (the secret inline or
  from `secret_env`). At start the server writes them to storage marked `origin = "config"` and removes config
  feeds no longer listed, with their events.

A receiver in Node (NestJS shown; any framework that keeps the raw body works), with the
[`standardwebhooks`](https://www.npmjs.com/package/standardwebhooks) library:

```ts
import { Controller, Headers, HttpCode, Post, RawBodyRequest, Req, UnauthorizedException } from '@nestjs/common';
import { Webhook } from 'standardwebhooks';
import type { Request } from 'express';

// main.ts: NestFactory.create(AppModule, { rawBody: true })
// The feed's secret as given (whsec_…); during a rotation either secret verifies a post.
const hook = new Webhook(process.env.TEISYNC_WEBHOOK_SECRET!);

@Controller('teisync')
export class TeisyncEvents {
  @Post('events')
  @HttpCode(204)
  async receive(@Req() req: RawBodyRequest<Request>, @Headers() headers: Record<string, string>) {
    let body: { events: { id: string; kind: string; space: string; seq: number }[] };
    try {
      // Checks webhook-signature in constant time and refuses a timestamp more than 5 minutes off.
      body = hook.verify(req.rawBody!, headers) as typeof body;
    } catch {
      throw new UnauthorizedException();
    }
    for (const event of body.events) {
      // Skip event.id if already handled (at least once); one space's events arrive in seq order.
      await this.handle(event);
    }
  }

  private async handle(event: { id: string; kind: string; space: string; seq: number }) {}
}
```

---

## 8b. Device engine

- **Store:** `rusqlite` on one writer thread plus a reader pool. WAL mode; `synchronous=NORMAL` in WAL (FULL for the
  outbox file, if it's split later).
- **Keyed on open (§7.5):** with a store key (`Config::store_key`, `OpenRequest.store_key`: the raw 32 bytes from
  the host's key store) the store runs `PRAGMA key` before any other statement, so a new file is encrypted from its
  first page. The codec comes from the SQLite that is linked: SQLCipher (an app's own crate turns on `rusqlite`'s
  `bundled-sqlcipher`, or links a system SQLCipher with `bundled-sqlite` off) or sqlite3mc, which the store switches
  to SQLCipher v4's scheme. `teisync-sqlite-sys`'s `cipher` feature (§10) builds sqlite3mc 2.8 (SQLite 3.54.1,
  the SQLCipher scheme only, temporary files in memory) and links it in place of rusqlite's SQLite, through
  `libsqlite3-sys`'s `in_gecko`; the prebuilt Swift and Kotlin engines are built with it, and an app with its own
  Rust core turns it on in its crate. Without a codec the open fails with `unsupported` instead of writing in the
  clear; a wrong key, or a plaintext file, fails with `invalid`. Moving a plaintext store into an encrypted one is
  the app's step, before the open.
- **Tables:** each `table` collection gets a real SQLite table with typed columns and the declared indexes. Each row
  has a `_meta` blob holding its stamps, a `_unknown` blob of fields from newer schemas, and the header columns
  (`_space`, `_deleted`, `_created_hlc`). kv collections share one `kv` table keyed by `(space, coll, key)`.
- **Engine tables:**

  | Table | Holds |
  |---|---|
  | `_ts_outbox` | change sets waiting for upload |
  | `_ts_cursor` | sync position per space |
  | `_ts_applied` | ids of changes already applied, with their seq and the number of the server's log each was last met in. Pruned once an hour (#385): a row goes when the space's applied seq is at or past it (the log never brings it again) and its change has no counter in it (applying it again after a server restore changes nothing; a counter keeps only its latest changes' ids), unless it is one of the device's own kept to go again after a restore, or in quarantine |
  | `_ts_lost_claim` | this device's `first_wins` writes that lost to an earlier one in the server's order (§4.2): change, record, field, the claimed value and the winner's, until the app dismisses them |
  | `_ts_couldnt_sync` | changes the server refused, with the reason |
  | `_ts_again` | how often what a waiting part of a move or an import holds went again after a refusal |
  | `_ts_brought` | per record that moved here and per change, what the move brought to its counters and sets (§14.1): the next round sends only what the source did beyond it. Goes with its space |
  | `_ts_left` | spaces the account lost access to, whose data the device dropped |
  | `_ts_blob` | file transfer state |
  | `_ts_blob_release` | file releases waiting to be sent |
  | `_ts_keys` | sealed key material |
  | `_ts_local_space` | spaces that live only on this device |
  | `_ts_local_field` | merge state of `local = true` fields, kept across rebuilds |
  | `_ts_history` | per-record diffs of each change, for `history_days` collections |
  | `_ts_series` | series chunks: `(space, collection, parent, chunk number, chunk id)`, first and last key, packed points |
  | `_ts_series_deleted` | series deleted here or by an applied change: a chunk that arrives late stays out |
  | `_ts_unknown` | ops the confirmed state couldn't take (§4.3): an op of a newer kind, or a write a field state of a newer kind held off, with its change, seq and stamp, how many equal ops come before it in the change (the same in every copy of it the device meets), and its record when this build can tell it, in the order they came. When the store opens with a build that reads something else (`_ts_meta`: the `OpMsg` and `FieldStateMsg` members, a digest of the `.proto` files and the protocol crate's version), those it can now apply apply at their seq, as when they came (history, an evicted record's bookkeeping, `first_wins` losses in `_ts_lost_claim`), and the visible state is rebuilt, so it ends as a device that knew them from the start; the rest stay, and so does a row the build can't read (after a downgrade). A space is replayed whole or not at all: one whose visible state can't be rebuilt, or that hits an error other than a row that doesn't read, is read again at the next open. A read-again op that writes a record no longer here (let go of by rules or a bucket) is dropped unless it makes the record; the history entry of its change gains the fields it wrote that no later change wrote. The first open by a build with these tables notes the records an earlier build kept with unknown states. A page of records from a readable or server space that names the seq it is as of (a snapshot page, a rule bucket's page, a fetch of records let go of for their age) drops those of the records it replaced, up to that seq (the server folded them in); a window names none, so it drops nothing |
  | `_ts_unknown_state` | records whose confirmed state holds a field state of a newer kind: read again, on that same open, before the ops |
  | `_ts_unknown_snap` | records such a page replaced while ops of a newer kind (whose record shows only once read) up to its seq waited: such an op isn't applied to them again |

- **Reads:**
  - A typed query plan from the schema: filters, order, limit, joins on `ref`.
  - Read-only SQL on a reader connection, for apps that need it. Raw SQL can never write.
  - Series by key range (`read_series(space, coll, parent, {from, to, limit})`): only the chunks whose first and
    last key overlap the range are unpacked, and `more` says the limit cut it short (§9b).
  - Results cross the FFI as one compact row buffer per call.
- **Live queries:** each write emits change tags `(space, collection, record ids)`. A watched query re-runs when its
  tags match, throttled to one run per frame, and emits a diff by key. Simple single-record watches take a fast path.
- **Local-only data** uses the same store and never syncs:
  - A collection marked `sync = false` applies its writes like any other, but they never enter the outbox. Device
    settings, peripheral ids and captures go here. A series syncs or not like its parent. The server refuses an op
    on such a collection.
  - A **local space** (`create_local_space(kind)`, listed in `_ts_local_space`) keeps everything written to it,
    mutations included, on the device. It takes no turn in the device sequence. Guest data before sign-in and
    drafts go here.
  - A field marked `local = true` reads and writes like any field, but its ops (and its values in a create)
    never upload. Its merge state is also kept in `_ts_local_field`, so a rebuild from the confirmed base (a
    refused or discarded change, a snapshot) puts it back. Remote edits merge around it. A local field can't be a
    franking, exposed or blob field. The server refuses an op on one.
  - `copy_to_local(target, filter)` copies records and kv entries into a local space, each field with its stamp.
    The filter picks what is pending, some pending changes, or a whole space ("keep a copy" at sign-out).
  - `import_local(from, into)` (`space.import@1`) imports a local space into a synced one, guest data at
    sign-in. It is idempotent, so a crash or a second run writes nothing new:
    - A record the target lacks is created with the same id.
    - A record it has takes only what this device wrote later: registers and map keys by stamp, plus missing set
      elements, and counters the target lacks.
    - kv entries merge by stamp.
    - Series chunks the target lacks are appended in order, one change each.
    The writes are ordinary changes named `space.import` v1, at most 100 records and 1 MiB each (more only for one
    record, or records whose strict refs point at each other). The handshake doesn't say how large a change the server
    takes. So when it refuses a part of an import or a move as `too_large`, the device writes the part again in
    changes half as large, down to one record, and after them those a strict ref made wait (`missing_ref`). They keep
    the refused change's stamp, so they do what it would have done, and what was written since on any device wins as
    ever (§4.2). A record, or a circle of such refs, that is too large by itself is listed in "Couldn't sync": its
    records stay in the local space and the target keeps what it had (`move_records`, which marks its records moved
    without waiting for the server, leaves those new to the target live in neither space). The result lists likely
    duplicates: target records with the same synced values under another id. A batch move is an import followed by
    `delete_local_space`, once the import has synced: a record the server refused is then only in "Couldn't sync".
  - Local records never enter the confirmed base, so snapshots and window or rule eviction never drop them.
- **History, undo and Trash** (#172; C ABI 380 to 382) are device features, so they work offline and in private
  spaces, where the server can't help:
  - A table collection with `history_days` (0 by default, at most 3650) keeps each record's history in
    `_ts_history`. Each change that alters the record leaves its change id, device, stamp and each field it altered
    from what to what: the device's own writes as written, and every change from the server's log (which the server
    keeps for its own history window, §6.5) against the confirmed state, in the server's order, so what a pending
    change hides or a refused one shows never gets in. Once the server confirms one of the device's own changes (or
    re-runs it with other ops), its entry is redone the same way, keeping what never reaches the server (`local`
    fields, `sync = false` collections). Records that reach the device in a snapshot bring no history from before
    it.
  - `history(space, coll, rec)` lists the entries, newest first, with each device's account when the device knows
    it. Entries older than `history_days` are not listed; they leave the table when the record changes again and
    when the store opens, and a record keeps at most 100. A refused or discarded change leaves the history, and a
    record the device lets go of (a left space, a rule or window eviction, a visibility drop) takes its history with
    it. A schema that turns `history_days` off drops the collection's history at the next open.
  - `undo(change)` writes the inverse as a new change with a new stamp: ordinary ops that sync, converge and go
    through the server's rules like any write; the log is never rewritten and the merge is unchanged.
    - A register or map key goes back only while it still holds the change's write (by its stamp), a merge group
      whole or not at all, a set element only while it is as the change left it, and a counter gets the opposite
      add, so an undo never overwrites a later edit. A counter is taken back once: undoing the same change again on
      the device leaves it alone until that undo is undone (`_ts_undone`).
    - A create goes to Trash and a restore is deleted again while nothing wrote the record since and it holds no
      series a cascading delete would take for good; a delete is restored.
    - What it leaves alone is reported: changed since, `max`, `min` and `immutable` fields (can't go back), fields of
      a record now in Trash, and a restore of an expired record.
    - Any change in the device's history can be undone, the user's own or another's; the app chooses what to offer
      (entries carry the device and account). Undoing an undo redoes the change.
  - `trash(space)` lists the deleted records that can still be restored, most recently deleted first, with when each
    was deleted and when it expires. A collection with `retention_days` expires its Trash that many days after the
    delete, by the delete's stamp, as the server does in readable and server spaces (§6.5). Devices apply the same
    rule in every space, private and local ones too: an expired record isn't listed, and `restore` refuses it
    (`not_found`, as the server would) instead of writing a change the server refuses.
- **Export and import** (`export_space(space, path)`, `import_space(path)`; C ABI 190 and 191), the person's copy of
  their data (GDPR, DPDP, Nepal's privacy act). An export is a zip, format `teisync-export` version 1:
  - `data.jsonl`: one JSON line per record (`{"type":"record","collection","id","deleted","fields"}`, Trash
    included), append chunk (`"items"`), kv entry (`"kv"`, with `key` as text or `key_bytes` when not UTF-8, and
    `value`) and series chunk (`"series"`, with `parent`, `seq` and `points` as rows of integers), collections in id
    order. Fields go by their schema names; values as the admin API writes them (ids as UUID text, bytes as arrays
    of numbers, sets and lists as arrays, maps as objects, floats JSON can't hold as null). A value with no declared
    type (an `any` field, a kv value, an append item) tags bytes as `{"$bytes": [...]}` and ids as
    `{"$uuid": "..."}`, so they read back as they were. A file is `{"file": "files/<blob id>", "media_type", "name",
    "size", "sha256"}`, never its key (an object is a file only with both `file` and `sha256`);
  - `files/<blob id>`: each file's plain bytes (variants such as thumbnails are left out);
  - `export.json`, written last: `format`, `version`, `space`, `kind`, `mode` (`private`, `readable`, `server` or
    `local`; null when this device holds no grant for it), `schema_version`, `exported_ms`, `counts`, `files` and
    `missing_files`.

  The device exports what it holds, decrypted; files it doesn't have are downloaded and opened, and one it can't
  get is listed rather than failing the export. The zip appears only once complete. An import reads such a zip
  (from this device, another, or a server) into a new local space of the manifest's kind: record and append chunk
  ids stay, values are new writes of this device (no merge state travels), series chunks are numbered again in
  order, and files are attached in the local space. Lines, collections and fields the schema doesn't have are
  skipped and counted; a line that doesn't fit its field's type fails the import, and the new space is deleted.
  Later additions to the format are new keys and line types, which older readers skip.

  The server writes the same zip for a readable or server space
  (`GET /v1/admin/spaces/{space}/export?tenant=…&format=zip`, audited as `space.export` with `"format": "zip"`). A
  private space answers 409: the server can't read it, so its members export it on a device. The lines come from
  what the server holds, through the same JSON helpers: table and append records from the materialised records (a
  record's live fields, as a device reads them), kv entries folded from the log with the device's merge, and series
  chunks from the log. Within a collection, records go by id. Files come from the blob store: direct ones as
  stored, sealed ones opened with the key in their reference. Each is gathered in a work file and checked against
  its reference (size, SHA-256, every sealed chunk) before it goes in. Those it can't get or that don't match
  (external, objects gone or damaged) are listed in `missing_files`. Collections marked `privacy = "private"` are
  left out and named in the manifest's `withheld`. It is the whole space, every member's records: the backend
  decides who receives it (`Access::can_read_record` is not applied). The zip is streamed as it is written, so the
  server holds a page of records, one series and one file chunk at a time, plus the space's kv entries, and one file
  on disk. While the lines are written the client gets bytes at least every 15 s. A failure (the database or the
  object store) cuts the stream short, with no manifest.
- **Files of a local space** are staged on the device and never queued for upload. Releasing one, or deleting the
  space, deletes the staged copy unless an upload still waits for it (a synced space's file copied in) or another
  local space holds it.
- **Spaces the account lost** (left, removed, banned, or the space deleted; #304). A device learns it only from a
  `Welcome`, the handshake's answer or the list sent again on an open connection: always the account's whole list
  from one storage read (a failed read sends nothing, and a failed handshake is an error, never a `Welcome`). A space
  the new list doesn't have is dropped, in the transaction that stores the list (`Store::set_grants`), when the
  stored list had it or the device has read its log: an open connection reads a space it just joined before the
  list that has it comes, so an account removed meanwhile never sees it listed. Such a space with a change made here
  waits for the server's answer to that change (refused for good, or taken if the account is in after all), and a
  later list drops the rest. Dropping a space means:
  - each change still pending, and each one going again after a restore (§6.5) that the server hasn't answered, goes
    to "Couldn't sync" (`forbidden`, "this account no longer has access to the space"), and an empty change keeps its
    turn in its queue, as `discard_pending` does (not one below changes the server took since, which has its turn).
    The server refuses that one for good, which takes the turn, so the device sequence for the space has no gap if the
    account comes back. If the account is back first, the server takes the empty one, and the change stays listed:
    nothing else has it. It leaves "Couldn't sync" when the server turns out to have the change itself, as it was on
    its way and its answer was lost: the server has it already when the empty one first goes up, or the log read again
    brings it with its ops. (Limit: a server that refused the change and has pruned its dedupe row since, §6.5,
    answers `duplicate` too, and the entry goes.) What is written later in a private space no list has waits, and goes
    up if the account is let back in meanwhile; the next handshake's list without the space sends it the same way,
    when the space's log says the account is out or the space waits for it to be let back in after a restore (§6.5):
    nothing seals it, so no server would refuse it. The empty changes wait there too, and go if the account is back;
  - its records, kv entries, series, merge state (`local = true` fields too), applied change ids, quarantined
    changes, window and rule bookkeeping, a snapshot in progress and franking go, and live views hear of each. On an
    open connection the device asks for its subscriptions again, since the server counts what they held as still
    there (a server space's window the account may still read);
  - its applied seq goes back to 0 (the device sequence stays), so if the account is back the device reads the
    space from the start, the log from 0 or a snapshot past the floor, and nothing is missing;
  - private spaces keep their keyring (key log, cursor, epoch keys): the key log is a signed chain the device checks
    one event at a time and reads on from its cursor if the account is back. New epochs aren't wrapped to it, and
    the sealed log isn't served to it, so the old keys open nothing it can still fetch.

  Spaces never listed whose log the device never read (local spaces, server spaces read through windows or sync
  rules, a private space made here that the server doesn't have yet) and spaces that are only read-only, frozen,
  archived or being deleted are left alone. Apps hear of it in `ChangeTags::left` (`ChangesItem.left_spaces`) as it
  happens, and `left_spaces()` (C ABI 280; kind, time, and how many changes went to "Couldn't sync") keeps each
  space until `dismiss_left_spaces` (281) or until the account is back in it (`_ts_left`). Files queued for upload in
  the space fail as the server refuses them. An admin who removes a member by mistake and adds them back costs that
  device a full download.
- **Sign-out** never loses unsynced edits silently. `flush(timeout)` pushes and waits, and returns what is left
  (changes and file uploads). `pending_summary()` lists each change still in the outbox with its space, mutation
  and the records it touches ("3 changes not synced"). `discard_pending(ids)` undoes changes at the person's
  request; each keeps its turn in the device sequence as an empty change, so the changes after it still go. A
  change the server already had comes back with the stream. `wipe()` erases the device's data and keys: every
  table is scrubbed with `secure_delete`, the WAL is truncated, the database files are removed, keys in memory
  are zeroed, and staged and cached files are deleted. The host then removes the account root key from its key
  store. "Keep a copy" is `copy_to_local` into a local space, then `wipe_keeping_local()`: it erases the same way
  (synced spaces' records, `sync = false` collections in them too, the outbox, "Couldn't sync", cursors, grants,
  sealed keys, the device id, other staged and cached files) but keeps the local spaces (records, kv entries,
  series, history, pins) and the files their records refer to. The database file stays, vacuumed and with its WAL
  truncated so it holds none of the erased content, under a new device id; search indexes are built again at the
  next open. Either way the client is spent (it runs on an empty in-memory database): the app drops it and opens a
  new one, on the same path to find the local spaces; after an error too, opening the path again and wiping again
  (`retry`: another connection was still reading the database). Apps on the bindings call C ABI `METHOD_WIPE`
  (450, `keep_local`): it spends the engine as it starts, whatever its outcome, so later calls and streams (a second
  wipe too) fail with `INVALID`; Swift and Kotlin `wipe(keepLocal:)` close the client. The rest of sign-out and the
  local spaces are C ABI methods 500 to 507 too (additive): `UNSYNCED` (500), `FLUSH` (501, `timeout_ms`, replies
  `UnsyncedReply`), `DISCARD_PENDING` (502), `CREATE_LOCAL_SPACE` (503), `LOCAL_SPACES` (504), `DELETE_LOCAL_SPACE`
  (505), `COPY_TO_LOCAL` (506, a `pending`, `changes` or `space` filter) and `IMPORT_LOCAL` (507); `PENDING` (44)
  is the bindings' `pending_summary()`. Swift and Kotlin wrap each (`unsynced`, `flush`, `discardPending`,
  `createLocalSpace`, `localSpaces`, `deleteLocalSpace`, `copyToLocal`, `importLocal`).
- **A removed device stops for good** (`DeviceRevoked`, #182). When another of the account's devices or the app's
  backend removes a device (§7.3), the server ends its session with an `unauthorized` `Error` marked
  `device_revoked` (sync.proto field 6): at once on an open connection, else at its next handshake, which the
  server refuses whatever token it holds. A device that knows the mark stops syncing for good (its key and file
  tasks too; `start` does nothing) and turns its status to `Revoked` (`SYNC_STATUS_REVOKED`). It keeps its data: the
  device never erases itself on the server's word. The app tells the person and erases when it chooses (`wipe()`,
  C ABI `METHOD_WIPE`), then removes the account root key and the sign-in from its key store (a client opened
  again with them would register as a new device). Opened again before that, the device is refused again and
  reports `Revoked` again, still with its data. A device that predates the mark reads a plain `unauthorized`, as
  before. Only a session-wide `unauthorized` carries it: an error about one request never stops a device for good.
  `SpaceRevoked` needs nothing new: a space the account lost access to leaves the handshake's or an open
  connection's list of spaces, and the device drops it (above). Clients skip a frame kind newer than they are
  (its body decodes as none) instead of dropping the connection, so later server frames are additive.
- **Client sync** is a state machine with no I/O of its own. It is fed events (connected, frame, timer, app
  foreground) and returns actions, so the simulator and every platform drive the same code.
- **Ports** the host provides: `Transport` (native networking on phones for size and background sessions; tungstenite
  on desktop; `fetch`/`WebSocket` in browsers), `KeyStore`, `Clock`, `Spawn`, `Files`, `Log`, `PushToken`.
- **Extensions** (widgets, watch, notification service): they never write the main database. They read a small
  snapshot the core writes to the app group. The notification extension decrypts pushes with `teisync-push`, a tiny
  crate that fits within the extension's memory limit.

---

## 9. Files

A field of type `blob` holds a `BlobRef` **[frozen]**:

```
BlobRef { blob_id 16 B (random), mode, size, media_type, name?, plain_hash, thumbhash?, dims/duration?,
          variants: map<name, BlobRef>,
          sealed modes: file_key 32 B, manifest_addr 32 B, chunking;  direct mode: url_hint? }
```

| Upload mode (per field) | What it is | Use |
|---|---|---|
| `inline` | Bytes inside the record, 16 KiB or less | Icons, tiny images |
| `direct` | Server-readable upload to object storage through presigned PUT or multipart. Server hooks can process it (transcode, thumbnails, moderation) and write variants back. CDN with signed URLs | Reels, videos, public photos, avatars |
| `sealed` (default in private spaces) | E2EE. Fixed 4 MiB chunks, each stored at `SHA-256(ciphertext)` and encrypted as XChaCha20-Poly1305 STREAM in 64 KiB segments with a per-chunk key from the file key. An encrypted manifest lists the chunks | Documents, private photos, recordings |
| `sealed_cdc` | Like `sealed`, with FastCDC content-defined chunks keyed per space, deduplicated within the space | Large files edited in place |
| `external` | A URL the app manages; teisync only syncs the reference | Existing media pipelines |

- **Records sync before their bytes.** Other devices see the record, its ThumbHash and an "uploading" state, then
  fetch the file after `blob.committed`.
- **Upload flow:** negotiate a batch (Git LFS style), get presigned URLs, upload, commit. Bytes never pass through
  sync nodes.
- **Background transfers:** the core keeps the state in `_ts_blob` (uploads) and `_ts_blob_release` (releases to
  send). One worker per client sleeps until the next due retry or until it is woken (a new file, a release,
  changed conditions); it never polls, and it holds the client only weakly, so it ends with it. Upload URLs are
  asked for in groups of 64 files, and a pass moves at most 8 files before it yields.
- **Power and network.** The host reports `TransferConditions` (online, metered, low power) from its own signals
  (iOS `NWPathMonitor` and Low Power Mode, Android `ConnectivityManager` and battery saver); the app sets a
  `TransferPolicy` (uploads on metered networks: yes by default; in low power: no by default). Uploads that the
  conditions don't allow wait without waking the device; releases are tiny and always go. Downloads happen when
  the app asks.
- **Handed to the OS** (#177): uploads and downloads keep going while the app is suspended or killed, in an iOS
  background `URLSession` or Android WorkManager. The engine still decides what is due, seals, retries and commits;
  the platform only moves the bytes. `plan_uploads` (C ABI 370; 370 to 379 are background transfers') takes the due
  uploads, asks for their URLs and returns one task per object the server doesn't hold yet: method, URL, headers,
  the staged file to send and its size, plus the app's `TransferPolicy` for the platform to apply per request. The
  URLs are plain `PUT`s (the commit checks the stored bytes), so each staged chunk or direct file is sent as it is;
  a store that answers with a POST form gets the whole multipart body written beside the object. The batch asks
  for `ttl_secs` (a day), since the OS may start a task long after the plan; the server caps it at half its
  `upload_expiry` (12 h by default), leaving the other half for the app to be relaunched and commit before
  uncommitted objects are collected. The file moves to state `background` with a day's lease (`_ts_blob.next_at_ms`), so this device's own
  worker leaves it and stops at the next object if it was mid-upload; a lease that runs out (the platform lost
  the task) makes the file due again. The platform reports each task (`report_transfer`, 372; the tasks are kept
  in `_ts_blob_task`); after the file's last task the engine commits as its worker does, and a failure (an expired
  URL is a 403) puts the file back in the queue with the usual backoff and says when it is due, so the next plan
  sends only the missing objects. Late reports of tasks that no longer exist are ignored. `plan_download` (371)
  does the same for a download to a path: a direct file is one GET into the `.part` file `fetch_to_path` resumes
  from; for a sealed file the engine fetches the manifest itself (kept only once it opens) and plans one GET per
  chunk into `files/down/<blob>/`, and after the last report it opens and checks every chunk and the whole-file
  hash and renames the file into place. The downloaded chunks stay for the next plan when the network failed on
  the way and go when one was bad, when the file is in place, when its retention ends or when it is released. Download URLs keep the usual 15 minutes: the user is waiting for them, and a
  long-lived GET of a direct file would be a readable link. A file the device already holds is written at once.
  iOS keeps the task-to-transfer mapping in `URLSessionTask.taskDescription` (persisted by the system with the
  session) as well as in the engine. Only a device can prove that a transfer survives the app being killed and
  the OS relaunching it (`handleEventsForBackgroundURLSession`); CI drives the same plan/report path with an HTTP
  client standing in for the platform.
- **Offload.** `offload(value)` drops this device's cached copy of a file and keeps the ref, and returns the bytes
  freed; `fetch` downloads it again when it is opened. A file still waiting to upload, or one of a local space, is
  refused, since its staged copy is the only one. Its variants' cached copies go too (each comes down again when
  shown), except one this device must keep. A file past its field's `retain` can't come back once offloaded.
- **Cost on a device.** Sealing streams one 4 MiB chunk at a time: peak memory is about one chunk plus 64 KiB
  buffers (about 11 MB resident for a 256 MiB file, measured), and it costs about 2.5–5 ms of CPU per MiB on an
  Apple M-series core (`sealed_cdc` about twice that). Opening costs about the same as sealing.
- **Upload policies** (per blob field): `max_bytes` (the largest file, its plaintext size) and `types` (media type
  patterns: `image/png`, `image/*`, `*/*`). The device checks them before it stages a file (`attach_field`, kind
  `too_large` or `invalid`); the upload and commit requests name the field (`field`, `collection.field`, only for a
  field with a policy of its own) and the file's `media_type` (always for a direct file; for a sealed one only when
  the policy has `types`, so a private file's type otherwise stays sealed), and the server checks again: past the
  policy an upload request gets `413` (kind `too_large`) or `415` before any URL is made. The URLs bind each
  object's size and `Content-Type` (the declared media type of a direct file, else `application/octet-stream`
  under a typed policy; `application/octet-stream` for sealed objects): S3 stores give devices that send forms
  (`forms: true`) a POST policy (`content-length-range`, `Content-Type`, the key), others a presigned PUT; the
  `fs` store's signed PUT refuses more bytes or another type. The commit checks the declared size and type and the
  bytes actually stored (a sealed file's chunks and manifest within a small sealing slack), so stores without POST
  policies (R2: `[files] upload = "put"`, the default on an R2 endpoint) hold the limits too; stored bytes that no
  field could take are deleted then, others stay for their uploader's own commit or the upload expiry (so a writer
  can't delete another device's upload by committing it under a stricter field). A request that names no field, or
  one the server's schema has no live blob field for (retired; aliases resolve), gets the loosest policy among the
  schema's blob fields, so leaving the field out gets past no field's limits. The server can't see which field a
  sealed record puts a file in, so a device that names a looser field than the record's gets that field's limits,
  never more than the schema allows anywhere; and `types` bind the type a device declares, not the bytes. Tightening
  a policy needs care in schema evolution (`field_file_policy_tightened`).
- **Retention** (per blob field): `retain = "24h"` (a whole number of `s`, `m`, `h` or `d`; stories 24 h, chat
  media a year). The commit gives the space's hold an expiry from the server's own schema (a hold already held
  keeps its own; one released and committed again gets a new one), stored with the hold (`blobs.expires_ms`) and
  scheduling the file's collection at that time (a later time already set wins: an upload's expiry, so objects
  another device is still uploading stay; a short retention's bytes may so outlive it by up to
  `upload_expiry_hours`). A hold past its retention, not yet collected, counts as released: committing the file
  again takes it back with a new expiry. Past it the file can't be read through that space (`410`, kind
  `not_found`; `404` once collected), and garbage collection forgets the hold (`file.removed`) and, once no space
  holds the file, deletes its objects; until then it still counts for quotas.
  The record keeps its reference: the app shows the file as expired (a fetch fails with `not_found`), since the
  server can't rewrite a sealed record and a device clearing the field would race its other devices. A download
  answers `expires_at_ms` (the latest expiry among the holds the caller reads the file through; absent when one
  keeps it), and the device drops its cached copy then (`_ts_blob_expiry`; the transfer worker wakes for it, and a
  fetch checks first); files written to a path the app chose are the app's. A field without `retain` keeps files
  until released; an upload that names no field (or a sealed upload of a field without a policy, which names none)
  gets no retention, so retention is as honest as the device that names the field.
- **Variants** (thumbnails, previews): a blob field names them, `variants = { thumb = { max = 256, format = "webp" } }`
  (longest side 16–4096 pixels, never scaled up; `jpeg` (the default, quality 80), `png` or lossless `webp`); the
  older `variants = ["thumb_256"]` names variants something else makes. When a file is attached for the field
  (`attach_field`), the device decodes it if it is an image (at most 64 MiB, sides up to 16384 pixels, 256 MiB per
  decode; 24 MiB and 160 MiB on iOS and Android; anything else gets no variants and attaches as it is), turns it
  upright by its EXIF orientation, makes each variant and attaches it as its own file in the original's mode (a
  sealed original gets sealed variants, a direct one direct variants), under the field's upload policy, and records
  them in the reference's `variants` map (with `dims`), so they sync with the record. The work is done in the attach
  call, as sealing is. `file_info` reads a reference (size, type, name, pixel size, variant names, mode) without the
  network, and `fetch_variant` / `fetch_variant_to_path` fetch one variant without the original: a list shows
  thumbnails without downloading originals; a variant the server doesn't hold (its upload refused) reads as absent.
  `upload_state` is done once the original and its variants are. Releasing a file releases its variants. Devices
  make variants for direct files too: the sync server never decodes images, which keeps a large parser of untrusted
  input and its CPU off the nodes. Each variant is a file of its own to the files API, so `file.added` fires for it
  as for its original (events don't yet say which file a variant belongs to). Making
  variants needs the SDK's `variants` feature (the pure-Rust `image` crate, JPEG, PNG and WebP); it adds about
  0.34 MiB compressed to the Android library, past the 4 MB budget, so the mobile libraries build without it and an
  app turns it on (`teisync-capi`'s or `teisync-jni`'s `variants`) when it needs thumbnails made on the device;
  without it the field's other files attach and read the same, with no variants. Video posters wait: decoding video
  needs the platform's codecs (AVFoundation, MediaCodec), so they need a host API to hand the poster in. Sealed
  video plays through a local decrypting source.
- **Quotas** count stored bytes, never contents: per tenant (each file once), per space, and per account (the
  account that committed a file pays; the app's backend sets an account its own quota from its plan). A released
  file stops counting at once. Past a quota, an upload or commit gets `507` with kind `quota`; files already stored
  stay. `GET /v1/files/usage` tells a device its account's and a space's bytes and quotas.
- **Garbage collection.** The server can't read a sealed record, so it can't see which files a space still needs:
  devices say so. `POST /v1/files/release` marks a space's hold released (`file.released`); committing it again
  takes it back. A schedule (`blob_gc`: tenant, blob, due) drives the rest, leased by any node (`SKIP LOCKED`
  where the database has it):
  - an upload request schedules its file at now + `upload_expiry_hours` (24), so objects never committed go;
  - a release schedules it at now + `release_grace_days` (30: time to undo, and for devices still showing it);
  - when due, holds released longer ago than the grace are forgotten (`file.removed`), and once no space holds the
    file its objects are deleted by prefix (`{tenant}/b/{blob}`). A hold still in its grace re-schedules the file.
  - Deleting a space deletes its files no other space holds at once; a failure is left to the schedule.
  - The one race: a commit whose upload request is older than the expiry may find its objects gone (`409`), and
    the device uploads them again; a device always asks for upload URLs right before it commits.
- **Integrity.** A chunk or manifest is stored at the SHA-256 of its bytes: the `fs` store refuses bytes that don't
  match their address, devices check every chunk against its address and the whole file against `plain_hash`,
  and a sealed chunk's STREAM tags fail on any change, truncation or reordering.
- **Resumable both ways.** Sealed files upload chunk by chunk (4 MiB); an upload request answers only the chunks
  not yet stored, so a retry after any failure or restart sends only what is missing. Downloads use `Range` from
  the last whole chunk (direct files from the last byte) kept on disk: `fetch_to_path` keeps a partial file
  beside the destination, re-checks its whole chunks and renames it into place only when `plain_hash` matches.
- **Storage:** a `BlobStore` trait, with S3-compatible stores (AWS, R2, MinIO, GCS through interop) and the
  filesystem built in. Object keys are prefixed per space: `{tenant}/{space}/c|m|b|v/…`.

---

## 9b. Series

A **series** is the run of numeric points a parent record owns: a ride's GPS track, a trip's OBD log, a workout's
heart rate. It lives in an `append` collection that names the parent:

```toml
[collections.ride]
id = 20
[collections.ride.fields]
name = { tag = 1, type = "text" }

[collections.ride_track]
id = 21
kind = "append"
parent = "ride"             # a table collection
on_delete = "cascade"       # cascade (default): deleting the ride deletes its track; keep: the app deletes it
```

- **Points.** Each point is a row of 1 to 64 `i64` columns. Apps scale real numbers to integers first, as FIT and
  Google's encoded polyline do: latitude and longitude in degrees × 10⁷ (about 1 cm), altitude in centimetres, time
  in milliseconds. Column 0 is the series key: it never goes down within a chunk (time, distance), so ranges are
  read by it. A chunk holds at most 65,536 values.
- **Packed form** (version 1), column by column: `0x01, varint columns, varint points`, then per column an order
  byte and one zigzag varint per point. Each column picks plain values (order 0), deltas (order 1, the polyline
  idea) or deltas of deltas (order 2, Gorilla's timestamp scheme), whichever is smallest for it, in one pass.
  Time at a steady rate costs one byte a point, smooth position one to two, noisy speed or altitude keeps
  first-order deltas. Arithmetic wraps, so every `i64` round-trips exactly. A 1 Hz track of five columns packs to
  about 5.4 bytes a point (1.1 bytes a value, against 40 bytes a point raw); the chunk is then compressed and, in
  private spaces, sealed with the rest of the change.
- **Chunks.** `append_series(coll, parent, points)` writes one chunk, numbered one past the series' last chunk on the
  device. A write that adds chunks adds chunks of one series and nothing else (the server indexes and drops such
  changes whole); batch points into chunks of a few hundred (a minute or five of a 1 Hz track), one write each.
  Two devices writing one series offline may repeat a number; readers order by `(number, chunk id)`. A chunk is
  immutable and has no merge state, so it isn't a record: no `_meta`, no typed table, nothing materialised on
  the server.
- **Reads.** `read_series(space, coll, parent, {from, to, limit})` returns the points whose key is in
  `[from, to)`, chunk by chunk in series order, at most `limit` (0: all), with `more` when the limit cut it short;
  page on from the last key plus one. Only overlapping chunks are unpacked (`_ts_series` keeps each chunk's first
  and last key).
- **Delete.** `delete_series(coll, parent)` deletes a series for good, and deleting a parent deletes the series of
  its `cascade` children in the same change; restoring the parent doesn't bring them back, and a deleted series
  takes no more chunks. Devices drop the chunks at once (pending ones too) and remember the delete, so a chunk the
  server ordered before it but that arrives afterwards stays out. The server drops every change it indexed for the series from its log, so they stop
  counting toward quotas and new devices never download them, remembers the series as deleted, and refuses later
  chunks of it as `not_found` (also within one push: a chunk after the delete). The refused device removes the
  chunk. A change that deletes series always fits the space quota, since it frees space.
- **Validation.** The server checks plain changes: chunks only in append collections with a parent, numbered from
  1, points that unpack; `DeleteSeries` only on such collections; one series per change. In private spaces it sees
  only the series index (§7.2), which members check against the body.
- **From an app.** Rust: `Client::append_series`, `read_series` and `delete_series` (or the same on `Writer` and
  `Store` inside `write` and `read`). Bindings: `AppendSeries` (61), `ReadSeries` (62) and `DeleteSeries` (63),
  with points as `SeriesPoints { columns, values }` (`sint64`, so small and negative values stay short across the
  boundary); Swift `appendSeries`, `readSeries`, `deleteSeries` and Kotlin the same.
- **From a backend.** `GET /v1/admin/spaces/{space}/series/{collection}/{parent}?tenant=…&from=…&to=…&limit=…`
  (admin token) reads a series by key range the way a device does, in series order. It returns
  `{"parts": [{"seq", "id", "change", "columns", "values"}], "more", "next_from"}`, with at most `limit` points (10,000 by
  default, 100,000 at most); `next_from` is the last key plus one when `more` is set. `collection` is the append
  collection's name or id. The server unpacks the chunks from the changes its series index points at, so a read
  costs about what a device's first download of the series does. It works for readable and server spaces only:
  a private space's chunks are sealed (409). A deleted or unknown series reads empty.
  `POST` on the same path with `{"tenant", "columns", "values"}` (row-major, the shape `Points` takes: 1 to 64
  columns, at most 65,536 values, column 0 not going down) appends the points as one chunk, written as the server
  like the admin `changes` endpoint, so connected devices get it live; an app's backend seeds a demo or review
  account's tracks this way. The chunk is numbered one past the series' last on the server (two appends at once, or
  a device writing offline, may repeat a number, ordered by chunk id as for two devices), and the answer is
  `{"seq", "id", "change"}` (201). Readable and server spaces only (409 for a private space: its members write
  its series, so an app seeds a private space from the device). The parent must be a live record (404 otherwise),
  and a deleted series takes no more chunks (404).
  Each append is audited as `series.append` (collection, parent, number, point count; no values).
- **Cost** (Apple M2 Pro, `benches/series.rs`, per 1,000 points of five columns): pack 25 µs, unpack 15 µs, write a
  chunk to the device store on disk 210 µs (one transaction, packing included), read 1,000 points of a two-hour
  ride back 44 µs (unpacking included).
- **Sources.** Google's encoded polyline (degrees × 10⁵, delta, zigzag, varint); Garmin FIT compressed timestamps
  (small offsets against a reference); Gorilla (Pelkonen et al., VLDB 2015) delta-of-delta timestamps; PowerSync
  and Couchbase guidance to bucket high-volume rows instead of syncing one document per point.

---

## 10. Crates and repository layout

```
teisync/
├─ crates/
│  ├─ foundation      ids, Hlc, Seq, Cursor, Value, errors (stable ErrorKind), bytes
│  ├─ schema          schema model, TOML/JSON loader, collection! macro, DDL and type generation
│  ├─ merge           merge kinds, ops, ChangeSet, canonical encoding (pure, no I/O)
│  ├─ proto           .proto files, prost types, Frame codec, zstd dictionaries
│  ├─ crypto          keys, sealed changes, HPKE and hybrid ML-KEM wraps, membership log, recovery envelopes (feature `e2ee`)
│  ├─ store           device store: SQLite tables, outbox, base and overlay, rebase, live queries, kv
│  ├─ sqlite-sys      sqlite3mc build (feature `cipher`)
│  ├─ client          sync state machine, scheduler, streams, ports
│  ├─ blobs           BlobRef, chunk and manifest format, transfer state machine
│  ├─ push            tiny push-payload decrypter for notification extensions
│  ├─ sdk             the public Rust API every binding wraps (Database, Space, Collection, Query, Watch, Sync)
│  ├─ capi            the tsync_* C ABI: local RPC over client.v1 protos, streams, host-port callbacks
│  ├─ codegen         typed records, queries and mutations per language from the app schema
│  └─ wasm            wasm-bindgen facade, worker and leader-tab glue
├─ server/
│  ├─ server          binary: config, roles, backend selection
│  ├─ server-core     acceptance, delivery, streams, bootstrap, compaction (no HTTP)
│  ├─ server-http     axum, WebSocket, admin and backend API
│  ├─ auth            JWT/JWKS/OIDC/DPoP, tenants
│  ├─ storage         SyncStore trait + conformance suite
│  ├─ storage-postgres, storage-mysql, storage-sqlite, storage-kv
│  ├─ bus             Bus trait: memory, valkey, nats
│  ├─ blobstore       BlobStore trait: s3, fs
│  └─ fieldkeys       FieldCipher trait: keys for server-side field encryption (§7.7)
├─ bindings/          swift, kotlin, js (wasm + node), react-native, flutter, python, dotnet, go, c (§11)
├─ sim/               deterministic simulation (phase H)
├─ xtask/             build and package: xcframework, aar, wasm, npm, wheels, size budgets, proto checks
├─ examples/          notes app (iOS, Android, web), docker compose for a local server
└─ docs/              this design, protocol, security model, configuration reference, guides
```

**Code rules:**
- **Features are additive.** `cipher`, `e2ee` and `text` add code but never change the wire format or the database
  layout.
- **No panics across boundaries.** No `unwrap`, `expect` or `panic` outside tests; no `unsafe` outside the FFI crates
  (`capi`, its JNI shim `jni`, `napi` and `sqlite-sys`).
- **Errors:** `thiserror` per crate. Public enums are `#[non_exhaustive]` and have a `kind()` that returns a stable
  `ErrorKind` (`Retry`, `Conflict`, `NotFound`, `Unauthorized`, `Quota`, `Invalid`, `Corrupt`, `Io`, `Internal`),
  which the wire and every SDK map to codes.
- **Server traits** use native `async fn` with `Send` spelled out. **Device code** is synchronous on its own threads,
  with an async facade on top.
- **Docs:** every public item has a doc comment; every crate has a README stating its purpose and boundaries.

---

## 11. SDKs and bindings

Details, alternatives and sources: [research/sdks.md](research/sdks.md).

### 11.1 One boundary: a local RPC over a tiny C ABI **[frozen: boundary style, method ids, error codes, stream semantics, RowBuffer layout]**

- **The C ABI (`teisync-capi`):** about a dozen `tsync_*` functions — open, close, call, stream open, stream credit,
  cancel, set host ports, free. They carry protobuf `teisync.client.v1` requests and replies.
- **Async calls** complete through a callback. **Streams** (live queries, sync status) deliver one callback per item,
  with credit-based backpressure. **Host ports** (Transport, KeyStore, Clock, Files, Log, PushToken) are one
  reverse callback with protobuf messages.
- **Query results** cross as one `RowBuffer` per result: a columnar, length-prefixed layout that is decoded lazily.
- **The ABI never grows with the API.** Only the protos do, checked with `buf breaking`.
- **Why not UniFFI everywhere:** every third-party UniFFI generator must match one uniffi-rs version, and they lag
  (Dart and Go 0.31, .NET 0.32, Swift and Kotlin 0.33). Minor releases break every few months, which would lock
  teisync to each host app's UniFFI version. 1Password and PowerSync both scale with a narrow, data-shaped boundary.
  UniFFI stays the fallback if phase S0 measurements favour it.
- **ABI rules from teistro-sdk:**
  - `catch_unwind` on every entry;
  - the library frees what it allocates;
  - enums carry an `_UNKNOWN` member;
  - versioned symbols;
  - every function is thread-safe.
- **Host cores:** an app with its own Rust core links `teisync-capi` into it and exports the `tsync_*` symbols from
  its single library. The language SDK finds them there, so no second copy of SQLite or tokio ships.

### 11.2 Typed code from two sources

1. The client API protos give request and reply types through the standard generators: swift-protobuf, Wire
   (Kotlin), protobuf-es, protobuf for Dart and Python, and Google.Protobuf for .NET.
2. The app's schema (§5) gives typed records, queries and mutations through `teisync-codegen`, for Swift,
   Kotlin, TypeScript, Dart, Python and C#.

Hand-written code per language is only the runtime (async, streams, finalizers and cancellation), about 100–600
lines each.

### 11.3 Client SDKs, in priority order

| Platform | Engine binding | Package |
|---|---|---|
| Rust | crates directly | crates.io |
| Swift (iOS, iPadOS, macOS, watchOS through the phone) | C header directly | `teisync-swift` repo, SwiftPM with an XCFramework binary target (no CocoaPods) |
| Kotlin (Android, JVM) | small JNI shim | Maven Central (AAR with 16 KB-aligned pages, JAR with classifiers) |
| Web | wasm-bindgen engine in a Worker (SQLite on OPFS, leader tab); `postMessage` carries the same bytes | npm `@teisync/client` |
| Node, Bun, Deno | napi-rs | npm with per-platform `optionalDependencies` |
| React Native | JSI module | npm (same TypeScript SDK) |
| Flutter / Dart | `dart:ffi` with build hooks | pub.dev |
| Python | ctypes over the C ABI | PyPI platform wheels |
| .NET | P/Invoke | NuGet |
| Go | cgo (on demand) | Go module |
| C / C++ | `teisync.h` | release bundles |

- **One TypeScript SDK** (`@teisync/client`, protobuf-es) serves web, Node and React Native. Only the engine
  underneath differs.
- **Native feel per language:**

  | Concept | Swift | Kotlin | TypeScript | Dart | Python | C# |
  |---|---|---|---|---|---|---|
  | Calls | `async` | `suspend` | `Promise` | `Future` | `asyncio` | `Task` |
  | Live data | `AsyncSequence` | `Flow` | `AsyncIterable` | `Stream` | async iterator | `IAsyncEnumerable` |

  Errors map to one stable kind enum plus append-only codes (`ErrorKind`, §10).
- **Live reads:** `observeList`, `observeRecord`, `observeQuery` and `observe` (any read, named by the collections
  it reads) turn a read into live data, in the runtime on top of the changes stream, with no method of their own.
  Each opens the changes stream before its first read, so no write between the two is missed; reads again after a
  change that touches what it reads (or after the stream lagged), with the changes that arrive during a read
  coalesced into one more read; and emits only results that differ from the last. A slow reader gets the newest
  result, not every one in between. Swift returns an `AsyncThrowingStream`, Kotlin a `Flow`.
- **For app screens:**
  - `sync_info()` (`SYNC_INFO`): the status, how many local changes and file uploads wait to reach the server, how
    many changes it refused, and why sync last stopped working (an unreachable server, a refused token, a rate
    limit) until it is live again, or that the server didn't register this device: its changes to private spaces
    wait then, nothing is undone. The changes stream sets `outbox` when what waits moves (a write, the server
    taking or refusing a change, a discard, an upload queued or finished), alone when no data changed;
    `observeSyncInfo` re-reads on that and on every status.
  - `conflicts(space, collection, id)` and `conflicted(space, collection)` (`CONFLICTS`, `CONFLICTED`): the open
    values of `review` fields, for a "pick one" UI; a resolve op settles them. `observeConflicts` keeps a record's
    current.
  - Generated records (`teisync-codegen`) have `observe(client, space, id)` and `observeList(client, space)`, the
    live reads above mapped to the typed model.
- **Versioning:** one version for every package, released together with trusted publishing and attestations.

### 11.4 Server and backend SDKs

- **Admin and backend API:** `teisync.admin.v1` protobuf, served over Connect on axum, with gRPC and JSON as well.
  It covers tenants, spaces, members, devices and quotas, and lets backends write as server devices.
- **Clients:** generated by buf for TypeScript, Go, Python, Kotlin/Java, Swift and Dart. OpenAPI 3.1 from the same
  protos covers .NET, PHP and Ruby.
- **Events** reach the backend through an outbox stream or Standard Webhooks (signed, retried, idempotent).

### 11.5 Consistency and order of work

- **Conformance:** YAML scenarios run against a local server through every SDK. This is the parity gate, as in
  teistro-sdk. README examples run as tests.
  - Built in `crates/conformance`: the scenarios (`scenarios/*.yaml`: a schema, spaces and members, devices signed
    in as users, and steps that go online and offline, write, undo, and expect what devices read once they
    converge, Trash, history and lost claims included), a runner, and a local server on SQLite. An SDK takes part
    through a `Driver` that opens devices; the Rust SDK and the C ABI (`crates/capi/tests/conformance.rs`) run
    every scenario in CI. Swift and Kotlin drivers are to come (#205).
- **S0 (with B3):**
  - Write the `client.v1` protos and ABI rules.
  - Build one slice both ways (local RPC and UniFFI 0.33) for Swift and Kotlin, and measure it against the §1
    budgets.
  - Measure the thinned size of swift-protobuf.
  - Reserve the package names.
- **S1 (B3 and B7):** Rust, Swift, Kotlin, web and Node.
- **1.0:** React Native, Flutter and Python.
- **Later:** .NET, Kotlin Multiplatform, Go and C packaging.

---

## 12. Robustness: the hard cases

| Case | What teisync does |
|---|---|
| Offline for months | Outbox on disk, never dropped; rebase on reconnect. A cursor below the history window re-bootstraps and re-pushes |
| App killed mid-write | The data change and its outbox entry commit in one transaction |
| Push sent twice | `change_id` and `device_seq` dedupe; the second push gets the first result |
| Device clock wrong | HLC drift bound with the server's time; `clock_ahead` makes the device re-stamp |
| Two devices edit one field | Per-field merge kinds; `review` keeps both values for the user to choose |
| Edit and delete at once | Delete wins by default (Trash, 30 days); `edit_restores` per collection |
| Unique values, money, stock | Readable or server spaces with named mutations the server re-runs |
| Removed from a space while offline | Pending writes into it go to "Couldn't sync", with an offer to copy them into the user's own space |
| New app version adds fields | Unknown tags kept and passed through; mutations versioned with upcasters |
| Server restored from backup | `teisync-server new-epoch` gives it a new `backend_epoch`; devices re-push what they kept of what it lost and read their spaces again; a device whose sequence it lost goes on past the gap; private spaces' key logs are pinned on devices and healed by relay, and a fork fails closed: a space seals nothing until it heals (§6.5) |
| Compromised server | Private spaces: it can't read or forge (AEAD, signatures, hash chains, fingerprints) |
| Malicious member device | Signed changes; every device re-validates write rules on apply; removal plus key rotation |
| Storage full | Writes fail cleanly; caches and downloaded files are evicted first |
| Local database corrupted | Integrity check on open; rebuild from the server; outbox re-applied |
| Large account (years of messages) | Hot data first, the rest lazily; resumable snapshot pages; append chunks |
| Several accounts on one device | One database and key set per account |
| iOS and Android background limits | Correctness never depends on background time; sync on open, push and OS schedulers |
| Floods and oversized writes | Rate limits and quotas per tenant, account, device and space; size limits on both sides |

---

## 13. Build phases

Each phase is coded fast, gets a quick test, and merges.

| Phase | Issue | Deliverable | Quick test |
|---|---|---|---|
| B1 | #4 | `foundation`, `schema`, `merge`, `store` (tables, kv, outbox, base and overlay, live queries), `client` state machine | Two in-process devices converge through a fake server |
| B2 | #5 | `proto`, `server-core`, `server-http`, `auth`, `storage` with Postgres and SQLite, `bus` (memory, valkey), docker compose | Two devices sync through a real server on Postgres, offline then online |
| B3 | #6 | `sdk`, `capi`, client.v1 protos, S0 binding spike; Swift and Kotlin packages; a first app integration behind a flag | An app on the simulator syncs a space between two installs |
| B4 | #7 | `crypto`, `cipher`; private spaces, membership, rotation, recovery code, device link | A private space syncs; the server holds only ciphertext; member removal rotates the key |
| B5 | #8 | `blobs`, `blobstore`; inline, direct, sealed and sealed_cdc modes; background hooks | A 50 MB sealed file round-trips over an interrupted link |
| B6 | #9 | server spaces, streams, windows, intents; ephemeral channels; presence | An offline feed reads from cache; a like queued offline lands once |
| B7 | #10 | MySQL and ordered-KV storage; wasm and TypeScript; React Native, Flutter, Node, Python; examples; docs | Conformance suite passes on every backend; the example app syncs web and mobile |
| H | #11 | Simulation, property tests, fuzzing, benchmarks, tuning, threat model, audit | Battle-tested before the public launch |

## 14. Decisions from the research round (v2.1)

Sources:
- a fit check of the engine against the first apps' needs (G-numbers; kept with those apps, not in this repository)
- [rules-realtime-ops.md](research/rules-realtime-ops.md)
- [sdks.md](research/sdks.md)

Frozen items are settled now. Additive ones land in the phase shown.

### 14.1 Frozen now

| # | Decision |
|---|---|
| G4 | **Record ids are opaque 16 bytes.** UUIDv7 is the default, not a rule, so imported random ids stay valid. **Derived ids** for rows that must exist once: `RecordId::derived(space, coll, key) = SHA-256("teisync/v1/rid" ‖ space ‖ coll ‖ key)[..16]` (settings rows, one metric per day, one-to-one chat spaces) |
| G1 | **The record header tracks its author and last writer.** `created` and `updated` stamps carry the device. The device maps to its account through the signed device certificate, which gives `created_by` and `updated_by` |
| G2/G3 | **Merge kinds are additive by tag.** New kinds and ops are new enum values; old clients keep unknown ops in `_unknown` and pass them through. Planned: field `group` (fields set together as one register, such as lat/lon), `max` with a reset epoch, typed maps (`map<account, max>`), `first_wins` (the server's order decides: event capacity, username uniqueness), strict `ref`, and `Redirect` (merge duplicate records). The Seq rule becomes: "Seq never decides a field value, except in `first_wins` fields" |
| G9/G22 | **Spaces have a kind** (app-defined), a **status** (active, read_only, frozen, archived, deleting), **member states** (invited, requested, active, left, removed, banned, with an expiry) and an optional **parent space**. A child inherits members and the key epoch's wrap. A project space under a team space opens for every team member |
| G13 | **The sealed header has an extension slot** (`ext: map<u32, bytes>`, authenticated). Its first use is message franking. HKDF purposes are added for `push` and `link` |
| G17 | **Blob objects are keyed by blob id,** not space: `{tenant}/b/{blob_id}/…`. `Move` and `Copy` never re-upload. Quotas count references per space |
| Rules | **Roles are declared per space kind,** one role per member, with fixed numeric ids. Each collection has a read/create/update/delete table, and a CEL-syntax expression covers anything else. Expressions compile to a small versioned bytecode that one interpreter runs on the server and on devices. In private spaces the server enforces an admin-signed role-to-collection list, and every member device re-checks the full rules. A signed minimum rules version stops downgrades. Field visibility per role exists only in readable and server spaces |
| Streams | **Streams are TOML declarations with CEL filters,** compiled into shared buckets. A filter that can't become buckets is a compile error. Compiled plans are versioned |
| SDK | **The client boundary is a local RPC over a tiny C ABI** (§11) |

### 14.2 Additive, by phase

- **B1 (device engine):**
  - local-only collections, fields and spaces that never sync;
  - guest data in a local space, imported on sign-in;
  - sign-out with flush or discard;
  - history and undo built from the change log.
- **B2 (server):**
  - Server spaces are ordered **per bucket**, not by one lock (G8). Social uses one profile space per author, and comments are bucketed per post.
  - A per-account feed, so the handshake doesn't carry hundreds of cursors (G22; built, §6.3).
  - The outbox feed, with webhooks as one consumer.
  - Three tiers of server mutations (G11; §6.4):
    - generic schema ops (built);
    - shared Rust compiled to WASM (wasmtime) and run on both sides (not built; scoped on #167);
    - async intents that answer `queued` and are finished by the app's backend (built, #167: accepted at once with
      an `intent.queued` event, finished through the admin API).
  - A kill switch per mutation (built, #167).
  - Visibility classes split into buckets for per-reader visibility (G7, §6.3.2); narrowing rides on bucket
    removals and `StreamStatus`, so no `Evict` frame was needed.
- **B4 (E2EE):**
  - share links with the key in the URL fragment (#173). In place on the server:
    - `share_links` keeps a sealed body (1 MiB at most), its expiry (a minute to 30 days), max opens and an
      optional PIN check.
    - Space admins make, list and revoke links (`/v1/spaces/{space}/shares`), and so does the app's backend
      (`/v1/admin/spaces/{space}/shares`, audited).
    - Anyone with a link reads it without an account: `GET /v1/shares/{tenant}/{id}` for its status, and
      `POST …/open` counts an open and returns the body.
    - A link stops opening past its expiry or its last open, once revoked, after 5 wrong PINs, or when its
      maker is no longer an admin.
    - Reads are `no-store` and allow any origin. They are rate-limited per link, and per tenant only for links
      that exist (`[limits.share]`).
    - The store decides and counts each open in one transaction. A sweep deletes lapsed links with their
      bodies every 10 minutes.
    - On the device (`teisync-crypto` feature `share`, SDK `Client::create_share`, `shares`, `revoke_share`,
      `read_share`; C ABI methods 200–203; Swift and Kotlin), the app's content is sealed as follows:
      - `secret` is 32 random bytes, carried only in the URL fragment: `{server}/s/{tenant}/{id}#{base64url(secret)}`.
      - `id = HKDF(secret, "teisync/v1/link/id")[..16]`.
      - `body = 0x01 ‖ nonce (12) ‖ AES-256-GCM(HKDF(secret, "teisync/v1/link/body"), nonce, payload,
        "teisync/v1/link" ‖ id)`.
      - `pin_check = HMAC-SHA256(HKDF(secret, "teisync/v1/link/pin"), PIN)`.
      - The payload is JSON `{"v": 1, "type", "title", "created_ms", "body": base64}`.
      - AES-GCM, so a browser opens it with WebCrypto alone.
    - The reader: the server serves one static page at `/s/{tenant}/{id}`, the same for every link. Its own
      script (`/s/reader.js`, WebCrypto only, no third-party code) checks the id against the secret, asks for the
      PIN, opens the body and shows text, JSON or an image (PNG, JPEG, GIF, WebP). Anything else it offers as a
      download typed `application/octet-stream`, never rendered on the server's origin. Once the link opened,
      the page drops the fragment from the address bar. The page loads its assets by relative path, so it also
      works under a path prefix. A strict CSP applies: its own script and style, `connect-src 'self'`, no
      framing, no referrer.
    - A live part (optional): the link names an ephemeral channel of its space (`ShareOptions::live`), and its
      holders follow it without an account while the link stands:
      - Each device that sends there for the link (the maker; another member's device the app hands the URL,
        `Client::add_live_share`) attaches a copy of each message, sealed for the link's holders:
        `0x01 ‖ nonce (12) ‖ AES-256-GCM(HKDF(secret, "teisync/v1/link/live"), nonce, {"v": 1, "at_ms",
        "value"}, "teisync/v1/link/live" ‖ id ‖ channel ‖ 0 ‖ device (16) ‖ seq (8, BE))`. On a socket in
        `Ephemeral.links` (field 10, `LinkCopy`), over HTTP in `links`; at most 8 per message. With no live link
        nothing is sealed or sent. A copy carries when the app made the message (`at_ms`) and fits the channel
        (twice its `max_bytes` plus 160 bytes, 3.5 KiB at most). A device stops at expiry, on its own revoke, or
        when it lists the space's links and the link is gone.
      - The server relays a copy only once the message passed its checks and the channel's rate, on the link's
        bus topic in the sender's space; a stream keeps only its link's channel.
      - The payload names the channel (`"live": {"channel"}`); the status says only whether there is one
        (`"live": true`), and answers for such a link while it stands, with no opens left once they are spent.
        Another device the app hands the URL gives the channel itself (`add_live_share(space, channel, url)`).
        `POST /v1/shares/{tenant}/{id}/live` `{"proof"}` follows, as server-sent events (`live`, `message`,
        `end` with `revoked`, `expired`, `gone` or `restart`). The proof is `SHA-256("teisync/v1/link/live" ‖ id ‖
        sealed body)`, which only an open gives, so max opens caps who follows; the server keeps it (new columns
        `live_channel`, `live_proof`).
      - A revoke ends the streams at once (an end event on the bus); each also checks the link every 5 s and ends
        at its expiry. Each stream counts as a watcher of the channel (§6.6). At most 32 streams per link and
        10,000 per node; connects share `[limits.share]`.
      - SDK `follow_share(url, pin)` follows from Rust as the reader does; `live_shares`, `drop_live_share`; C ABI
        `CreateShareRequest.live_channel` (field 8), `AddLiveShare` (300), `LiveShares` (301), `DropLiveShare`
        (302). The reader page shows each device's latest message and how old it is, and reconnects until the
        link ends.
  - invite links that carry a key, so joining needs no member online;
  - server-side field encryption with a key service for readable spaces' sensitive fields.
- **B5 (files):** append chunks that compact into one sealed file (GPS tracks).
- **B6 (social, realtime, push):**
  - **Channels** declared in the schema with rate and size limits.
  - A last-value cache (memory or Valkey), so a map shows everyone at once.
  - **Watcher count** sent to the sharer: 5 s updates when watched, minutes when not.
  - Sealed, signed payloads.
  - An HTTP path for backgrounded phones.
  - **Emergency alerts are stored records,** never ephemeral.
  - **`notify` worker:**
    - APNs (HTTP/2, ES256 provider token), FCM HTTP v1 and Web Push (RFC 8291 `aes128gcm` and RFC 8292 VAPID on
      aws-lc-rs), which also covers UnifiedPush;
    - sealed fan-out, decrypted by the notification extension;
    - declared plaintext fields for Live Activities (opt-in, coarse);
    - dead-man alerts the server fires when a phone stops reporting: scheduled notifications (`/v1/scheduled/{name}`)
      that fire at a set time or after a silence the app's heartbeats (extends) keep restarting, or the account's
      messages on an ephemeral channel the timer names (`extend_on`), stored so they survive restarts, and fired by
      moving them into `notify_jobs` in one transaction; the SDK (`Client::schedule_notify`, `extend_scheduled`,
      `cancel_scheduled`, `scheduled`; C ABI 260 to 263; `FireWhen::SilenceOn` for a channel) seals the payload for
      the members of a private space before it leaves the device;
    - the SDK registers this device's push targets (`Client::set_push_target`, `remove_push_target`,
      `push_targets`), notifies at once (`Client::notify`, sealed in a private space), and opens a push that arrived
      (`Client::open_push`, or `open_push` with a notice bundle in a notification extension); C ABI 290 to 295;
    - delivery receipts: `notify.sent` and `notify.failed` events (§8.5) per recipient and platform, written with the
      job's finish or retry, so the app's backend can escalate (SMS); acknowledgement by the device stays the app's.
    - push credentials per tenant (`[[notify.tenant]]`): a tenant's own APNs key, FCM project, VAPID key, relay
      and APNs placeholder; each platform it leaves out, and the relay, are the server's.
  - `WindowProvider` for backend-ranked feeds; a `Query` frame for search.
  - **Search:**
    - devices: SQLite FTS5 inside the encrypted database (done for devices, #185): a table collection's
      `fts = ["title", "notes"]` (live `text`, `list<text>` or `set<text>` fields) gives it an index `_ts_fts_<id>`
      that triggers on `c_<name>` keep in step in the same transaction, so local writes, remote applies, snapshots,
      evictions, purges and visibility drops all update it; records in Trash aren't indexed, and it holds only what
      the device holds (fields withheld from the account never arrive; `local` fields, which never leave the device,
      are indexed there). A schema that changes `fts` rebuilds it as the store opens. `Client::search(space, collection,
      text, limit)` (and `search_snippets`) returns record ids best first (BM25): every word must match, the last as a
      prefix while typing; FTS5 syntax in the text is taken as words. It never asks the server, so it works offline and
      in private spaces. C ABI 350 (350 to 359 are search's);
    - Nepali and Hindi (#185 part 2): next to the fields the index holds each word's search key
      (`teisync_schema::search`, filled by the SQL function `teisync_search_keys` the store registers; safe Rust, no
      custom FTS5 tokenizer, so any linked SQLite works and the server can make the same keys): a loose phonetic
      spelling in ASCII made the same way from Devanagari and Latin letters (aspirates, retroflex and dental,
      sibilants, v/w/b, nukta letters folded; anusvara, chandrabindu and a nasal before a consonant dropped; the
      vowel a left out and the others folded to `i` and `u`, so vowel length and matras don't matter; doubled letters
      once). "काठमाडौं" and "kathmandu" key to `ktmdu`, "नमस्ते" and "namaste" to `nmsti`, "हिन्दी" and "hindi" to
      `hidi`. Keys bridge scripts and don't loosen Latin text: the index keeps the keys of Devanagari and of Latin
      words apart (`kd`, `kl`); a word typed in Latin letters is matched as written or by the keys of Devanagari
      words, one typed in Devanagari by the keys of both, so "cat" never finds "act". Other scripts are matched as
      written. BM25 weighs the keys half, so the script typed ranks first. Keys are versioned: a device rebuilds its
      index when they change;
    - server (#185 part 3): readable and server spaces, through the read API (§8.1). Each commit writes the
      `record_search` row of every record it touches in a collection with server-searchable `fts` fields
      (`Collection::server_fts`: never a `privacy = "private"` collection, a `server_encrypt` field, a field of
      class `c3` or `c4`, a field with its own visibility, or a `local` field), in the same transaction: plain ASCII
      terms (`teisync_schema::search::server_terms`: each word as written, `wr` and its folded form, and its key,
      `kd` or `kl` by script), so every backend's own full-text index splits them alike and Nepali and Hindi find
      both scripts as on devices. Postgres: a generated `tsvector` (`simple`) with a GIN index; MySQL: InnoDB
      FULLTEXT in boolean mode (terms are at least three characters and never stopwords); SQLite: FTS5 over the
      table. Private spaces are never indexed: the server can't read them, and their devices search on their own.
      An account finds only the records it may read (`Access::can_read_record`, visibility), as it reads them. At
      startup the server builds the index of collections whose searchable fields changed (`search_builds` holds
      what each was built from) and drops the rows of those it searches no more (`Server::build_search`), in the
      background once it serves (commits index their writes meanwhile). The backend matches (the first 1000 matches by record id); the server ranks them from each
      record's own terms (`server_score`: BM25's saturation and length, without document frequencies), since a
      backend's ranking reads statistics of every tenant's rows and its scores would tell one tenant about another's
      words. A record keeps at most 256 KiB of terms (Postgres refuses a `tsvector` over 1 MB). tantivy and Meilisearch are
      deferred: they would run beside the database, fed from the event feed, and add a service to operate while
      each backend's own index covers self-hosts; they stay the options for corpora that outgrow it.
- **B7 and H:**
  - **Operations:**
    - a separate admin listener;
    - a sync inspector that never shows private values (done, #194);
    - a deletion ledger outside the main database, re-applied after a restore (done, §6.5, #184);
    - device export of private data (§8b: a zip of JSON lines and files, imported into a local space);
    - `governor` rate limits plus a Valkey script for cluster-wide limits (done, §8.3, #192).
  - **Testing:** our own deterministic simulator plus turmoil, proptest, cargo-fuzz, a history checker and goose for socket load.
  - **Later P2P:** iroh, with `device_seq` and `prev_hash` kept mandatory.
- **Moving an existing app onto teisync (B3):** table by table, behind flags.
  - **First:** widget snapshots, OS backup off for moved tables, and pre-sign-in data in a local space.
  - **Per table:** ids rewritten, rows stamped from `updated_at`, encrypted files re-sealed.
  - **Checks:** count, checksum and parity before reads switch.
  - **Cleanup:** old tables dropped two releases later.

### 14.3 Owner decisions this round needs

- **Apple entitlements** for critical alerts and notification filtering (muted chats). Each app applies for its own.
- **Licences:** PowerSync's service repo now carries Apache-2.0, and Sygnal is AGPL-3.0. Check each package before reusing any code; teisync stays Apache-2.0 OR MIT with no AGPL.

---

## Changelog

Each change to this design is one file in [`changelog.d/`](changelog.d/), in the format its
[README](changelog.d/README.md) gives: a pull request adds its own file and never edits a shared table. The folder
lists them by date; `python3 scripts/changelog.py render` prints them as the table this section held, and the docs
site (#209) is to render that table at the marker below when it builds.

<!-- teisync:changelog -->
