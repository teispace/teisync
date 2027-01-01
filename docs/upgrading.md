# Upgrading

What changes between two commits for whoever runs the server and whoever builds an app on the SDK. The steps of an
upgrade itself (back up, roll the nodes, roll back) are in [Running in production § Upgrades and
migrations](operations.md#upgrades-and-migrations).

## After `teiride-r1-2026-12-24`

What changes after the first tag for apps (`03a8153d`). Sections are added as pull requests land; the next tag
closes the list.

### Linking a new device needs updated trusted devices (#129)

Device links and recovery contacts' answers are now sealed to the new device's ML-KEM key as well as its X25519 key
(design §7.3), with no fallback to the classic method. A device or recovery contact still on an older build can't
seal to a new device: it must update before it can approve a link or answer a recovery request. Ship the app
update before asking users to link new devices; devices already linked keep working.

### New ops: upgrade every server node before apps write them (#158)

A server build that adds an op or field state (resettable `max` and `min`, `first_wins`, and later ones) must be on
every node before an app build that writes the new op ships. A node on the older build reports the changes and
records a newer node stored with it as corrupt, and refuses pushes that carry it (retryable), so roll all nodes
first, as [Running in production § Upgrades and migrations](operations.md#upgrades-and-migrations) says. Devices on
older app builds are fine: from this build on they keep the ops they can't read and apply them after their own
update (#424).

### Load by recency in private spaces (#175)

Upgrade the servers before shipping an app build whose schema loads a private space's collection by recency: a node on
the older build stores the changes without indexing their months, and an old record can't be opened from them until a
newer node's back-fill has read them (at start, then hourly). The first start after the upgrade reads the log of every
private space once, in the background; later starts read only what is new. The migration (`0052_change_months` on
Postgres and SQLite, `0048_change_months` on MySQL) adds an empty table and a column with a constant default to `spaces`.

### A change holds at most 10,000 ops

A write of more ops than that in one transaction now fails on the device with `too_large` and changes nothing; split
it. A change an older app build queued with more is refused by the server for good and shows under "Couldn't sync",
with the reason; the app's other changes go on. A backend write of more is answered `400`. Servers can set another
limit (`[limits] max_change_ops`), but the SDK keeps to 10,000.

Moves (`leave_with`) and imports of large records no longer end in "Couldn't sync" for being over 1 MiB together: they
go in changes that fit. Parts an older app build left in the outbox are cut up when the server refuses them. Parts it
already refused are written by the next `leave_with` or `import_local`, which also gives moved records back the strict
refs an older build cleared because the record they point at moved in a later change. That needs the source space: once
an older build has left a private space, or the app has deleted the local one, there is nothing to restore from.

`leave_with` now writes nothing until the device is connected and has caught up: offline it returns with `pending`
above 0 (the records to move) and no copies in the outbox. Call it again when it is above 0, as before. While it leaves
a private space, writes in that space fail with `invalid`. They do until the outcome is known: when the server's answer
to the leave doesn't come within the timeout, the call returns with `pending` 1 and the space opens again, or is gone,
with the server's next list of spaces. A call after one whose answer was lost returns `left`. When no connection to
the server can be made, the leave was never sent and the space opens at once. A leave request that a proxy holds up for
longer than that can still take effect after the space opened again.

What is done to a copy in the target while a move goes on stays, and a copy put in Trash there stays there unless its
record was written in the source later. Four things don't come along with `leave_with`: a field another device set in
the source before the record was copied, when this device hears of it only after (the copy's value wins); what is
counted, or added to or taken from a set, on a record after it left the source; what a device counted in the source and
copied, when its connection ends before the source's change is sent and another device goes on with the move; and what
another device of the account wrote in the source and this one hasn't heard of when it leaves, which stays behind or
shows under "Couldn't sync" on that device. After going back to an earlier build, moving records to the same space a
second time may count twice what counters hold.

A move that an older build left half done goes on as it did there, for the records it had copied already (and for copies
a device has from a snapshot, or that another device made of a record that came back): each round sets the copy's counts
to the source's, so what was counted on the copy is lost, and an element taken out of a set in the source stays in the
copy.

A push that changes many large records takes more round trips: the server takes changes to 8 MiB of stored records a
push (`[sync] max_push_stored_bytes`), and devices send the rest at once. An app build from before this upgrade waits
2 seconds first when the answer starts with a change refused for good.

One change that writes records of more than 64 MiB stored together is refused for good with `too_large`, before the
server reads any (`[sync] max_change_stored_bytes`); a backend write gets the same error. Most such changes failed
before too, since the records a change leaves must fit a commit of 16 MiB. If an app edits many large records in one
transaction, split it: a few megabytes of records at a time.

### A refusal asked about again keeps its reason (#444)

When the answer to a push is lost, the device sends the push again. A change the server had refused for good now comes
back with the first answer's message (`missing_ref: …`) instead of its bare code (`invalid`). Nothing to change in
apps. The migration (`0053_refusal_messages` on Postgres and SQLite, `0049_refusal_messages` on MySQL) adds a nullable
column to `dedupe`, filled for refused changes only. Nodes on the older build work beside newer ones; what they refused,
and refusals from before the upgrade, still come back as the code. So do refusals worded by an app's own mutation
handler or access policy when the schema has `server_encrypt` fields: the wording may quote such a value, so it isn't
stored. Messages are at most 1,024 bytes; a longer one is cut in the first answer too.

### Window versions are now times, about 1.8 trillion (#469)

Every publish of a window now gives it the time in Unix milliseconds as its version (or one more than before, when that
is higher) instead of counting from 1. So `listVersion` on devices and the `version` in the answer to
`PUT /v1/admin/windows/{stream}` jump from small numbers to about 1,800,000,000,000, and no longer go up by one. **They
need 64 bits:** the SDKs, the C ABI, Swift, Kotlin and the API's description already have them, and a JSON number holds
them exactly in JavaScript. Check only your own code: a backend that keeps the answer's `version` in a 32-bit column or
integer must widen it before the upgrade. Use the number only to tell which of two is newer.

Devices need no update. One that kept an old list (everyone's feed after its account got its own, an account's feed
after its space was deleted) takes the right one the next time it asks: on pull to refresh or when it connects.

**The migration** (`0054_window_versions` on Postgres and SQLite, `0050_window_versions` on MySQL) moves every
published window to the time of its last publish, never down. It changes existing data, unlike the additive ones: one
update of the whole `windows` table, a number in each row. The table has a row for each published stream and key, so
usually this is short; with a row for each of millions of accounts, run it in a quiet hour. Reads go on meanwhile.
A publish of a window waits until the migration has committed (on SQLite every write does).

**Old and new nodes side by side** work. An old node still counts as before, so a device may ignore a window that an old
node publishes for the first time, or go on showing one whose space an old node deleted. Either ends with the next
publish by a new node of the window the device should show.

**Rolling back** by swapping the binary works, without restoring a backup: the older server adds one to the high
versions, so devices keep taking them. What is said of an old node above applies while it runs.

**Deleting a space** whose windows have keys of the app's (a post's comments, say) now also updates every account's
window of the same stream, in the same transaction: with 100,000 of them, about 2 seconds in a debug build on SQLite.
Streams that have only one of the two kinds aren't affected.

**Window providers:** a device that showed a published window of a stream ignores the provider's answers for that
subscription once the window is gone with its space. Before, it took them when the window had been published only once.

### Sign-out and local spaces on Swift and Kotlin (#213)

Additive, nothing to change. Apps on the bindings can now do the whole sign-out of design §8b, not just the wipe:
`unsynced`, `flush`, `discardPending`, `createLocalSpace`, `localSpaces`, `deleteLocalSpace`, `copyToLocal` and
`importLocal` (C ABI 500 to 507). Sign-out: `flush` for a few seconds; if anything is left, list it (`pending`) and
let the person sync, discard (`discardPending`, after `copyToLocal(…, pending)` to keep a copy) or stay signed in;
then `wipe(keepLocal:)`.

### Without `[tls]`, the server speaks HTTP/1.1 only

The listener without `[tls]` also answered clients that spoke HTTP/2 without asking first (h2c), which no document
offered; it now closes their connections. A proxy or load balancer set to speak HTTP/2 to the server (Caddy's
`reverse_proxy h2c://…` or `versions h2c`, for example) goes back to HTTP/1.1 before the server is upgraded. Nothing
changes between the proxy and its clients, for WebSockets, or on the metrics listener.

## From `c9a1225a` to `f314dee3`

`c9a1225a` (#363, 22 December 2026) is the commit apps pinned before the first tag; `f314dee3` (#373) is the
commit proposed for that tag (#404). Between them are 32 pull requests, the restore work (#388, #398, #400) and the
review fixes (#387, #390, #392, #395, #396) among them.

**In short:** upgrade the server first, then ship the app builds. Apps on `c9a1225a` keep syncing with the new
server. Four additive migrations run at start. No configuration change is required. No app code has to change:
everything new in the SDK, the C ABI, Swift and Kotlin is additive.

### Database migrations

Four on every backend, run at start under the migration lock before the node serves, as always:

| Backend | Files | Recorded version |
|---|---|---|
| Postgres | `0039_record_search`, `0040_blob_uploaders`, `0041_account_feed`, `0043_restore_marks` | `teisync_migrations` 38 to 42 |
| MySQL | `0035_record_search`, `0036_blob_uploaders`, `0037_account_feed`, `0039_restore_marks` | `teisync_migrations` 34 to 38 |
| SQLite | the Postgres file names | `PRAGMA user_version` 38 to 42 |

The recorded version counts migrations, not file names (there is no `0042` file on Postgres or SQLite, nor `0038` on
MySQL).

- **`record_search`, `search_builds`** (#364): new, empty tables for server-side search.
- **`blob_uploaders`** (#395): a new, empty table, the account that first asked to upload a file no space holds yet.
- **Account feed** (#389): `spaces.changed_ms` and `members.changed_ms` (`NOT NULL DEFAULT 0`), a new
  `space_departures` table, and on Postgres and SQLite a new index `members_by_account` on `members (tenant_id,
  account_id)` (MySQL has had one since `0001`).
- **Restore marks** (#388): `device_seqs.restored` (`DEFAULT false`).

**How long.** Adding a column with a constant default rewrites nothing on Postgres 11 and later, MySQL 8.0 (instant
DDL) or SQLite. Only the `members_by_account` index on Postgres and SQLite takes time that grows with data: one pass
over `members`, seconds unless it holds millions of rows. On Postgres, writes to `members` wait while it builds. Then,
if the app's schema has `fts` fields, the server builds their search index in the background after start (it logs
`search index built`); it serves meanwhile.

**The older server on the migrated database** starts and serves (an older binary applies only the migrations it
knows and doesn't refuse newer ones), so rolling back by swapping the binary works. What it doesn't do while it
runs:

- stamp `changed_ms`: a device on the new SDK that kept its account-feed cursor across the rollback may not see a
  space the old binary changed until that space changes again;
- keep the deletion ledger: at start it removes the `teisync.ledger` feed (a configuration feed it doesn't know),
  with any events not yet written to the file store; the new binary defines it again, but deletes made meanwhile
  aren't in the ledger;
- index records for search or bind new uploads to their uploader.

So don't run old and new nodes side by side for longer than a rolling restart, and prefer fixing forward.

### Configuration

An unchanged `teisync.toml` starts. New and changed settings ([the whole file](reference/config.md)):

- `[sync] group_commit` (default `true`): pushes to one space that wait for its lock share one commit (#375).
  `[sync] feed_margin_ms` (default 300000): how far before a device's account-feed cursor a handshake reads (#389).
- `[sessions] max_family_secs` (default 180 days): a sign-in made after the upgrade ends 180 days after it began,
  however often it is refreshed, and the device signs in with its issuer again. Sign-ins from before the upgrade
  have no end. `0` keeps the old behaviour (#392).
- `[window_provider]` (off unless set): the app's backend ranks some streams' windows; its secret is
  `TEISYNC_WINDOW_PROVIDER_SECRET`, the only new environment variable (#381).
- `teisync-server new-epoch`: a new command, to run after every restore of the database (#388; [Backups and
  restore](operations.md#backups-and-restore)).
- **With the production compose:** `compose.prod.yml` now mounts `deploy/schema.toml`, so that file must exist
  (`touch` it when the app has none), and Postgres archives its WAL to a new `pgbackup` volume: apply the `postgres`
  service on its own first, as [Upgrades and migrations](operations.md#upgrades-and-migrations) says.
  `ACME_EMAIL=internal` is new and optional (Caddy's own CA, for a staging machine).

**The deletion ledger** (#398) is on whenever `[files]` is set, with either store, and needs nothing to configure.
From the file store it needs:

- to write, list and read objects under `ledger/<epoch>/`, in the same store as the files: with `store = "s3"`,
  `PutObject`, `GetObject` and `ListBucket` on that prefix; with `store = "fs"`, a writable `dir`;
- to keep them: the server never deletes ledger objects (they hold ids only, so they stay small), so no lifecycle
  rule may expire `ledger/`, and backups of the file store include it;
- never to be rolled back with the database: after a restore, `ledger/` must be as new as you have it.

If the file store is unreachable, the ledger waits in the database; a million events behind, deletes, membership
changes and erasures are answered "try again later" until it drains. Without `[files]` there is no ledger.

### Order: server first

The server accepts apps built on `c9a1225a` as before. The sync protocol is still version 1: the new handshake fields
(`Hello.account_feed`, `account_cursor`; `Welcome.partial`, `left`, `spaces_digest`; `Window.next_cursor`) are
additive, and a `Hello` without them gets the full space list with positions, as before. Nothing new answers
`upgrade_required`.

Ship the app builds on the new SDK after the server: they use the account feed, query pages and search, which the
old server doesn't have, and they aren't tested against it.

What apps on `c9a1225a` see differently from the new server (the review fixes):

- **Private spaces (#396).** The server refuses for now (a retryable conflict) a change sealed under an older key
  epoch than the space's, or under the current one while a rotation is due; the device seals it again once it has
  the new key. When the app's backend removes or bans a member of a private space through the admin API, the server
  now puts a removal request in the space's key log, and sealed writes there wait until an admin's device signs the
  removal. Only the new SDK acts on that request, so **in a private space whose admins all run old builds, writes
  stop after a backend removal until one of them updates**. Ship the new app before relying on backend removals from
  private spaces.
- **Files (#390, #395).** A file's id alone no longer attaches or downloads it, and a file no space holds yet is its
  first uploader's until it is committed. Ordinary uploads are unaffected; files uploaded before the upgrade attach
  as before.
- **API keys (#387).** An API key no longer resets an account or reaches its recovery, device links, contact set,
  account box or devices: those routes take the person's own sign-in.
- **Sign-ins (#392).** Removing a device also ends the account's sign-ins bound to no device. New:
  `POST /v1/auth/logout-all` and `DELETE /v1/admin/accounts/{account}/sessions`.

### SDK, C ABI, Swift and Kotlin

Nothing an app has to change: no renames, no removed or changed methods, no changed method ids or new required
arguments. `include/teisync.h` is unchanged and the C ABI version is still 1; the client API (`client.v1`) only adds
messages, fields and method ids. Code generated from an unchanged schema is unchanged. The device database gains
tables on first open; nothing in it is rewritten.

One packaging change: the Kotlin package now depends on `androidx.work:work-runtime` 2.10.1 (as `api`); an app that
pins its own WorkManager gets the higher of the two.

New, for an app to take up when it wants:

| What | Rust SDK | C ABI method | Swift and Kotlin |
|---|---|---|---|
| History, undo and Trash (#377) | `Client::history`, `undo`, `trash` | 380, 381, 382 | `history`, `undo`, `trash` |
| Background transfers (#371, #372, #373) | `plan_uploads`, `plan_download`, `report_transfer` | 370, 371, 372 | `BackgroundTransfers` (a background `URLSession`; a WorkManager `TransferWorker`) |
| Archived spaces sleep (#389) | `Client::wake_space` | 400 | `wakeSpace`; `directSpace` derives a direct space's id |
| Query pages (#379) | `Client::subscribe_page`, `Window::next_cursor` | `SubscribeRequest.limit`, `cursor` | `subscribePage` |

New in the schema: merge groups (#367), `map<max>` and `map<min>` (#370), strict refs (#374), resettable `max` and
`min` (`resettable = true`, #158), `first_wins` (#158), `map<counter>` and `map<set>` (#158; C ABI `WriteOp`
`map_add`, `map_set_add`, `map_set_remove`; Swift and Kotlin `mapAdd`, `mapSetAdd`, `mapSetRemove`). A schema that
uses them needs app builds on the new SDK; `teisync schema check` in the app's CI says so. Lost `first_wins` claims:
`lost_claims` and `dismiss_lost_claims` (C ABI 430, 431; Swift and Kotlin `lostClaims`, `dismissLostClaims`).
