# Comparisons

How teisync differs from other ways of syncing app data. Each statement about another product comes from that
product's own public documentation, repository or licence, linked under its section, as read in December 2026.
These products change quickly: follow the links for the current state, and
[open an issue](https://github.com/teispace/teisync/issues) if something here is out of date or unfair.

teisync is before its first release (see [the introduction](introduction.md)); several of the products below are
generally available, hosted, and used in production at scale. Weigh that first.

## At a glance

| | teisync | PowerSync | Electric | Zero | Replicache | Automerge | Firestore | Couchbase Lite |
|---|---|---|---|---|---|---|---|---|
| Data model | relational records, merge kind per field | SQLite tables on the client, synced from your database | Postgres rows, in shapes | relational (Postgres) | key-value, JSON values | CRDT documents | documents in collections | JSON documents |
| Client writes go to | the teisync server | your backend's write endpoint | your backend (read-path only) | your API server, through zero-cache | your push endpoint | peers or a sync server | the Firestore backend | Sync Gateway or App Services |
| Conflicts | deterministic per-field merge (HLC stamps) | your backend decides | your backend decides | server mutators | server authoritative, client replays | CRDT merge | last write wins per document | automatic, deletes win; custom resolvers |
| Partial sync | streams and sync rules, windows | Sync Streams | shapes | queries | your pull endpoint's client view | per document | queries and listeners | channels |
| Server data | its own tables on Postgres, MySQL or SQLite | Postgres, MongoDB (GA); MySQL, SQL Server (beta) | Postgres 14+ | Postgres 15+ | your choice | its own storage | Google's managed store | Couchbase Server or Capella |
| End-to-end encryption | built in, per space | an app-built pattern | an app-built pattern | not stated | not stated | optional, Keyhive (alpha) | no (encryption at rest) | field-level encryption (Enterprise) |
| Hosting | self-hosted | cloud or self-hosted | cloud or self-hosted | cloud or self-hosted | your own backend | self-hosted sync server | hosted only | self-managed or Capella |
| Licence | Apache-2.0 or MIT | Apache-2.0 | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT | client SDK Apache-2.0; service proprietary | mixed: Apache-2.0 and BSL 1.1 |

## What teisync is built for

- **End-to-end encryption as a mode of a space**, not an app-level pattern: the server orders and stores sealed
  changes, checks membership and signatures, and never holds a key ([Private spaces and keys](concepts/private-spaces.md),
  [Security model](security-model.md)).
- **Writes accepted by the sync server itself**, validated against the schema and the author's role, instead of an
  endpoint the app writes and maintains. The flip side: teisync owns its server-side store, so it doesn't sync an
  existing database in place ([Moving from Firebase, PowerSync or Supabase](guides/migrating.md)).
- **Merging that doesn't depend on arrival order**, so devices can stay offline for days
  ([Records and merge kinds](concepts/records.md)).
- **One Rust core** behind the Rust, Swift and Kotlin SDKs. There is no JavaScript or browser SDK yet: the products
  above that are web-first (Electric, Zero, Replicache, Automerge) are the better fit for a web app today.

## PowerSync

PowerSync keeps a SQLite database in the app in sync with a backend database. Clients subscribe to Sync Streams
(SQL-like queries defined on the PowerSync Service, generally available), and their writes go through an upload
queue to the app's own write endpoint, which applies them to the database; the synced result then replaces the
local change. PowerSync imposes no conflict policy: the backend decides. Source databases are Postgres and MongoDB
(generally available), MySQL and SQL Server (beta). SDKs cover web, React Native, Node.js, Flutter, Kotlin, Swift,
.NET and Rust (beta). End-to-end encryption isn't a built-in feature: the docs describe encrypting in the app and
syncing the ciphertext. It runs as PowerSync Cloud or self-hosted; the Open Edition service is Apache-2.0 (it moved
from FSL in November 2026).

Sources: [philosophy](https://docs.powersync.com/intro/powersync-philosophy),
[overview](https://docs.powersync.com/intro/powersync-overview),
[feature status](https://docs.powersync.com/resources/feature-status),
[Sync Streams](https://docs.powersync.com/sync/streams/overview),
[write path](https://docs.powersync.com/handling-writes/write-path/overview),
[data encryption](https://docs.powersync.com/usage/use-case-examples/data-encryption),
[setup](https://docs.powersync.com/intro/setup-guide),
[licensing](https://www.powersync.com/legal/licensing-terms),
[licence change](https://www.powersync.com/blog/new-open-era-for-powersync).

**Compared with teisync:** PowerSync syncs the database you already have and leaves writes and conflicts to your
backend; teisync accepts and merges writes itself, and encrypts end to end. teisync's streams are modelled on
PowerSync's.

## Electric

Electric is a read-path sync engine for Postgres (14 or later, with logical replication): clients subscribe over
HTTP to shapes (a table, an optional filter and columns), and writes go to the app's own API. The official clients
are TypeScript and Elixir. Its HTTP API is public by default and is meant to run behind an authorising proxy. The
docs note that it syncs ciphertext as well as plaintext and leave key management to the app. It is Apache-2.0,
self-hosted from a Docker image or run as Electric Cloud; it reached 1.0 in March 2025.

Sources: [introduction](https://electric.ax/docs/intro), [shapes](https://electric.ax/docs/sync/guides/shapes),
[writes](https://electric.ax/docs/sync/guides/writes), [security](https://electric.ax/docs/sync/guides/security),
[deployment](https://electric.ax/docs/sync/guides/deployment),
[TypeScript client](https://electric.ax/docs/sync/api/clients/typescript),
[repository](https://github.com/electric-sql/electric),
[1.0 release](https://electric.ax/blog/2025/03/17/electricsql-1.0-released).

**Compared with teisync:** Electric streams Postgres to web clients and leaves the write path to you; teisync
handles both directions and runs on mobile through native SDKs.

## Zero and Replicache

**Zero** syncs the union of a client's active queries as a partial replica of Postgres (15 or later), stored in
IndexedDB in the browser and SQLite on React Native. Mutators run optimistically on the client and then on the app's
API server, against its database; a mutator that throws there reverts the optimistic change. Permissions are
filters the server adds to queries. Zero is Apache-2.0, self-hosted (zero-cache, Postgres and an API server) or run
as Cloud Zero, and generally available since March 2026.

**Replicache**, by the same team, is a key-value store in the browser synced through the app's own push and pull
endpoints; the server is authoritative and clients replay pending mutations on its state. It is in maintenance mode,
and its users are asked to move to Zero.

Sources: [Zero schema](https://zero.rocicorp.dev/docs/schema), [queries](https://zero.rocicorp.dev/docs/queries),
[mutators](https://zero.rocicorp.dev/docs/mutators),
[Postgres](https://zero.rocicorp.dev/docs/connecting-to-postgres),
[self-hosting](https://zero.rocicorp.dev/docs/self-host), [open source](https://zero.rocicorp.dev/docs/open-source),
[status](https://zero.rocicorp.dev/docs/status);
[Replicache: how it works](https://doc.replicache.dev/concepts/how-it-works), [replicache.dev](https://replicache.dev/),
[licence](https://github.com/rocicorp/mono/blob/main/LICENSE).

**Compared with teisync:** Zero is a query-driven web stack over your Postgres with server-run mutators; teisync
merges per field without a round trip to app code, keeps its own store, and adds end-to-end encryption.

## Automerge

Automerge is a CRDT library: a document is a JSON-like structure with its history, and concurrent changes merge
automatically, with conflicting values kept and readable. Documents sync between peers or through a sync server
that anyone can run; data lives in storage adapters (IndexedDB, SQLite, memory). It is MIT-licensed, with JavaScript
and Rust implementations. End-to-end encryption and access control come through Keyhive, which its docs call alpha.

Sources: [concepts](https://automerge.org/docs/reference/concepts/),
[conflicts](https://automerge.org/docs/reference/documents/conflicts/),
[storage](https://automerge.org/docs/reference/under-the-hood/storage/),
[network sync](https://automerge.org/docs/tutorial/network-sync/),
[Keyhive](https://automerge.org/docs/keyhive/ark-api-guide/), [repository](https://github.com/automerge/automerge).

**Compared with teisync:** Automerge is the stronger choice for collaborative documents and peer-to-peer sync;
teisync is a database with tables, roles, server-side validation and a server.

## Cloud Firestore

Firestore is Google's hosted document database. Its Android, Apple and web SDKs cache data for offline use (on by
default on Android and Apple, off by default on the web) and queue writes until the network returns; for several
changes to one document the last write wins. Security Rules check every request. Data is encrypted at rest with
Google-managed or customer-managed keys; client-side encryption is up to the app. It is hosted only (the emulator is
a development tool).

Sources: [data model](https://firebase.google.com/docs/firestore/data-model),
[offline data](https://firebase.google.com/docs/firestore/manage-data/enable-offline),
[client libraries](https://firebase.google.com/docs/firestore/client/libraries),
[Security Rules](https://firebase.google.com/docs/firestore/security/get-started),
[encryption](https://firebase.google.com/docs/firestore/enterprise/server-side-encryption),
[JavaScript SDK licence](https://github.com/firebase/firebase-js-sdk/blob/main/LICENSE).

**Compared with teisync:** Firestore is a managed service with mature SDKs on every platform and nothing to run;
teisync is self-hosted, merges per field rather than per document, and can keep data unreadable to the server.

## Couchbase Lite

Couchbase Lite is an embedded JSON document database for mobile and edge devices, queried with SQL++, replicating
through Sync Gateway (or Capella App Services) to Couchbase Server or Capella. A sync function assigns documents to
channels, and users receive the channels they are granted. Conflicts resolve automatically during pull replication,
with deletes winning, and apps can install custom resolvers. Official SDKs cover Android, iOS, .NET, C and React
Native, and peer-to-peer replication is supported. The Enterprise Edition adds local database encryption and
client-side field-level encryption on replication. Licences are mixed: the iOS SDK is Apache-2.0, Couchbase Lite
Core and Sync Gateway are under the Business Source License 1.1.

Sources: [Couchbase Lite](https://docs.couchbase.com/couchbase-lite/current/index.html),
[conflicts](https://docs.couchbase.com/couchbase-lite/current/swift/conflict.html),
[channels](https://docs.couchbase.com/sync-gateway/current/channels.html),
[mobile architecture](https://docs.couchbase.com/home/mobile.html),
[database encryption](https://docs.couchbase.com/couchbase-lite/current/swift/database.html),
[field-level encryption](https://docs.couchbase.com/couchbase-lite/current/c/field-level-encryption.html),
[couchbase-lite-core](https://github.com/couchbase/couchbase-lite-core),
[Sync Gateway](https://github.com/couchbase/sync_gateway).

**Compared with teisync:** the closest in shape (an embedded database, a sync server, channels much like streams);
teisync differs in per-field merging, end-to-end encrypted spaces, and Apache-2.0 or MIT throughout.
