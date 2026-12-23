# Moving from Firebase, PowerSync or Supabase

teisync keeps its own store on the server: it doesn't sync an existing database in place. Moving an app means
keeping its sign-in, mapping its data model onto spaces and collections, and copying the data in, table by table.
This page maps the concepts; the products' own behaviour is described, with sources, in
[Comparisons](../comparisons.md).

## Keep the sign-in

Accounts stay with your identity provider. Point a tenant at it: Firebase Authentication
(`examples/auth/firebase.toml`), Supabase Auth (`supabase.toml`), or your own JWTs (`own-jwt.toml`), as in
[Sign-in providers](auth.md). Account ids derive from the issuer and the subject, so a person keeps one account
across devices from the first connection.

## Map the data

| You have | In teisync |
|---|---|
| A Firestore collection of documents, a Postgres table | a `table` collection with typed fields, each with a merge kind ([Records and merge kinds](../concepts/records.md)) |
| Subcollections, foreign keys | `ref` fields between collections; data shared together goes in one space |
| Who may read a document or row (Firestore Security Rules, Postgres row-level security) | membership of [spaces](../concepts/spaces.md), roles and `access` lists, and [visibility](../concepts/visibility.md) for records and fields fewer members see |
| PowerSync Sync Streams or Sync Rules, Electric shapes | [streams](../concepts/sync-rules.md) over spaces that sync by rules |
| A backend endpoint that applies client writes (PowerSync's upload queue) | writes go to the teisync server, which checks them against the schema and the author's role; logic that needs the server goes in readable or server spaces as named mutations, and the backend reacts to [events](events.md) |
| Realtime subscriptions | nothing to add: devices hold their data and receive changes live |
| Data no server may read | [private spaces](../concepts/private-spaces.md) |
| Settings or app state | a `kv` collection |

## Copy the data in

The design plans the move (§14.2, "Moving an existing app onto teisync"): table by table, behind feature flags.

1. **First:** pre-sign-in data goes in a [local space](../concepts/spaces.md) on the device, imported into the
   account's space at sign-in (`Client::import_local`).
2. **Per table:** give records teisync ids, and stamp each row from its `updated_at`, so later edits merge the way
   they would have. Readable and server spaces are written by a backend job through the admin API
   (`POST /v1/admin/spaces/{space}/changes`, as in [the backfill of a schema
   migration](../schema-evolution.md#the-backfill-a-backend-job-through-the-admin-api)). Private spaces can only be
   written by members' devices, which hold the keys: the app copies the data from the old store on the device.
   Encrypted files are sealed again for the space.
3. **Check** counts, checksums and parity before reads switch to teisync.
4. **Clean up** the old tables two releases later.

Open an [issue](https://github.com/teispace/teisync/issues) when your model doesn't fit this table: the mapping
above is where we expect most apps to start, not a finished tool.
