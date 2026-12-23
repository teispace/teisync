# Sync rules and windows

By default a device holds every space its account is a member of, in full. Two mechanisms let it hold less.

## Streams and sync rules

A **stream** is a named, parameterised subscription declared in the schema, after PowerSync's Sync Streams. A space
kind declared `sync = "rules"` is never sent to devices whole: each device holds only the records its subscribed
streams select for its account.

```toml
[spaces.team]
sync = "rules"

[streams.my_open_tasks]
collection = "task"
kinds = ["team"]                     # space kinds it reads
where = { status = "open" }          # static filters on one field each
by = { owner = "account" }           # bucket keys: the subscriber's account, or "param:<name>" from the device
since = { field = "due", days = 90 } # optional: a moving time window
```

```rust,ignore
let sub = client.subscribe("my_open_tasks", &BTreeMap::new())?;
```

- **Buckets.** The server compiles each rule into shared buckets and keeps, in the same transaction as each commit,
  which records are in which bucket. Many devices with the same key read one bucket, so the work is shared.
- **In and out.** A record that stops matching (its status or owner changes, it is deleted or moved) is dropped from
  the devices that held it through that bucket; one that starts matching is sent whole.
- **Resuming.** A device keeps its position per bucket and gets only what changed after it.
- **Security.** Parameters select a bucket; they never grant access. The server checks membership at every
  subscribe and re-read. To restrict by person, key on `account`.
- **Limits, by design.** Filters are static tests on one field; there are no joins or comparisons between fields.
  Private spaces never sync by rules: the server can't read their fields.

`instant` and `pinned` collections are subscribed automatically; `lazy` and `on_demand` collections, feeds and one
post's comments are subscribed explicitly. Data no subscription holds stays for a TTL (7 days by default) and is
then evicted, unless it has pending writes.

## Windows

A **window** is an ordered list of record ids the app's backend publishes for a stream (`PUT /v1/admin/windows/{stream}`):
a ranked feed. The device gets the ids and only the records it doesn't hold yet (it says which versions it has),
so a feed reads offline and costs little to refresh. Writes to server-owned data are intents (like, comment) that
the server applies; the device shows them optimistically until the server's answer replaces them.

**In the design:** [§6.3 Streams](../design.md#63-streams-partial-sync),
[§6.3.1 Sync rules](../design.md#631-sync-rules-partial-replication),
[§6.4 Server-owned data](../design.md#64-server-owned-data-for-offline-social-features).
