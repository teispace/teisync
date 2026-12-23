# Records and merge kinds

A **collection** is declared in the schema, with numeric ids for the collection and each field that are never
reused, so renaming is free. Three kinds:

- **`table`:** records with typed fields, indexes and queries, stored as real SQLite tables on devices.
- **`kv`:** a key-value map with last-writer-wins per key and optional expiry: settings, flags, app state. With
  `log = "latest"` only each key's latest entry is kept (last-known values, such as positions on a map).
- **`append`:** high-volume append-only items stored in chunks. With a `parent` collection it holds a **series** per
  parent record (a ride's track points), read back by range and deleted with its parent.

## Merging

Devices write offline, so two devices can change the same record before either syncs. teisync merges per field,
by the field's **merge kind**. Every merge is deterministic, commutative, associative and idempotent: devices
converge whatever order changes arrive in, which is also what lets a server that can't read a private space still
order it.

| Kind | What a write does | Who wins |
|---|---|---|
| `lww` (default) | sets a value | the newest stamp (hybrid logical clock, then device id) |
| `max` / `min` | sets a value | the larger or smaller value |
| `counter` | adds a delta | the sum of every change's deltas, each counted once |
| `set` | adds or removes an element | an add beats a concurrent remove |
| `map` | puts or deletes a key | last writer per key |
| `order` | sets a fractional position | last writer; ties by record id |
| `ref` | sets a reference to a record | last writer; a dangling reference is kept and flagged |
| `immutable` | sets once at create | the earliest stamp |
| `text` (planned) | edits collaborative text | Loro's merge |
| `review` (on `lww`) | sets a value | keeps concurrent values until a person picks one |

The stamp is a hybrid logical clock, not arrival order: a phone that edited a field offline last Tuesday doesn't
overwrite this morning's edit when it reconnects. A device whose clock runs more than 5 minutes ahead of the
server's is told to re-stamp.

**Deletes** are their own layer: by default a delete wins over a concurrent edit, and the record goes to Trash
(`edit_restores` on a collection makes an edit restore it instead). **Money, stock and uniqueness** aren't merge
kinds: they live in readable or server spaces as named mutations the server runs.

## Changing a schema

Changes are additive: new collections and fields, aliases for renamed fields, deprecations. Changing a field's type
or merge kind means a new field and a migration. `teisync schema check` compares two versions in CI; see
[Evolving an app's schema](../schema-evolution.md).

**In the design:** [§3 Identifiers and clock](../design.md#3-identifiers-and-clock-frozen),
[§4.2 Merge kinds](../design.md#42-merge-kinds), [§5 Schema](../design.md#5-schema),
[§9b Series](../design.md#9b-series).
