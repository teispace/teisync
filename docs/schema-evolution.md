# Evolving an app's schema

Apps already installed keep the schema they were built with, and the server runs one schema. This page shows how to
change a schema without breaking either: the rules, the check to run in CI, and a full migration worked through
release by release. The rules themselves are in [design §5.2](design.md#52-schema-evolution-what-may-change-and-the-rollout).

## The short version

- **The wire carries ids and tags, not names.** Collections are matched by `id` and fields by `tag`. Ids and tags
  never change and are never reused: a field you no longer want is `retired = true`, never deleted from the file.
- **The server goes first.** A server refuses a device whose schema version is newer than its own
  (`upgrade_required`), so every node runs the new schema before any app built with it ships. Raise `version` with
  every change.
- **Additive is safe.** New collections, fields, indexes and channels need nothing special.
- **What a field is can't change in place.** A new type, merge kind, `local`, `franking`, `signature` or encryption
  key means a new field beside the old one, filled from it (a backfill), with the old one deprecated and then retired.
- **Names can change through aliases.** A renamed field keeps its old name in `aliases`. Backends and devices may
  still write by it, and devices rename the column. What the server sends out (events, the read API, exports) uses
  the new name from the deploy on.

## Check every release in CI

`teisync schema check <old> <new>` compares the schema of the last release with the one about to ship. Each change
is reported as `compatible`, `needs care` (why, what to do, and its steps in the rollout) or `breaking`, and the
report ends with the rollout in order. The command exits 1 on a breaking change, 2 when a file doesn't load, and 0
otherwise. Pass `--strict` to fail on needs-care too.

```sh
cargo install --git https://github.com/teispace/teisync teisync-codegen   # installs `teisync` and `teisync-codegen`
set -euo pipefail
released="$(git describe --tags --abbrev=0 HEAD^)"   # the last release before this commit
git show "$released:app/schema.toml" > /tmp/released.toml
teisync schema check /tmp/released.toml app/schema.toml
```

The check needs the tags and the history (with `actions/checkout`, `fetch-depth: 0`). Without them `git describe`
fails, and `set -e` stops the step there. Otherwise `git show ":app/schema.toml"` would quietly compare the schema
with itself.

Two versions can't show everything: a tag or id that a version before the last release used and dropped looks new to
the check. That's one more reason to keep retired fields in the file for good.

## A worked migration: distances in metres, and `title` becomes `name`

A ride-sharing app (much like Teiride) is on schema 7. Its rides store `distance` as whole kilometres, and the
product now wants metres with decimals. The team also wants to call a ride's `title` its `name`.

```toml
version = 7

[spaces.group]
sync = "rules"

[collections.ride]
id = 1
[collections.ride.fields]
title    = { tag = 1, type = "text", max = 120 }
owner    = { tag = 2, type = "uuid", merge = "immutable" }
distance = { tag = 3, type = "i64" }       # kilometres, rounded
started  = { tag = 4, type = "i64" }

[streams.my_rides]
collection = "ride"
by = { owner = "account" }
```

### The tempting version, and why the check refuses it

Changing the field in place reads naturally:

```toml
name     = { tag = 1, type = "text", max = 120 }
distance = { tag = 3, type = "f64" }       # metres
```

```text
$ teisync schema check v7.toml v8.toml
schema 7 -> 8: 2 breaking, 0 needing care, 0 compatible

breaking [field_renamed] ride.name: renamed from `title` (tag 1)
  Backends that name it in JSON ops are refused, device tables get a new column that existing records leave empty
  until written, and code generated for the old name stops compiling. Keep the old name in `aliases`, or keep the name.

breaking [field_type_changed] ride.distance: type i64 -> f64
  Apps already installed write the old type, and stored values have it. Add a field with a new tag, fill it from
  this one (a backfill: through the admin API in readable and server spaces, by the app in private ones), and retire
  this one.
...
schema check failed: breaking changes
```

Phones still running version 7 keep writing whole kilometres as integers into tag 3, and every stored value is an
integer. The server can't make those writes fit an `f64` field, and devices would merge the two kinds of value
differently.

### Release 8: add, rename with an alias, deprecate

```toml
version = 8

[spaces.group]
sync = "rules"

[collections.ride]
id = 1
[collections.ride.fields]
name       = { tag = 1, type = "text", max = 120, aliases = ["title"] }
owner      = { tag = 2, type = "uuid", merge = "immutable" }
distance   = { tag = 3, type = "i64", deprecated = "use distance_m" }
started    = { tag = 4, type = "i64" }
distance_m = { tag = 5, type = "f64" }     # metres

[streams.my_rides]
collection = "ride"
by = { owner = "account" }
```

```text
$ teisync schema check v7.toml v8.toml
schema 7 -> 8: 0 breaking, 1 needing care, 2 compatible

needs care [field_renamed] ride.name: renamed from `title` (tag 1), which stays an alias
  Backends and device writes may still use the old name, devices rename its column when they open, and generated
  code keeps deprecated accessors under it. What the server sends out names it by the new name from the deploy on:
  events, the read API and exports.

compatible [field_deprecated] ride.distance: deprecated no -> "use distance_m"
  It syncs as before; generated code marks its writes deprecated. Retire it once no app version in use writes it.

compatible [field_added] ride.distance_m: added (tag 5, f64)

rollout:
1. (before) Update the backends that read `ride.title` from events, the read API or exports to take `name` as well.
2. (deploy) Deploy the new schema to every server node before releasing apps built with it: a node refuses a device
   whose schema version is newer than its own (`upgrade_required`), and that device stops syncing until it is let in.
3. (after) Release the apps built with the new schema.
```

What each change does:

- **`name` with `aliases = ["title"]`.** Tag 1 is unchanged, so phones on version 7 sync it as before. The server's
  JSON ops (`POST /v1/admin/spaces/{space}/changes`) and device writes accept `title` as well as `name`. Each device
  renames its `title` column to `name` when it first opens schema 8, keeping the values and the index. Generated code
  has `name`, plus a deprecated `title` property and deprecated `setTitle` that write `name`. Events, the read API and
  exports say `name` from the deploy on, which is why the backend change comes first.
- **`distance_m`, a new field.** New records get it from the app. Old records get it from the backfill below.
- **`distance` deprecated.** It still syncs. Generated `setDistance` is marked deprecated, so app code that still
  writes it shows up as a warning.

**App code in release 8.** Phones on version 7 only know `distance`, so until they are gone, release 8 writes both
fields. That way every version sees the same ride:

```swift
// Release 8: write both while version 7 is still installed.
let metres = route.length
try await client.write(space: group, [
    Ride.setDistanceM(id, metres),
    Ride.setDistance(id, Int64((metres / 1000).rounded())),   // deprecated: remove in release 9
])
// Read the new field, falling back to the old one for rides the backfill hasn't reached.
let shown = ride.distanceM ?? ride.distance.map { Double($0) * 1000 }
```

### The backfill: a backend job through the admin API

Server mutations (#167) aren't built yet, so the backfill is a job in the app's backend that uses the admin API (all
routes take `Authorization: Bearer <admin token>`). Run it between rollout steps 2 and 3: after every node runs schema
8 (before that the server doesn't know `distance_m`), and before release 8 ships. The job reads a ride and then writes
it, and the admin API has no conditional write. If a phone on release 8 set a precise `distance_m` in between, the
job's rounded value, written later, would win.

1. **List the spaces:** `GET /v1/admin/spaces?tenant=<tenant>&limit=1000`, following `next`. Keep those whose `mode`
   is `readable` or `server`.
2. **Read the rides of each space:** `GET /v1/admin/spaces/<space>/records/ride?tenant=<tenant>&limit=1000`,
   following `next`. Fields come by name. The backend reads every record, also in spaces that sync by rules.
3. **Write the missing values,** a batch of ops per change:

```http
POST /v1/admin/spaces/<space>/changes
{"tenant": "<tenant>",
 "ops": [{"op": "set", "collection": "ride", "id": "0193…", "field": "distance_m", "value": 42000.0},
         {"op": "set", "collection": "ride", "id": "0193…", "field": "distance_m", "value": 7000.0}]}
```

Only rides with a `distance` and no `distance_m` are written. The write goes in as the server device, so connected
phones get it live, and the job is safe to stop and run again. Keep each change well under `[limits]
max_change_bytes` and `max_change_ops` (10,000): a few hundred ops is plenty.

**Private spaces** are sealed end to end: the server can't read them or write into them. The app does their backfill
on the device instead. Each time release 8 opens, it walks the rides it holds in private spaces and writes
`distance_m` where it is missing, or where `round(distance_m / 1000)` no longer matches `distance` (a phone on version
7 changed it). These are ordinary writes. Release 8 keeps doing this until release 9, so edits from phones on version
7 are caught there as well. Several devices of the same space writing at once write the same values, so the merge
settles it.

**Writes by phones still on version 7.** Until those phones are gone, a ride they edit gets a new `distance` and keeps
the old `distance_m`. Once no phone runs version 7 any more (the app's own forced update, or its usage numbers say
so), run the job a second time. This time it rewrites `distance_m` wherever `round(distance_m / 1000)` differs from
`distance`, which only happens when a phone on version 7 changed the distance after the first run. Release 8 phones
write both fields together, so they never cause a mismatch.

### Release 9: retire

When no supported app version writes `distance`:

```toml
distance = { tag = 3, type = "i64", retired = true }
```

```text
$ teisync schema check v8.toml v9.toml
schema 8 -> 9: 0 breaking, 0 needing care, 1 compatible

compatible [field_retired] ride.distance: retired
  Apps on the old schema still write and show it, and the server still accepts it; its tag stays taken.
```

Release 9 stops writing `distance`, and the generated code no longer has it. The field stays in the file for good, so
tag 3 is never used again.

### Later: drop the alias

The `title` alias costs nothing to keep. Drop it once no backend and no app version in use names the field `title`.
The check reports `alias_removed` as needing care. One more reason to wait: a device that skipped every version with
the alias (one that jumps from 7 straight to the release that drops it) would get a new, empty `name` column instead
of renaming `title`. Its synced values are safe, since the device reads them by tag, but raw SQL over the column
would see nothing until the rides are written again.

## Other changes that need a plan

- **Turning on `server_encrypt`** (design §5.1): configure `[field_keys]` on every node and roll that out first,
  then the schema. Values stored before stay plain until written again, so backfill them by rewriting the same values.
- **A kv collection from `log = "history"` to `"latest"`** (design §6.5): first release app versions that write
  it one key per change, then switch. After that, write again the keys last written in a change that touched other
  keys.
- **Visibility and sync rules** (design §6.3): new or changed streams and visibility get new buckets, built once at
  the first start-up that sees them. Deploy those schemas to every node at once, not node by node. Restricting a
  collection takes it out of the log, so phones on the old schema stop receiving it until they update.
- **Fields joining a merge group** (design §4.2, `field_merge_group_joined`): fields merge last-writer-wins one by
  one either way, so nothing diverges, but apps on the old schema still write them apart. The group holds whole once
  every app version that writes those fields is built with it. Leaving a group is compatible.
- **Anything the check calls breaking** gets the same treatment as `distance`: a new field (or collection) beside the
  old one, a backfill, then retiring the old one.
