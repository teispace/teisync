# The apps' schemas as fixtures (#215)

teisync serves Teiride and Tithipatra equally (D-040), so both apps' own schema files run in its CI: a teisync change
that stops either app's schema loading, changes the device tables it gets, changes what the compatibility checker
says about the app's last change, stops the typed code generating, or stops the app's records syncing, fails.

| App | Directory | Copied from | At |
|---|---|---|---|
| Teiride | `teiride/` | `teiride/teiride-app`, `core/crates/sync/schema.toml` (the file `teiride_sync::SCHEMA` includes) | `source.toml` |
| Tithipatra | `tithipatra/` | `teispace/tithipatra-core`, `crates/model/schema.json` (the file `tithipatra_model::SCHEMA` includes) | `source.toml` |

Each directory holds:

- `schema.toml` / `schema.json`: the app's file byte for byte, at the commit that last changed it (`commit` in
  `source.toml`), so a line here is the same line in the app.
- `released.*`: the app's file at the change before (`released_commit`), the copy the checker compares with.
- `source.toml`: where both come from.
- `device.sql`: the device tables teisync makes for the schema (golden).
- `evolution.txt`: the report `teisync schema check released.* schema.*` gives (golden).

`apps.rs` lists, per app, what teisync still refuses in the app's file and the breaking changes the app's last
change has. Each is a finding for the app, noted on #215; the tests fail when one goes away, so the list stays true.

## What runs

| Test | What it proves |
|---|---|
| `cargo test -p teisync-schema --test app_schemas` | Both schemas (now and before) load and validate; `device.sql` and `evolution.txt` are unchanged; no breaking change beyond the listed ones; Teiride's R1 collections keep their ids (#213) |
| `cargo test -p teisync-codegen --test app_schemas` | Swift and Kotlin records generate for both schemas |
| `cargo test -p teisync-server --test app_schemas` | Through the real binary: Teiride's records of every kind between a rider's two phones in the private personal space (the series API for `ride_track` and `ride_series` included), then its family space with another account, a sealed notice and channel `live`; Tithipatra's records in a readable and a private space |

CI runs all three in the `test` job (Linux and macOS) and the server's again on MySQL.

## Refreshing when an app changes

```sh
scripts/app-schemas.sh refresh            # or: scripts/app-schemas.sh refresh teiride
cargo test -p teisync-server --test app_schemas
```

It needs `gh` with read access to the app's repository. It takes the newest commit on the app's `main` that changed
the file; when that is newer than `commit`, today's `schema.*` becomes `released.*`, the new file `schema.*`, and the
golden files are regenerated. Review the diff: a new breaking change or refusal is either fixed in the app or listed
in `apps.rs` with a note on #215, never hidden.

## What the apps' files have that teisync refuses or flags (noted on #215)

- Teiride and Tithipatra keep `version = 1` across changes that add collections and a channel; the checker calls
  that breaking (`version_not_raised`): a server can't tell a newer app from an older one.
- Tithipatra names a collection `holidayProfile`; teisync's collection names are lower_snake_case.
- Teiride's `family_space.space` can't be generated as typed code: the record already has `space`.
