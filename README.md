# teisync

A local-first sync engine in Rust: every read is local, writes apply at once and sync when they can, and any data
can be end-to-end encrypted. One core runs on iOS, Android, macOS, Windows, Linux and the browser.

> **Status: design.** No usable release yet. The design is in [docs/design.md](docs/design.md); the road to 1.0 is
> [#45](https://github.com/teispace/teisync/issues/45).

## What it aims to be

- **Local first.** Reads never wait for the network. A write is applied locally in under 5 ms and synced in order.
  Apps work offline for any length of time.
- **Private when asked.** A space, a collection or a single field can be end-to-end encrypted. The server then
  stores and orders ciphertext it cannot read. Readable spaces let the server validate and act on data.
- **Configurable, not forked.** Merge rules per field, load strategy per collection, roles per space, storage,
  auth, push and recovery methods are configuration.
- **Never loses an accepted write.** Checked by deterministic simulation of devices and servers on every change.
- **Self-hostable.** A Rust server on Postgres or MySQL (or SQLite for a single node) with S3-compatible blob storage.
- **Small and kind to batteries.** No polling; pushes coalesced; a compact client library.

## How it compares

| | teisync (goal) | PowerSync, ElectricSQL | Replicache, Zero | Automerge, Loro |
|---|---|---|---|---|
| End-to-end encryption | Per space, collection or field | No | No | Bring your own |
| Data model | Relational records with per-field merge | Relational | Key-value or relational | Documents |
| Native mobile core | Rust, UniFFI (Swift, Kotlin) | SDKs per platform | JavaScript | Rust or JS |
| Server | Rust, self-hosted | Hosted or self-hosted | Hosted or self-hosted | Any relay |

## Performance

Measured on an Apple M2 Pro; details, more numbers and how to reproduce them are in
[docs/benchmarks.md](docs/benchmarks.md).

| What | Time |
|---|---|
| A local write (one transaction, on disk) | 107 µs |
| Applying a remote change on a device | 54 µs |
| Reading a record by id | 2.3 µs |
| Server: accepting a change, 100 per push (SQLite) | 89 µs |
| Server: a 500-change page from the log (SQLite) | 402 µs |
| One write reaching all 32 devices of a space through the server | 2.9 ms (p50) |

## Documentation

The docs in [docs/](docs/) build into a site with mdBook (`mdbook build`; [book.toml](book.toml) and
[docs/SUMMARY.md](docs/SUMMARY.md)). Start with [a server in five minutes](docs/getting-started/server.md) and
[your first app in Rust](docs/getting-started/rust.md); [docs/comparisons.md](docs/comparisons.md) compares teisync
with PowerSync, Electric, Zero, Automerge, Firestore and Couchbase Lite.

## Running it

[docs/operations.md](docs/operations.md) covers deployment, configuration, several nodes, shutdown, upgrades,
backups and restore; [docs/kubernetes.md](docs/kubernetes.md) the Helm chart and plain manifests; [docs/metrics.md](docs/metrics.md) the metrics, dashboard and alerts;
[docs/schema-evolution.md](docs/schema-evolution.md) how to change an app's schema without breaking installed apps.

## Licence

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Contributions are accepted
under the same terms with a [DCO sign-off](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.
