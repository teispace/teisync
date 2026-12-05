# teisync

A local-first sync engine in Rust: every read is local, writes apply at once and sync when they can, and any data
can be end-to-end encrypted. One core runs on iOS, Android, macOS, Windows, Linux and the browser.

> **Status: design.** No usable release yet. The design is in [docs/design.md](docs/design.md). The first users
> are two apps by Teispace: Teiride (riders) and Tithipatra (calendar). Once it is proven there, it is for anyone.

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

## Licence

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Contributions are accepted
under the same terms with a [DCO sign-off](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md). Please report vulnerabilities privately.
