# teisync

teisync is a local-first sync engine in Rust, with optional end-to-end encryption. An app reads and writes a
database on the device: every read is local, a write applies at once and syncs when the device is online, and the
app keeps working offline for as long as it needs to. A self-hosted Rust server orders and relays the changes, and
for private spaces it stores only ciphertext it can't read.

> **Status: before 1.0.** There is no published release yet, and data written by alpha users may be wiped before
> 1.0. The road to 1.0 is [#45](https://github.com/teispace/teisync/issues/45).

## What's here

- **[Getting started](getting-started/server.md):** a server on your machine in five minutes, then a first app in
  [Rust](getting-started/rust.md), [Swift](getting-started/swift.md) or [Kotlin](getting-started/kotlin.md).
- **Concepts:** how teisync models data and sync, from [spaces](concepts/spaces.md) to
  [notifications](concepts/notifications.md). Each page is short and links to the section of
  [the design](design.md) that specifies it.
- **Guides:** tasks: [sign-in](guides/auth.md), [schema changes](schema-evolution.md), [search](guides/search.md),
  [events for your backend](guides/events.md), [operations](operations.md) and more.
- **Reference:** the [HTTP API](reference/http-api.md) and the [server configuration](reference/config.md),
  generated from `docs/openapi.json` and `deploy/teisync.example.toml`; [metrics](metrics.md); the
  [Rust API](reference/rustdoc.md).
- **[Security model](security-model.md):** what teisync protects, from whom, and what the server learns.
- **[Comparisons](comparisons.md)** with other sync engines and databases, with sources.

## How the site is built

The pages are the Markdown files in the repository's `docs/` directory, so each document has one source and reads
the same on GitHub. `mdbook build` at the repository root builds the site into `target/book`. Reference pages are
generated from the files they describe (`scripts/docs-site.py`), the Rust getting-started sample is a crate in the
workspace (`examples/quickstart`) that CI runs against a real server, and CI fails on a broken link.
