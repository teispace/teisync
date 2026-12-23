# Your first app in Rust

The `teisync` crate is the whole engine for a Rust app: a local SQLite database, the sync state machine and a
WebSocket transport. This page walks through `examples/quickstart`, a crate in the repository that CI compiles and
runs against a real server on every change, so the code here works as shown.

Start [the server](server.md) first.

## Run it

```sh
TEISYNC_TOKEN="$(examples/quickstart/dev-token.sh alice)" cargo run -p teisync-example-quickstart
```

It prints the notes the device holds once the server has accepted them:

```text
[x] Hello from Rust
```

Run it again and there are two notes: the database (`target/quickstart-alice.db`) keeps them, and the server has
both. Run it with another subject (`dev-token.sh bob` and `TEISYNC_SUBJECT=bob`) and it opens a database of bob's,
with bob's empty personal space: a device database belongs to the account that opened it.

## The code

Add the crate (it isn't on crates.io yet; until the first release, depend on the repository):

```toml
[dependencies]
teisync = { git = "https://github.com/teispace/teisync" }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time"] }
```

The whole sample:

```rust,ignore
{{#include ../../examples/quickstart/src/lib.rs:quickstart}}
```

What each step does:

- **`Client::open`** opens (or creates) the device database for the schema and starts nothing yet. `Config::path`
  keeps it on disk; without it the database lives in memory. `Client::start` spawns the background task on the
  current Tokio runtime: it keeps one connection, pushes the outbox, pulls other devices' changes and reconnects
  with backoff.
- **`AccountId::derived` and `SpaceId::personal`** compute the ids the server computes, from the tenant, the
  token's issuer and subject. Any other space comes from `Client::spaces` after the first connection, or from the
  app's backend ([Spaces and modes](../concepts/spaces.md)).
- **`Client::write`** runs one local transaction: one change set, applied at once and queued. It returns the
  closure's result (here the new record's id) and the change's id.
- **`Client::read`** reads the local database and never waits for the network. `Store::get`, `Store::list` and
  `Store::query` (SQL over the device tables) are the reads; `Client::changes` tells the app when to read again.
- **The outbox** drains as the server accepts changes; `Store::pending_count` is how many wait. An app doesn't poll
  it: it shows its data and, if it likes, `Client::status` (offline, connecting, live).

## Next

- [Records and merge kinds](../concepts/records.md): what happens when two devices edit the same note offline.
- [Private spaces and keys](../concepts/private-spaces.md): the same API, end-to-end encrypted.
- The [Rust API](../reference/rustdoc.md) has every method.
