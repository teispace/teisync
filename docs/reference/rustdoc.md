# Rust API

The API documentation of the crates an app uses, built by `cargo doc` with the site:

- [`teisync`](../api/teisync/index.html): the SDK: `Client`, `Config`, the transports, private spaces, files.
- [`teisync_schema`](../api/teisync_schema/index.html): schemas, loaded from TOML or JSON, and the search keys.
- [`teisync_foundation`](../api/teisync_foundation/index.html): ids, values and the clock.
- [`teisync_store`](../api/teisync_store/index.html): the device store under the SDK (reads, writes, search).

Once the crates are on crates.io, docs.rs will host the same pages for each release. To build them locally:

```sh
cargo doc --no-deps -p teisync -p teisync-schema -p teisync-foundation -p teisync-store --open
```

The Swift and Kotlin packages document their API in their sources (`sdk/swift/Sources/Teisync`,
`sdk/kotlin/src/main/kotlin`).
