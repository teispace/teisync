# Fuzzing

cargo-fuzz targets (libFuzzer, nightly). They live outside the workspace, so `cargo build`, `cargo test` and
`cargo deny` don't see them.

| Target | Input |
|---|---|
| `frame` | frame codec bytes (header, zstd, size bounds); decoded frames round-trip |
| `proto` | protobuf change sets, records, values, sealed changes and envelopes, converted to engine types and back |
| `wire` | frames through the client's and the server's codecs |
| `blob_ref` | the frozen `BlobRef` encoding |
| `blob_sealed` | sealed manifests and chunks swapped for fuzzed ones; seal-then-open of any content |
| `schema` | schema TOML and JSON, then the SQLite DDL |
| `json_ops` | ops as JSON (the backend API) |
| `key_payload` | key events and account cards members post |
| `recovery` | recovery envelopes, passkey wraps, invite claims, notice headers, and typed recovery and invite codes |
| `series` | packed series points (ride tracks); what reads packs back the same |

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run frame                         # until stopped
cargo +nightly fuzz run frame -- -max_total_time=600  # ten minutes
cargo +nightly fuzz run frame -- -jobs=8 -workers=8   # in parallel
```

Corpora and crashes go to `fuzz/corpus/` and `fuzz/artifacts/` (ignored by git). A crash becomes a regression
test next to the code it hit.

## In CI

- **Pull requests** (`ci`, job `fuzz`, on main and on pull requests labelled `full-ci`): every target for 20 s.
- **Nightly** (`.github/workflows/nightly.yml`, also on demand with `workflow_dispatch`): every target in its own job,
  an hour shared between them, with debug assertions on (`-O -a`), each starting from the corpus the last night left
  (minimized with `cargo fuzz cmin`, kept in the Actions cache). A crash fails the job, is minimized with
  `cargo fuzz tmin` and uploaded as the artifact `fuzz-<target>`, and opens an issue (area/quality). Replay one with

  ```sh
  cargo +nightly fuzz run -O -a <target> path/to/crash-…
  ```

New targets need no workflow change: both jobs run every `[[bin]]` in `fuzz/Cargo.toml`.
