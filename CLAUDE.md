# teisync: working rules for agents

A local-first sync engine with optional end-to-end encryption, in Rust. The design is `docs/design.md`: read the
sections your issue names before writing code. Teiride (#213) and Tithipatra (#214) are the first apps; teisync stays
generic and app logic stays in the apps.

## Non-negotiable

- **Frozen design.** Sections marked **[frozen]** in `docs/design.md` (ids and clock, merge, change set, transport
  and field numbers, envelope, key ids, key hierarchy, the C ABI boundary) change only with the owner's sign-off.
  If an issue seems to need one, stop and say so on the issue.
- **No `unwrap`, `expect`, `panic`, `todo`, `dbg!` or `println!` outside tests** (workspace lints deny them).
  **No `unsafe`** outside the FFI crates (`capi`, `jni`).
- **Features are additive:** never change the wire format or database layout behind a feature.
- **Errors:** `thiserror` per crate; public enums are `#[non_exhaustive]` with a `kind()` returning `ErrorKind`.
- **Every public item has a doc comment.** `missing_docs` is a warning and CI turns warnings into errors.
- **Storage changes land on every backend** (Postgres, MySQL, SQLite) with a test in
  `server/storage/src/conformance.rs`.
- **Bindings follow the SDK:** a new `teisync` SDK API that apps call gets its C ABI method (`crates/capi`), the
  regenerated `include/teisync.h` (cbindgen), and Swift (`sdk/swift`) and Kotlin (`sdk/kotlin`) wrappers with tests,
  in the same PR unless the issue says otherwise.
- **Never log private values** (keys, tokens, plaintext of private spaces).

## Commits and pull requests

- Branch per issue: `feat/<issue>-<slug>` or `fix/<issue>-<slug>`, from up-to-date `main`.
- Conventional Commits (`feat(keys): …`, `fix(gateway): …`), signed off: `git commit -s`. No AI attribution
  anywhere (commits, PR titles and bodies, branch names).
- A change to the design gets a changelog entry as a new file in `docs/changelog.d/` (format in its `README.md`);
  never edit a shared changelog table.
- PR body: why, what changed, tests, and exactly which checks ran locally; end with `Closes #<issue>`.
- One issue per PR. Keep it in its lane (the area the issue's labels name); if it must touch another lane's files,
  say so in the PR.
- PRs are squash-merged by GitHub auto-merge once the required checks pass: `gh pr merge --auto --squash`, after
  a `/code-review` pass with its findings fixed.

## Checks: light on this Mac, heavy on GitHub

The repository is public, so GitHub Actions is free: the full matrix (tests on Linux and macOS, Postgres, MySQL,
Valkey, C ABI, Kotlin, Swift, fuzz, Docker, cargo-deny) runs there. macOS runners are scarce, so on a pull request
`test (macos-latest)` runs only when it changes `crates/`, `sdk/swift/`, `.github/workflows/`, `Cargo.toml`,
`Cargo.lock` or `rust-toolchain.toml` (or is labelled `full-ci`); otherwise it shows as skipped, which counts as
passing. It always runs on main. Do not run `act`. Several agents share this Mac (10 cores, 16 GB), so locally run
only what the change touches, with sccache and capped jobs:

```sh
export RUSTC_WRAPPER=sccache CARGO_BUILD_JOBS=3
cargo fmt --all
cargo clippy -p <crate> [-p <crate>…] --all-targets --all-features -- -D warnings
cargo nextest run -p <crate>                       # the touched crates' tests; add `--test <name>` for server e2e
cargo test -p teisync-sim --release                # when merge, store, client, crypto or server-core changed
```

Never run `cargo test --workspace`, Docker, or the Swift/Kotlin builds locally unless the issue is about them;
push and let CI run them. Read failures with `gh run view <id> --log-failed`.

## Layout

| Path | What |
|---|---|
| `crates/foundation`, `schema`, `merge`, `wire`, `proto` | ids, clock, values, schema, merge kinds, codecs |
| `crates/store`, `client`, `sdk` | device store, sync state machine, public Rust API |
| `crates/crypto` | keys, sealed changes, wraps, membership log, recovery |
| `crates/blobs` | files: refs, chunks, transfers |
| `crates/capi`, `jni`, `client-proto` | C ABI, JNI shim, client.v1 protos |
| `crates/codegen` | typed code per language from an app schema; `teisync schema check` between two versions |
| `crates/sim` | deterministic simulation (seeds) |
| `server/core`, `gateway`, `auth`, `bin` | acceptance and delivery, HTTP/WebSocket, auth, the binary (admin API, config, e2e tests in `server/bin/tests`) |
| `server/storage`, `storage-*` | storage trait + conformance suite, three backends |
| `server/bus`, `blobstore`, `fieldkeys`, `telemetry` | bus (memory, Valkey), blob store, keys for server-side field encryption, metrics and logs |
| `sdk/swift`, `sdk/kotlin` | platform packages |

## When to stop and ask on the issue

A frozen section would change; an owner decision is open (see design §14.3); the issue's scope is unclear or would
need more than one PR; a crypto or protocol change has no test that proves it.
