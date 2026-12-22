# Releasing teisync

How a teisync release is made, what each release supports, and which protocol versions talk to each other (#211).
What a release carries for supply-chain trust (SBOMs, signatures, provenance) is in
[supply-chain.md](supply-chain.md).

## One version for everything

Every package shares one version, the `[workspace.package] version` in `Cargo.toml`:

| Package | Where it goes | Name |
|---|---|---|
| The Rust crates (26 of them) | crates.io | `teisync`, `teisync-*` |
| The server binary | GitHub release (Linux amd64 and arm64) | `teisync-server` |
| The server image | GitHub Container Registry | `ghcr.io/teispace/teisync-server` |
| The Swift SDK | the `teispace/teisync-swift` repository (SwiftPM), its XCFramework attached to the GitHub release | `Teisync` |
| The Kotlin SDK | Maven Central | `com.teispace:teisync` |

The Swift and Kotlin builds read the same version (`sdk/scripts/version.sh`), so a tag can't ship two numbers.
Three crates stay off crates.io (`publish = false`): `teisync-bench` and `teisync-sim` are test tooling, and
`teisync-jni` ships inside the Android AAR. `scripts/release.sh check` lists the rest and fails if a published crate
depends on an unpublished one, lacks a description, licence or repository, or isn't at the workspace version. CI
runs it on every pull request (the `release-check` job), with `cargo package` for every published crate.

Versions follow [Semantic Versioning](https://semver.org) as Cargo reads it: while teisync is `0.x`, a minor bump
(`0.2.0` to `0.3.0`) may break things and a patch (`0.2.0` to `0.2.1`) may not. Release candidates are
`0.3.0-rc.1` and so on.

## The changelog

`CHANGELOG.md` is generated from the commits on `main` by [git-cliff](https://git-cliff.org) (`cliff.toml`).
Pull requests are squash-merged, so each commit is one pull request whose title is a Conventional Commit:

| Commit type | Section |
|---|---|
| `feat` | Features |
| `fix` | Fixes |
| `perf` | Performance |
| `security` | Security |
| `revert` | Reverted |
| `refactor` | Refactoring |
| `docs` | Documentation |
| `ci`, `build` | Build and CI |
| `test` | Tests |
| `chore`, `style` | Other |

A `!` after the type (`feat(proto)!: …`) or a `BREAKING CHANGE:` footer marks an entry **breaking**. The scope is
shown in bold, and the `(#123)` that GitHub appends becomes a link to the pull request. Commits that aren't
Conventional Commits are left out, and so is the release commit itself.

To see what the next release will say: `git cliff --unreleased`.

## Making a release

Needs [cargo-release](https://github.com/crate-ci/cargo-release) and git-cliff
(`cargo install cargo-release git-cliff`), and push rights for tags.

1. **Prepare**: `scripts/release.sh prepare 0.2.0`.
   - It branches `release/v0.2.0` from `origin/main`.
   - It sets the version (`cargo release version`: the workspace version and every `teisync-*` requirement in
     `[workspace.dependencies]`) and updates `Cargo.lock`.
   - It regenerates `CHANGELOG.md` with a `0.2.0` section, runs `check`, and commits
     `chore(release): v0.2.0`.
2. **Review**: push the branch and open its pull request, titled exactly `chore(release): v0.2.0` (the script
   prints the commands). CI runs as for any change. Edit nothing in `CHANGELOG.md` by hand: fix a bad entry by
   fixing the cause (a pull request title can't change after merging, so call it out in the release notes instead).
3. **Release**: once it has merged, `scripts/release.sh tag 0.2.0`. This is the one command that publishes.
   - It finds the merged `chore(release): v0.2.0` commit on `origin/main`, checks its version and changelog, and
     pushes the annotated tag `v0.2.0` on it.
   - The tag starts `.github/workflows/release.yml`, which builds, signs and publishes every package. `tag`
     refuses a commit that doesn't have that workflow, since a tag that publishes nothing would spend the version.
   - Git signs the tag if `tag.gpgSign` is set (`git config tag.gpgSign true` with an SSH or GPG signing key).

The first release is `0.1.0`, the version the workspace already has: `prepare 0.1.0` skips the bump and only writes
the changelog.

cargo-release only bumps the version here (`release.toml` turns off its publishing, tagging and pushing). `main` is
protected, so the bump goes through a pull request, and publishing happens in CI with each registry's trusted
publishing rather than with tokens on a laptop.

**If a release fails part way**, fix the cause on `main` and release the next patch. Never move or reuse a tag:
crates.io versions can't be replaced, and SwiftPM pins the tag's commit and the XCFramework's checksum.

## Support policy

### While teisync is 0.x

- The **latest minor** gets fixes. A fix lands on `main` and ships in the next patch of the latest minor.
- The **previous minor** gets fixes for security problems and data loss for **three months** after the next minor
  comes out, as a patch on a `release/0.N` branch.
- Anything older isn't supported: upgrade.

### From 1.0

- Semantic versioning: breaking changes only in a major.
- The **latest minor** gets every fix.
- Every **major** gets security and data-loss fixes for **twelve months** after the next major comes out (its last
  minor is the long-term line), so apps that can't upgrade quickly have a year.

### Deprecations

Anything public can be deprecated: Rust items, C ABI methods, `teisync.client.v1` fields and methods, Swift and
Kotlin API, server configuration keys, admin API endpoints, metrics, and protocol fields.

1. A deprecation is announced in a release: the item is marked (`#[deprecated(since, note)]` in Rust,
   `[deprecated = true]` in protobuf, `@available(*, deprecated)` in Swift, `@Deprecated` in Kotlin, a warning in
   the server log for configuration), and the changelog entry says what replaces it.
2. It keeps working for at least **two minor releases and six months**, whichever is longer.
3. It is removed in a later release, with a **breaking** changelog entry. From 1.0, removal waits for a major.

App schemas have their own rules for deprecating and retiring fields ([schema-evolution.md](schema-evolution.md)).

## Protocol compatibility

Clients and servers upgrade on their own schedules: an app's users may not update for months, while the server
moves on. A server supports the **current sync protocol and the two before it** (design §6.1), and the minimum is
never raised without an update gate that tells old apps to update first.

| Interface | Version today | Where it is set | How it is negotiated |
|---|---|---|---|
| Sync protocol (`teisync.sync.v1`) | **1** | `teisync_proto::PROTO_VERSION` | `Hello.proto_version` (newest the client speaks) and `Hello.min_proto` (oldest it accepts); the server answers with the version it chose in `Welcome.proto_version` |
| App schema | the app's | the app's schema file | `Hello.schema_min` and `Hello.schema_max` (the oldest the client reads, the newest it writes); the app's versions, checked by `teisync schema check` ([schema-evolution.md](schema-evolution.md)), not teisync's |
| C ABI (`tsync_v1_*`) | **1** | `teisync_capi::TSYNC_ABI_VERSION` | the Swift and Kotlin SDKs compare `tsync_v1_abi_version()` with their own when they load the engine, and refuse a mismatch |
| Client API (`teisync.client.v1`) | v1 | `crates/client-proto/proto` | between an SDK and the engine inside the same package: always the same release |
| Server database | migration 36 | `server/storage-*/src/migrations` | forward only, at startup ([operations.md](operations.md#upgrades-and-migrations)) |

### Matrix

Which client releases a server release accepts. A new protocol version adds a row; once three exist, the oldest
drops off a server only after the update gate has asked its clients to update.

| Server release | Sync protocol it speaks | It accepts clients that speak | Clients it accepts |
|---|---|---|---|
| 0.1.x | 1 | 1 | 0.1.x |

Rules for the next protocol versions:

- **Adding** a message or field is not a new protocol version: protobuf skips what it doesn't know, and old clients
  never erase fields they don't know (design §1). Field numbers are frozen (design §6.1).
- A **new protocol version** is needed when a message changes meaning. The release that adds version 2 makes its
  clients send `proto_version = 2, min_proto = 1`, and its server answer version 1 clients in version 1. That
  server then accepts versions 1 and 2, and later servers keep accepting the two versions before their current one.
- Today only version 1 exists, so the server doesn't yet read `Hello.proto_version`; the release that adds
  version 2 adds the check and its tests.
- A **C ABI** version changes only if a C signature does (`crates/capi`), never when the API grows; SDKs and the
  engine ship together, so it never has to span releases.
