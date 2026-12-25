# Supply chain

This page covers what CI and the release workflow do to let people trust teisync's code and builds, and what is
still to do (#189).

## In place

- **Locked dependencies.**
  - `Cargo.lock` is committed.
  - The server image builds with `cargo build --locked` (`Dockerfile`).
  - A change that leaves the lock file stale fails CI: the `release-check` job runs `cargo metadata --locked` and
    `cargo package --locked`. (The test and lint jobs themselves don't pass `--locked`.)
- **cargo-deny** gates every pull request and every push to `main` (the `deny` job, `deny.toml`, a required check).
  It checks licences, RustSec advisories, yanked crates, banned crates and sources, so CI fails on a new advisory.
  - An advisory can also be published between pull requests. The `advisories` workflow runs
    `cargo deny check advisories` on `main` every day. On a finding it fails, and opens an `area/security` issue
    with the advisory ids and crates (or comments on the open one when the findings change). The first clean run
    closes the issue.
- **SBOM.**
  - The `sbom` job writes a CycloneDX JSON SBOM per crate (`cargo cyclonedx --format json --all-features`), from
    `Cargo.lock` and with no build.
  - It uploads them as the `sbom-<commit>` artifact: kept 90 days for commits on `main`, a week for pull requests.
  - To get one: Actions → the `ci` run of the commit → Artifacts.
  - To make one locally: `cargo install cargo-cyclonedx`, then the same command. It writes `<crate>.cdx.json` next
    to each `Cargo.toml`.
  - They list every dependency that any feature or target could pull in, so they over-report rather than miss
    one: `ring` shows up, for instance, through optional features of `rustls-webpki` and `quinn-proto` that no build
    turns on (`cargo tree -i ring --target all --all-features` finds nothing).
- **Releases** (`.github/workflows/release.yml`, [releasing.md](releasing.md)). A `v<version>` tag publishes, and
  every release carries:

  | Artefact | SBOM (CycloneDX) | Signature | Provenance (SLSA, GitHub attestation) |
  |---|---|---|---|
  | `teisync-server-<v>-linux-{amd64,arm64}.tar.gz` | `teisync-server-<v>.cdx.json`, also attested | `.sigstore.json` bundle | yes |
  | `ghcr.io/teispace/teisync-server:<v>` | the same, attached as a cosign attestation and a GitHub attestation | `cosign sign` on the digest | yes, pushed to the registry |
  | `CTeisync-<v>.xcframework.zip` (Swift) | `CTeisync-<v>.xcframework.cdx.json` (teisync-capi), also attested | `.sigstore.json` bundle | yes |
  | `teisync-<v>-maven.zip` (Kotlin; Maven Central gets the same files PGP-signed) | `teisync-android-<v>.cdx.json` (teisync-jni), also attested | `.sigstore.json` bundle | yes, and for each file in it |
  | The crates (crates.io) | `teisync-crates-<v>.cdx.tar.gz`, one per crate | crates.io has none | yes, for each `.crate` file |
  | `SHA256SUMS`, `Package.swift`, the SBOMs | — | `.sigstore.json` bundle | yes |

  - Signatures are keyless: cosign gets a short-lived certificate from Sigstore for the workflow's GitHub OIDC
    identity (`https://github.com/teispace/teisync/.github/workflows/release.yml@refs/tags/v<v>`), and every
    signature is in Sigstore's public transparency log. There is no key to leak or rotate.
  - [Verifying a release](#verifying-a-release) below says how to check them.
  - **Trusted publishing.** crates.io takes a short-lived token for this workflow and its `release` environment
    (`rust-lang/crates-io-auth-action`); GHCR takes the run's own `GITHUB_TOKEN`. Maven Central has no trusted
    publishing: it takes a Central Portal token and wants PGP signatures, both as secrets of the `release`
    environment, and the upload waits for a person to press Publish in the portal. The Swift package needs a deploy
    key for `teispace/teisync-swift`.
  - Pull requests that change the release files, and `workflow_dispatch`, run every build as a dry run. Nothing is
    signed there: a signature would write the run's identity to the public log.
- **The workflows themselves.**
  - Every action is pinned to a full commit SHA, with its release in a comment
    (`actions/checkout@11d5960… # v4.4.0`); a tag can be moved, a commit can't. Updating one means a new SHA in a
    pull request.
  - Every workflow is read-only by default (`permissions: contents: read` or `{}` at the top); jobs that write
    (issues, releases, packages, attestations) say so themselves.
  - No checkout keeps the token in `.git/config` (`persist-credentials: false`), except the one that pushes to
    `teispace/teisync-swift` with its deploy key.
  - Tools downloaded by hand are checked against a SHA-256 (protoc, kubeconform); the rest come through
    `taiki-e/install-action`, which checks its own.
  - The `workflows` job in `ci.yml` runs [zizmor](https://docs.zizmor.sh) on every pull request
    (`.github/zizmor.yml`): it fails on an action that isn't pinned to a SHA, a SHA that isn't in the action's own
    repository (an impostor commit from a fork), a version comment that doesn't match its SHA, an action with a known
    advisory, a token left in a checkout, a `${{ }}` expression expanded into a shell script, and permissions wider
    than a job uses.
  - The Dockerfile's frontend (`# syntax=docker/dockerfile:1.7.1@sha256:…`), which BuildKit runs inside the build,
    is pinned by digest.
- **TLS stack.** One crypto provider (aws-lc-rs through rustls); `ring` is out of the build (`cargo tree -i ring`
  finds nothing), and `deny.toml` bans it so it can't come back.

## Verifying a release

Each of these checks something different; any one of them is enough to know a file came from this repository's
release workflow, at the release's tag. Replace `0.2.0` with the version.

**Checksums.** Download `SHA256SUMS` and its bundle with the files, then:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

That only shows the files match the list; the next two show the list (or any file) is the workflow's.

**Build provenance (GitHub attestations).** With the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify teisync-server-0.2.0-linux-amd64.tar.gz --repo teispace/teisync \
  --signer-workflow teispace/teisync/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
gh attestation verify oci://ghcr.io/teispace/teisync-server:0.2.0 --repo teispace/teisync \
  --signer-workflow teispace/teisync/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

It prints the commit and the run that built the file. The same works for every file on the release and for the
`.crate` files as crates.io serves them (`~/.cargo/registry/cache/…/<crate>-0.2.0.crate` after a build).
Offline, after `gh attestation download`: add `--bundle <the .jsonl it wrote>`.

**SBOM attestations.** The SBOM a file was released with, signed together with the file's digest:

```sh
gh attestation verify teisync-server-0.2.0-linux-amd64.tar.gz --repo teispace/teisync \
  --predicate-type https://cyclonedx.org/bom --format json --jq '.[].verificationResult.statement.predicate'
cosign verify-attestation --type cyclonedx ghcr.io/teispace/teisync-server:0.2.0 \
  --certificate-identity https://github.com/teispace/teisync/.github/workflows/release.yml@refs/tags/v0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The XCFramework's and the Maven zip's SBOMs are attested the same way. The `.cdx.json` files themselves are on the
release, and any CycloneDX tool reads them (`grype sbom:teisync-server-0.2.0.cdx.json` lists known vulnerabilities in
what it names, for instance).

**Sigstore signatures (cosign, no GitHub needed).** Each file has a `<file>.sigstore.json` bundle:

```sh
cosign verify-blob teisync-server-0.2.0-linux-amd64.tar.gz \
  --bundle teisync-server-0.2.0-linux-amd64.tar.gz.sigstore.json \
  --certificate-identity https://github.com/teispace/teisync/.github/workflows/release.yml@refs/tags/v0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify ghcr.io/teispace/teisync-server:0.2.0 \
  --certificate-identity https://github.com/teispace/teisync/.github/workflows/release.yml@refs/tags/v0.2.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A signature with any other identity (another repository, another workflow, a branch instead of the tag) fails.
Pull the image by the digest these commands print (`ghcr.io/teispace/teisync-server@sha256:…`), not by its tag, so
what runs is what was checked.

**Rebuilding.** The server can also be rebuilt from source and compared byte for byte (below). That checks the
build, not only who signed it.

## Reproducible builds

A build is reproducible when two people building the same commit get byte-identical artefacts. The server is the
artefact this is checked for: the `reproducible` workflow builds it twice, on two runners that share nothing (no
cache, different checkout paths). It runs weekly, on demand, and on pull requests that change the Dockerfile. It
compares the binary, the release archive, and the image's index, manifest, config and every layer, and fails if any
byte differs. The two binaries are kept for three days so a difference can be examined with
[diffoscope](https://diffoscope.org).

| Input | How it is fixed |
|---|---|
| Dependencies | `Cargo.lock`, `--locked` |
| Rust toolchain | The build image's own (`RUSTUP_TOOLCHAIN=$RUST_VERSION` in the Dockerfile), not the moving `stable` of `rust-toolchain.toml` |
| Build and runtime images | `RUST_IMAGE` and `RUNTIME_IMAGE` build arguments. The release workflow resolves them to digests once (`rust:1-bookworm@sha256:…`), builds both architectures with them, and names them in the release notes |
| C code (`aws-lc-sys`, bundled SQLite) | Built by `cc` and `cmake` from the locked crates, with the image's compiler |
| Paths in the binary | Always `/src` and `/usr/local/cargo`, inside the build container |
| Paths in the mobile libraries | `--remap-path-prefix` and `-ffile-prefix-map` (`sdk/mobile-cflags.sh`): the checkout, the Cargo home and the target directory (wherever it is) become `/teisync`, `/cargo` and `/target` |
| Code generation | `codegen-units = 1`, thin LTO, no incremental builds in release |
| Timestamps | `SOURCE_DATE_EPOCH` (the commit time) for the image (`rewrite-timestamp=true`) and the tar archives (`--mtime`, `--sort=name`, numeric owners, `gzip -n`). BuildKit's own provenance is off, because it records build times; GitHub's attestation covers provenance |

**To rebuild a release** and compare it with the published one, use the commit and the build arguments that its
release notes name (under "Build inputs"):

```sh
git checkout v0.2.0
export SOURCE_DATE_EPOCH=… RUST_IMAGE=rust:1-bookworm@sha256:… RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:…
docker buildx create --use --driver docker-container
docker buildx build --target bin --build-arg SOURCE_DATE_EPOCH --build-arg RUST_IMAGE --build-arg RUNTIME_IMAGE \
  --output type=local,dest=out .
sha256sum out/teisync-server   # the teisync-server inside teisync-server-0.2.0-linux-amd64.tar.gz
```

To rebuild the image, run the same `docker buildx build` with these changes:

- leave out `--target bin`;
- add `--provenance=false --platform linux/amd64`;
- add the two labels the release sets, `--label org.opencontainers.image.version=0.2.0` and
  `--label org.opencontainers.image.revision=<the commit>`;
- write `--output type=oci,dest=image.tar,rewrite-timestamp=true`.

Its manifest digest should be the one that `docker buildx imagetools inspect ghcr.io/teispace/teisync-server:0.2.0`
lists for `linux/amd64`.

**The mobile libraries.** The same workflow builds the Android libraries (`libteisync_jni.so`, both ABIs, on
every pull request that changes their build scripts) and the XCFramework's static libraries (`libteisync_capi.a`,
weekly and on demand: macOS runners are scarce) twice, with the release scripts, from two checkout paths and two target
directories, and compares them. Before the paths were remapped, the libraries carried the build's absolute paths (the
target directory, through the file names of the generated protobuf code, and the checkout and Cargo home through
panic locations), so the same commit built in two places differed. Both copies use the runner image's NDK, Xcode and
the same stable Rust, so this shows the build is deterministic, not that the toolchains are pinned.

**Where it isn't reproducible yet:**

- **The Swift XCFramework and the Android AAR as released.** They build on GitHub's macOS and Ubuntu images with
  whatever Xcode, NDK and stable Rust those have, and the zip and AAR tools write file times. Each release's files
  are signed and attested, so you can check that a file came from the workflow, but you can't rebuild it to the same
  bytes later. That needs a pinned Rust toolchain and NDK, `SOURCE_DATE_EPOCH`-aware zips, and a pinned Xcode.
- **The crates** are source archives. `cargo package` writes them deterministically, and crates.io serves the bytes
  the attestation covers.

## Still to do (#189)

- Reproducible Swift and Android packages as released: pinned toolchains and deterministic zips (above).
- Keeping the pinned actions current: nothing opens a pull request when an action has a new release yet.
- Trusted publishing on crates.io and the Maven Central and Swift secrets: owner setup, listed in
  [releasing.md](releasing.md#before-the-first-release).
