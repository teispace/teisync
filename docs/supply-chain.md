# Supply chain

This page covers what CI does today to let people trust teisync's code and builds, and what is still to do (#189).

## In place

- **Locked dependencies.**
  - `Cargo.lock` is committed.
  - The server image builds with `cargo build --locked` (`Dockerfile`).
  - CI's own builds don't pass `--locked` yet: a change that leaves the lock file stale still builds there.
- **cargo-deny** gates every pull request (the `deny` job, `deny.toml`). It checks licences, RustSec advisories,
  banned crates and sources, so CI fails on a new advisory.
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
  - To check a file: `gh attestation verify <file> --repo teispace/teisync`, or
    `cosign verify-blob <file> --bundle <file>.sigstore.json --certificate-identity <the identity above>
    --certificate-oidc-issuer https://token.actions.githubusercontent.com`. The image:
    `cosign verify ghcr.io/teispace/teisync-server:<v>` with the same two flags, or `gh attestation verify
    oci://ghcr.io/teispace/teisync-server:<v> --repo teispace/teisync`.
  - **Trusted publishing.** crates.io takes a short-lived token for this workflow and its `release` environment
    (`rust-lang/crates-io-auth-action`); GHCR takes the run's own `GITHUB_TOKEN`. Maven Central has no trusted
    publishing: it takes a Central Portal token and wants PGP signatures, both as secrets of the `release`
    environment, and the upload waits for a person to press Publish in the portal. The Swift package needs a deploy
    key for `teispace/teisync-swift`.
  - Pull requests that change the release files, and `workflow_dispatch`, run every build as a dry run. Nothing is
    signed there: a signature would write the run's identity to the public log.
- **TLS stack.** One crypto provider (aws-lc-rs through rustls); `ring` is out of the build (`cargo tree -i ring`
  finds nothing), and `deny.toml` bans it so it can't come back.

## Reproducible builds: notes

A build is reproducible when two people building the same commit get byte-identical artefacts. Here is where teisync
stands.

| Input | Today | For bit-for-bit builds |
|---|---|---|
| Dependencies | Locked (`Cargo.lock`, `--locked`) | Done |
| Rust toolchain | `rust-toolchain.toml` says `stable`, which moves | Pin a version (say `1.92.0`) for release builds; CI can keep `stable` for its checks |
| Build image | `rust:1-bookworm`, `distroless/cc-debian12:nonroot` by tag | Pin both by digest (`@sha256:…`) in release builds |
| Paths in the binary | Panic messages and `debug = "line-tables-only"` embed `$CARGO_HOME` and the source path | Build with `RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$CARGO_HOME=/cargo"`, or in the same container path every time (the Dockerfile builds in `/src`) |
| Code generation | `codegen-units = 1`, thin LTO in `release`; fat LTO in `release-small` | Deterministic as is. Keep `CARGO_INCREMENTAL=0` (release builds don't use incremental) |
| Timestamps | None embedded by the build | Set `SOURCE_DATE_EPOCH` to the commit time for any archive or image layer we make |
| C code (`aws-lc-sys`, bundled SQLite) | Built by `cc`/`cmake` from the locked crates | Same compiler version: comes with the pinned image |
| Mobile packages | XCFramework and AAR built in CI | Same rules. Apple's code signing adds a signature that differs per signer: compare unsigned |

**To check a build:**

1. Build the same commit twice: in two clean checkouts at different paths, or once on two machines.
2. Use the pinned toolchain and the flags above.
3. Compare: `sha256sum target/release/teisync-server`.

For the image, compare the layer digests (`docker buildx build --output type=oci` plus `SOURCE_DATE_EPOCH`).

## Still to do (#189)

- **Pinning** the release toolchain and images by digest, as above.
- **CI builds with `--locked`.**
