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

- **Release workflow.** On a release:
  - attach the SBOMs and checksums;
  - sign artefacts and the image with Sigstore (`cosign sign --yes`, keyless through GitHub's OIDC token);
  - add SLSA provenance (`actions/attest-build-provenance`).
- **Trusted publishing** for crates.io, Maven Central and the Swift package. The registries and namespaces are the
  owner's to set up.
- **Pinning** the release toolchain and images by digest, as above.
- **CI builds with `--locked`.**
