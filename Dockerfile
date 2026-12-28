# syntax=docker/dockerfile:1.7.1@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# The teisync server on distroless, as an unprivileged user.
#
#   docker build -t teisync-server .
#   docker buildx build --platform linux/amd64,linux/arm64 -t <registry>/teisync-server:<tag> --push .
#
# Both base images are multi-arch and the build runs natively on the target platform, so a multi-arch image needs a
# builder per architecture (or QEMU). Cargo's registry and build output are cached between builds.
#
# The base images are build arguments so that a release can pin them by digest (RUST_IMAGE=rust:1-bookworm@sha256:…):
# the release workflow resolves both once and records them in the release notes, which is what rebuilding a release
# bit for bit needs (docs/supply-chain.md, "Reproducible builds").
# The frontend on the first line (BuildKit's Dockerfile parser, which runs inside the build) is pinned by digest too.
ARG RUST_IMAGE=rust:1-bookworm
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${RUST_IMAGE} AS build
WORKDIR /src
# The image's own toolchain, not the newest stable that rust-toolchain.toml would have rustup download: the image's
# digest then pins the compiler too.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p teisync-server \
    && install -D -s target/release/teisync-server /out/teisync-server \
    && install -d -m 0750 -o 65532 -g 65532 /out/var/lib/teisync /out/var/lib/teisync/files

# The binary alone, for the release archives (.github/workflows/release.yml): the same build as the image's, on
# Debian 12's glibc, so it runs on any Linux with glibc 2.36 or newer.
#
#   docker buildx build --target bin --output type=local,dest=out .
FROM scratch AS bin
COPY --from=build /out/teisync-server /teisync-server

# distroless/cc: glibc, libgcc, CA certificates and tzdata; no shell and no package manager.
FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="teisync-server" \
      org.opencontainers.image.description="teisync: the local-first sync engine's server" \
      org.opencontainers.image.source="https://github.com/teispace/teisync" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"
COPY --from=build /out/teisync-server /usr/local/bin/teisync-server
# The default `[files] dir` (and a SQLite file's place), owned by the server's user: a volume mounted on
# /var/lib/teisync/files starts with this owner, so `store = "fs"` uploads work. A bind mount needs
# `chown -R 65532:65532` on the host directory instead.
COPY --from=build --chown=65532:65532 /out/var/lib/ /var/lib/
# 65532 is distroless's nonroot user. Mount the configuration read-only; the server writes only to its volumes.
USER 65532:65532
EXPOSE 8080 9464
ENV TEISYNC_CONFIG=/etc/teisync/teisync.toml
# Asks /readyz on the metrics listener ([metrics] listen, or TEISYNC_METRICS_LISTEN); orchestrators use their own
# probes on /healthz and /readyz.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/teisync-server", "probe", "127.0.0.1:9464"]
# SIGTERM starts the graceful drain ([shutdown]): allow drain_secs and a few seconds more before SIGKILL.
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/teisync-server"]
