# The teisync server. Build: docker build -t teisync-server .
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p teisync-server && strip target/release/teisync-server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/teisync-server /usr/local/bin/teisync-server
EXPOSE 8080 9464
ENV TEISYNC_CONFIG=/etc/teisync/teisync.toml
ENTRYPOINT ["/usr/local/bin/teisync-server"]
