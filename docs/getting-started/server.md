# A server in five minutes

This starts `teisync-server` on your machine with Postgres and Valkey under Docker Compose, a schema with one
collection of notes, and a tenant that signs people in with a development secret. It is for trying teisync: for
production, follow [Running in production](../operations.md).

You need Docker with Compose v2, `git` and `openssl`.

## 1. Start it

```sh
git clone https://github.com/teispace/teisync && cd teisync
docker compose -f deploy/compose.yml -f examples/quickstart/compose.yml up --build
```

The first build compiles the server and takes a few minutes. `deploy/compose.yml` is the local stack (Postgres,
Valkey, the server on port 8080, metrics on 127.0.0.1:9464); `examples/quickstart/compose.yml` swaps in this app's
configuration and schema:

```toml
{{#include ../../examples/quickstart/teisync.toml}}
```

and the schema, which every device loads too:

```toml
{{#include ../../examples/quickstart/schema.toml}}
```

`[personal_space]` gives every account a space of its own at its first connection; devices derive its id, so an
app can write into it before it has ever connected ([Spaces and modes](../concepts/spaces.md)).

## 2. Check it

```sh
curl -fsS http://127.0.0.1:8080/healthz      # the process is up
curl -fsS http://127.0.0.1:8080/readyz       # storage answers: ready for devices
```

## 3. Get a sign-in token

teisync doesn't run accounts: it trusts the tokens of an identity provider you configure per tenant
([Sign-in providers](../guides/auth.md)). For this server, `examples/quickstart/dev-token.sh` makes a token signed
with the development secret:

```sh
examples/quickstart/dev-token.sh alice
```

The subject (`alice`) is who signs in: devices with tokens for the same subject are the same account and sync the
same personal space.

## Without Docker

The same app on SQLite, with the server built from source (Rust 1.90 or later). This is what CI runs the Rust
quickstart against:

```sh
TEISYNC_ALLOW_DEV_SECRETS=1 cargo run -p teisync-server -- examples/quickstart/teisync.local.toml
```

```toml
{{#include ../../examples/quickstart/teisync.local.toml}}
```

## Next

Write your first notes from [Rust](rust.md), [Swift](swift.md) or [Kotlin](kotlin.md). To see the server's side,
add `--profile observability` to the compose command for Prometheus and Grafana ([Metrics](../metrics.md)).
