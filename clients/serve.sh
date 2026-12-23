#!/usr/bin/env bash
# Starts the teisync-server binary at $1 for the client smoke tests: SQLite in a temporary directory, the admin API
# on with the server's token and the tenant's own (`[[admin.tenant]]`), one tenant with a development secret. It
# listens on $TEISYNC_URL's port and runs until killed (CI ends it with the job); its process id is printed.
set -euo pipefail

bin="$1"
: "${TEISYNC_URL:?}" "${TEISYNC_ADMIN_TOKEN:?}" "${TEISYNC_TENANT_ADMIN_TOKEN:?}" "${TEISYNC_TENANT:?}"
dir="$(mktemp -d)"
cat >"$dir/schema.toml" <<'TOML'
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
TOML
cat >"$dir/teisync.toml" <<TOML
listen = "${TEISYNC_URL#http://}"
schema = "$dir/schema.toml"
[storage]
url = "sqlite:$dir/data.db"
[admin]
token = "$TEISYNC_ADMIN_TOKEN"
[[tenants]]
id = "$TEISYNC_TENANT"
issuer = "https://auth.test"
audiences = ["teisync"]
hs256_dev_secret = "a dev-only secret of at least thirty-two bytes"
[[admin.tenant]]
id = "$TEISYNC_TENANT"
token = "$TEISYNC_TENANT_ADMIN_TOKEN"
TOML
TEISYNC_ALLOW_DEV_SECRETS=1 RUST_LOG=warn nohup "$bin" "$dir/teisync.toml" >"$dir/server.log" 2>&1 &
pid=$!
for _ in $(seq 1 150); do
  # Gone: it didn't start (a taken port, a bad configuration), whatever else answers on the port.
  if ! kill -0 "$pid" 2>/dev/null; then
    cat "$dir/server.log"
    exit 1
  fi
  if curl -sf "$TEISYNC_URL/healthz" >/dev/null; then
    echo "teisync-server (process $pid) is up on $TEISYNC_URL; its log is $dir/server.log"
    exit 0
  fi
  sleep 0.2
done
kill "$pid" 2>/dev/null || true
cat "$dir/server.log"
exit 1
