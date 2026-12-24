#!/usr/bin/env bash
# Runs a command (`swift test` by default) with a local teisync-server up, so SyncTests (two devices syncing records,
# a series, and files through a URLSession) run too. The server's address and sign-in secret are in TEISYNC_TEST_*
# and, for tests on a simulator through xcodebuild, TEST_RUNNER_TEISYNC_TEST_*. Build the XCFramework first
# (scripts/build-xcframework.sh; PLATFORMS="macos" is enough for `swift test`).
#
#   scripts/with-test-server.sh                                  # builds teisync-server (dev profile), swift test
#   scripts/with-test-server.sh swift test --filter SyncTests
#   SERVER=path/to/teisync-server PORT=47400 scripts/with-test-server.sh xcodebuild test-without-building …
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
port="${PORT:-47321}"
tenant="0193a1b2-0000-7000-8000-00000000c0de"
issuer="https://auth.test"
secret="a dev-only secret of at least thirty-two bytes"

server="${SERVER:-}"
if [[ -z "$server" ]]; then
  cargo build --manifest-path "$repo/Cargo.toml" -p teisync-server --bin teisync-server
  server="${CARGO_TARGET_DIR:-$repo/target}/debug/teisync-server"
fi

dir="$(mktemp -d)"
pid=""
cleanup() {
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT

cat >"$dir/teisync.toml" <<EOF
listen = "127.0.0.1:$port"
schema = "$here/Tests/TeisyncTests/sync.toml"
[storage]
url = "sqlite:$dir/data.db"
[personal_space]
mode = "readable"
[files]
store = "fs"
dir = "$dir/objects"
public_url = "http://127.0.0.1:$port"
secret = "7777777777777777777777777777777777777777777777777777777777777777"
[[tenants]]
id = "$tenant"
issuer = "$issuer"
audiences = ["teisync"]
hs256_dev_secret = "$secret"
EOF

TEISYNC_ALLOW_DEV_SECRETS=1 RUST_LOG="${RUST_LOG:-warn}" "$server" "$dir/teisync.toml" &
pid=$!
for _ in $(seq 1 300); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  kill -0 "$pid" 2>/dev/null || { echo "teisync-server exited" >&2; exit 1; }
  sleep 0.1
done

export TEISYNC_TEST_SERVER="127.0.0.1:$port" TEISYNC_TEST_TENANT="$tenant" TEISYNC_TEST_ISSUER="$issuer" \
  TEISYNC_TEST_SECRET="$secret"
export TEST_RUNNER_TEISYNC_TEST_SERVER="$TEISYNC_TEST_SERVER" TEST_RUNNER_TEISYNC_TEST_TENANT="$tenant" \
  TEST_RUNNER_TEISYNC_TEST_ISSUER="$issuer" TEST_RUNNER_TEISYNC_TEST_SECRET="$secret"
cd "$here"
if [[ $# -eq 0 ]]; then set -- swift test; fi
"$@"
