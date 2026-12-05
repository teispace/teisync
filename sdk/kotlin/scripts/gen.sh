#!/usr/bin/env bash
# Regenerates the protobuf-kotlin-lite code for the client API protos: Java lite messages in
# src/main/java/com/teispace/teisync/proto and their Kotlin DSL in src/main/kotlin/com/teispace/teisync/proto.
#
# The protos are language-neutral (no java_* options, and `buf breaking` guards them), so this script copies them to
# a temporary directory and sets the Java package and multiple-files option there:
#   teisync.client.v1 -> com.teispace.teisync.proto.client.v1
#   teisync.sync.v1   -> com.teispace.teisync.proto.sync.v1
#
# protoc: $PROTOC, else `protoc` on PATH, else the copy vendored by the protoc-bin-vendored crate in the cargo
# registry (present after any `cargo build` of the workspace). Its version must match the protobuf runtime in
# gradle/libs.versions.toml (protoc 36.2 -> protobuf 4.36.2).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
java_out="$here/src/main/java"
kotlin_out="$here/src/main/kotlin"

protoc="${PROTOC:-$(command -v protoc || true)}"
if [[ -z "$protoc" ]]; then
  os="$(uname -s)"; arch="$(uname -m)"
  case "$os-$arch" in
    Darwin-arm64) plat="macos-aarch_64" ;;
    Darwin-x86_64) plat="macos-x86_64" ;;
    Linux-x86_64) plat="linux-x86_64" ;;
    Linux-aarch64) plat="linux-aarch_64" ;;
    *) echo "no vendored protoc for $os-$arch; set PROTOC" >&2; exit 1 ;;
  esac
  protoc="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/protoc-bin-vendored-"$plat"-*/bin/protoc 2>/dev/null | tail -1)"
  [[ -x "$protoc" ]] || { echo "protoc not found; set PROTOC or run a cargo build first" >&2; exit 1; }
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Copies one proto and adds the Java options after its package line.
copy() {
  local src="$1" rel="$2" pkg="$3"
  mkdir -p "$tmp/$(dirname "$rel")"
  awk -v pkg="$pkg" '
    { print }
    /^package / { print ""; print "option java_package = \"" pkg "\";"; print "option java_multiple_files = true;" }
  ' "$src/$rel" >"$tmp/$rel"
}
copy "$repo/crates/client-proto/proto" teisync/client/v1/client.proto com.teispace.teisync.proto.client.v1
copy "$repo/crates/proto/proto" teisync/sync/v1/value.proto com.teispace.teisync.proto.sync.v1

rm -rf "$java_out/com/teispace/teisync/proto" "$kotlin_out/com/teispace/teisync/proto"
mkdir -p "$java_out" "$kotlin_out"
"$protoc" \
  --java_out=lite:"$java_out" \
  --kotlin_out=lite:"$kotlin_out" \
  -I "$tmp" \
  teisync/client/v1/client.proto \
  teisync/sync/v1/value.proto
echo "generated with $("$protoc" --version): $(find "$java_out/com/teispace/teisync/proto" "$kotlin_out/com/teispace/teisync/proto" -type f | wc -l | tr -d ' ') files"
