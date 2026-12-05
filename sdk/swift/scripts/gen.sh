#!/usr/bin/env bash
# Regenerates Sources/Teisync/Generated from the client API protos with protoc and protoc-gen-swift.
#
# protoc: $PROTOC, else `protoc` on PATH, else the copy vendored by the protoc-bin-vendored crate in the cargo
# registry (present after any `cargo build` of the workspace).
# protoc-gen-swift: $PROTOC_GEN_SWIFT, else built from the swift-protobuf checkout this package resolved, so the
# generated code always matches the runtime version.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/Sources/Teisync/Generated"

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

plugin="${PROTOC_GEN_SWIFT:-}"
if [[ -z "$plugin" ]]; then
  swift package --package-path "$here" resolve
  checkout="$here/.build/checkouts/swift-protobuf"
  swift build -c release --package-path "$checkout" --product protoc-gen-swift
  plugin="$(swift build -c release --package-path "$checkout" --show-bin-path)/protoc-gen-swift"
fi

rm -f "$out"/*.pb.swift
"$protoc" \
  --plugin="protoc-gen-swift=$plugin" \
  --swift_out="$out" \
  --swift_opt=Visibility=Public \
  --swift_opt=FileNaming=PathToUnderscores \
  -I "$repo/crates/client-proto/proto" \
  -I "$repo/crates/proto/proto" \
  teisync/client/v1/client.proto \
  teisync/sync/v1/value.proto
echo "generated: $(ls "$out")"
