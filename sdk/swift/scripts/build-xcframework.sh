#!/usr/bin/env bash
# Builds build/CTeisync.xcframework from the teisync-capi static library: iOS device (arm64), iOS simulator
# (arm64) and macOS (arm64). Installs the rustup targets when missing. The engine links SQLite3 Multiple Ciphers
# (teisync-sqlite-sys's `cipher` feature), so a `storeKey` encrypts the store at rest (design §7.5).
#
#   scripts/build-xcframework.sh                 # all three
#   PLATFORMS="macos" scripts/build-xcframework.sh  # macOS only (for `swift test`)
#   PROFILE=release-small scripts/build-xcframework.sh  # smallest binaries (fat LTO, slower build)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
profile="${PROFILE:-release}"
platforms="${PLATFORMS:-ios ios-sim macos}"
target_dir="${CARGO_TARGET_DIR:-$repo/target}"
out="$here/build"

target_for() {
  case "$1" in
    ios) echo aarch64-apple-ios ;;
    ios-sim) echo aarch64-apple-ios-sim ;;
    macos) echo aarch64-apple-darwin ;;
    *) echo "unknown platform $1" >&2; exit 1 ;;
  esac
}

# The mobile C flags (sdk/mobile-cflags.sh, shared with the Android build): zstd with only what a device uses. cc
# reads TARGET_CFLAGS for the targets the host isn't (all three on an Intel Mac, the two iOS ones on Apple silicon).
. "$repo/sdk/mobile-cflags.sh"
export TARGET_CFLAGS="${TARGET_CFLAGS:-} $TEISYNC_MOBILE_CFLAGS$TEISYNC_REMAP_CFLAGS"
# The same paths in the Rust code (with --target, RUSTFLAGS reach the libraries, not build scripts).
export RUSTFLAGS="${RUSTFLAGS:-}$TEISYNC_REMAP_RUSTFLAGS"
# For the host's own target (macOS on a Mac of the same architecture) cc reads HOST_CFLAGS, not TARGET_CFLAGS, and
# CFLAGS_<target> before either: that slice gets the path remapping through its own variable.
host_cflags="CFLAGS_$(rustc -vV | sed -n 's/^host: //p' | tr '-' '_')"
export "$host_cflags=${!host_cflags:-${HOST_CFLAGS:-${CFLAGS:-}}}$TEISYNC_REMAP_CFLAGS"

installed="$(rustup target list --installed)"
args=()
for p in $platforms; do
  t="$(target_for "$p")"
  grep -qx "$t" <<<"$installed" || rustup target add "$t"
  # One build at a time (they are heavy).
  case "$p" in
    ios|ios-sim) export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}" ;;
    macos) export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}" ;;
  esac
  # `cargo rustc` with the one crate type that ships: cargo skips the profile's LTO for a library that also builds
  # an rlib, as teisync-capi does.
  cargo rustc --manifest-path "$repo/Cargo.toml" -p teisync-capi --features teisync-sqlite-sys/cipher \
    --lib --crate-type staticlib --profile "$profile" --target "$t"
  dir="$profile"; [[ "$profile" == "dev" ]] && dir=debug
  args+=(-library "$target_dir/$t/$dir/libteisync_capi.a" -headers "$out/headers")
done

rm -rf "$out/headers" "$out/CTeisync.xcframework"
mkdir -p "$out/headers"
cp "$repo/crates/capi/include/teisync.h" "$out/headers/"
cat >"$out/headers/module.modulemap" <<'MAP'
module CTeisync {
    header "teisync.h"
    export *
}
MAP
xcodebuild -create-xcframework "${args[@]}" -output "$out/CTeisync.xcframework"
echo "built $out/CTeisync.xcframework ($platforms, $profile)"
