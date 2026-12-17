#!/usr/bin/env bash
# Builds libteisync_jni.so (crates/jni, which links the engine) for Android with cargo-ndk, into
# src/main/jniLibs/<abi>/, where the Android library picks it up. Installs the rustup targets and cargo-ndk only
# when they are missing.
#
#   scripts/build-android.sh                          # arm64-v8a and x86_64, release-small profile
#   ABIS="arm64-v8a" scripts/build-android.sh         # one ABI
#   PROFILE=release scripts/build-android.sh          # faster build, larger library
#
# The engine links SQLite3 Multiple Ciphers (teisync-sqlite-sys's `cipher` feature), so a `storeKey` encrypts the
# store at rest (design §7.5).
#
# The NDK is $ANDROID_NDK_HOME, else the newest under $ANDROID_HOME/ndk (or ~/Library/Android/sdk/ndk). Pages are
# aligned to 16 KB (Android 15+ devices with 16 KB pages; NDK r28 does this by default, r27 needs the flag).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
profile="${PROFILE:-release-small}"
abis="${ABIS:-arm64-v8a x86_64}"
api="${ANDROID_API:-24}"
out="$here/src/main/jniLibs"

target_for() {
  case "$1" in
    arm64-v8a) echo aarch64-linux-android ;;
    x86_64) echo x86_64-linux-android ;;
    armeabi-v7a) echo armv7-linux-androideabi ;;
    x86) echo i686-linux-android ;;
    *) echo "unknown ABI $1" >&2; exit 1 ;;
  esac
}

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  ndk="$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
  [[ -n "$ndk" ]] || { echo "no NDK found; set ANDROID_NDK_HOME" >&2; exit 1; }
  export ANDROID_NDK_HOME="$ndk"
fi

installed="$(rustup target list --installed)"
args=()
for abi in $abis; do
  t="$(target_for "$abi")"
  grep -qx "$t" <<<"$installed" || rustup target add "$t"
  args+=(-t "$abi")
done
# RUSTFLAGS, not CARGO_TARGET_<triple>_RUSTFLAGS: cargo ignores the per-target flags whenever RUSTFLAGS is set (CI
# sets it). With --target it applies only to the Android artifacts, not to build scripts.
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
command -v cargo-ndk >/dev/null || cargo install cargo-ndk --locked

rm -rf "$out"
# cargo-ndk builds the ABIs one after another (they are heavy).
cargo ndk --manifest-path "$repo/Cargo.toml" "${args[@]}" --platform "$api" -o "$out" \
  build -p teisync-jni -p teisync-sqlite-sys --features teisync-sqlite-sys/cipher --lib --profile "$profile"
# cargo-ndk copies every shared library the build produced (teisync-capi's cdylib too); the shim already links
# the engine, so only libteisync_jni.so ships.
find "$out" -name '*.so' ! -name 'libteisync_jni.so' -delete
echo "built $(cd "$out" && find . -name '*.so' | sort | tr '\n' ' ')($profile, NDK $(basename "$ANDROID_NDK_HOME"))"
