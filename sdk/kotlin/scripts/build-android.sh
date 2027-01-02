#!/usr/bin/env bash
# Builds libteisync_jni.so (crates/jni, which links the engine) for Android with cargo-ndk, into
# src/main/jniLibs/<abi>/, where the Android library picks it up. Installs the rustup targets, cargo-ndk and
# bindgen (for the ABIs that need it) only when they are missing.
#
#   scripts/build-android.sh                          # arm64-v8a and x86_64, release-small profile
#   ABIS="arm64-v8a" scripts/build-android.sh         # one ABI
#   PROFILE=release scripts/build-android.sh          # faster build, larger library
#
# The engine links SQLite3 Multiple Ciphers (teisync-sqlite-sys's `cipher` feature), so a `storeKey` encrypts the
# store at rest (design §7.5).
#
# `cargo rustc --crate-type cdylib`, not `cargo build`: teisync-jni is also an rlib, and cargo skips the profile's
# LTO for a library that builds an rlib too, so `cargo build` linked the engine without it (#207).
#
# C code (SQLite3 Multiple Ciphers, aws-lc, zstd) is compiled without unwind tables: a Rust panic never unwinds
# through C frames (it aborts at an `extern "C"` boundary), so they only served native crash backtraces through C.
# zstd is built with only what a device uses (sdk/mobile-cflags.sh, shared with the iOS builds).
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
#
# Size (#207, sizes of the compressed arm64 library):
# - No machine outliner, in Rust and in C (`-mllvm` below). At `opt-level = "z"` LLVM moves repeated instruction
#   sequences into shared OUTLINED_FUNCTIONs: the library gets about 1.5% smaller raw but about 5% larger compressed
#   (about 220 KB), since the repeats it removes are what deflate compresses best, and every outlined sequence costs
#   a call. A device downloads the library compressed (an APK is a zip). The iOS libraries keep the outliner: the
#   App Store encrypts an app's code, so there the raw size is what is downloaded.
# - lld's -O2 also merges a string into another that ends with it (read-only string sections only) and lays strings
#   out so they compress better: about 8 KB.
# - lld places functions that look alike next to each other (`--bp-compression-sort=function`): about 207 KB, 191 KB on
#   x86_64. Only their order changes. Deflate finds repeats at most 32 KB back; for a compressor that looks further
#   back the order makes little difference (brotli: 8 KB).
# - Relocations in Android's packed format (`--pack-dyn-relocs=android`): about 22 KB, and 211 KB less raw. The loader
#   reads it from API 23 on; `relr`, the format after it, needs API 28.
# The last two are measured with NDK r30 (lld 21). An lld that lacks one stops with "unknown argument".
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C llvm-args=-enable-machine-outliner=never \
-C link-arg=-Wl,-O2 -C link-arg=-Wl,--bp-compression-sort=function -C link-arg=-Wl,--pack-dyn-relocs=android"
# cargo-ndk passes TARGET_CFLAGS on to the NDK's clang for the Android targets (not to build scripts).
# The mobile C flags (sdk/mobile-cflags.sh) go with them.
. "$repo/sdk/mobile-cflags.sh"
export TARGET_CFLAGS="${TARGET_CFLAGS:-} -fno-unwind-tables -fno-asynchronous-unwind-tables -mllvm \
-enable-machine-outliner=never $TEISYNC_MOBILE_CFLAGS$TEISYNC_REMAP_CFLAGS"
# Paths in the library: the repository, the Cargo home and the target directory (sdk/mobile-cflags.sh).
export RUSTFLAGS="$RUSTFLAGS$TEISYNC_REMAP_RUSTFLAGS"
command -v cargo-ndk >/dev/null || cargo install cargo-ndk --locked
# MLS (#186): aws-lc-sys has pre-generated `all-bindings` for arm64-v8a only; for any other ABI its build script runs
# bindgen, here with the NDK's own libclang, which matches the NDK's headers. Those headers refuse a target without an
# API level (NDK r30), and the arguments cargo-ndk gives bindgen (BINDGEN_EXTRA_CLANG_ARGS_x86_64_linux_android) have
# none. bindgen reads the variable with the triple as it is written first, so these win; a shell can't export a name
# with hyphens, `env` can.
bindgen_env=()
if [[ "$abis" != "arm64-v8a" ]]; then
  command -v bindgen >/dev/null || cargo install bindgen-cli --locked
  llvm="$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/* | head -1)"
  for lib in "$llvm"/lib/libclang.{so*,dylib}; do
    if [[ -e "$lib" ]]; then export LIBCLANG_PATH="${LIBCLANG_PATH:-$llvm/lib}"; fi
  done
  for abi in $abis; do
    t="$(target_for "$abi")"
    # Clang's name for 32-bit ARM differs from Rust's; its headers are under arm-linux-androideabi.
    clang="${t/#armv7-/armv7a-}"; include="${t/#armv7-/arm-}"
    bindgen_env+=("BINDGEN_EXTRA_CLANG_ARGS_$t=--target=$clang$api --sysroot=$llvm/sysroot \
-I$llvm/sysroot/usr/include/$include")
  done
fi

rm -rf "$out"
# cargo-ndk builds the ABIs one after another (they are heavy).
env ${bindgen_env[@]+"${bindgen_env[@]}"} \
  cargo ndk --manifest-path "$repo/Cargo.toml" "${args[@]}" --platform "$api" -o "$out" \
  rustc -p teisync-jni --features teisync-sqlite-sys/cipher --lib --crate-type cdylib --profile "$profile"
# Only libteisync_jni.so ships (the shim links the engine); nothing else belongs in jniLibs.
find "$out" -name '*.so' ! -name 'libteisync_jni.so' -delete
echo "built $(cd "$out" && find . -name '*.so' | sort | tr '\n' ' ')($profile, NDK $(basename "$ANDROID_NDK_HOME"))"
