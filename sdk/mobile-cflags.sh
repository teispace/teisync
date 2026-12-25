# shellcheck shell=bash
# C flags for the mobile libraries, sourced by sdk/kotlin/scripts/build-android.sh,
# sdk/swift/scripts/build-xcframework.sh and the iOS size job in .github/workflows/budgets.yml, so the library the
# budgets measure is the one that ships (#207).
#
# zstd: a device compresses frames at one level (teisync_proto::codec::ZSTD_LEVEL, 3, zstd's `dfast` strategy), so
# the block compressors of the higher levels are left out; a level that asked for one would fall back to the
# closest one built in and still make a valid frame. Decoding uses zstd's smaller decoders (single-symbol Huffman,
# short sequences) without forced inlining, and zstd's error names are left out. Frames are the same bytes as before
# and every zstd frame still decodes, a little more slowly. About 70 KB of the compressed Android library.
# shellcheck disable=SC2034 # read by the scripts that source this file
TEISYNC_MOBILE_CFLAGS="-DZSTD_EXCLUDE_GREEDY_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_LAZY_BLOCK_COMPRESSOR \
-DZSTD_EXCLUDE_LAZY2_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_BTLAZY2_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_BTOPT_BLOCK_COMPRESSOR \
-DZSTD_EXCLUDE_BTULTRA_BLOCK_COMPRESSOR -DHUF_FORCE_DECOMPRESS_X1=1 -DZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT=1 \
-DZSTD_NO_INLINE=1 -DZSTD_STRIP_ERROR_STRINGS=1"

# Paths the build writes into the libraries (panic locations, the file names of generated code, C's __FILE__): the
# repository, the Cargo home and the target directory become /teisync, /cargo and /target, so the same commit built
# in another directory, by another user, on another runner or with another target directory gives the same bytes
# (docs/supply-chain.md, "Reproducible builds"), and the libraries don't carry the build machine's home directory.
# The target directory comes last so that it wins over the repository's mapping when it is inside the repository
# (rustc applies the last mapping that matches, clang the longest). RUSTFLAGS and CFLAGS are split on spaces, so a path
# with a space in it is left as it is.
_teisync_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
_teisync_target="${CARGO_TARGET_DIR:-$_teisync_root/target}"
[[ "$_teisync_target" == /* ]] || _teisync_target="$PWD/$_teisync_target"
TEISYNC_REMAP_RUSTFLAGS=""
TEISYNC_REMAP_CFLAGS=""
for _teisync_map in "$_teisync_root=/teisync" "${CARGO_HOME:-$HOME/.cargo}=/cargo" "$_teisync_target=/target"; do
  [[ "$_teisync_map" == *" "* ]] && continue
  TEISYNC_REMAP_RUSTFLAGS+=" --remap-path-prefix=$_teisync_map"
  TEISYNC_REMAP_CFLAGS+=" -ffile-prefix-map=$_teisync_map"
done
unset _teisync_root _teisync_target _teisync_map
