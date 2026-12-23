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
