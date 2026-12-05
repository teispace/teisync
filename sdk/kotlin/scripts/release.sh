#!/usr/bin/env bash
# Packs a Kotlin (Android) release of Teisync into dist/kotlin/ without publishing anything: the Android libraries
# (arm64-v8a, x86_64; release-small profile), then com.teispace:teisync:<version> (AAR, sources, javadoc, POM and
# Gradle module metadata, with checksums) in a Maven repository layout, and a zip of it.
#
#   sdk/kotlin/scripts/release.sh            # version from Cargo.toml
#   sdk/kotlin/scripts/release.sh 0.2.0      # an explicit version
#
# To publish (by hand, after review): sign the files and upload the bundle to Maven Central (or point a Gradle
# `repositories { maven { ... } }` at dist/kotlin/repo to try it in an app first).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
version="$("$repo/sdk/scripts/version.sh" "${1:-}")"
out="$repo/dist/kotlin"

PROFILE="${PROFILE:-release-small}" ABIS="arm64-v8a x86_64" "$here/scripts/build-android.sh"

rm -rf "$here/build/staging-repo" "$out"
(cd "$here" && ./gradlew --console=plain -Pteisync.version="$version" publishReleasePublicationToStagingRepository)

mkdir -p "$out"
cp -R "$here/build/staging-repo" "$out/repo"
aar="$out/repo/com/teispace/teisync/$version/teisync-$version.aar"
[[ -f "$aar" ]] || { echo "no AAR at $aar" >&2; exit 1; }
for abi in arm64-v8a x86_64; do
  unzip -l "$aar" "jni/$abi/libteisync_jni.so" >/dev/null || { echo "the AAR lacks jni/$abi" >&2; exit 1; }
done
(cd "$out/repo" && zip -qr "$out/teisync-$version-maven.zip" .)

echo "packed com.teispace:teisync:$version in $out:"
(cd "$out/repo/com/teispace/teisync/$version" && ls -l | sed 1d)
