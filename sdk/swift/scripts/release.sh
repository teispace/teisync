#!/usr/bin/env bash
# Packs a Swift release of Teisync into dist/swift/ without publishing anything:
#
#   CTeisync-<version>.xcframework.zip   the engine for iOS (device, simulator) and macOS, release-small profile
#   CTeisync-<version>.xcframework.zip.sha256   SwiftPM's checksum of the zip
#   Package.swift                        the package's manifest: Teisync's sources (SOURCES_PATH), CTeisync from the
#                                        GitHub release asset, pinned by checksum
#
#   sdk/swift/scripts/release.sh            # version from Cargo.toml
#   sdk/swift/scripts/release.sh 0.2.0      # an explicit version
#
# The release workflow (.github/workflows/release.yml) runs this with SOURCES_PATH=Sources/Teisync, attaches the zip
# to the GitHub release of v<version>, and publishes the manifest with sdk/swift/Sources to teispace/teisync-swift,
# tagged v<version>; apps add the package by that repository's URL. SwiftPM needs the manifest, with the zip's
# checksum, at the root of the tagged commit, which is why it can't live in this repository's release commit
# (docs/releasing.md). sdk/swift/Package.swift builds the XCFramework locally, for development.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
version="$("$repo/sdk/scripts/version.sh" "${1:-}")"
out="$repo/dist/swift"
zip="CTeisync-$version.xcframework.zip"
url="https://github.com/teispace/teisync/releases/download/v$version/$zip"
# Where the manifest finds Teisync's sources: sdk/swift/Sources/Teisync from this repository's root, or
# SOURCES_PATH=Sources/Teisync for teispace/teisync-swift, where the release workflow publishes the package.
sources="${SOURCES_PATH:-sdk/swift/Sources/Teisync}"

PROFILE="${PROFILE:-release-small}" PLATFORMS="ios ios-sim macos" "$here/scripts/build-xcframework.sh"

rm -rf "$out"
mkdir -p "$out"
# ditto keeps the framework's symlinks and permissions; --keepParent puts CTeisync.xcframework at the zip's root,
# as SwiftPM expects.
(cd "$here/build" && ditto -c -k --keepParent CTeisync.xcframework "$out/$zip")
checksum="$(cd "$here" && swift package compute-checksum "$out/$zip")"
echo "$checksum  $zip" >"$out/$zip.sha256"

# The release manifest. Keep its products, platforms and dependencies in step with sdk/swift/Package.swift.
deps="$(sed -n '/^    dependencies: \[/,/^    \],/p' "$here/Package.swift")"
platforms="$(grep -E '^    platforms:' "$here/Package.swift")"
cat >"$out/Package.swift" <<MANIFEST
// swift-tools-version:6.0
// Teisync $version for Swift: an async client over the teisync engine (sdk/swift). The engine is a prebuilt
// XCFramework attached to the v$version release; SwiftPM checks it against the checksum below.
import PackageDescription

let package = Package(
    name: "Teisync",
$platforms
    products: [
        .library(name: "Teisync", targets: ["Teisync"]),
    ],
$deps
    targets: [
        .binaryTarget(
            name: "CTeisync",
            url: "$url",
            checksum: "$checksum"
        ),
        .target(
            name: "Teisync",
            dependencies: [
                "CTeisync",
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ],
            path: "$sources",
            linkerSettings: [.linkedLibrary("iconv")]
        ),
    ]
)
MANIFEST

echo "packed Teisync $version for Swift in $out:"
(cd "$out" && ls -l | sed 1d)
echo "checksum $checksum"
