// swift-tools-version:6.0
// Teisync for Swift: an async client over the teisync C ABI (crates/capi, include/teisync.h).
//
// `CTeisync` is a binary target: an XCFramework holding the capi static library for each platform, with the C
// header and a module map. Build it first with `scripts/build-xcframework.sh` (it lands in `build/`).
//
// This manifest is for developing the SDK. Releases use the manifest that `scripts/release.sh` writes for the
// repository root, which fetches a prebuilt XCFramework by URL and checksum instead.
import PackageDescription

let package = Package(
    name: "Teisync",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "Teisync", targets: ["Teisync"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.42.1"),
    ],
    targets: [
        .binaryTarget(name: "CTeisync", path: "build/CTeisync.xcframework"),
        .target(
            name: "Teisync",
            dependencies: [
                "CTeisync",
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ],
            linkerSettings: [.linkedLibrary("iconv")]
        ),
        .testTarget(name: "TeisyncTests", dependencies: ["Teisync"], exclude: ["sync.toml"]),
    ]
)
