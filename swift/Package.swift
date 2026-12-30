// swift-tools-version: 5.7
import PackageDescription

let package = Package(
    name: "UnicornSwift",
    platforms: [
        .iOS(.v14),
        .macOS(.v12),
    ],
    products: [
        .library(
            name: "UnicornSwift",
            targets: ["UnicornSwift"]
        ),
        .library(
            name: "CoreADISwift",
            targets: ["CoreADISwift"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "Unicorn",
            url: "https://github.com/lekhanh9/unicorn-ios/releases/download/v2.1.4-tci.2/UnicornTCI.xcframework.zip",
            checksum: "2b446d736f327bfa3f1f5bf891dc752acb188d3f57c8c7ae38b7891b1c58e0ac"
        ),
        .target(
            name: "CUnicorn",
            dependencies: ["Unicorn"],
            path: "Sources/CUnicorn",
            publicHeadersPath: "include"
        ),
        .target(
            name: "UnicornSwift",
            dependencies: ["CUnicorn"],
            path: "Sources/UnicornSwift"
        ),
        .target(
            name: "CoreADISwift",
            dependencies: ["UnicornSwift", "CUnicorn"],
            path: "Sources/CoreADISwift",
            linkerSettings: [
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(
            name: "UnicornSwiftTests",
            dependencies: ["UnicornSwift", "CoreADISwift"],
            path: "Tests/UnicornSwiftTests"
        ),
    ]
)
