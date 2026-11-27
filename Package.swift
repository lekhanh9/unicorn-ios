// swift-tools-version: 5.7
import Foundation
import PackageDescription

let packageRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let staticUnicornLib = "\(packageRoot)/build-ios/out/lib/libunicorn.a"

let package = Package(
    name: "UnicornSwift",
    platforms: [
        .iOS(.v14),
        .macOS(.v12)
    ],
    products: [
        .library(
            name: "UnicornSwift",
            targets: ["UnicornSwift"]
        ),
        .library(
            name: "CoreADISwift",
            targets: ["CoreADISwift"]
        )
    ],
    targets: [
        .target(
            name: "CUnicorn",
            path: "Sources/CUnicorn",
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("../../include"),
                .headerSearchPath("../../build-ios/out/include")
            ],
            linkerSettings: [
                .unsafeFlags([staticUnicornLib])
            ]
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
                .linkedFramework("Security")
            ]
        ),
        .testTarget(
            name: "UnicornSwiftTests",
            dependencies: ["UnicornSwift", "CoreADISwift"],
            path: "Tests/UnicornSwiftTests"
        )
    ]
)
