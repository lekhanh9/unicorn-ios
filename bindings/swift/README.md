# UnicornSwift & CoreADISwift

SwiftPM bindings for Unicorn Engine (`UnicornSwift`) and iOS/macOS CoreADI / Apple ID anisette execution (`CoreADISwift`), backed by the `CUnicorn` C bridge.

## 1. Build the C Core (`libunicorn.a`)

Before building the Swift package, compile the static Unicorn core library for iOS arm64 into `build-ios/out`:

```sh
sh scripts/build_ios.sh
```

This produces `build-ios/out/lib/libunicorn.a` and headers in `build-ios/out/include/`, which `CUnicorn` links against via `Package.swift`.

## 2. Integrate via SwiftPM / Xcode

Add this repository as a local or remote Swift Package dependency (iOS 14.0+ / macOS 12.0+, Swift 5.7+):

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/...", from: "...")
    // or .package(path: "../unicorn-ios")
],
targets: [
    .target(
        name: "YourTarget",
        dependencies: [
            .product(name: "UnicornSwift", package: "UnicornSwift"),
            .product(name: "CoreADISwift", package: "UnicornSwift")
        ]
    )
]
```

In Xcode, add the package via **File -> Add Package Dependencies...** and link `UnicornSwift` and/or `CoreADISwift` to your app target.

## 3. Running `UnicornSwift`

```swift
import Foundation
import UnicornSwift

let uc = try UnicornEngine(arch: .arm64, mode: .arm)
try uc.mapMemory(address: 0x10000, size: 0x1000, perms: [.read, .exec])
// Write ARM64 machine code: mov x0, #42; ret
let code = Data([0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6])
try uc.writeMemory(address: 0x10000, data: code)
try uc.writeRegister(ARM64Register.x30, value: 0x10008)
try uc.start(begin: 0x10000, until: 0x10008)
let x0 = try uc.readRegister(ARM64Register.x0) // 42
```

## 4. Running `CoreADISwift` & Tests

Run the test suite with SwiftPM (after `sh scripts/build_ios.sh`):

```sh
swift test
```

`CoreADISwift` drives CoreADI / `adid` workloads on iOS in dual mode:
- **Native mode (default)**: loads signed/TrustCache system `adid` and `akd` binaries in-process without needing JIT.
- **Unicorn ARM64 fallback (`ANISETTE_ENGINE_MODE=unicorn`)**: emulates `adid` and `akd` via `UnicornSwift` using W^X `mprotect` (RW ↔ RX) + `sys_icache_invalidate` (requires `dynamic-codesigning` entitlement or jailbreak/`CS_DEBUGGED` on iOS).
