# UnicornSwift & CoreADISwift

Standalone SwiftPM package for Unicorn Engine (`UnicornSwift`) and iOS/macOS
CoreADI / Apple ID anisette execution (`CoreADISwift`).

It does not build the C core. It uses the prebuilt `UnicornTCI.xcframework`
from `lekhanh9/unicorn-ios` release `v2.1.4-tci.2` (ARM64 TCI, no JIT):
iOS 14+, iOS Simulator, macOS 12+.

## Layout

- `Sources/UnicornSwift` - Pure Swift package: `UnicornEngine`, registers, types,
  errors, and `UnicornCLink` (the small ABI bridge for calls Swift cannot make
  directly, such as variadic `uc_hook_add`/`uc_ctl`, `fcntl`, and Darwin calls).
- `Sources/CoreADISwift` - Mach-O loader, sandbox hooks and ARM64 runtime for
  CoreADI / `adid` / `akd`.
- `Tests/UnicornSwiftTests` - XCTest suite.

There is no C target in this package.

## Use as a package dependency

```swift
// Package.swift
dependencies: [
    .package(path: "../swift")
    // or .package(url: "https://github.com/<you>/swift", from: "0.1.0")
],
targets: [
    .target(
        name: "YourTarget",
        dependencies: [
            .product(name: "UnicornSwift", package: "swift"),
            .product(name: "CoreADISwift", package: "swift"),
        ]
    )
]
```

In Xcode, add the package with **File -> Add Package Dependencies...** and link
`UnicornSwift` and/or `CoreADISwift`.

## Run `UnicornSwift`

```swift
import Foundation
import UnicornSwift

let uc = try UnicornEngine(arch: .arm64, mode: .arm)
try uc.mapMemory(address: 0x10000, size: 0x1000, perms: [.read, .exec])
// mov x0, #42; ret
let code = Data([0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6])
try uc.writeMemory(address: 0x10000, data: code)
try uc.writeRegister(ARM64Register.x30, value: 0x10008)
try uc.start(begin: 0x10000, until: 0x10008)
let x0 = try uc.readRegister(ARM64Register.x0) // 42
```

## Run tests

On macOS with Xcode:

```sh
swift test
```

The test target uses XCTest, so on iOS use an Xcode test target with this
package.

`CoreADISwift` runs `adid` / `akd` in two modes:

- **Native mode (default)**: loads the signed system `adid` and `akd` binaries
  in-process. No JIT.
- **Unicorn ARM64 mode (`ANISETTE_ENGINE_MODE=unicorn`)**: emulates `adid` and
  `akd` with `UnicornSwift`.

## Notes

- The XCFramework is built with `UNICORN_ARCH=aarch64` only. x86 guests are
  not compiled in, so `testX86_64Execution` is skipped.
- The URL and checksum in `Package.swift` point to release `v2.1.4-tci.2`.
  Update both when a new XCFramework release is published.
