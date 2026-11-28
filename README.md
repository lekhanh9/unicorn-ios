# unicorn-ios

A fork of [Unicorn Engine](https://github.com/unicorn-engine/unicorn) (2.1.4) built for iOS 14.0+, iOS Simulator, and macOS 12.0+ with **TCI (Tiny Code Interpreter)** enabled so ARM64 emulation works on stock, non-jailbroken iOS devices without `MAP_JIT` or `PROT_EXEC`.

## What's Changed from Upstream

- Added `UNICORN_ENABLE_TCI=ON` support (QEMU's software Tiny Code Interpreter backend for TCG) so code translation runs purely in `PROT_READ | PROT_WRITE` memory.
- Disabled `HAVE_PTHREAD_JIT_PROTECT` for iOS targets.
- Added `scripts/build_ios.sh` for building `libunicorn.a` for `arm64-apple-ios`.
- Added `.github/workflows/xcframework.yml` to build and publish `UnicornTCI.xcframework.zip` (`ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`) for Swift Package Manager.

## Prebuilt XCFramework (SwiftPM)

Download `UnicornTCI.xcframework.zip` from [Releases](https://github.com/lekhanh9/unicorn-ios/releases) or reference it as a `.binaryTarget` in `Package.swift`:

```swift
.binaryTarget(
    name: "Unicorn",
    url: "https://github.com/lekhanh9/unicorn-ios/releases/download/v2.1.4-tci.2/UnicornTCI.xcframework.zip",
    checksum: "2b446d736f327bfa3f1f5bf891dc752acb188d3f57c8c7ae38b7891b1c58e0ac"
)
```

## Building from Source (iOS ARM64)

```sh
sh scripts/build_ios.sh
```

Set `SDKROOT` if you want to target a specific iOS SDK path. Output headers and `libunicorn.a` are written to `build-ios/out/`.

## Upstream Unicorn Engine

Unicorn is a lightweight, multi-platform, multi-architecture CPU emulator framework based on [QEMU](https://www.qemu.org/).

- Upstream repository: https://github.com/unicorn-engine/unicorn
- Build docs: [docs/COMPILE.md](docs/COMPILE.md)
- FAQ: [docs/FAQ.md](docs/FAQ.md)

## License

This project is licensed under the GNU General Public License v2.0. See [COPYING](COPYING) and [CREDITS.TXT](CREDITS.TXT).
