#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

if [ -z "${SDKROOT:-}" ]; then
    if [ -d "/var/mobile/Documents/wiki.qaq.apelin/SDKs/iphoneos16.4-7e4638db" ]; then
        SDKROOT="/var/mobile/Documents/wiki.qaq.apelin/SDKs/iphoneos16.4-7e4638db"
    elif [ -d "/usr/share/SDKs/iPhoneOS.sdk" ]; then
        SDKROOT="/usr/share/SDKs/iPhoneOS.sdk"
    elif command -v xcrun >/dev/null 2>&1; then
        SDKROOT="$(xcrun --sdk iphoneos --show-sdk-path)"
    else
        echo "error: could not locate iOS SDK; set SDKROOT" >&2
        exit 1
    fi
fi

# Default: pure software TCI mode (zero JIT / works on non-jailbroken iOS 14.0+)
UNICORN_ENABLE_TCI="${UNICORN_ENABLE_TCI:-ON}"
IOS_MIN_VERSION="${IOS_MIN_VERSION:-14.0}"
UNICORN_ARCH="${UNICORN_ARCH:-aarch64}"
BUILD_DIR="${BUILD_DIR:-build-ios}"

echo "Using SDKROOT=$SDKROOT"
echo "UNICORN_ENABLE_TCI=$UNICORN_ENABLE_TCI IOS_MIN_VERSION=$IOS_MIN_VERSION UNICORN_ARCH=$UNICORN_ARCH"

CMAKE_EXTRA_ARGS=""
if ! command -v ar >/dev/null 2>&1; then
    for candidate in /usr/lib/llvm-*/bin/llvm-ar /private/var/containers/Bundle/Application/.jbroot-*/usr/lib/llvm-*/bin/llvm-ar; do
        if [ -x "$candidate" ]; then
            CMAKE_EXTRA_ARGS="$CMAKE_EXTRA_ARGS -DCMAKE_AR=$candidate"
            break
        fi
    done
fi
if ! command -v ranlib >/dev/null 2>&1; then
    for candidate in /usr/lib/llvm-*/bin/llvm-ranlib /private/var/containers/Bundle/Application/.jbroot-*/usr/lib/llvm-*/bin/llvm-ranlib; do
        if [ -x "$candidate" ]; then
            CMAKE_EXTRA_ARGS="$CMAKE_EXTRA_ARGS -DCMAKE_RANLIB=$candidate"
            break
        fi
    done
fi
if ! command -v install_name_tool >/dev/null 2>&1; then
    for candidate in /usr/lib/llvm-*/bin/llvm-install-name-tool /private/var/containers/Bundle/Application/.jbroot-*/usr/lib/llvm-*/bin/llvm-install-name-tool; do
        if [ -x "$candidate" ]; then
            CMAKE_EXTRA_ARGS="$CMAKE_EXTRA_ARGS -DCMAKE_INSTALL_NAME_TOOL=$candidate"
            break
        fi
    done
fi

JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)"

rm -rf "$BUILD_DIR"

# shellcheck disable=SC2086
cmake -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_SYSROOT="$SDKROOT" \
    -DUNICORN_ARCH="$UNICORN_ARCH" \
    -DUNICORN_ENABLE_TCI="$UNICORN_ENABLE_TCI" \
    -DUNICORN_BUILD_TESTS=OFF \
    -DUNICORN_INSTALL=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_C_FLAGS="-target arm64-apple-ios${IOS_MIN_VERSION} -O2" \
    $CMAKE_EXTRA_ARGS

# Ensure HAVE_PTHREAD_JIT_PROTECT is disabled for iOS targets
if [ -f "$BUILD_DIR/config-host.h" ]; then
    sed 's/#define HAVE_PTHREAD_JIT_PROTECT 1/\/* HAVE_PTHREAD_JIT_PROTECT disabled for iOS *\//' "$BUILD_DIR/config-host.h" > "$BUILD_DIR/config-host.h.tmp"
    mv "$BUILD_DIR/config-host.h.tmp" "$BUILD_DIR/config-host.h"
fi

cmake --build "$BUILD_DIR" -j"$JOBS"

OUT_DIR="$ROOT_DIR/$BUILD_DIR/out"
mkdir -p "$OUT_DIR/include/unicorn" "$OUT_DIR/lib"
cp -f "$ROOT_DIR"/include/unicorn/*.h "$OUT_DIR/include/unicorn/"
cp -f "$ROOT_DIR/$BUILD_DIR/libunicorn.a" "$OUT_DIR/lib/libunicorn.a"

echo "iOS static build artifacts ready in $OUT_DIR:"
ls -la "$OUT_DIR/lib"
ls -la "$OUT_DIR/include/unicorn"
