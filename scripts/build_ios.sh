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

echo "Using SDKROOT=$SDKROOT"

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

# shellcheck disable=SC2086
cmake -B build-ios \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_SYSROOT="$SDKROOT" \
    -DUNICORN_ARCH="aarch64;x86" \
    -DUNICORN_BUILD_TESTS=OFF \
    -DUNICORN_INSTALL=OFF \
    -DBUILD_SHARED_LIBS=ON \
    -DCMAKE_C_FLAGS="-target arm64-apple-ios16.0 -O2" \
    $CMAKE_EXTRA_ARGS

cmake --build build-ios -j"$JOBS"

OUT_DIR="$ROOT_DIR/build-ios/out"
mkdir -p "$OUT_DIR/include/unicorn" "$OUT_DIR/lib"
cp -f "$ROOT_DIR"/include/unicorn/*.h "$OUT_DIR/include/unicorn/"

if [ -f "$ROOT_DIR/build-ios/libunicorn.2.dylib" ]; then
    cp -f "$ROOT_DIR/build-ios/libunicorn.2.dylib" "$OUT_DIR/lib/libunicorn.2.dylib"
elif [ -f "$ROOT_DIR/build-ios/libunicorn.dylib" ]; then
    cp -f "$ROOT_DIR/build-ios/libunicorn.dylib" "$OUT_DIR/lib/libunicorn.2.dylib"
else
    echo "error: libunicorn dylib not found in build-ios/" >&2
    exit 1
fi
ln -sf libunicorn.2.dylib "$OUT_DIR/lib/libunicorn.dylib"

if [ -f "$ROOT_DIR/build-ios/libunicorn.a" ]; then
    cp -f "$ROOT_DIR/build-ios/libunicorn.a" "$OUT_DIR/lib/libunicorn.a"
else
    echo "Building static archive in build-ios-static..."
    # shellcheck disable=SC2086
    cmake -B build-ios-static \
        -DCMAKE_OSX_ARCHITECTURES=arm64 \
        -DCMAKE_OSX_SYSROOT="$SDKROOT" \
        -DUNICORN_ARCH="aarch64;x86" \
        -DUNICORN_BUILD_TESTS=OFF \
        -DUNICORN_INSTALL=OFF \
        -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_C_FLAGS="-target arm64-apple-ios16.0 -O2" \
        $CMAKE_EXTRA_ARGS
    cmake --build build-ios-static -j"$JOBS"
    cp -f "$ROOT_DIR/build-ios-static/libunicorn.a" "$OUT_DIR/lib/libunicorn.a"
fi

if command -v ldid >/dev/null 2>&1; then
    ldid -S "$OUT_DIR/lib/libunicorn.2.dylib"
fi

echo "iOS build artifacts ready in $OUT_DIR:"
ls -la "$OUT_DIR/lib"
ls -la "$OUT_DIR/include/unicorn"
