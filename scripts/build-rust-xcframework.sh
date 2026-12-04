#!/usr/bin/env bash
#
# Build TamizdatCore.xcframework from ./rust-core/crates/tamizdat-ios-ffi
# for iOS device (aarch64-apple-ios) and optionally iOS simulator
# (INCLUDE_SIMULATOR=1 -> adds aarch64-apple-ios-sim slice).
#
# Output: <repo-root>/Frameworks/TamizdatCore.xcframework
#
# Size & jetsam tuning: opt-level=z, lto=thin, codegen-units=1, panic=abort.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUST_CORE_DIR="${RUST_CORE_DIR:-$REPO_ROOT/rust-core}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/Frameworks}"
WORK_DIR="${WORK_DIR:-$REPO_ROOT/build/rust-xcframework}"
INCLUDE_SIMULATOR="${INCLUDE_SIMULATOR:-0}"
IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

MANIFEST="$RUST_CORE_DIR/Cargo.toml"
INCLUDE_SRC="$RUST_CORE_DIR/crates/tamizdat-ios-ffi/include"
LIB_NAME="TamizdatCore"
STATIC_LIB_NAME="libtamizdat_ios_ffi.a"

if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: $MANIFEST not found. Run scripts/sync-rust-core.ps1 first." >&2
  exit 1
fi
if [ ! -f "$INCLUDE_SRC/TamizdatCore.h" ] || [ ! -f "$INCLUDE_SRC/module.modulemap" ]; then
  echo "ERROR: Missing TamizdatCore.h or module.modulemap in $INCLUDE_SRC" >&2
  exit 1
fi

export IPHONEOS_DEPLOYMENT_TARGET
# Ensure ring / cc-rs / C deps compile against iOS 17.0 SDK cleanly.
export CARGO_PROFILE_RELEASE_OPT_LEVEL="z"
export CARGO_PROFILE_RELEASE_LTO="thin"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1"
export CARGO_PROFILE_RELEASE_PANIC="abort"
export CARGO_PROFILE_RELEASE_STRIP="debuginfo"

mkdir -p "$OUT_DIR" "$WORK_DIR"

echo "==> Building tamizdat-ios-ffi (aarch64-apple-ios, release opt-level=z lto=thin panic=abort)"
cargo build \
  --manifest-path "$MANIFEST" \
  --package tamizdat-ios-ffi \
  --target aarch64-apple-ios \
  --release

DEVICE_LIB="$RUST_CORE_DIR/target/aarch64-apple-ios/release/$STATIC_LIB_NAME"
if [ ! -f "$DEVICE_LIB" ]; then
  echo "ERROR: Expected static library not found: $DEVICE_LIB" >&2
  exit 1
fi
echo "    device staticlib: $(du -h "$DEVICE_LIB" | awk '{print $1}') ($DEVICE_LIB)"

# Stage clean headers + module.modulemap inside a module-named subdir
# (matches Xcode 16 library XCFramework layout proven by build-hev-xcframework.sh).
HEADERS_DIR="$WORK_DIR/include"
rm -rf "$HEADERS_DIR"
mkdir -p "$HEADERS_DIR/$LIB_NAME"
cp "$INCLUDE_SRC/TamizdatCore.h" "$HEADERS_DIR/$LIB_NAME/TamizdatCore.h"
cp "$INCLUDE_SRC/module.modulemap" "$HEADERS_DIR/$LIB_NAME/module.modulemap"

XCFRAMEWORK_ARGS=(
  -library "$DEVICE_LIB"
  -headers "$HEADERS_DIR"
)

if [ "$INCLUDE_SIMULATOR" = "1" ]; then
  echo "==> Building tamizdat-ios-ffi (aarch64-apple-ios-sim, release)"
  cargo build \
    --manifest-path "$MANIFEST" \
    --package tamizdat-ios-ffi \
    --target aarch64-apple-ios-sim \
    --release
  SIM_LIB="$RUST_CORE_DIR/target/aarch64-apple-ios-sim/release/$STATIC_LIB_NAME"
  if [ ! -f "$SIM_LIB" ]; then
    echo "ERROR: Expected simulator static library not found: $SIM_LIB" >&2
    exit 1
  fi
  echo "    sim staticlib: $(du -h "$SIM_LIB" | awk '{print $1}') ($SIM_LIB)"
  XCFRAMEWORK_ARGS+=(
    -library "$SIM_LIB"
    -headers "$HEADERS_DIR"
  )
fi

OUT_XCFRAMEWORK="$OUT_DIR/$LIB_NAME.xcframework"
rm -rf "$OUT_XCFRAMEWORK"

echo "==> Packaging $OUT_XCFRAMEWORK"
xcodebuild -create-xcframework \
  "${XCFRAMEWORK_ARGS[@]}" \
  -output "$OUT_XCFRAMEWORK"

echo "==> Verifying $OUT_XCFRAMEWORK"
test -f "$OUT_XCFRAMEWORK/Info.plist"
test -f "$OUT_XCFRAMEWORK/ios-arm64/Headers/$LIB_NAME/TamizdatCore.h"
test -f "$OUT_XCFRAMEWORK/ios-arm64/Headers/$LIB_NAME/module.modulemap"
test -f "$OUT_XCFRAMEWORK/ios-arm64/$STATIC_LIB_NAME"

echo
echo "OK — wrote $OUT_XCFRAMEWORK"
ls -la "$OUT_XCFRAMEWORK"
ls -la "$OUT_XCFRAMEWORK/ios-arm64"
ls -la "$OUT_XCFRAMEWORK/ios-arm64/Headers/$LIB_NAME"
