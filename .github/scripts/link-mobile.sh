#!/usr/bin/env bash
# Link the native interface against a target build of libsodium. No mobile execution here.
set -euo pipefail
target=$1
rustup target add "$target"
cargo fetch --locked
case "$target" in
  *-android*)
    tools="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
    triple="$target"
    if [[ "$target" == armv7-linux-androideabi ]]; then triple=armv7a-linux-androideabi; fi
    compiler="$tools/${triple}24-clang"
    "$compiler" --version
    CC="$compiler" AR="$tools/llvm-ar" RANLIB="$tools/llvm-ranlib" STRIP="$tools/llvm-strip" \
      bash .github/scripts/build-sodium.sh "$triple"
    cargo_target=CARGO_TARGET_$(echo "$target" | tr '[:lower:]-' '[:upper:]_')
    export "${cargo_target}_LINKER=$compiler"
    library="target/$target/release/libvault_ffi.so"
    symbols=("$tools/llvm-nm" -D --defined-only)
    ;;
  *-apple-ios*)
    export IPHONEOS_DEPLOYMENT_TARGET=15.0
    case "$target" in
      aarch64-apple-ios) sdk=iphoneos; cpu=arm64; platform=ios15.0 ;;
      aarch64-apple-ios-sim) sdk=iphonesimulator; cpu=arm64; platform=ios15.0-simulator ;;
      x86_64-apple-ios) sdk=iphonesimulator; cpu=x86_64; platform=ios15.0-simulator ;;
    esac
    xcrun --sdk "$sdk" --show-sdk-version
    sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
    CC="$(xcrun --sdk "$sdk" -f clang) -target $cpu-apple-$platform -isysroot $sysroot" \
      bash .github/scripts/build-sodium.sh "${target%%-*}-apple-darwin"
    library="target/$target/release/libvault_ffi.dylib"
    symbols=(nm -gU)
    ;;
  *) echo "Unexpected mobile target $target" >&2; exit 1 ;;
esac

export SODIUM_LIB_DIR="$RUNNER_TEMP/sodium/lib"
cargo build --frozen --release -p vault-ffi --lib --target "$target"
file "$library"
"${symbols[@]}" "$library" > "$RUNNER_TEMP/exports"
grep -E '[[:space:]]_?vlt_open$' "$RUNNER_TEMP/exports"
