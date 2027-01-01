#!/usr/bin/env bash
# Builds the static library for a mobile target, then links all of it. Nothing runs on the target.
set -euo pipefail
target=$1
rustup target add "$target"
library="target/$target/release/libvault.a"
case "$target" in
  aarch64-linux-android)
    tools="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
    compiler="$tools/${target}24-clang"
    CC="$compiler" AR="$tools/llvm-ar" RANLIB="$tools/llvm-ranlib" STRIP="$tools/llvm-strip" \
      bash .github/scripts/build-sodium.sh "$target"
    export CC_aarch64_linux_android="$compiler" AR_aarch64_linux_android="$tools/llvm-ar"
    link=("$compiler" -shared "-Wl,--no-undefined" "-Wl,--whole-archive" "$library" "-Wl,--no-whole-archive"
      -llog -ldl -lm)
    ;;
  aarch64-apple-ios)
    export IPHONEOS_DEPLOYMENT_TARGET=15.0
    sysroot=$(xcrun --sdk iphoneos --show-sdk-path)
    clang=("$(xcrun --sdk iphoneos -f clang)" -target "arm64-apple-ios$IPHONEOS_DEPLOYMENT_TARGET" -isysroot "$sysroot")
    CC="${clang[*]}" bash .github/scripts/build-sodium.sh aarch64-apple-darwin
    link=("${clang[@]}" -dynamiclib "-Wl,-force_load,$library" -liconv)
    ;;
  *) echo "Unexpected mobile target $target" >&2; exit 1 ;;
esac

# The crate exports no symbol. Without link-dead-code the archive holds none of its code.
SODIUM_LIB_DIR="$RUNNER_TEMP/sodium/lib" SODIUM_STATIC=1 \
  cargo rustc --locked --release --lib --crate-type staticlib --target "$target" -- -C link-dead-code
"${link[@]}" -o "$RUNNER_TEMP/link-check"
