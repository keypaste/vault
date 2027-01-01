#!/usr/bin/env bash
# Without an argument, builds a shared library for this machine. With a host triple, a static one for it.
set -euo pipefail
cd "$RUNNER_TEMP"
# The format pins this version.
version=1.0.22
curl --fail --silent --show-error --location --retry 2 --proto '=https' --output sodium.tar.gz \
  "https://github.com/jedisct1/libsodium/releases/download/$version-RELEASE/libsodium-$version.tar.gz"
echo 'adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349  sodium.tar.gz' | shasum -a 256 -c -
mkdir source
tar -xf sodium.tar.gz -C source --strip-components=1
cd source
if [[ $# == 0 ]]; then
  ./configure --quiet --prefix="$RUNNER_TEMP/sodium" --disable-static
else
  ./configure --quiet --prefix="$RUNNER_TEMP/sodium" --host="$1" --build="$(/usr/bin/cc -dumpmachine)" \
    --disable-shared --enable-static --with-pic
fi
make -s -j 3
make -s install
lib="$RUNNER_TEMP/sodium/lib"
# A cross-build must not put its libraries on the paths of host programs.
if [[ $# != 0 ]]; then exit; fi
echo "SODIUM_LIB_DIR=$lib" >> "$GITHUB_ENV"
if [[ "$RUNNER_OS" == macOS ]]; then
  echo "SODIUM_LIBRARY=$lib/libsodium.dylib" >> "$GITHUB_ENV"
else
  echo "LD_LIBRARY_PATH=$lib" >> "$GITHUB_ENV"
  echo "SODIUM_LIBRARY=$lib/libsodium.so" >> "$GITHUB_ENV"
fi
