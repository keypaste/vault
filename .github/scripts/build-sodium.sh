#!/usr/bin/env bash
# Native jobs export loader paths. A cross-build must keep foreign libraries out of host processes.
set -euo pipefail
cd "$RUNNER_TEMP"
curl --fail --silent --show-error --location --retry 2 --proto '=https' \
  "$SODIUM_RELEASE/libsodium-1.0.23.tar.gz" -o sodium.tar.gz
echo '7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4  sodium.tar.gz' | shasum -a 256 -c -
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
echo "SODIUM_LIB_DIR=$lib" >> "$GITHUB_ENV"
if [[ $# != 0 ]]; then
  test -s "$lib/libsodium.a"
elif [[ "$RUNNER_OS" == "macOS" ]]; then
  echo "SODIUM_LIBRARY=$lib/libsodium.dylib" >> "$GITHUB_ENV"
else
  echo "LD_LIBRARY_PATH=$lib" >> "$GITHUB_ENV"
  echo "SODIUM_LIBRARY=$lib/libsodium.so" >> "$GITHUB_ENV"
fi
