#!/bin/sh
# Run from any directory with cached Rust dependencies, .NET 10 and a C11 compiler.
set -eu
umask 077
cd "$(dirname "$0")/../../.."
case "$(uname -s)" in
  Darwin) library=libvault_ffi.dylib ;;
  Linux) library=libvault_ffi.so ;;
  *) echo "This test driver supports macOS and Linux." >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
mkdir "$work/empty"
export DOTNET_CLI_HOME="$work/home" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true
export CARGO_BUILD_JOBS=1
cargo build --frozen -p vault-ffi --lib --example abi_fixture
target=$(cd "${CARGO_TARGET_DIR:-target}/debug" && pwd -P)
"$target/examples/abi_fixture" "$work/fixture"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -Ibindings/c/include \
    bindings/c/tests/probe.c -L"$target" -lvault_ffi -Wl,-rpath,"$target" -o "$work/check"
"$work/check" "$work/fixture"
dotnet build bindings/c/tests/dotnet/Probe.csproj --artifacts-path "$work/artifacts" \
    --source "$work/empty" -p:NuGetAudit=false -p:UseSharedCompilation=false \
    --disable-build-servers -m:1
dotnet "$work/artifacts/bin/Probe/debug/Probe.dll" "$work/fixture" "$target/$library"
