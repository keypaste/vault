#!/bin/sh
# Build from the locked registry cache without writing Cargo artifacts into the repository.
set -eu
umask 077
here=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
case $# in
    0) output="$here/bin/vault" ;;
    1) output=$1
       if [ -e "$output" ] || [ -L "$output" ]; then
           echo "Supply a new output path." >&2
           exit 1
       fi ;;
    *) echo "Usage: ./build.sh [NEW_EXECUTABLE]" >&2; exit 2 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/rust-vault.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
work=$(CDPATH= cd "$work" && pwd -P)
mkdir -p "$work/tmp"
rust() {
    env -i PATH="$PATH" HOME="$HOME" TMPDIR="$work/tmp" \
        RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" RUSTUP_AUTO_INSTALL=0 RUSTUP_NO_UPDATE_CHECK=1 \
        CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" CARGO_TARGET_DIR="$work/target" \
        CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 cargo "$@"
}
(
    cd "$here"
    rust fmt --all -- --check
    rust clippy --frozen --release --all-targets -- -D warnings
    rust test --frozen --release -- --test-threads=1
    rust build --frozen --release
)
binary="$work/target/release/vault"
chmod 700 "$binary"
if [ "$#" -eq 0 ]; then
    mkdir -p "$here/bin"
    if [ -d "$output" ] || [ -L "$output" ]; then
        echo "Refusing to replace a directory or symbolic link." >&2
        exit 1
    fi
    mv -f "$binary" "$output"
else
    ln "$binary" "$output"
fi
printf 'Built %s\n' "$output"
