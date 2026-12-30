#!/usr/bin/env bash
# Run the actual foreign binaries under Linux user-mode emulation.
set -euo pipefail
target=$1
triple=$2
emulator="qemu-$3"
expected=$4
sysroot="/usr/$triple"
cargo_target=CARGO_TARGET_$(echo "$target" | tr '[:lower:]-' '[:upper:]_')
export "${cargo_target}_LINKER=$triple-gcc"
export "${cargo_target}_RUNNER=$emulator -L $sysroot"

rustup target add "$target"
cargo fetch --locked
cargo build --frozen --release --target "$target" --features scoped --example scoped_conformance
exe="target/$target/release/examples/scoped_conformance"
file "$exe"
"$emulator" --version
run_guest() { "$emulator" -L "$sysroot" "$exe" "$@"; }
actual=$(run_guest platform)
echo "Running $actual, expected $expected"
test "$actual" = "$expected"
cargo test --frozen --release --target "$target" --features scoped --test v1 --test host -- --test-threads=1

work=$(mktemp -d)
cp -R vectors/scoped/basic "$work/basic"
chmod 700 "$work/basic" "$work/basic/store"
run_guest check "$work/basic"
run_guest write "$work/fresh"
python3 -I -B tools/scoped_reference.py check "$work/fresh"
run_guest edit "$work/fresh" "$work/edited"
run_guest validate "$work/edited"
python3 -I -B - "$work" <<'PY'
from pathlib import Path
import runpy
import sys

check = runpy.run_path("tools/scoped_reference.py")["check"]
work = Path(sys.argv[1])
check(work / "edited", prior=check(work / "fresh"))
print("The host verified the guest's edit, history, backup and attachments.")
PY
