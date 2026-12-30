"""Exchange fresh public v1 and Scoped 3 examples between native desktop jobs."""

import argparse
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import tempfile

suite = runpy.run_path(str(Path(__file__).with_name("check_scoped.py")))
check = suite["check"]
engine = suite["engine"]
require = suite["require"]
snapshot = suite["snapshot"]
DESKTOPS = {f"{system}-{cpu}" for system in ("linux", "macos", "windows")
            for cpu in ("x86_64", "aarch64")}


def check_host(binary, target):
    cpu = platform.machine().lower()
    cpu = {"amd64": "x86_64", "arm64": "aarch64"}.get(cpu, cpu)
    system = platform.system().lower().replace("darwin", "macos")
    require(target == f"{system}-{cpu}", f"expected {target}, Python found {system}-{cpu}")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        runner = {"X64": "x86_64", "ARM64": "aarch64"}.get(os.environ.get("RUNNER_ARCH"))
        require(cpu == runner, f"expected native {cpu}, runner reports {runner}")
    reported = subprocess.check_output([binary, "platform"], text=True, timeout=10).strip()
    require(reported == f"{target}-64-little", f"expected {target}, engine found {reported}")
    print(f"Native target confirmed by Python and Rust on {reported}", flush=True)


def publish(binary, folder):
    folder.mkdir(mode=0o700)
    engine(binary, "edit-v1", folder / "v1.vault", source=suite["ROOT"] / "vectors/valid.vault")
    engine(binary, "write", folder / "scoped")
    check(folder / "scoped")


def exchange(binary, incoming, work):
    source = work / "café 雪"
    shutil.copytree(incoming / "scoped", source)
    # Archive extraction does not preserve private directory permissions.
    source.chmod(0o700)
    (source / "store").chmod(0o700)
    engine(binary, "check-v1", incoming / "v1.vault")
    before = snapshot(source)
    engine(binary, "check", source)
    original = check(source)
    edited = work / "edited"
    engine(binary, "edit", edited, source=source)
    engine(binary, "validate", edited)
    check(edited, prior=original)
    require(before == snapshot(source), "exchange modified the original")

    # Restore only in a disposable copy, using the sender's original trusted checkpoint.
    restore = work / "restored"
    shutil.copytree(edited, restore)
    shutil.copyfile(source / "identity.json", restore / "identity.json")
    backup, = (restore / "store").glob("*.backup")
    shutil.copyfile(backup, backup.with_suffix(".head"))
    engine(binary, "check", restore)
    require(check(restore) == original, "backup did not reproduce the sender's vault")


def receive(binary, target, folder):
    artifacts = {name: folder / f"vault-{name}" for name in DESKTOPS}
    require(set(folder.iterdir()) == set(artifacts.values()), "expected all six native artifacts")
    for path in ("scoped/identity.json", "v1.vault"):
        values = {(vault / path).read_bytes() for vault in artifacts.values()}
        require(len(values) == len(artifacts), f"duplicate sender files for {path}")
    for sender in sorted(DESKTOPS - {target}):
        with tempfile.TemporaryDirectory() as work:
            exchange(binary, artifacts[sender], Path(work))
        print(f"{sender} -> {target} passed v1 and Scoped 3", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["publish", "receive"])
    parser.add_argument("binary", type=Path)
    parser.add_argument("target", choices=sorted(DESKTOPS))
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    check_host(binary, args.target)
    if args.action == "publish":
        publish(binary, args.folder)
    else:
        receive(binary, args.target, args.folder)


if __name__ == "__main__":
    main()
