"""Exchange fresh public v1, Scoped 3 and CompactLogin examples between native desktops."""

import argparse
import os
from pathlib import Path
import platform
import runpy
import shutil
from struct import unpack
import subprocess
import tempfile

TOOLS = Path(__file__).resolve().parent
paged = runpy.run_path(str(TOOLS / "check_paged.py"))
suite = paged["checks"]
ref = paged["ref"]
inventory = runpy.run_path(str(TOOLS / "metrics/stores.py"))["inventory"]
check = suite["check"]
engine = suite["engine"]
require = suite["require"]
snapshot = suite["snapshot"]
DESKTOPS = {f"{system}-{cpu}" for system in ("linux", "macos", "windows")
            for cpu in ("x86_64", "aarch64")}
COMPACT_STORES = {"directory": "store", "file": "store.vlt"}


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


def check_logins(fixture, versions, open_version):
    bodies = [open_version(t, "record") for t in versions]
    fixture.record_id = bytes.fromhex(versions[0]["descriptor"]["id"])
    fixture.field_ids = unpack(">x16sx16s", bodies[0][-34:])
    user, password = fixture.field_ids
    require(any(user) and any(password) and user != password, "invalid login field IDs")

    # Read the two variable tickets from the end, then reconstruct the entire record.
    end = len(bodies[1])
    files = []
    for name, value in (("sample.bin", ref["SAMPLE"]), ("empty.bin", b"")):
        start = end - paged["FILE_TICKET"].size
        ticket = paged["read_ticket"](bodies[1][start:end], file=True)
        require(open_version(ticket, "file") == value, "wrong login file")
        files.insert(0, dict(name=name, ticket=ticket))
        end = start - 1 - len(paged["string"](name.encode(), 0x60))
    require(len({f["ticket"]["descriptor"]["id"] for f in files}) == 2, "duplicate file ID")
    expected = [fixture.login(paged["LOGIN_PASSWORD"]),
                fixture.login(paged["LOGIN_PASSWORD"], files)]
    if len(versions) == 3:
        expected.append(fixture.login(paged["EDITED_PASSWORD"], files))
    require(bodies == expected, "unexpected login form, fields, values or files")


def check_compact(directory, kind, prior=None):
    """Read Rust's signed pages and versions directly from either native store."""
    fixture = paged["LoginFixture"](detailed=True, add_files=True)
    group, head = ref["read_identity"](directory)
    objects = {}
    store = directory / COMPACT_STORES[kind]
    _, current, backup = inventory(store, capture=objects)
    require(current.hex() == head and backup, "wrong CompactLogin head or missing predecessor")
    if kind == "file":
        expected = paged["encode_package"](group.vault, current, objects, backup)
        require(store.read_bytes() == expected, "unexpected package namespace or encoding")

    def load(address):
        return objects[bytes.fromhex(address)]

    def catalog(address):
        return ref["open_catalog"](group, load(address), 1, prefix=fixture.catalog_tag,
                                   decode=fixture.decode_catalog)

    update, key, wrappers = catalog(head)
    if prior is None:
        parent, _, enrollment = catalog(backup.hex())
    else:
        previous, retained = prior
        require(group == previous.group and backup.hex() == previous.head,
                "edit changed identity or lost the sender's checkpoint")
        require(retained <= objects.keys(), "edit dropped immutable packets")
        parent, enrollment = previous.update, previous.wrappers
    require(wrappers == enrollment, "edit changed enrollment")
    operation, latest, history = fixture.read_pages(
        group, key, load, update, parent, 1 if prior is None else 2)
    if prior is None:
        past = [paged["read_ticket"](history[2:])]
    else:
        require(operation != previous.operation, "reused operation")
        past = previous.versions
    require(history == paged["history_page"](past, True), "changed retained login tickets")
    versions = past + [latest]
    require(len({t["descriptor"]["id"] for t in versions}) == 1, "changed login ID")
    require(len({t["descriptor"]["version"] for t in versions}) == len(versions),
            "reused login revision")

    def read_part(store, address, limit):
        packet = store[bytes.fromhex(address)]
        require(0 < len(packet) <= limit, "invalid CompactLogin part size")
        return packet

    def open_version(ticket, role):
        return ref["open_version"](group, objects, key, ticket, role, read_part=read_part)

    check_logins(fixture, versions, open_version)
    return ref["Checked"](group, head, wrappers, update, operation, versions), set(objects)


def publish(binary, folder):
    folder.mkdir(mode=0o700)
    engine(binary, "edit-v1", folder / "v1.vault", source=suite["ROOT"] / "vectors/valid.vault")
    engine(binary, "write", folder / "scoped")
    check(folder / "scoped")
    for kind in COMPACT_STORES:
        directory = folder / f"compact-{kind}"
        engine(binary, "write-compact", directory, source=kind)
        check_compact(directory, kind)
        print(f"Published and verified CompactLogin {kind} with two revisions", flush=True)


def exchange_compact(binary, incoming, work, kind):
    source = incoming / f"compact-{kind}"
    original = check_compact(source, kind)
    edited = work / f"café 雪 {kind}"
    shutil.copytree(source, edited)
    edited.chmod(0o700)
    if kind == "directory":
        (edited / "store").chmod(0o700)
    # Publish directly in the disposable copy and reopen in a separate process.
    engine(binary, "edit-compact", edited, source=kind)
    check_compact(edited, kind, prior=original)
    saved = snapshot(edited)
    engine(binary, "check-compact", edited, source=kind)
    engine(binary, f"check-{kind}-backup", edited, source=source)
    require(snapshot(edited) == saved, "reopen changed the saved CompactLogin store")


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
    identities = [f"compact-{kind}/identity.json" for kind in COMPACT_STORES]
    for path in ("scoped/identity.json", "v1.vault", *identities):
        values = {(vault / path).read_bytes() for vault in artifacts.values()}
        require(len(values) == len(artifacts), f"duplicate sender files for {path}")
    for sender in sorted(DESKTOPS - {target}):
        with tempfile.TemporaryDirectory() as work:
            exchange(binary, artifacts[sender], Path(work))
            for kind in COMPACT_STORES:
                exchange_compact(binary, artifacts[sender], Path(work), kind)
        print(f"{sender} -> {target} passed v1, Scoped 3 and CompactLogin "
              "directory and file edits with history, files and both checkpoints reopened", flush=True)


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
