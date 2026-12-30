"""Fresh-process comparisons on synthetic files only. See docs/performance.md."""

import argparse
import json
import os
from pathlib import Path
import random
import shutil
from statistics import median
import subprocess
import string
import struct
import sys
import tempfile
from time import perf_counter
import xml.etree.ElementTree as ET


KEY = "public-synthetic-comparison-only"
FIELDS = ("Title", "UserName", "Password")


def run(command, lines=(), samples=None, file=None):
    args = list(map(str, command))
    with tempfile.TemporaryFile() as incoming, tempfile.TemporaryFile() as outgoing:
        incoming.writelines((line + "\n").encode() for line in lines)
        incoming.seek(0)
        actions = [(os.POSIX_SPAWN_DUP2, incoming.fileno(), 0),
                   (os.POSIX_SPAWN_DUP2, outgoing.fileno(), 1)]
        start = perf_counter()
        pid = os.posix_spawnp(args[0], args, os.environ, file_actions=actions)
        _, status, usage = os.wait4(pid, 0)
        elapsed = perf_counter() - start
        if status:
            code = os.waitstatus_to_exitcode(status)
            raise SystemExit(f"{Path(args[0]).name} {args[1]} failed ({code})")
        if samples is not None:
            cpu = usage.ru_utime + usage.ru_stime
            rss = usage.ru_maxrss / (2**20 if sys.platform == "darwin" else 2**10)
            samples.append((elapsed * 1000, cpu * 1000, rss, file.stat().st_size if file else 0))
        outgoing.seek(0)
        return outgoing.read().decode().rstrip("\n")


def report(count, tool, task, samples):
    wall, cpu, rss, size = map(median, zip(*samples))
    print(f"{count:>5}  {tool:10}  {task:8}  {wall:8.2f}  {cpu:8.2f}  "
          f"{rss:8.2f}  {size or '-':>9}")


def make_xml(path, rows):
    root = ET.Element("KeePassFile")
    group = ET.SubElement(ET.SubElement(root, "Root"), "Group")
    ET.SubElement(group, "Name").text = "Synthetic"
    for row in rows:
        entry = ET.SubElement(group, "Entry")
        for key, value in zip(FIELDS, row):
            field = ET.SubElement(entry, "String")
            ET.SubElement(field, "Key").text = key
            ET.SubElement(field, "Value").text = value
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def check_kdbx(cli, path, expected):
    def login(entry):
        fields = {s.findtext("Key"): s.findtext("Value") for s in entry.findall("String")}
        return [fields[key] for key in FIELDS]

    root = ET.fromstring(run([cli, "export", "-q", path], [KEY]))
    entries = root.findall(".//Group/Entry")
    actual = [(login(e), [login(h) for h in e.findall("History/Entry")]) for e in entries]
    if actual != expected:
        raise ValueError("KDBX login or history mismatch")


def profile(cli, path):
    with path.open("rb") as db:
        signature, minor, major = struct.unpack("<8sHH", db.read(12))
        if signature != bytes.fromhex("03d9a29a67fb4bb5") or major not in (3, 4):
            raise ValueError("unknown KDBX header")
        # KDBX 3 and 4 use different field length widths.
        while (field := db.read(1)) not in (b"", b"\0"):
            value = db.read(int.from_bytes(db.read(2 if major == 3 else 4), "little"))
            if field == b"\x03":
                compression = {0: "uncompressed", 1: "gzip"}[int.from_bytes(value, "little")]
                break
        else:
            raise ValueError("missing KDBX compression field")
    info = run([cli, "db-info", "-q", path], [KEY])
    settings = dict(line.split(": ", 1) for line in info.splitlines() if ": " in line)
    return f"KDBX {major}.{minor}, {compression}, {settings['Cipher']}, KDF {settings['KDF']}"


def envelope(path, tool):
    with path.open("rb") as saved:
        header = saved.read(48)
    magic = b"VLTEXP" if tool == "Vault" else b"VLTCPX"
    if len(header) != 48 or header[:8] != magic + b"\x01\x01":
        raise ValueError(f"{tool} produced the wrong format or profile")
    return header[8:24], header[24:]


def compare(root, count, vault, cli, repeats, compact=None):
    rng = random.Random(42)

    def password():
        return "".join(rng.choices(string.ascii_letters + string.digits, k=24))

    rows = [[f"Login {n:04}", f"user{n:04}@example.invalid", password()] for n in range(count)]
    title, user, original = rows[-1]
    replacement = password()
    xml, v, k = (root / f"{count}.{suffix}" for suffix in ("xml", "vault", "kdbx"))
    make_xml(xml, rows)
    # KeePassXC 2.7 prints password prompts even with --quiet.
    result = subprocess.run([cli, "import", "-q", "-p", xml, k], text=True,
                            input=(KEY + "\n") * 2, stderr=subprocess.PIPE)
    if result.returncode:
        raise SystemExit(result.stderr or "KeePassXC import failed")
    for line in result.stderr.splitlines():
        if not line.startswith(("Enter password to encrypt database", "Repeat password:")):
            print(line, file=sys.stderr)
    run([vault, "create", v], [KEY, json.dumps(rows)])
    expected = [(row, []) for row in rows]
    check_kdbx(cli, k, expected)
    sources = {"Vault": (vault, v)}
    if compact:
        converted = root / f"{count}.converted"
        native = root / f"{count}.native"
        run([compact, "convert", v, converted], [KEY])
        run([compact, "create", native], [KEY, json.dumps(rows)])
        sources.update(Converted=(compact, converted), Native=(compact, native))
    headers = {}
    for tool, (program, source) in sources.items():
        headers[tool] = envelope(source, tool)
        run([program, "verify", source], [KEY, json.dumps(expected)])
    settings = profile(cli, k)
    print(settings)
    expected[-1] = ([title, user, replacement], [rows[-1]])

    order = [*sources, "KeePassXC"]
    tasks = {tool: ([], []) for tool in order}
    for i in range(repeats):
        offset = i % len(order)
        for tool in order[offset:] + order[:offset]:
            reads, edits = tasks[tool]
            if tool in sources:
                program, source = sources[tool]
                value = run([program, "show", source, title], [KEY], reads, source)
                edited = root / "changed.vault"
                run([program, "edit", source, title, edited], [KEY, replacement], edits, edited)
                salt, nonce = envelope(edited, tool)
                if salt == headers[tool][0] or nonce == headers[tool][1]:
                    raise ValueError(f"{tool} reused the source salt or nonce")
                run([program, "verify", edited], [KEY, json.dumps(expected)])
            else:
                value = run([cli, "show", "-q", "-s", "-a", "Password", k, title], [KEY], reads, k)
                edited = root / "changed.kdbx"
                shutil.copyfile(k, edited)
                run([cli, "edit", "-q", "-p", edited, title], [KEY, replacement], edits, edited)
                check_kdbx(cli, edited, expected)
                if i == repeats - 1 and profile(cli, edited) != settings:
                    raise ValueError("KDBX profile changed after the edit")
            if value != original:
                raise ValueError(f"{tool} returned the wrong password")
            edited.unlink()
    for tool, (reads, edits) in tasks.items():
        report(count, tool, "read", reads)
        report(count, tool, "edit", edits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--keepassxc", default="keepassxc-cli")
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    parser.add_argument("--vault", default=target / "release/examples/bench_vault")
    parser.add_argument("--compact", nargs="?", const=target / "release/examples/bench_compact",
                        help="also measure conversion and fresh records with bench_compact")
    options = parser.parse_args()
    if sys.platform not in ("linux", "darwin") or options.samples < 1:
        parser.error("requires Linux or macOS and a positive sample count")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="vault-compare-") as directory:
        tempfile.tempdir = directory
        os.environ.update(HOME=directory, TMPDIR=directory, XDG_CONFIG_HOME=directory,
                          LC_ALL="C", QT_QPA_PLATFORM="offscreen")
        programs = {"Vault": options.vault, "KeePassXC": options.keepassxc}
        if options.compact:
            programs["Compact"] = options.compact
        for tool, binary in programs.items():
            if not shutil.which(str(binary)):
                parser.error(f"{tool} executable missing. See docs/performance.md")
            print(tool, run([binary, "--version"]))
        print(f"Medians of {options.samples} samples on {sys.platform}. Time in ms, peak RSS in MiB.")
        print(" rows  program     task          wall       CPU       RSS      bytes")
        for tool, binary in programs.items():
            samples = []
            for _ in range(options.samples):
                run([binary, "--version"], samples=samples)
            report("-", tool, "version", samples)
        for count in (10, 1000):
            compare(Path(directory), count, options.vault, options.keepassxc, options.samples,
                    options.compact)


if __name__ == "__main__":
    main()
