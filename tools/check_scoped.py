"""Check the public scoped vector, two independent writers and signed format cases."""

import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "vectors/scoped/basic"
reference = runpy.run_path(str(ROOT / "tools/scoped_reference.py"))
write = reference["write"]
check = reference["check"]
compact = reference["compact"]
require = reference["require"]


def snapshot(directory):
    return {p.relative_to(directory): p.read_bytes() for p in directory.rglob("*")
            if p.is_file() and p.name != ".vault.lock"}


def engine(binary, action, directory, expected=None, *, source=None, mask=None):
    args = [binary, action]
    if source is not None:
        args.append(source)
    args.append(directory)
    if mask is not None:
        args.append(str(mask))
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    observed = (result.returncode, result.stderr.strip())
    wanted = (1, expected) if expected else (0, "")
    require(observed == wanted, f"{action} {directory.name} expected {wanted}, got {observed}")


def round_trip(binary, work):
    # A checkout may grant group access. Only a private copy is opened by the engine.
    fixture = work / "committed"
    shutil.copytree(VECTOR, fixture)
    fixture.chmod(0o700)
    (fixture / "store").chmod(0o700)
    check(fixture)
    engine(binary, "check", fixture)
    regenerated = work / "regenerated"
    write(regenerated, vector=True)
    require(snapshot(regenerated) == snapshot(VECTOR), "published vector changed")

    public = work / "python"
    write(public)
    engine(binary, "check", public)
    before = snapshot(public)
    original = check(public)
    edited = work / "edited"
    engine(binary, "edit", edited, source=public)
    check(edited, prior=original)
    engine(binary, "validate", edited)
    require(before == snapshot(public), "an edit changed the source")
    after = snapshot(edited)
    require(all(after.get(p) == data for p, data in before.items()
                if p.suffix == ".object"), "an edit rewrote a retained object")
    rust = work / "rust"
    engine(binary, "write", rust)
    check(rust)
    engine(binary, "check", rust)
    original_files = snapshot(rust)
    engine(binary, "write", rust, "io_error")
    require(snapshot(rust) == original_files, "refused creation changed the fixture")
    require(snapshot(fixture) == snapshot(VECTOR), "reading changed the fixture")
    print("Fixed bytes, both writer directions, retained history after edit and reopen passed.")


def factor_round_trip(binary, work):
    # The ordinary round trip already covers password alone (mask 1).
    for mask in range(2, 8):
        public = work / f"python-factors-{mask}"
        write(public, mask=mask)
        engine(binary, "check", public, mask=mask)
        rust = work / f"rust-factors-{mask}"
        engine(binary, "write", rust, mask=mask)
        check(rust, mask=mask)


def multipart_round_trip(binary, work):
    """Exchange sample.bin with 1 MiB of 0x55, 1 MiB of 0xaa and the five-byte sample."""
    public = work / "python-multipart"
    write(public, multipart=True)
    engine(binary, "check-multipart", public)
    rust = work / "rust-multipart"
    engine(binary, "write-multipart", rust)
    check(rust, multipart=True)
    print("Three-part attachment matched byte for byte in both writer directions.")


def replace_member(obj, path, replacement):
    """Replace one member before its author encodes and signs the synthetic document."""
    parts = path.split(".")
    for name in parts[:-1]:
        obj = obj[int(name)] if name.isdigit() else obj[name]
    name = parts[-1]
    obj[name] = replacement(obj[name]) if callable(replacement) else replacement


def encoding(target, transform):
    def encode(kind, obj):
        if kind == target:
            return transform(obj)
        return compact(obj)
    return encode


def member(target, path, replacement):
    def changed(obj):
        replace_member(obj, path, replacement)
        return compact(obj)
    return encoding(target, changed)


def without_defaults(obj):
    for name in ("names", "names_withheld"):
        del obj[name]
    del obj["fields"][1]["info"]
    del obj["metadata"]["creator"]
    del obj["metadata"]["expires_at"]
    return compact(obj)


def escaped(kind, obj):
    if kind == "catalog":
        return compact(obj)
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=1).encode("ascii")


def cases():
    # Every variation is made before issuing the affected tickets and signatures.
    valid = None
    invalid = "invalid_data"
    limit = "unsupported_format_or_limit"
    yield "escaped-reordered", escaped, valid
    yield "documented-defaults", encoding("record", without_defaults), valid
    yield "explicit-depths", encoding(
        "index", lambda o: compact(dict(o, rows=[dict(o["rows"][0], depths=[0, 1])]))), valid
    yield "history-title-at-byte-limit", member("history", "search.title", "é" * 2048), valid
    yield "history-title-over-byte-limit", member("history", "search.title", "é" * 2048 + "x"), limit
    yield "reordered-catalog", encoding("catalog", lambda o: compact(dict(reversed(list(o.items()))))), invalid
    yield "duplicate-member", encoding("history", lambda o: b'{"names":[],' + compact(o)[1:]), invalid
    yield "unknown-member", encoding("record", lambda o: compact(dict(o, future=True))), invalid
    yield "duplicate-rows", member("index", "rows", lambda rows: rows * 2), invalid
    yield "index-disagrees", member("index", "rows.0.search.title", "Cafe\u0301 ☕"), invalid
    yield "trash-disagrees", member("record", "metadata.trash", {}), invalid
    yield "wrong-enrollment", member("index", "authority", "00" * 32), "writer_not_trusted"
    yield "zero-operation", member("index", "operation", "00" * 16), invalid
    yield "duplicate-field-label", member("record", "fields.1.label", "Token"), invalid
    yield "unpadded-base64", member("history", "fields.0.value", "AAEC/w"), invalid
    yield "nonzero-base64-padding-bits", member("history", "fields.0.value", "AAEC/x=="), invalid
    yield "object-as-kind", member("record", "metadata.kind", {"login": None}), invalid
    yield "positional-ticket", member("index", "rows.0.current", lambda t: list(t.values())), invalid
    yield "positional-proof", member("index", "rows.0.current.proof.ed25519-v1",
                                     lambda p: list(p.values())), invalid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="compiled scoped_conformance example")
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="scoped-check-") as tmp:
        work = Path(tmp)
        round_trip(binary, work)
        factor_round_trip(binary, work)
        multipart_round_trip(binary, work)
        passed = 0
        for name, encode, reason in cases():
            directory = work / name
            write(directory, encode=encode)
            identical = reason is None and name != "history-title-at-byte-limit"
            engine(binary, "check" if identical else "validate", directory, reason)
            passed += 1
        print(f"Passed {passed} signed format cases.")


if __name__ == "__main__":
    main()
