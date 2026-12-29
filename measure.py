"""Measure the installed Rust vault on one synthetic workload, optionally against an earlier build."""
import argparse
import base64
import copy
import csv
import json
import os
from pathlib import Path
import secrets
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from engine_check import fill_blobs, require_fresh_header
from peer import InvalidVault, read_snapshot, require, write_snapshot
from peer_demo import PASSWORD, record

MIB = 1024 * 1024


def ident():
    return secrets.token_hex(16)


# Each shape adds 40,000 fields, distributed across different numbers of revisions.
HISTORY_SHAPES = {"single": (160, 250, 1), "four": (40, 250, 4), "dense": (1, 160, 250)}
FILE_REFUSALS = ("oversize", "full")


def make_case(case, original):
    if case in ("small", "stale", "oversize"):
        return original
    doc = read_snapshot(original, PASSWORD)
    note = record(doc, "Handover")["current"]
    if case in ("large", "replace", "near"):
        blob = ident()
        binary = os.urandom((5 if case == "near" else 2) * MIB)
        note["attachments"].append(dict(id=ident(), name="synthetic.bin", blob=blob))
        doc["blobs"].append(dict(id=blob, data=base64.b64encode(binary).decode()))
    elif case in HISTORY_SHAPES:
        owners, revisions, width = HISTORY_SHAPES[case]
        for _ in range(owners):
            fields = [dict(id=ident(), label=str(i), kind="text", value="") for i in range(width)]
            rows = [dict(id=ident(), title="x", modified=0, fields=fields, attachments=[])
                    for _ in range(revisions)]
            doc["records"].append(dict(id=ident(), current=rows[0], history=rows[1:], extras=[]))
    elif case == "full":
        fill_blobs(doc, 4096)
    elif case == "extras":
        # Stress per-value overhead with 16,384 tiny, opaque settings.
        for i in range(256):
            extras = [dict(name=f"setting-{j}", data="Zg==" if j % 2 else "") for j in range(64)]
            doc["projects"].append(dict(id=ident(), title=f"Example {i}", bindings=[], extras=extras))
    elif case == "text":
        note["fields"][0]["value"] = "x" * (4 * MIB)
    elif case == "many":
        for i in range(1024):
            fields = [dict(id=ident(), label=label, kind=kind, value=value) for label, kind, value in (
                ("Site", "text", f"https://example.invalid/{i}"),
                ("User", "text", f"example-{i}"),
                ("Password", "secret", f"synthetic-{i}"))]
            current = dict(id=ident(), title=f"Example {i}", modified=1768046400, fields=fields, attachments=[])
            prior = copy.deepcopy(current)
            prior["id"] = ident()
            prior["fields"][2]["value"] = f"old-{i}"
            doc["records"].append(dict(id=ident(), current=current, history=[prior], extras=[]))
        rows = doc["records"]
        rows[0], rows[-1] = rows[-1], rows[0]
    else:
        raise ValueError(case)
    return write_snapshot(doc, PASSWORD)


def measure(program, args, folder):
    env = {"HOME": str(folder), "PATH": "/usr/bin:/bin", "TMPDIR": str(folder)}
    with (folder / "input").open("rb") as src, (folder / "out").open("wb") as out, \
            (folder / "err").open("wb") as err:
        start = time.monotonic_ns()
        child = subprocess.Popen([program, *args], cwd=folder, env=env, stdin=src, stdout=out, stderr=err)
        try:
            _, status, usage = os.wait4(child.pid, 0)
        except BaseException:
            child.kill()
            child.wait()
            raise
        elapsed = time.monotonic_ns() - start
        child.returncode = os.waitstatus_to_exitcode(status)
    # macOS reports peak resident bytes. Linux reports KiB.
    peak = usage.ru_maxrss * (1024 if sys.platform.startswith("linux") else 1)
    return child.returncode, (elapsed, round(usage.ru_utime * 1e6), round(usage.ru_stime * 1e6), peak)


def verify_edit(doc, updated, payload, file_edit):
    expected = copy.deepcopy(doc)
    note = record(expected, "Handover")
    prior = note["current"]
    current = record(updated, "Handover")["current"]
    require(current["id"] != prior["id"], "Missing new revision")
    note["history"].insert(0, copy.deepcopy(prior))
    prior.update(id=current["id"], modified=current["modified"])
    if file_edit:
        fresh = current["attachments"][1]["blob"]
        require(all(b["id"] != fresh for b in doc["blobs"]), "Reused file bytes")
        prior["attachments"][1]["blob"] = fresh
        expected["blobs"].append(dict(id=fresh, data=base64.b64encode(payload).decode()))
    else:
        prior["fields"][0]["value"] = payload.decode()
    require(updated == expected, "Unexpected change to document or history")


def run(case, operation, folder, programs):
    source = folder / "input.vault"
    result = folder / "output.vault"
    original = make_case(case, (HERE / "example" / "Shop.vault").read_bytes())
    source.write_bytes(original)
    doc = read_snapshot(original, PASSWORD)
    if operation == "copy":
        args = ["copy", source, result]
        data = b""
    elif operation == "lookup":
        project = doc["projects"][0]
        args = ["lookup", source, project["id"], "dev", "PAYMENTS_KEY"]
        binding = next(b for b in project["bindings"] if b["stage"] == "dev" and b["variable"] == "PAYMENTS_KEY")
        owner = next(r for r in doc["records"] if r["id"] == binding["owner"])
        field = next(f for f in owner["current"]["fields"] if f["id"] == binding["field_id"])
        answer = dict(code="resolved", owner=owner["id"], revision=owner["current"]["id"],
                      field_id=field["id"], before=field["label"], after=field["label"])
        data = b""
    else:
        item = record(doc, "Handover")
        current = item["current"]
        expected = item["history"][0]["id"] if case == "stale" else current["id"]
        file_edit = case == "replace" or case in FILE_REFUSALS
        member = current["attachments"][-1] if file_edit else current["fields"][0]
        args = ["file" if file_edit else "rotate", source, result, doc["id"], item["id"], expected, member["id"]]
        if case == "oversize":
            data = bytes(6 * MIB - 2)
        else:
            data = os.urandom(2 * MIB) if file_edit else b"Synthetic maintenance schedule 2026-01"
    (folder / "input").write_bytes(data)
    observations = []
    for nth in range(7):
        order = list(programs) if nth % 2 == 0 else list(reversed(programs))
        for position, engine in enumerate(order, 1):
            status, metrics = measure(programs[engine], args, folder)
            error = (folder / "err").read_bytes()
            output = (folder / "out").read_bytes()
            written = 0
            if case == "stale" or case in FILE_REFUSALS:
                reason = b"stale_edit\n" if case == "stale" else b"unsupported_format_or_limit\n"
                require(status == 1 and error == reason and not result.exists() and not output,
                        "Rejected edit failed to stop cleanly")
            else:
                require(status == 0 and not error, f"{engine} refused the fixture")
                if operation == "lookup":
                    require(json.loads(output) == answer and not result.exists(), "Unexpected lookup")
                else:
                    require(not output, "Unexpected console output")
                    saved = result.read_bytes()
                    written = len(saved)
                    require_fresh_header(original, saved)
                    opened = read_snapshot(saved, PASSWORD)
                    if operation == "copy":
                        require(opened == doc, "Copy changed the document")
                    else:
                        verify_edit(doc, opened, data, file_edit)
                    result.unlink()
            require(source.read_bytes() == original and not list(folder.glob("*.pending")),
                    "Input changed or temporary files remain")
            if nth:
                observations.append([case, nth, position, engine, *metrics, len(original), len(data), written])
    return observations


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("small", "many", "large", "near", "replace", "text", "extras",
                                         "stale", *HISTORY_SHAPES, *FILE_REFUSALS))
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--lookup", dest="operation", action="store_const", const="lookup",
                         help="Time a fresh lookup on a locked file")
    actions.add_argument("--copy", dest="operation", action="store_const", const="copy",
                         help="Time a verified copy without edits")
    parser.set_defaults(operation="edit")
    parser.add_argument("--baseline", type=Path, help="Compare with a trusted earlier executable in alternating order")
    parser.add_argument("--csv", action="store_true", help="Print all measured runs as CSV")
    args = parser.parse_args()
    if args.operation != "edit" and args.case in ("replace", "stale", *FILE_REFUSALS):
        parser.error("This workload requires an edit. Use large or small for the underlying fixture.")
    programs = {"current": HERE / "bin" / "vault"}
    if args.baseline:
        programs["previous"] = args.baseline.resolve(strict=True)
    for program in programs.values():
        if not program.is_file() or not os.access(program, os.X_OK):
            parser.error(f"Missing executable {program}. Build the vault with ./build.sh.")
    with tempfile.TemporaryDirectory(prefix="vault-measure-") as folder:
        rows = run(args.case, args.operation, Path(folder), programs)
    if args.csv:
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["case", "round", "position", "mode", "elapsed_ns", "user_us", "system_us",
                         "peak_rss_bytes", "input_vault_bytes", "stdin_bytes", "output_vault_bytes", "operation"])
        writer.writerows([*row, args.operation] for row in rows)
    else:
        print("Six runs per build, medians for time and CPU, maximum for peak memory")
        for engine in programs:
            g = [r for r in rows if r[3] == engine]
            print(f"{engine:8}  {median(r[4] for r in g)/1e6:.2f} ms elapsed  "
                  f"{median(r[5]+r[6] for r in g)/1e3:.2f} ms CPU  "
                  f"{max(r[7] for r in g)/MIB:.2f} MiB peak  {g[0][-1]:,} B written")


if __name__ == "__main__":
    try:
        main()
    except (InvalidVault, OSError, ValueError, KeyError) as error:
        sys.exit(f"Measurement stopped. {error}")
