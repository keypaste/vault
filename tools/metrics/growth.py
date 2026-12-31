"""Exercise repeated edits in fresh processes, followed by independent backup and restore checks."""

from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import runpy
import tempfile
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
bench = SimpleNamespace(**runpy.run_path(str(HERE / "workload.py")))
study = runpy.run_path(str(HERE.parent / "size_lab" / "check.py"))
require = study["require"]
SECRET = bench.PASSWORD + b"\n"


def timeline():
    family = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.perf_counter(), time.process_time() + family.ru_utime + family.ru_stime


def copy(source, destination):
    with destination.open("xb") as out:
        out.write(source.read_bytes())
        out.flush()
        os.fsync(out.fileno())
    fd = os.open(destination.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def check_sequence(package, backup):
    packets = {}
    bench.STORES["inventory"](package, capture=packets)
    expected = b"VLTSEQ\x01\x01" + package.read_bytes()[8:125]
    with backup.open("rb") as stream:
        require(stream.read(125) == expected, "different sequence header")
        for address in sorted(packets):
            data = packets[address]
            item = study["argument"](0x40, len(data)) + data
            require(stream.read(len(item)) == item, "different CBOR item or order")
        require(stream.read(1) == b"", "sequence trailer")


def recovery(work, variant, rows, prior, ids, env):
    binary, source, pin = variant
    package = source.suffix == ".vault"
    with tempfile.TemporaryDirectory(dir=work) as temp:
        backup = Path(temp) / "backup"
        destination = Path(temp) / source.name
        if package:
            bench.run([binary, "sequence-export", source, backup], env)
            check_sequence(source, backup)
        else:
            copy(source, backup)
        start, cpu = timeline()
        if package:
            bench.run([binary, "sequence-restore", backup, destination], env)
        else:
            copy(backup, destination)
        rebuilt, rebuild_cpu = timeline()
        # Same first action for each rebuilt file. Full content verification is untimed.
        title, _, expected = rows[0]
        if pin is None:
            command, data = bench.XC["command"](binary, destination, "read", title, bench.PASSWORD, None)
        else:
            command = [binary, "read", destination, title]
            data = SECRET + bench.encode(pin)
        password, first_read = bench.measure(work / "process", command, env, data)
        require(password == expected.encode() + b"\n", "wrong first password after restore")
        require(destination.read_bytes() == source.read_bytes(), "restored bytes differ")
        content = bench.verify(binary, destination, env, pin, rows, prior, ids)
        require(pin is None or content == ids, "restored identity mismatch")
        stats = dict(file_bytes=source.stat().st_size, backup_bytes=backup.stat().st_size,
                     rebuild_ms=1000*(rebuilt-start), rebuild_cpu_ms=1000*(rebuild_cpu-cpu),
                     first_read_ms=first_read["wall_ms"], first_read_cpu_ms=first_read["cpu_ms"],
                     first_read_peak_rss=first_read["peak_rss"])
        if package and prior:
            # Retain all historical values, excluding storage ancestry. Never replace the source.
            current = Path(temp) / "current.vault"
            bench.run([binary, "copy-current", source, current], env, SECRET + bench.encode(pin))
            require(bench.verify(binary, current, env, pin, rows, prior) == ids, "copy lost a version")
            stats["current_copy_bytes"] = current.stat().st_size
            smaller = Path(temp) / "current.sequence"
            bench.run([binary, "sequence-export", current, smaller], env)
            check_sequence(current, smaller)
            rebuilt_copy = Path(temp) / "rebuilt-copy.vault"
            bench.run([binary, "sequence-restore", smaller, rebuilt_copy], env)
            require(rebuilt_copy.read_bytes() == current.read_bytes(), "restored live copy changed")
            stats["current_backup_bytes"] = smaller.stat().st_size
        if source.suffix == ".set":
            receipt = None
            if len(rows) + len(prior) > 1:
                receipt, _ = bench.run([binary, "receipt", destination, rows[0][0]], env,
                                       SECRET + bench.encode(pin))
            stats["components"] = study["check"](destination, pin, bench.PASSWORD, rows,
                                                   prior, ids, receipt)
            stats["receipt_bytes"] = len(receipt) if receipt else None
        return stats


def edit(work, name, variant, title, replacement, env, n):
    binary, source, pin = variant
    if pin is None:
        command, data = bench.XC["command"](binary, source, "edit", title, bench.PASSWORD, replacement)
        profile = bench.XC["profile"](source)
        bench.run(command, env, data)
        require(bench.XC["profile"](source) == profile, "KDBX settings changed")
        return variant
    command = [binary, "edit", source, title]
    if source.suffix == ".set":
        destination = work / f"{name}-{n}.set"
        command.append(destination)
        before = source.read_bytes()
    else:
        destination = source
        inventory = bench.STORES["inventory"](source)
    output, _ = bench.run(command, env, SECRET + bench.encode(pin) + replacement.encode() + b"\n")
    next_pin = json.loads(output)
    if source.suffix == ".set":
        require(source.read_bytes() == before, "prior snapshot changed")
        header = study["HEADER"].unpack_from(destination.read_bytes())
        require(header[3] == bytes(pin["digest"]) and next_pin["sequence"] == pin["sequence"] + 1,
                "signed snapshot parent changed")
        require(all(pin[k] == next_pin[k] for k in ("group", "writer")), "group or writer changed")
    else:
        bench.STORES["changes"](inventory, destination)
    return binary, destination, next_pin


def check_ids(current, previous, title):
    for name, fields in previous.items():
        if name != title:
            require(current[name] == fields, "unrelated login changed")
        else:
            require(current[name][:3] == fields[:3], "record or field ID changed")
            versions = current[name][3]
            require(versions[:-1] == fields[3] and versions[-1] not in fields[3], "history changed")


def exercise(work, variants, identities, settings, rows, prior, edits, env):
    # Save one more version of the same password on every turn. No edits share a process.
    title, user, _ = rows[0]
    snapshots = {name: [] for name in variants}
    retained = dict.fromkeys(variants, 0)
    for n in range(edits + 1):
        if n:
            replacement = sha256(f"synthetic rotation {n}".encode()).hexdigest()[:24]
            prior = [*prior, rows[0][2]]
            rows = [(title, user, replacement), *rows[1:]]
        names = list(variants)
        start = n % len(names)
        for name in names[start:] + names[:start]:
            variant = variants[name]
            if n:
                variant = edit(work, name, variant, title, replacement, env, n)
                variants[name] = variant
                current = bench.verify(*variant[:2], env, variant[2], rows, prior, identities[name])
                if current is not None:
                    check_ids(current, identities[name], title)
                    identities[name] = current
            item = dict(edits=n, file_bytes=variant[1].stat().st_size)
            if variant[1].suffix == ".set":
                item["last_two_bytes"] = item["file_bytes"] + (snapshots[name][-1]["file_bytes"] if n else 0)
                retained[name] += item["file_bytes"]
                item["all_snapshot_bytes"] = retained[name]
            if n in (0, 1, 8, 16, 32, 64, edits):
                item.update(recovery(work, variant, rows, prior, identities[name], env))
            snapshots[name].append(item)
    return dict(records=len(rows), initial_history=len(prior)-edits, edits=edits, samples=snapshots,
                **settings)
