"""Compare full processes, already-open sessions and Rust heap usage on synthetic files."""

import argparse
import json
import os
from pathlib import Path
import platform
import runpy
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
workload = runpy.run_path(str(HERE / "workload.py"))
XC, STORES, PASSWORD = workload["XC"], workload["STORES"], workload["PASSWORD"]
data, encode = workload["data"], workload["encode"]
run, measure, verify = workload["run"], workload["measure"], workload["verify"]
XC_DEFAULT = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"
REPEATS = 20


def resident(meter, child, env):
    out, _ = run([meter, "--live", str(child.pid)], env)
    return tuple(map(int, out.split()))


def exchange(child, request, prompt):
    child.stdin.write(request)
    child.stdin.flush()
    response = b""
    end = time.monotonic() + 10
    while not response.endswith(prompt):
        if not select.select([child.stdout], [], [], max(0, end-time.monotonic()))[0]:
            raise TimeoutError("timed out waiting for the interactive prompt")
        chunk = os.read(child.stdout.fileno(), 4096)
        if not chunk or len(response) + len(chunk) > 4096:
            raise RuntimeError("unexpected interactive response")
        response += chunk
    return response[:-len(prompt)]


def sampled_reads(meter, child, env, queries, prompt):
    # Measure a fresh, already-unlocked session separately so polling cannot skew timings.
    with subprocess.Popen([meter, "--watch", str(child.pid)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=env) as observer:
        try:
            if not select.select([observer.stdout], [], [], 5)[0] or observer.stdout.readline() != b"ready\n":
                raise RuntimeError("unable to start the post-unlock observer")
            for request, expected in queries * 5:
                if exchange(child, request, prompt) != expected:
                    raise ValueError("unexpected sampled password")
            out, _ = observer.communicate(b"stop", timeout=5)
        finally:
            if observer.poll() is None:
                observer.kill()
        if observer.returncode:
            raise RuntimeError("post-unlock sampling failed")
    rss, footprint, count = map(int, out.split())
    if min(rss, footprint, count) < 2:
        raise RuntimeError("insufficient post-unlock samples")
    return dict(sampled_peak_rss=rss, sampled_peak_footprint=footprint,
                samples=count, reads=5 * len(queries))


def session(meter, binary, db, env, rows, pin, watch=False):
    def pair(index):
        title, _, secret = rows[index]
        if pin is None:
            request = f"show -q -s -a Password {title}\n".encode()
            return request, request + secret.encode() + b"\n"
        return title.encode() + b"\n", secret.encode() + b"\n"

    queries = [pair(i*(len(rows)-1)//(REPEATS-1)) for i in range(REPEATS)]
    initial = PASSWORD + b"\n"
    if pin is None:
        args = [binary, "open", "-q", db]
        prompt = (db.name + "> ").encode()
        finish = b"exit\n"
    else:
        args = [binary, "session", db]
        prompt = b"ready\n"
        initial += encode(pin)
        finish = b"\n"
    child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, bufsize=0, env=env)
    try:
        exchange(child, initial, prompt)
        if watch:
            stats = sampled_reads(meter, child, env, queries, prompt)
            _, errors = child.communicate(finish, timeout=10)
            if child.returncode or errors:
                raise RuntimeError(f"observed session failed {errors!r}")
            return stats
        opened, footprint, _ = resident(meter, child, env)
        request, expected = queries[0]
        if exchange(child, request, prompt) != expected:
            raise ValueError("unexpected first password")
        _, _, start_cpu = resident(meter, child, env)
        times = []
        for request, expected in queries:
            start = time.perf_counter_ns()
            result = exchange(child, request, prompt)
            times.append((time.perf_counter_ns() - start)/1000)
            if result != expected:
                raise ValueError("unexpected password after repeated read")
        after, steady, end_cpu = resident(meter, child, env)
        _, errors = child.communicate(finish, timeout=10)
        if child.returncode or errors:
            raise RuntimeError(f"session failed {errors!r}")
        return dict(open_rss=opened, open_footprint=footprint, read_rss=after,
                    read_footprint=steady, median_read_us=statistics.median(times),
                    mean_read_us=statistics.mean(times), mean_read_cpu_us=(end_cpu-start_cpu)/1000/REPEATS)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def allocations(raw, store_phase):
    stages = {}
    for line in raw.decode().splitlines():
        phase, start, peak, net, calls, requested = line.split()
        stages[phase] = dict(start=int(start), peak=int(peak), net=int(net),
                             calls=int(calls), requested=int(requested))
    if not {store_phase, "catalog", "unlock"} <= stages.keys():
        raise ValueError("missing allocation counters")
    return stages


def sample(meter, binary, base, pin, action, env, rows, prior, replacement, identities, original):
    title, user, secret = rows[0]
    db = base.with_name("sample" + base.suffix)
    if base.is_dir():
        shutil.copytree(base, db)
    else:
        shutil.copyfile(base, db)
    before = STORES["size"](db)
    collection = binary.name == "size_lab"
    next_copy = db.with_name("after.set") if collection and action in ("edit", "profile") else None
    if action in ("session", "post_unlock"):
        stats = session(meter, binary, db, env, rows, pin, watch=action == "post_unlock")
        if base.read_bytes() != db.read_bytes():
            raise ValueError("interactive reads changed the file")
        return stats
    if pin is None:
        command, stdin = XC["command"](binary, db, action, title, PASSWORD, replacement)
    else:
        operation = "edit" if action == "profile" else action
        if action == "edit" and original is not None:
            operation = "store-edit"
        command = [binary, operation, db, title]
        if next_copy is not None:
            command.append(next_copy)
        stdin = PASSWORD + b"\n" + encode(pin)
        if action in ("edit", "profile"):
            stdin += replacement.encode() + b"\n"
    if action == "profile":
        probe = binary.with_name("size_lab_allocations" if collection else "scoped_allocations")
        oldest, trace = run([probe, "history", db, title], env, PASSWORD+b"\n"+encode(pin))
        unchanged = (STORES["inventory"](db) == original if db.is_dir()
                     else base.read_bytes() == db.read_bytes())
        if oldest != (prior[0].encode()+b"\n" if prior else b"") or not unchanged:
            raise ValueError("incorrect oldest revision or history changed the package")
        output, log = run([probe, *command[1:]], env, stdin)
        store_phase = "directory" if db.is_dir() else "package"
        stats = allocations(log, store_phase)
        history = allocations(trace, store_phase)
        stats["history"] = history["history"]
        if prior:
            stats["oldest"] = history["oldest"]
        if not {"read", "edit", "save"} <= stats.keys():
            raise ValueError("missing edit counters")
    else:
        output, stats = measure(meter, command, env, stdin)
        stats.update(input_bytes=before, output_bytes=STORES["size"](next_copy or db))
    if next_copy is not None:
        if db.read_bytes() != base.read_bytes():
            raise ValueError("the collection's source changed during save")
        db = next_copy
        if action == "edit":
            stats["two_snapshot_bytes"] = before + stats["output_bytes"]
    if action in ("read", "unlock"):
        expected = secret.encode() + b"\n" if action == "read" else b""
        if output != expected or base.read_bytes() != db.read_bytes():
            raise ValueError("unexpected output or file change during a read-only operation")
    else:
        if pin is not None:
            pin = json.loads(output)
            if original is not None:
                changes = STORES["changes"](original, db)
                if action == "edit":
                    pin, stage_ns, save_ns = pin
                    stats.update(changes, stage_ms=stage_ns/1e6, save_ms=save_ns/1e6,
                                 growth_bytes=stats["output_bytes"] - before)
            elif action == "edit" and not collection:
                added = STORES["packets"](db) - STORES["packets"](base)
                if added <= 0:
                    raise ValueError("edit did not append any packets")
                staged = db.stat().st_size - before - STORES["ENTRY"].size * added
                stats.update(new_packets=added, staging_bytes=staged)
        elif output or XC["profile"](db) != XC["profile"](base):
            raise ValueError("unexpected edit output or changed KDBX profile")
        restored = verify(binary, db, env, pin, [(title, user, replacement), *rows[1:]], prior + [secret], identities)
        if pin is not None:
            revision = restored[title][-1].pop()
            if restored != identities or revision in restored[title][-1]:
                raise ValueError("record, field or version identity changed unexpectedly")
    if db.is_dir():
        shutil.rmtree(db)
    if next_copy is not None:
        next_copy.unlink()
    return stats


def scoped_inputs(args, binary, work, env, payload):
    if args.stores:
        (work / "scoped5.directory").mkdir(mode=0o700)
        mode, files = "seed-stores", {"file": "scoped5"}
    elif args.size_lab:
        mode, files = "seed-designs", {"scoped5": "scoped5", "compact": "compact"}
        if args.zstd:
            mode = "seed-compression"
            files["compact_zstd"] = "compact_zstd"
    elif args.matched_kdbx4:
        mode = "seed-matched"
        files = {"scoped3": "json", "scoped4": "cbor", "records": "records", "scoped5": "scoped5"}
    elif args.record_bodies:
        mode, files = "seed-records", {"paged": "cbor", "records": "records"}
    else:
        mode, files = "seed", {"json": "json", "cbor": "cbor"}
    pins = json.loads(run([binary, mode, work], env, payload)[0])
    if len(pins) != len(files):
        raise ValueError("unexpected number of synthetic checkpoints")
    variants = {name: (binary, work / f"{stem}.vault", pin)
                for (name, stem), pin in zip(files.items(), pins)}
    if args.stores:
        variants["directory"] = (binary, work / "scoped5.directory", pins[0])
    if args.baseline:
        variants["before"] = (args.baseline.resolve()/"scoped_metrics", work/"cbor.vault", pins[1])
    return variants


def compare(args, work):
    meter = work / "process"
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-std=c11", str(HERE / "process.c"),
                    "-o", meter], check=True)
    env = dict(HOME=str(work), TMPDIR=str(work), XDG_CONFIG_HOME=str(work), XDG_CACHE_HOME=str(work),
               LANG="en_US.UTF-8", QT_QPA_PLATFORM="offscreen", PATH="/usr/bin:/bin")
    binary = args.binaries.resolve() / "scoped_metrics"
    rows, prior, replacement = data(args.records, args.history)
    payload = PASSWORD+b"\n"+encode(dict(rows=rows, prior=prior))
    variants = scoped_inputs(args, binary, work, env, payload)
    identities = {}
    common = None
    for name, (program, path, pin) in variants.items():
        current = verify(program, path, env, pin, rows, prior)
        identities[name] = current
        if common is None:
            common = current
        elif name in ("records", "scoped5", "compact", "compact_zstd"):
            # Freshly signed bodies have new version IDs, but identical record and field IDs.
            if {k: v[:3] for k, v in current.items()} != {k: v[:3] for k, v in common.items()}:
                raise ValueError("Scoped inputs disagree on record or field identities")
        elif current != common:
            raise ValueError("Scoped inputs disagree on expected identities")
    if args.size_lab:
        collection = binary.with_name("size_lab")
        profiles = {"collection": "seed"}
        if args.zstd:
            profiles["collection_zstd"] = "seed-zstd"
        source = identities["compact"]
        for name, seed in profiles.items():
            path = work / f"{name}.set"
            pin = json.loads(run([collection, seed, path], env, payload + encode(source))[0])
            if verify(collection, path, env, pin, rows, prior) != source:
                raise ValueError("collection did not preserve every compact identity")
            variants[name] = (collection, path, pin)
            identities[name] = source
    original = None
    settings = {"keepassxc": None}
    if args.stores:
        original = STORES["inventory"](variants["file"][1])
        if STORES["inventory"](variants["directory"][1]) != original:
            raise ValueError("stores disagree on packet contents or publication")
    elif not args.record_bodies:
        cli = args.cli.resolve()
        library = args.matched_kdbx4.resolve(strict=True) if args.matched_kdbx4 else None
        references = {"keepassxc": "gzip" if library else None}
        if args.plain:
            references["keepassxc_plain"] = "none"
        for name, compression in references.items():
            db = work / f"{name}.kdbx"
            identities[name] = common
            settings[name] = XC["prepare"](cli, db, rows, prior, PASSWORD, env, common,
                                           library, compression)
            variants[name] = (cli, db, None)
    if args.retention is not None:
        growth = runpy.run_path(str(HERE / "growth.py"))
        return growth["exercise"](work, variants, identities, settings, rows, prior, args.retention, env)
    # Preserve the original program rotation when comparing with an earlier build.
    names = sorted(variants, key=lambda name: name == "before")
    samples = {name: {} for name in names}
    actions = ["edit", "profile"] if args.stores else ["read", "edit", "session", "profile"]
    if args.record_bodies:
        actions.append("unlock")
    if args.record_bodies or args.matched_kdbx4:
        actions.append("post_unlock")
    for iteration in range(args.rounds):
        for index, action in enumerate(actions):
            first = (iteration + index) % len(names)
            for name in names[first:] + names[:first]:
                if variants[name][2] is None and action == "profile":
                    continue
                stats = sample(meter, *variants[name], action, env, rows, prior, replacement,
                               identities[name], original)
                samples[name].setdefault(action, []).append(stats)
        print(f"Verified round {iteration+1}/{args.rounds}", file=sys.stderr)
    return dict(records=args.records, history=args.history, rounds=args.rounds,
                reads=0 if args.stores else REPEATS, macos=platform.mac_ver()[0],
                arch=platform.machine(), **settings,
                scoped=dict(kdf="Argon2id v1.3", operations=2, memory_bytes=64*1024**2), samples=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path(os.environ.get("KEEPASSXC_CLI", XC_DEFAULT)))
    parser.add_argument("--binaries", type=Path, required=True, help="Cargo release/examples directory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", type=Path, help="optional earlier pair of Scoped 4 binaries")
    mode.add_argument("--record-bodies", action="store_true",
                      help="compare fresh paged JSON and CBOR bodies with identical record and field IDs")
    mode.add_argument("--stores", action="store_true",
                      help="edit one Scoped 5 catalog through FileStore and DirectoryStore")
    mode.add_argument("--matched-kdbx4", type=Path, metavar="KEEPASSLIB_DLL",
                      help="use a trusted KeePassLib.dll and pwsh for synthetic KDBX 4 fixture setup")
    parser.add_argument("--size-lab", action="store_true",
                        help="compare Scoped 5, compact logins and a signed collection with KDBX 4")
    parser.add_argument("--zstd", action="store_true",
                        help="include bounded Zstandard for compact pages and the collection index")
    parser.add_argument("--retention", type=int, metavar="EDITS",
                        help="with --size-lab, measure cumulative edits and restart recovery")
    parser.add_argument("--plain", action="store_true", help="also test uncompressed KDBX 4")
    parser.add_argument("--records", type=int)
    parser.add_argument("--history", type=int)
    parser.add_argument("--rounds", type=int, help="timing trials per case, default 5")
    args = parser.parse_args()
    if args.zstd and not args.size_lab:
        parser.error("--zstd needs the size lab built with vault_lab_zstd")
    if args.retention is not None and args.rounds is not None:
        parser.error("one retention run checks each milestone once, omit --rounds")
    if args.rounds is None:
        args.rounds = 5
    if args.retention is not None and (not args.size_lab or not 1 <= args.retention <= 65):
        parser.error("--retention needs --size-lab and 1..65 edits")
    if args.size_lab and not args.matched_kdbx4:
        parser.error("--size-lab requires --matched-kdbx4")
    if args.plain and not args.matched_kdbx4:
        parser.error("--plain requires --matched-kdbx4")
    if args.records is None:
        args.records = 1000 if args.stores or args.matched_kdbx4 else 128
    if args.history is None:
        args.history = 0 if args.stores or args.matched_kdbx4 else 80
    if args.size_lab and args.records > 4096:
        parser.error("the signed collection supports at most 4096 records")
    if sys.platform != "darwin" or args.records < 1 or args.rounds < 1 or not 0 <= args.history <= 255:
        parser.error("requires macOS, at least one record and round, and 0 to 255 prior versions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="scoped-metrics-") as tmp:
        print(json.dumps(compare(args, Path(tmp)), indent=2))


if __name__ == "__main__":
    main()
