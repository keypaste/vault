"""Compare full processes, already-open sessions and Rust heap usage on synthetic files."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
XC = runpy.run_path(str(HERE / "keepass.py"))
XC_DEFAULT = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli"
PASSWORD = b"public synthetic benchmark only"
REPEATS = 20


def data(count, history):
    def secret(key):
        return hashlib.sha256(key.encode()).hexdigest()[:24]

    rows = [(f"Login-{n:05}", f"user{n:05}@example.test", secret(f"now {n}")) for n in range(count)]
    prior = [secret(f"past {n}") for n in range(history)]
    return rows, prior, secret("replacement")


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


def run(args, env, stdin=b""):
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, start_new_session=True)
    try:
        out, err = process.communicate(stdin, timeout=30)
    except BaseException:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    if process.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({process.returncode}) {err!r}")
    return out, err


def measure(meter, args, env, stdin):
    out, err = run([meter, *args], env, stdin)
    label, ns, user, system, rss, footprint, writes, instructions, cycles, minor, major = err.split()
    if label != b"metrics" or min(int(rss), int(footprint)) <= 0:
        raise RuntimeError(f"unexpected process counters {err!r}")
    return out, dict(wall_ms=int(ns)/1e6, cpu_ms=round((float(user)+float(system))*1000, 3),
                     user_ms=float(user)*1000, system_ms=float(system)*1000,
                     peak_rss=int(rss), peak_footprint=int(footprint),
                     logical_write_bytes=int(writes), instructions=int(instructions), cycles=int(cycles),
                     page_reclaims=int(minor), page_ins=int(major))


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


def session(meter, binary, db, env, rows, pin):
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


def verify(binary, db, env, pin, rows, prior, identities=None):
    if pin is None:
        XC["verify"](binary, db, rows, prior, PASSWORD, env, identities)
    else:
        payload = PASSWORD + b"\n" + encode(pin) + encode(dict(rows=rows, prior=prior))
        output, _ = run([binary, "verify", db], env, payload)
        return json.loads(output)


def allocations(raw):
    stages = {}
    for line in raw.decode().splitlines():
        phase, start, peak, net, calls, requested = line.split()
        stages[phase] = dict(start=int(start), peak=int(peak), net=int(net),
                             calls=int(calls), requested=int(requested))
    if not {"package", "catalog", "unlock"} <= stages.keys():
        raise ValueError("missing allocation counters")
    return stages


def packets(db):
    with db.open("rb") as f:
        header = f.read(44)
        if header[:8] != b"VLTPKG\x01\x01":
            raise ValueError("unknown package framing")
        return int.from_bytes(header[40:], "big")


def sample(meter, binary, base, pin, action, env, rows, prior, replacement, identities):
    title, user, secret = rows[0]
    db = base.with_name("sample" + base.suffix)
    shutil.copyfile(base, db)
    before = db.stat().st_size
    if action == "session":
        stats = session(meter, binary, db, env, rows, pin)
        if base.read_bytes() != db.read_bytes():
            raise ValueError("interactive reads changed the file")
        return stats
    if pin is None:
        command, stdin = XC["command"](binary, db, action, title, PASSWORD, replacement)
    else:
        command = [binary, "edit" if action == "profile" else action, db, title]
        stdin = PASSWORD + b"\n" + encode(pin)
        if action != "read":
            stdin += replacement.encode() + b"\n"
    if action == "profile":
        probe = binary.with_name("scoped_allocations")
        oldest, trace = run([probe, "history", db, title], env, PASSWORD+b"\n"+encode(pin))
        if oldest != (prior[0].encode()+b"\n" if prior else b"") or base.read_bytes() != db.read_bytes():
            raise ValueError("incorrect oldest revision or history changed the package")
        output, log = run([probe, *command[1:]], env, stdin)
        stats = allocations(log)
        history = allocations(trace)
        stats["history"] = history["history"]
        if prior:
            stats["oldest"] = history["oldest"]
        if not {"read", "edit", "save"} <= stats.keys():
            raise ValueError("missing edit counters")
    else:
        output, stats = measure(meter, command, env, stdin)
        stats.update(input_bytes=before, output_bytes=db.stat().st_size)
    if action == "read":
        if output != secret.encode() + b"\n" or base.read_bytes() != db.read_bytes():
            raise ValueError("read returned an unexpected password or changed its file")
    else:
        if pin is not None:
            pin = json.loads(output)
            if action == "edit":
                added = packets(db) - packets(base)
                if added <= 0:
                    raise ValueError("edit did not append any packets")
                stats.update(new_packets=added, staging_bytes=db.stat().st_size-before-36*added)
        elif output:
            raise ValueError("unexpected edit output")
        restored = verify(binary, db, env, pin, [(title, user, replacement), *rows[1:]], prior + [secret], identities)
        if pin is not None:
            revision = restored[title][-1].pop()
            if restored != identities or revision in restored[title][-1]:
                raise ValueError("record, field or version identity changed unexpectedly")
    return stats


def compare(args, work):
    meter = work / "process"
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-std=c11", str(HERE / "process.c"),
                    "-o", meter], check=True)
    env = dict(HOME=str(work), TMPDIR=str(work), XDG_CONFIG_HOME=str(work), XDG_CACHE_HOME=str(work),
               LANG="en_US.UTF-8", QT_QPA_PLATFORM="offscreen", PATH="/usr/bin:/bin")
    binary = args.binaries.resolve() / "scoped_metrics"
    rows, prior, replacement = data(args.records, args.history)
    payload = PASSWORD+b"\n"+encode(dict(rows=rows, prior=prior))
    original, paged = json.loads(run([binary, "seed", work], env, payload)[0])
    cli = args.cli.resolve()
    db = work / "reference.kdbx"
    variants = {"json": (binary, work/"json.vault", original), "cbor": (binary, work/"cbor.vault", paged),
                "keepassxc": (cli, db, None)}
    if args.baseline:
        variants["before"] = (args.baseline.resolve()/"scoped_metrics", work/"cbor.vault", paged)
    identities = None
    for program, path, pin in variants.values():
        if pin is not None:
            current = verify(program, path, env, pin, rows, prior)
            if identities is not None and identities != current:
                raise ValueError("Scoped inputs disagree on record, field or version IDs")
            identities = current
    settings = XC["prepare"](cli, db, rows, prior, PASSWORD, env, identities)
    samples = {name: {} for name in variants}
    names = list(variants)
    actions = ["read", "edit", "session", "profile"]
    for iteration in range(args.rounds):
        for index, action in enumerate(actions):
            first = (iteration + index) % len(names)
            for name in names[first:] + names[:first]:
                if name == "keepassxc" and action == "profile":
                    continue
                stats = sample(meter, *variants[name], action, env, rows, prior, replacement, identities)
                samples[name].setdefault(action, []).append(stats)
        print(f"Verified round {iteration+1}/{args.rounds}", file=sys.stderr)
    return dict(records=args.records, history=args.history, rounds=args.rounds, reads=REPEATS,
                macos=platform.mac_ver()[0], arch=platform.machine(), keepassxc=settings,
                scoped=dict(kdf="Argon2id v1.3", operations=2, memory_bytes=64*1024**2), samples=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path(os.environ.get("KEEPASSXC_CLI", XC_DEFAULT)))
    parser.add_argument("--binaries", type=Path, required=True, help="Cargo release/examples directory")
    parser.add_argument("--baseline", type=Path, help="optional earlier pair of Scoped 4 binaries")
    parser.add_argument("--records", type=int, default=128)
    parser.add_argument("--history", type=int, default=80)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if sys.platform != "darwin" or args.records < 1 or args.rounds < 1 or not 0 <= args.history <= 255:
        parser.error("requires macOS, at least one record and round, and 0 to 255 prior versions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="scoped-metrics-") as tmp:
        print(json.dumps(compare(args, Path(tmp)), indent=2))


if __name__ == "__main__":
    main()
