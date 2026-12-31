"""Synthetic inputs, short child processes and validation shared by the size studies."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess


HERE = Path(__file__).resolve().parent
XC = runpy.run_path(str(HERE / "keepass.py"))
STORES = runpy.run_path(str(HERE / "stores.py"))
PASSWORD = b"public synthetic benchmark only"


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


def verify(binary, db, env, pin, rows, prior, identities=None):
    if pin is None:
        XC["verify"](binary, db, rows, prior, PASSWORD, env, identities)
    else:
        payload = PASSWORD + b"\n" + encode(pin) + encode(dict(rows=rows, prior=prior))
        output, _ = run([binary, "verify", db], env, payload)
        return json.loads(output)
