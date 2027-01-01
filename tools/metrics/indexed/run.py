"""Measure independent edits of synthetic indexed groups. Run from the Vault root."""

import argparse
from contextlib import ExitStack, closing
from collections import defaultdict
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile


LOG = "synthetic.vault"
PIN = "checkpoints.json"
GRANT = "synthetic.json"


def emit(**data):
    print(json.dumps(data, allow_nan=False, separators=(",", ":")), flush=True)


def worker(binary, directory, *args):
    output = subprocess.check_output([binary, *map(str, args)], cwd=directory)
    return json.loads(output)


def allocations(binary, directory, prior):
    result = subprocess.run([binary, "trial", str(prior), "edit"], cwd=directory,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    names = ["start_bytes", "peak_extra_bytes", "net_bytes", "requests", "requested_bytes"]
    metrics = {}
    for line in result.stderr.splitlines():
        phase, *values = line.split()
        if len(values) != len(names) or phase in metrics:
            raise ValueError("invalid allocation counters")
        metrics[phase] = dict(zip(names, map(int, values)))
    if set(metrics) != {"unlock", "reopen", "known_read", "edit", "verify", "recover"}:
        raise ValueError("incomplete allocation run")
    return metrics


def clone(source, target):
    if sys.platform != "darwin":
        return False
    clonefile = ctypes.CDLL(None, use_errno=True).clonefile
    clonefile.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
    if clonefile(os.fsencode(source), os.fsencode(target), 0) == 0:
        return True
    error = ctypes.get_errno()
    if error not in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.ENOSYS}:
        raise OSError(error, os.strerror(error))
    return False


def reset_trials(seed, work, count, portable):
    """Use only the private working copy. The original stays untouched at each history depth."""
    source, target = seed / LOG, work / LOG
    length = source.stat().st_size
    shutil.copyfile(seed / GRANT, work / GRANT)
    cloned = not portable and clone(source, target)
    if not cloned:
        # VLTLOG 1.1 only rewrites the two slot regions. All remaining changes append.
        with source.open("rb") as stream:
            slots = stream.read(8192)
        if len(slots) != 8192 or not slots.startswith(b"VLTLOG\x01\x01"):
            raise ValueError("unknown log layout for portable reset")
        shutil.copyfile(source, target)
    for index in range(1, count + 1):
        if index > 1 and cloned:
            target.unlink()
            if not clone(source, target):
                raise RuntimeError("clone support changed between trials")
        with target.open("r+b") as stream:
            if index > 1 and not cloned:
                stream.truncate(length)
                stream.write(slots)
                stream.flush()
            os.fsync(stream.fileno())
        shutil.copyfile(seed / PIN, work / PIN)
        with (work / PIN).open("r+b") as stream:
            os.fsync(stream.fileno())
        if target.stat().st_size != length or target.samefile(source):
            raise ValueError("invalid trial copy")
        yield index, "clonefile" if cloned else "restore_slots"


def disk(directory):
    log = (directory / LOG).stat()
    return dict(log_bytes=log.st_size, log_allocated_bytes=512 * log.st_blocks,
                journal_bytes=(directory / PIN).stat().st_size)


def growth(before, after):
    return {name.replace("_bytes", "_growth_bytes"): size - before.get(name, 0)
            for name, size in after.items()}


def combine(first, last):
    """Sum the timed suboperations per trial before computing percentiles."""
    result = {}
    for name, value in first.items():
        if "_before_" in name:
            result[name] = value
        elif "_after_" in name:
            result[name] = last[name]
        else:
            result[name] = value + last[name]
    return result


def summarize(rows):
    values = {}
    for name in rows[0]:
        if rows[0][name] is None:
            continue
        data = sorted(row[name] for row in rows)
        n = len(data)
        values[name] = dict(median=statistics.median(data),
                            p95=data[(95 * n - 1) // 100], p99=data[(99 * n - 1) // 100])
    return dict(n=len(rows), metrics=values)


def run_case(args, fields):
    width = min(args.target_fields or args.density, fields)
    unrelated = fields - width
    records = 1 + (unrelated + args.density - 1) // args.density
    case = dict(fields=fields, records=records, target_fields=width,
                sibling_fields=width - 1, unrelated_fields=unrelated, fields_per_record=args.density)
    results = defaultdict(lambda: defaultdict(list))
    for fixture in range(1, args.fixtures + 1):
        with tempfile.TemporaryDirectory(prefix="vault-indexed-") as directory:
            seed = Path(directory) / "seed"
            seed.mkdir(mode=0o700)
            phases = worker(args.binary, seed, "create", fields, args.density, width)
            after = disk(seed)
            phases["create"].update(growth({}, after))
            results[None]["create"].append(phases["create"])
            emit(event="create", **case, fixture=fixture, after=after, phases=phases)
            yield  # All datasets can be ready before the first timed sample.
            previous = 0
            for prior in args.history:
                point = dict(**case, fixture=fixture, prior=prior)
                if prior > previous:
                    before = disk(seed)
                    phases = worker(args.binary, seed, "grow", previous, prior)
                    after = disk(seed)
                    phases["grow"].update(growth(before, after))
                    if phases["grow"]["publications"] != prior - previous:
                        raise ValueError("incomplete history construction")
                    results[prior]["grow"].append(phases["grow"])
                    emit(event="grow", **point, from_prior=previous, before=before,
                         after=after, phases=phases)
                    previous = prior
                with tempfile.TemporaryDirectory(dir=directory) as path:
                    work = Path(path)
                    count = args.samples + int(args.allocations)
                    for index, method in reset_trials(seed, work, count, args.portable):
                        if index > args.samples:
                            phases = allocations(args.probe, work, prior)
                            for name, data in phases.items():
                                results[prior][f"{name}_allocations"].append(data)
                            emit(event="allocations", **point, reset=method, phases=phases)
                            continue
                        before = disk(work)
                        inspect = index == args.samples
                        phases = worker(args.binary, work, "trial", prior, "check" if inspect else "edit")
                        after = disk(work)
                        checked = phases.pop("checked", None)
                        if inspect and checked != dict(fields=fields, records=records, revisions=records + prior + 1, issues=0):
                            raise ValueError("incomplete inspection")
                        edit = phases["edit"]
                        if (edit["publications"] != 1
                                or edit["retained_bytes"] != after["journal_bytes"]
                                or phases["verify"]["checkpoint_read_bytes"] != after["journal_bytes"]
                                or phases["reopen"]["checkpoint_read_bytes"] != before["journal_bytes"]):
                            raise ValueError("expected one durable publication and checkpoint readback")
                        if phases["recover"]["confirmed_heads"] < 1:
                            raise ValueError("restart did not confirm a durable head")
                        phases["edit_verified"] = combine(edit, phases["verify"])
                        phases["unlock_read"] = combine(combine(phases["unlock"], phases["reopen"]),
                                                        phases["known_read"])
                        for name in ("edit", "edit_verified"):
                            phases[name].update(growth(before, after))
                        for name, data in phases.items():
                            results[prior][name].append(data)
                        emit(event="trial", **point, sample=index, reset=method, before=before,
                             after=after, phases=phases, checked=checked)
                        yield
            if args.sync_worker and fields in args.sync_fields:
                controller = args.sync_controller
                subprocess.run(["node", controller, args.sync_worker, str(fields), str(args.samples),
                                str(fixture)], cwd=seed, check=True)
    for prior, phases in results.items():
        emit(event="summary", **case, prior=prior,
             phases={name: summarize(rows) for name, rows in phases.items()})


def numbers(text):
    return [int(part) for part in text.split(",")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/examples/indexed_metrics"))
    parser.add_argument("--fields", required=True, type=numbers, help="comma-separated total field counts")
    parser.add_argument("--density", type=int, default=100, help="fields per unrelated record")
    parser.add_argument("--target-fields", type=int, help="width of the edited record, defaults to density")
    parser.add_argument("--samples", type=int, default=5, help="edits per identical starting snapshot")
    parser.add_argument("--fixtures", type=int, default=1, help="independently created datasets per size")
    parser.add_argument("--history", type=numbers, default=[0], help="increasing prior edit counts")
    parser.add_argument("--allocations", action="store_true", help="also run indexed_allocations once per snapshot")
    parser.add_argument("--portable", action="store_true", help="force copy-once and slot restoration")
    parser.add_argument("--interleave", type=int, metavar="SEED",
                        help="alternate local sizes in reproducibly shuffled rounds before sync")
    parser.add_argument("--sync-fields", type=numbers, help="optional subset of field counts for sync")
    parser.add_argument("--sync-worker", type=Path, help="also measure signed sync with --sync-controller")
    parser.add_argument("--sync-controller", type=Path, help="script that runs a compatible service")
    args = parser.parse_args()
    if args.sync_worker and not args.sync_controller:
        parser.error("--sync-worker needs --sync-controller")
    if not all(1 <= n <= 10_000_000 for n in args.fields) or len(set(args.fields)) != len(args.fields):
        parser.error("fields must be distinct counts between 1 and 10000000")
    if not 1 <= args.density <= 256 or (args.target_fields is not None and not 1 <= args.target_fields <= 256):
        parser.error("record widths must be between 1 and 256")
    if args.samples < 1 or args.fixtures < 1:
        parser.error("samples and fixtures must be positive")
    if args.history != sorted(set(args.history)) or not 0 <= args.history[0] <= args.history[-1] < 65535:
        parser.error("history must be increasing counts between 0 and 65534")
    if args.interleave is not None and (args.history != [0] or args.fixtures != 1):
        parser.error("interleaving requires a single fresh fixture per size")
    if args.sync_fields is not None and (not args.sync_worker or not set(args.sync_fields) <= set(args.fields)):
        parser.error("--sync-fields requires --sync-worker and a subset of --fields")
    args.sync_fields = (args.sync_fields or args.fields) if args.sync_worker else []
    args.binary = args.binary.resolve(strict=True)
    if args.sync_worker:
        args.sync_worker = args.sync_worker.resolve(strict=True)
        if args.history != [0] or args.samples > 1000:
            parser.error("sync requires a new group without history and at most 1000 samples")
    if args.allocations:
        args.probe = args.binary.with_name("indexed_allocations").resolve(strict=True)
    os.umask(0o077)
    emit(event="run", schema=1, system=platform.system(), release=platform.release(),
         machine=platform.machine(), values_bytes=24, samples=args.samples, fixtures=args.fixtures,
         history=args.history, fields=args.fields, density=args.density, target_fields=args.target_fields,
         portable=args.portable, allocations=args.allocations, sync=bool(args.sync_worker),
         interleave=args.interleave, sync_fields=args.sync_fields)
    if args.interleave is None:
        for fields in args.fields:
            for _ in run_case(args, fields):
                pass
    else:
        # The storage, dataset construction and password work can all affect later samples.
        # Vary the order of the sizes, keeping each round strictly single-worker.
        rng = random.Random(args.interleave)
        with ExitStack() as stack:
            jobs = [stack.enter_context(closing(run_case(args, n))) for n in args.fields]
            for job in jobs:
                next(job)
            for _ in range(args.samples):
                for job in rng.sample(jobs, len(jobs)):
                    next(job)
            for job in jobs:
                if next(job, False) is not False:
                    raise ValueError("unexpected extra measurement")
    emit(event="complete")


if __name__ == "__main__":
    main()
