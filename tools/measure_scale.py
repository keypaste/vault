"""Measure fresh processes on disposable, synthetic packs of equal-sized groups."""

import argparse
import json
from pathlib import Path
from runpy import run_path
from statistics import median
import sys
from tempfile import TemporaryDirectory


run = run_path(str(Path(__file__).with_name("compare.py")))["run"]
TASKS = ("read", "scan", "edit")
STAGES = ("unlock_ns", "load_ns", "open_ns", "lookup_ns", "save_ns", "release_ns")


def storage(root, groups):
    files = logical = allocated = 0
    for path in root.iterdir():
        if not path.is_file():
            raise ValueError(f"unexpected fixture entry {path.name}")
        info = path.stat()
        files += 1
        logical += info.st_size
        allocated += info.st_blocks * 512
    if files != groups + 1 or not (root / "keys").is_file():
        raise ValueError("expected one keyring and one pack per group")
    return f"{logical:,} B in {files:,} files ({allocated:,} B allocated)"


def measure(binary, root, count, group_size, rounds):
    groups = count // group_size
    edited = root / "edited"

    def invoke(task, samples=None):
        return run([binary, task, root, count, group_size], samples=samples,
                   file=edited if task == "edit" else None)

    setup = []
    created = json.loads(invoke("create", setup))
    if created["records"] != count or created["objects"] != count + 4 * groups:
        raise ValueError("unexpected record or object count after creation")
    wall, cpu, rss, _ = setup[0]
    print(f"\nLogins {count:,}    Groups {groups:,}    Logins per group {group_size:,}")
    print(f"{created['objects']:,} objects ({created['object_bytes']:,} B)    "
          f"On disk {storage(root, groups)}")
    print(f"Create once    wall {wall:.2f} ms    CPU {cpu:.2f} ms    peak {rss:.2f} MiB    "
          f"build {created['build_ns'] / 1e6:.2f} ms    commit {created['commit_ns'] / 1e6:.2f} ms")

    samples = {task: [] for task in TASKS}
    results = {task: [] for task in TASKS}
    for i in range(rounds + 1):
        # Warm up once, then rotate which operation runs first.
        offset = i % len(TASKS)
        for task in TASKS[offset:] + TASKS[:offset]:
            result = json.loads(invoke(task, samples[task] if i else None))
            expected = (count, groups) if task == "scan" else (group_size, 1)
            if (result["records"], result["groups"]) != expected:
                raise ValueError(f"{task} visited the wrong number of records or groups")
            if task == "edit":
                if result["changed_bytes"] <= 0 or edited.stat().st_size != result["changed_bytes"] + 136:
                    raise ValueError("edit delta must include two object addresses and lengths")
                invoke("verify")
                edited.unlink()
            elif result["changed_bytes"] != 0 or edited.exists():
                raise ValueError(f"{task} unexpectedly changed the fixture")
            if i:
                results[task].append(result)

    print("Task     Wall ms    CPU ms  Peak MiB  Unlock ms   Load ms   Open ms  Lookup ms   Save ms  Release ms")
    for task in TASKS:
        wall, cpu, rss, _ = map(median, zip(*samples[task]))
        stages = [median(row[key] for row in results[task]) / 1e6 for key in STAGES]
        print(f"{task:5} {wall:10.2f} {cpu:9.2f} {rss:9.2f} " +
              " ".join(f"{stage:9.3f}" for stage in stages))
    rate = median(count * 1000 / sample[0] for sample in samples["scan"])
    changed = median(row["changed_bytes"] for row in results["edit"])
    delta = median(sample[3] for sample in samples["edit"])
    print(f"Scan incl. startup {rate:,.0f} logins/s    "
          f"Edit {changed:,.0f} B changed including head, {delta:,.0f} B delta file")


def main():
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("This timer requires macOS or Linux.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/examples/bench_scale"))
    parser.add_argument("--sizes", nargs="+", type=int, default=[100_000])
    parser.add_argument("--group-size", type=int, default=4000)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1 or not 1 <= args.group_size <= 4096:
        parser.error("Use positive rounds and 1 to 4096 logins per group.")
    if any(not 1 <= n <= 1_000_000 or n % args.group_size for n in args.sizes):
        parser.error("Each size must be 1 to 1,000,000 and a multiple of the group size.")
    if any(n // args.group_size > 4096 for n in args.sizes):
        parser.error("Use at most 4096 groups per size.")
    binary = args.binary.resolve(strict=True)
    print(f"Read, scan and edit medians from {args.rounds} rounds after one warmup")
    for count in args.sizes:
        with TemporaryDirectory(prefix="vault-scale-") as temp:
            measure(binary, Path(temp), count, args.group_size, args.rounds)


if __name__ == "__main__":
    main()
