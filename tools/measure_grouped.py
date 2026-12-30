"""Compare a v1 snapshot with a single local group on the same synthetic records."""

import argparse
from pathlib import Path
from runpy import run_path
from statistics import median
import sys
from tempfile import TemporaryDirectory


# Share the existing fresh-process timer, including platform-specific RSS units.
run = run_path(str(Path(__file__).with_name("compare.py")))["run"]


def storage(files):
    metadata = [path.stat() for path in files]
    logical = sum(entry.st_size for entry in metadata)
    allocated = sum(entry.st_blocks * 512 for entry in metadata)
    noun = "file" if len(files) == 1 else "files"
    return f"{logical:,} B in {len(files)} {noun} ({allocated:,} B allocated)"


def measure(executable, count, rounds, retain):
    with TemporaryDirectory(prefix="vault-measure-") as temp:
        root = Path(temp)
        objects = root / "objects"
        objects.mkdir(mode=0o700)

        def invoke(task, samples=None):
            return run([executable, task, root, count], samples=samples)

        invoke("create")
        head, = objects.glob("*.head")
        initial = head.read_bytes()
        original = set(objects.iterdir())
        source = storage([root / "source"])
        grouped = storage([root / "keys", *original])
        operations = ("read-v1", "read-group", "edit-v1", "edit-group")
        samples = {task: [] for task in operations}
        saved = {}
        sync = []
        opened = []

        def reset(written):
            # Restore only this disposable fixture after an isolated, finished process.
            delta = set(objects.iterdir()) - original
            if len(delta) != 2 or sum(p.stat().st_size for p in delta) != written:
                raise ValueError("expected a changed record and manifest")
            if head.read_bytes() == initial:
                raise ValueError("group head did not advance")
            head.write_bytes(initial)
            for path in delta:
                path.unlink()

        # Do one unreported warmup and alternate launch order across measured rounds.
        for i in range(rounds + 1):
            for task in operations if i % 2 else reversed(operations):
                result = invoke(task, samples[task] if i else None)
                if task == "read-group" and i:
                    opened.append(int(result) / 1e6)
                elif task == "edit-v1":
                    invoke("verify-v1")
                    output = root / "edited"
                    saved[task] = output.stat().st_size
                    output.unlink()
                elif task == "edit-group":
                    invoke("verify-group")
                    reset(int(result))
                    saved[task] = int(result) + len(initial)
            save, refresh, transferred = map(int, invoke("sync").split())
            reset(transferred)
            if i:
                sync.append((save / 1e6, refresh / 1e6, transferred + len(initial)))

        print(f"\n{count} logins    v1 {source}    grouped {grouped}")
        print("Operation     Wall ms   CPU ms   Peak MiB   Written B")
        for task in operations:
            wall, cpu, rss, _ = map(median, zip(*samples[task]))
            print(f"{task:12} {wall:8.2f} {cpu:8.2f} {rss:10.2f} {saved.get(task, '-'):>11}")
        save, refresh, transferred = map(median, zip(*sync))
        print(f"Group after unlock    open {median(opened):.3f} ms    save {save:.3f} ms    "
              f"refresh {refresh:.3f} ms    download {transferred:,.0f} B")
        if retain:
            run([executable, "retain", root, count, retain])
            kept = set(objects.iterdir())
            if len(kept - original) != 2 * retain:
                raise ValueError("unexpected retained objects")
            print(f"After {retain} changes on one login    {storage([root / 'keys', *kept])}")


def main():
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("This timer requires macOS or Linux.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/examples/bench_grouped"))
    parser.add_argument("--sizes", nargs="+", type=int, default=[10, 100])
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--retain", type=int, default=0,
                        help="Also measure 1 to 256 successive edits without resetting the store.")
    args = parser.parse_args()
    if not 0 <= args.retain <= 256:
        parser.error("Retention requires 0 to 256 edits.")
    if args.rounds < 1 or any(not 1 <= n <= 4096 for n in args.sizes):
        parser.error("Use positive rounds and 1 to 4096 logins per group.")
    print(f"Medians from {args.rounds} rounds after warmup")
    for count in args.sizes:
        measure(args.binary.resolve(strict=True), count, args.rounds, args.retain)


if __name__ == "__main__":
    main()
