"""Check trial completeness and aggregate numeric results for the offline save report."""

import argparse
from collections import defaultdict
import csv
import json
import math
from pathlib import Path
import statistics
import sys

COLUMNS = ["median", "p95", "p99", "min", "max", "mean"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def summarize(rows):
    result = {}
    require(rows, "missing trials")
    for name, first in rows[0].items():
        if first is None:
            continue
        values = sorted(row[name] for row in rows)
        require(all(isinstance(x, (int, float)) and math.isfinite(x) for x in values), "invalid metric")
        n = len(values)
        raw = (statistics.median(values), values[(95 * n - 1) // 100], values[(99 * n - 1) // 100],
               values[0], values[-1], statistics.mean(values))
        result[name] = [int(x) if x == int(x) else round(x, 6) for x in raw]
    return [len(rows), result]


def combined(local, sync):
    result = {}
    for k, value in local.items():
        if value is None or k not in sync:
            continue
        if "_before_" in k:
            result[k] = value
        elif "_after_" in k:
            result[k] = sync[k]
        else:
            result[k] = value + sync[k]
    return result


class Case:
    def __init__(self, kind, fields, prior):
        self.kind, self.fields, self.prior = kind, fields, prior
        self.values = defaultdict(list)
        self.trials = set()
        self.remote = set()
        self.checked = 0
        self.manifest = None
        self.elapsed = {}

    def add(self, row):
        event = row["event"]
        if event == "sync_seed":
            require(not self.values["seed"], "duplicate server seed")
            self.values["seed"].append({k: row[k] for k in (
                "packets", "bytes", "records", "relation_bytes", "frame_bytes", "load_ms")})
            return
        if event == "sync_trial":
            index = row["sample"]
            require(index not in self.remote, "duplicate network sample")
            self.remote.add(index)
            sender, network, receiver = row["local"], row["sync"], row["receiving"]
            require(sender["publications"] == receiver["pull"]["publications"] == 1, "incorrect publication count")
            require(row["traffic"]["uploaded_bytes"] == receiver["traffic"]["downloaded_bytes"], "transfer mismatch")
            self.values["sender"].append(sender)
            self.values["send"].append({**network, **row["traffic"]})
            self.values["paired"].append(combined(sender, network))
            self.values["server"].append(row["server"])
            self.values["pull"].append({**receiver["pull"], **receiver["traffic"]})
            return
        if event == "allocations":
            for phase, data in row["phases"].items():
                self.values[phase + "_allocations"].append(data)
            return
        if event == "trial":
            index = row["sample"]
            require(index not in self.trials, "duplicate local sample")
            self.trials.add(index)
            before = row["before"]
            manifest = (row["records"], row["target_fields"], row["fields_per_record"], before["log_bytes"])
            require(self.manifest is None or self.manifest == manifest, "inconsistent seed")
            self.manifest = manifest
            require(row["phases"]["edit"]["publications"] == 1, "edit did not publish")
            self.elapsed[index] = row["phases"]["edit"]["elapsed_ms"]
            if row["checked"] is not None:
                expected = dict(fields=self.fields, records=row["records"],
                                revisions=row["records"] + self.prior + 1, issues=0)
                require(row["checked"] == expected, "missing or changed synthetic values")
                self.checked += 1
            self.values["storage"].append(before)
        for phase, data in row["phases"].items():
            self.values[phase].append(data)

    def finish(self, config):
        expected = set(range(1, config["samples"] + 1))
        require(self.trials == expected and self.checked == 1, "incomplete local experiment")
        if "sync_fields" in config:
            sync = self.fields in config["sync_fields"]
        else:
            sync = config.get("sync", False)
        require(self.remote == (expected if sync else set()), "incomplete sync experiment")
        if sync:
            require(self.values["seed"][0]["records"] == self.manifest[0], "different sync record count")
        for key in ("edit", "edit_verified", "known_read", "verify", "reopen", "unlock"):
            require(len(self.values[key]) == len(expected), "incomplete " + key)
        for key in ("check_all", "verify_values", "inspect_log"):
            require(len(self.values[key]) == 1, "missing full scan")
        if config["allocations"]:
            require(len(self.values["edit_allocations"]) == 1, "missing allocation check")
        return dict(kind=self.kind, fields=self.fields, prior=self.prior, records=self.manifest[0],
                    width=self.manifest[1], density=self.manifest[2],
                    phases={k: summarize(v) for k, v in self.values.items()})


def read_run(path, kind):
    with path.open(encoding="utf-8") as file:
        config = json.loads(next(file))
        require(config["event"] == "run" and config["schema"] == 1 and config["fixtures"] == 1,
                "expected one independent fixture per point")
        cases = {(n, h): Case(kind, n, h) for n in config["fields"] for h in config["history"]}
        done = False
        for line in file:
            require(not done, "records after end")
            row = json.loads(line)
            if row["event"] == "complete":
                done = True
            elif row["event"] != "summary":
                require(row.get("fixture") == 1, "unexpected fixture number")
                point = (row["fields"], row.get("prior", config["history"][0]))
                cases[point].add(row)
    require(done, "missing completion event")
    if config.get("interleave") is not None and (1, 0) in cases:
        reference = cases[(1, 0)].elapsed
        for case in cases.values():
            for i, value in case.elapsed.items():
                case.values["difference"].append({"elapsed_ms": value - reference[i]})
    return [case.finish(config) for case in cases.values()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for kind in ("size", "sequence", "history", "width"):
        parser.add_argument("--" + kind, type=Path, action="append", default=[])
    parser.add_argument("--csv", action="store_true", help="write long-form CSV instead of JSON")
    parser.add_argument("--html", type=Path, help="update only the embedded numeric results in this report")
    args = parser.parse_args()
    rows = [case for kind in ("size", "sequence", "history", "width")
            for path in getattr(args, kind) for case in read_run(path, kind)]
    require(rows, "no input data")
    keys = {(r["kind"], r["fields"], r["prior"], r["width"]) for r in rows}
    require(len(keys) == len(rows), "duplicate test case")
    if args.csv:
        output = csv.writer(sys.stdout)
        output.writerow(["experiment", "fields", "records", "width", "prior", "phase",
                         "metric", "observations", *COLUMNS])
        for row in rows:
            for phase, (n, metrics) in row["phases"].items():
                for metric, data in metrics.items():
                    output.writerow([row["kind"], row["fields"], row["records"], row["width"],
                                     row["prior"], phase, metric, n, *data])
        return
    data = json.dumps(dict(columns=COLUMNS, cases=rows), separators=(",", ":"),
                      allow_nan=False).replace("<", "\\u003c")
    if not args.html:
        print(data)
        return
    text = args.html.read_text(encoding="utf-8")
    marker = '<script id="measurements" type="application/json">'
    require(text.count(marker) == 1, "expected one data slot")
    start = text.index(marker) + len(marker)
    end = text.index("</script>", start)
    args.html.write_text(text[:start] + data + text[end:], encoding="utf-8")


if __name__ == "__main__":
    main()
