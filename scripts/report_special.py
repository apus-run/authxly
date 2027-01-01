"""Check v1.2.1 special runs archived as '# batch_name.txt' blocks."""
import argparse
import csv
from itertools import product
import math
from pathlib import Path
from statistics import median
import sys

from report_contention import STORES, add_write_metrics

CPUS = (4, 16, 64)


def batches():
    def cases(prefix, loads, cpus=CPUS):
        return {prefix + load + (f"-{cpu}" if cpu > 1 else "") for load, cpu in product(loads, cpus)}

    for db in STORES:
        base = f"BenchmarkContention/{db}/"
        for op, version in product(("approve", "exchange"), ("before", "after")):
            yield f"{db}_off_{op}_{version}", cases(base + op + "/", ("B0", "B1")), 3
        for slots in (0, 1, 2, 4, 8):
            yield f"{db}_B7_{slots}", cases(base + "exchange/", ("B2", "B3", "B4", "B4-shared-client")), 3
        for kind, label in (("mixed0", "Mixed"), ("mixed1", "Mixed"),
                            ("lifecycle", "Lifecycle"), ("faults", "AdmissionFaults")):
            yield f"{db}_{kind}", cases(f"Benchmark{label}/{db}", [""]), 3
        if db != "memory":
            for n in (1, 2, 4):
                loads = ["B0", "B1", "B2", "B4", "B4-shared-client"]
                if n == 2:
                    loads.append("isolated")
                yield f"{db}_p{n}", cases(f"BenchmarkTopology/{db}/p{n}/", loads), 3

    base = "BenchmarkContention/memory/"
    for variant in ("before", "subject", "publish", "after"):
        yield f"ablate_{variant}", cases(base + "exchange/", ("B2", "B4", "B4-shared-client")), 3
    for version in ("before", "after"):
        for name, rounds in (("empty", 5), ("diagnosticsOff", 3)):
            loads = [op + "/" + load for op, load in product(("approve", "exchange"), ("B0", "B1"))]
            yield f"{name}_{version}", cases(base, loads, (1, *CPUS)), rounds
        for depth in (100, 1000, 10000, 100000):
            loads = [f"{kind}/{depth}" for kind in ("client", "events")]
            yield f"backlog_{version}_{depth}", cases("BenchmarkBacklog/", loads, (1, *CPUS)), 3


def validate(batch, name, m):
    if name.startswith("BenchmarkAdmissionFaults"):
        return (m["canceled"] == m["timeouts"] == 5000 and m["no-callback"] == 10000
                and m["unknown"] == m["fallback"] == 1 and m["fallback-s"] >= 1)
    if name.startswith("BenchmarkLifecycle"):
        return (m["ack"] == 10020 + 2*int(name.rsplit("-", 1)[1]) and m["removed"] == 40
                and m["revoked"] == 20 and m["concurrent-batches"] > 0 and m["drain-s"] > 0)
    if name.startswith("BenchmarkBacklog"):
        if batch.startswith("backlog_after_") and m["snapshots"] != 10000:
            return False
        return all(m[k] > 0 for k in ("job-pointers", "range-ns", "remove-ns", "lease-ns",
                                      "cleanup-item-ns", "retained-process-B", "sampled-live-B"))
    if m["success"] + m["conflicts"] != 10000 or m["success/s"] <= 0 or m["p99-us"] <= 0:
        return False
    if name.startswith("BenchmarkTopology"):
        n = int(name.split("/")[2][1:])
        return (sum(m[f"p{i}-workers"] for i in range(n)) == int(name.rsplit("-", 1)[1])
                and sum(m[f"p{i}-conflicts"] for i in range(n)) == m["conflicts"])
    if m["no-callback"] or m["other-errors"]:
        return False
    if name.startswith("BenchmarkMixed"):
        if m["independent-success"] != 5000 or m["hot-success"] + m["independent-success"] != m["success"]:
            return False
        if min(m["hot-p99-us"], m["independent-p99-us"]) <= 0:
            return False
    if "_off_" in batch and m["events"] != 0:
        return False
    add_write_metrics(m, "approve" if "/approve/" in name else "exchange", events="_off_" not in batch)
    return True


def parse(path):
    expected = {f"{batch}_{i}.txt": (batch, names.copy())
                for batch, names, rounds in batches() for i in range(1, rounds+1)}
    rows = {}
    current = None
    for line in path.read_text().splitlines():
        if line.startswith("# "):
            if current or line[2:] not in expected:
                raise ValueError("unexpected, duplicate or incomplete batch: " + line)
            current, pending = expected.pop(line[2:])
        elif line.startswith("Benchmark"):
            name, count, *values = line.split()
            if not current or name not in pending or count != "10000":
                raise ValueError("unexpected sample: " + name)
            pending.remove(name)
            metrics = dict(zip(values[1::2], map(float, values[::2]), strict=True))
            if (len(metrics)*2 != len(values) or any(v < 0 or not math.isfinite(v) for v in metrics.values())
                    or not validate(current, name, metrics)):
                raise ValueError(f"inconsistent outcomes: {current} {name}")
            rows.setdefault((current, name), []).append(metrics)
        elif line == "PASS":
            if not current or pending:
                raise ValueError(f"premature PASS: {current}")
            current = None
        elif "FAIL" in line or "SKIP" in line:
            raise ValueError(line)
    if current or expected:
        raise ValueError(f"unfinished {current}, outstanding batches {len(expected)}")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    rows = parse(parser.parse_args().archive)
    fields = sorted({k for group in rows.values() for row in group for k in row})
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["batch", "benchmark", "rounds", *fields])
    for key, group in sorted(rows.items()):
        out.writerow([*key, len(group), *(median(r.get(k, 0) for r in group)
                                          if any(k in r for r in group) else "" for k in fields)])
    print(f"PASS: {len(rows)} cases, {sum(map(len, rows.values()))} samples", file=sys.stderr)


if __name__ == "__main__":
    main()
