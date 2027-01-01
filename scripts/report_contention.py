"""Validate paired BenchmarkContention runs and print three-round medians as CSV."""
import argparse
import csv
import math
from pathlib import Path
import re
from statistics import median
import sys

STORES = ("memory", "sqlite", "postgres", "mysql", "redis", "redis-cluster")
CASES = [(db, op, load, cpu)
         for db in STORES for op in ("approve", "exchange")
         for load in ("B0", "B1", "B2", "B3", "B4", "B4-shared-client")
         if op == "exchange" or not load.startswith("B4")
         for cpu in (4, 16, 64)]
FIELDS = ("conflicts", "retries/100writes", "success/s", "p99-us")
OWNERS = ("subject", "client", "session")
VOLUME = ("kv-writes", "kv-bytes", "index-writes", "index-bytes", "all-kv-writes", "all-kv-bytes")
R6 = tuple(f"{owner}-index-retries/100requests" for owner in OWNERS) + tuple(
    name + "/success" for name in VOLUME)


def add_write_metrics(row, op, events=True):
    success = row["success"]
    if not success:
        raise ValueError("undefined volume per success")
    for owner in OWNERS:
        name = owner + "-index-retries"
        if not 0 <= row[name] <= row["retries"]:
            raise ValueError(f"invalid {name}")
        row[name + "/100requests"] = row[name] / 100
    for unit in ("writes", "bytes"):
        if not 0 < row["index-" + unit] < row["kv-" + unit] <= row["all-kv-" + unit]:
            raise ValueError(f"inconsistent {unit}")
    # Both operations write grant + token, two expiry markers and an event.
    # An approval adds a participant and its expiry only if the session changed.
    if row.get("events", success) != (success if events else 0):
        raise ValueError("unexpected event count")
    extra = row["kv-writes"] - row["index-writes"] - (4 + int(events)) * success
    if extra % 2 or not 0 <= extra <= (2 * success if op == "approve" else 0):
        raise ValueError("unexpected non-index writes")
    for name in VOLUME:
        row[name + "/success"] = row[name] / success


def read(path, version, measured=False):
    groups = {key: {} for key in CASES}
    block = None
    for line in path.read_text().splitlines():
        if "FAIL" in line or "SKIP" in line:
            raise ValueError(f"{path}: failed or skipped benchmark")
        if line.startswith("# "):
            header = re.fullmatch(r"# ([a-z-]+)_(approve|exchange)_(before|after)_([123])\.txt", line)
            if block or not header or header[1] not in STORES or header[3] != version:
                raise ValueError(f"{path}: unexpected block or missing PASS: {line}")
            block = header[1], header[2], int(header[4])
            remaining = {key for key in CASES if key[:2] == block[:2]}
            continue
        if line == "PASS":
            if not block or remaining:
                raise ValueError(f"{path}: incomplete block {block}")
            block = None
            continue
        if not line.startswith("BenchmarkContention/"):
            continue
        name, count, *values = line.split()
        _, db, op, case = name.split("/")
        load, cpu = case.rsplit("-", 1)
        key = db, op, load, int(cpu)
        if not block or key not in remaining or block[2] in groups[key]:
            raise ValueError(f"{path}: duplicate or unexpected sample {name}")
        remaining.remove(key)
        metrics = dict(zip(values[1::2], map(float, values[::2]), strict=True))
        counters = {"success", "conflicts", "retries", "no-callback", "other-errors"}
        if measured:
            counters.update(VOLUME)
            counters.update(owner + "-index-retries" for owner in OWNERS)
        if (len(metrics) * 2 != len(values) or any(not math.isfinite(x) or x < 0 for x in metrics.values())
                or not counters.issubset(metrics) or any(not metrics[k].is_integer() for k in counters)
                or not {"success/s", "p99-us"}.issubset(metrics)
                or int(count) != 10000 or metrics["success"] + metrics["conflicts"] != 10000
                or metrics["no-callback"] or metrics["other-errors"]):
            raise ValueError(f"{path}: inconsistent outcomes for {name}")
        metrics["retries/100writes"] = metrics["retries"] / 100
        if measured:
            add_write_metrics(metrics, op)
        groups[key][block[2]] = metrics
    if block or any(len(rows) != 3 for rows in groups.values()):
        raise ValueError(f"{path}: expected all 180 cases, three complete rounds each")
    return {key: [rows[n] for n in (1, 2, 3)] for key, rows in groups.items()}


def release_checks(key, control, candidate):
    """A23 and A24 are per cell. Missing admission data cannot mean zero latency."""
    db, op, load, cpu = key
    label = "/".join(map(str, key))
    failures = []
    for version, rows in (("before", control), ("after", candidate)):
        for i, row in enumerate(rows, 1):
            if row.get("events") != row["success"]:
                raise ValueError(f"{version} {label} round {i}: missing or inconsistent event count")
            if db == "memory" and version == "after" and (
                    row.get("snapshots") != row["success"] or row.get("cas-attempts", 0)):
                failures.append(f"A25 {label} round {i}: invalid publication count")
            if load in ("B0", "B1") and row["conflicts"]:
                failures.append(f"A23 {version} {label} round {i}: final conflict")
    baseline = median(row["success/s"] for row in control)
    throughput = median(row["success/s"] for row in candidate)
    if load == "B0" and throughput < .95 * baseline:
        failures.append(f"A23 {label}: throughput {throughput} vs {baseline}")
    if load.startswith("B4") and cpu == 64:
        if any("admission-p99-us" not in row or not row.get("active-peak") for row in candidate):
            raise ValueError(f"{label}: missing admission measurements")
        if throughput < baseline:
            failures.append(f"A24 {label}: throughput {throughput} vs {baseline}")
        if median(row["conflicts"] for row in candidate) > median(row["conflicts"] for row in control) / 2:
            failures.append(f"A24 {label}: insufficient conflict reduction")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--r6", action="store_true", help="require and report the measured KV counters")
    parser.add_argument("--v121", action="store_true", help="require A23–A25 counters and evaluate standard matrix gates")
    args = parser.parse_args()
    args.r6 |= args.v121
    baseline = read(args.baseline, "before", args.r6)
    candidate = read(args.candidate, "after", args.r6)
    fields = FIELDS + R6 if args.r6 else FIELDS
    if args.v121:
        fields += ("B/op", "allocs/op", "admission-p99-us", "active-peak", "overflow",
                   "snapshots", "cas-lost", "job-pointers", "shard-entries", "publish-wait-ns",
                   "publish-hold-ns", "pool-wait-ns", "client-held-ns", "events-held-ns", "deadlocks")
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(["backend", "operation", "load", "writers"] +
                 [prefix + field for prefix in ("before_", "after_") for field in fields])
    failures = []
    for key in CASES:
        if args.v121:
            failures.extend(release_checks(key, baseline[key], candidate[key]))
        out.writerow([*key, *(median(row.get(field, 0) for row in data[key])
                              for data in (baseline, candidate) for field in fields)])
        db, op, load, cpu = key
        if load == "B1":
            independent = candidate[db, op, "B0", cpu]
            for i, (base, row) in enumerate(zip(independent, candidate[key]), 1):
                if row["conflicts"] or row["retries"] - base["retries"] > 500:
                    failures.append(f"A1 failed for {db}/{op}/{cpu} round {i}")
    if failures:
        raise SystemExit("\n".join(failures))
    print("PASS: 108 paired B1 samples, 10,800,000 requests across both versions", file=sys.stderr)


if __name__ == "__main__":
    main()
