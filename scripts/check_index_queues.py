"""Read-only inventory gate before the first upgrade to v1.0.2."""
import argparse
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

RESERVED = re.compile(r"index/client/v1/[0-9a-f]{64}")
REDIS = re.compile(r"\{[^{}]+:[0-9a-f]*\}:q:80:(index/client/v1/[0-9a-f]{64})(?::order|:ready)?")


def check(names, source):
    for name in names:
        if isinstance(name, bytes):
            name = name.decode("utf-8")
        if not isinstance(name, str):
            raise ValueError(f"{source}: expected queue names")
        if RESERVED.fullmatch(name):
            raise ValueError(f"{source}: reserved client index queue in use: {name}")


def check_sqlite(path, table="authxly_kv"):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,47}", table):
        raise ValueError("invalid table")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        for suffix in ("jobs", "order"):
            rows = db.execute(f"SELECT DISTINCT q FROM {table}_{suffix}")
            check((row[0] for row in rows), suffix)


def inventory(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not all(isinstance(n, str) for n in data):
        raise ValueError(f"{path}: expected a JSON array of strings")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="configured queue names (JSON array)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sqlite", type=Path, help="offline SQLite database")
    source.add_argument("--redis-keys", type=Path, help="all physical keys across primaries (JSON array)")
    source.add_argument("--queues", type=Path, help="union of live and historical queue names (JSON array)")
    parser.add_argument("--table", default="authxly_kv")
    args = parser.parse_args()
    try:
        check(inventory(args.config), "config")
        if args.sqlite:
            check_sqlite(args.sqlite, args.table)
        elif args.redis_keys:
            check((m[1] for key in inventory(args.redis_keys) if (m := REDIS.fullmatch(key))), "Redis")
        else:
            check(inventory(args.queues), "inventory")
    except (ValueError, OSError, sqlite3.Error) as err:
        parser.error(str(err))
    print("OK: no reserved names in the supplied inventory")


if __name__ == "__main__":
    main()
