"""Check the dependency graph consumers actually compile, without go.work."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CORE = "github.com/apus-run/authxly"
CACHE = "github.com/dgraph-io/ristretto"
ENGINE = "github.com/ory/fosite"
LOCAL = {"examples", "internal/providercheck"}


def validate_pins(pins):
    if len(set(pins.values())) != 1:
        raise ValueError(f"inconsistent Authxly pins: {pins}")


def validate_replacements(directory, replacements):
    for item in replacements:
        old, new = item["Old"], item["New"]
        target = (ROOT / directory / new["Path"]).resolve()
        if (str(directory) not in LOCAL or old.get("Version") or new.get("Version")
                or not target.is_relative_to(ROOT) or not (target / "go.mod").is_file()
                or old["Path"] != (CORE + "/" + str(target.relative_to(ROOT))).removesuffix("/.")):
            raise ValueError(f"{directory}: unapproved replacement of {old['Path']}")


def validate_requirement(directory, req):
    if req["Path"] == CACHE and req["Version"] == "v1.0.0" and not req.get("Indirect"):
        raise ValueError(f"{directory}: retracted cache must not be a direct dependency")


def known_retraction(path, version, uses):
    # Fosite v0.49.0 requires the generic v1 Cache API. Review this exception
    # whenever its version or importing projects change. See docs/DEPENDENCIES.md.
    return (path == CACHE and version == "v1.0.0" and "contrib/fosite" in uses
            and set(uses) <= LOCAL | {"contrib/fosite"} and set(uses.values()) == {"v0.49.0"})


def audit_retractions(deps, metadata):
    seen = set()
    for item in metadata:
        key = item["Path"], item["Version"]
        if item.get("Error") or key not in deps or key in seen:
            raise ValueError(f"invalid dependency metadata for {key}")
        seen.add(key)
        if known_retraction(*key, deps[key]) and not item.get("Retracted"):
            raise ValueError(f"missing retraction for known pin {key}; check proxy and review exception")
        if item.get("Retracted"):
            if not known_retraction(*key, deps[key]):
                raise ValueError(f"retracted {key} used by {sorted(deps[key])}: {item['Retracted']}")
            print(f"KNOWN RETRACTION {key[0]}@{key[1]} via {ENGINE}@v0.49.0", flush=True)
    if seen != set(deps):
        raise ValueError(f"missing dependency metadata: {sorted(set(deps) - seen)}")


def decode_stream(raw):
    decoder = json.JSONDecoder()
    while raw.strip():
        raw = raw.lstrip()
        item, end = decoder.raw_decode(raw)
        yield item
        raw = raw[end:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require cached modules and skip remote retraction lookup")
    args = parser.parse_args()
    goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT, text=True).strip()
    env = dict(os.environ, GOWORK="off", GOFLAGS="", GOROOT=goroot, GOTOOLCHAIN="local")
    if args.offline:
        env["GOPROXY"] = "off"
        env["GONOPROXY"] = "none"

    def go(cwd, *flags):
        return subprocess.check_output([Path(goroot) / "bin/go", *flags], cwd=cwd, env=env, text=True)

    work = json.loads(go(ROOT, "work", "edit", "-json", str(ROOT / "go.work")))
    if work.get("Replace"):
        raise ValueError("go.work overrides can hide module drift")
    dirs = {Path(u["DiskPath"]) for u in work["Use"]}
    tracked = subprocess.check_output(["git", "ls-files", "-z", "*go.mod"], cwd=ROOT).decode()
    if dirs != {Path(f).parent for f in tracked.split("\0") if f}:
        raise ValueError("go.work and tracked module list differ")
    deps = defaultdict(dict)
    pins = {}
    for directory in sorted(dirs):
        cwd = ROOT / directory
        mod = json.loads(go(cwd, "mod", "edit", "-json"))
        validate_replacements(directory, mod.get("Replace") or [])
        if mod.get("Exclude") or (directory == Path(".") and mod.get("Require")):
            raise ValueError(f"{directory}: unexpected exclusions or root dependencies")
        for req in mod.get("Require") or []:
            validate_requirement(directory, req)
            if req["Path"] == CORE or req["Path"].startswith(CORE + "/"):
                pins[f"{directory}: {req['Path']}"] = req["Version"]
        subprocess.run([Path(goroot) / "bin/go", "mod", "tidy", "-diff"], cwd=cwd, env=env, check=True)
        go(cwd, "mod", "verify")
        raw = go(cwd, "list", "-mod=readonly", "-deps", "-test", "-f",
                 "{{with .Module}}{{.Path}} {{.Version}}{{end}}", "./...")
        versions = dict(row.split() for row in raw.splitlines() if len(row.split()) == 2)
        for path, version in versions.items():
            if path == CORE or path.startswith(CORE + "/"):
                pins[f"{directory}: selected {path}"] = version
            else:
                deps[path, version][str(directory)] = versions.get(ENGINE)
        print(f"OK {directory}: {len(versions)} selected dependencies", flush=True)
    validate_pins(pins)
    print(f"verified {len(dirs)} manifests, {len(deps)} external module versions")
    if args.offline:
        print("SKIP remote retraction lookup (--offline)")
        return
    with tempfile.TemporaryDirectory() as temp:
        raw = go(temp, "list", "-m", "-json", "-retracted", *[f"{m}@{v}" for m, v in sorted(deps)])
        audit_retractions(deps, decode_stream(raw))
    print("no unapproved retractions")


if __name__ == "__main__":
    main()
