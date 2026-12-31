"""Enforce the RC freeze against a published Git tree, not a mutable checkout."""
import difflib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BASE = "97c515d42a0226d628de2e8b6d131e23dd610856"  # v0.10.2
APIDIFF = "golang.org/x/exp/cmd/apidiff@v0.0.0-20260508232706-74f9aab9d74a"
SNAPSHOT = "PUBLIC-API.txt"


def identical(before, after, label):
    if before != after:
        diff = difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                    fromfile="v0.10.2/" + label, tofile="current/" + label)
        raise SystemExit("API freeze violation: " + label + "\n" + "".join(diff))


def inventory(tree, env):
    # 'all' traverses every workspace module, including nested storage modules.
    fields = "{{if .Module}}{{if .Module.Main}}{{.ImportPath}} {{.Name}} {{.Module.Path}} {{.Module.GoVersion}}{{end}}{{end}}"
    raw = subprocess.check_output(["go", "list", "-mod=readonly", "-f", fields, "all"],
                                  cwd=tree, env=env, text=True)
    return sorted(line for line in raw.splitlines() if line and "internal" not in line.split()[0].split("/")
                  and line.split()[2] != "example.org/consumer")


def compare(old, current, work, tool, env):
    frozen = (old / SNAPSHOT).read_text()
    identical(frozen, (current / SNAPSHOT).read_text(), SNAPSHOT)
    before = inventory(old, env)
    after = inventory(current, env)
    identical("\n".join(before) + "\n", "\n".join(after) + "\n", "packages and Go versions")
    packages = [line.split()[0] for line in before]
    if not packages or packages != sorted(line.split()[1] for line in frozen.splitlines() if line.startswith("package ")):
        raise SystemExit("baseline package inventory does not match " + SNAPSHOT)
    actual = subprocess.check_output(["go", "run", "-mod=readonly", "scripts/public_api.go"],
                                     cwd=current, env=env, text=True)
    identical(frozen, actual, SNAPSHOT)
    for name in packages:
        for path, tree in (("old.api", old), ("new.api", current)):
            subprocess.run([tool, "-w", work / path, name], cwd=tree, env=env, check=True)
        # apidiff exits successfully even when it reports incompatibilities.
        report = subprocess.check_output([tool, work / "old.api", work / "new.api"], env=env, text=True)
        if report.strip():
            raise SystemExit(f"API freeze violation in {name}\n{report}")
    print(f"OK v0.10.2: {len({row.split()[2] for row in before})} modules, {len(packages)} packages, "
          "identical signatures and empty apidiff")


def main():
    goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT,
                                     env=dict(os.environ, GOWORK="auto"), text=True).strip()
    env = dict(os.environ, GOWORK="auto", GOTOOLCHAIN="local", GOROOT=goroot,
               PATH=str(Path(goroot) / "bin") + os.pathsep + os.environ["PATH"])
    with tempfile.TemporaryDirectory(prefix="authxly-api-") as tmp:
        work = Path(tmp)
        old = work / "baseline"
        subprocess.run(["git", "archive", "--format=zip", "-o", work / "source.zip", BASE],
                       cwd=ROOT, check=True)
        with zipfile.ZipFile(work / "source.zip") as archive:
            archive.extractall(old)
        # Keep the analysis tool and its dependencies outside all product modules.
        subprocess.run(["go", "install", APIDIFF], cwd=work,
                       env=dict(env, GOWORK="off", GOBIN=tmp), check=True)
        compare(old, ROOT, work, work / "apidiff", env)


if __name__ == "__main__":
    main()
