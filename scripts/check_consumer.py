"""Check each adapter in an empty Go project, using a local preview or a published version."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--version", help="install a published version with go get instead of previewing local files")
parser.add_argument("modules", nargs="*", help="submodules relative to the repo root (default: all)")
args = parser.parse_args()
modules = sorted(root.glob("contrib/*/go.mod")) + sorted(root.glob("storage/*/go.mod"))
if args.modules:
    modules = [root / name / "go.mod" for name in args.modules]

settings = json.loads(subprocess.check_output(
    [os.environ.get("GO_BIN", "go"), "env", "-json", "GOMODCACHE", "GOROOT"],
    cwd=root / "contrib/fosite", env=dict(os.environ, GOWORK="off")))
go = Path(settings["GOROOT"]) / "bin/go"
cache = Path(settings["GOMODCACHE"]) / "cache/download"
base = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOROOT=settings["GOROOT"], GOFLAGS="")


def preview(mod, name, work, env):
    version = "v0.0.0-preview.1"
    proxy = work / "proxy"
    dest = proxy / name / "@v"
    dest.mkdir(parents=True)
    (dest / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}))
    (dest / f"{version}.mod").write_bytes(mod.read_bytes())
    with zipfile.ZipFile(dest / f"{version}.zip", "w") as archive:
        for path in [mod, *mod.parent.glob("*.go")]:
            archive.write(path, f"{name}@{version}/{path.name}")
    # Never put locally built previews in the user's module cache.
    env.update(GOMODCACHE=str(work / "mod"), GOFLAGS="-modcacherw -trimpath",
               GOPROXY=f"{proxy.as_uri()},{cache.as_uri()}", GONOPROXY="none", GONOSUMDB=name)
    (work / "go.sum").write_bytes(mod.with_suffix(".sum").read_bytes())
    subprocess.run([go, "mod", "edit", f"-require={name}@{version}"], cwd=work, env=env, check=True)
    return version


for mod in modules:
    manifest = json.loads(subprocess.check_output([go, "mod", "edit", "-json"], cwd=mod.parent, env=base))
    name = manifest["Module"]["Path"]
    if manifest.get("Replace") or any(d["Version"] == "v0.0.0" for d in manifest.get("Require") or []):
        raise SystemExit(f"{name}: remove development overrides or placeholder versions")
    with tempfile.TemporaryDirectory(prefix="authxly-consumer-") as tmp:
        work = Path(tmp)
        env = base.copy()
        subprocess.run([go, "mod", "init", "example.org/consumer"], cwd=work, env=env, check=True)
        version = args.version
        if version:
            subprocess.run([go, "get", f"{name}@{version}"], cwd=work, env=env, check=True)
        else:
            version = preview(mod, name, work, env)
        (work / "main.go").write_text(f'package consumer\nimport _ "{name}"\n')
        service = name.endswith("/contrib/fosite")
        if service:
            (work / "service_test.go").write_bytes((root / "examples/service_test.go").read_bytes())
        mode = "-mod=readonly" if args.version else "-mod=mod"
        result = subprocess.run([go, "test", mode, "-count=1", "-v", "."],
                                cwd=work, env=env, text=True, stdout=subprocess.PIPE)
        if result.returncode:
            raise SystemExit(result.stdout or f"{name}: go test failed")
        if service and "--- PASS: Example_service " not in result.stdout:
            raise SystemExit("Example_service did not run")
        selected = json.loads(subprocess.check_output([go, "list", "-m", "-json", name],
                                                      cwd=work, env=env))
        if selected.get("Replace") or selected["Version"] != version:
            raise SystemExit(f"{name}: expected {version} without replacement")
        print(f"OK {name}@{version}" + (" Example_service PASS" if service else ""), flush=True)
