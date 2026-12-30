"""Check installation in empty Go projects, using local previews or published versions."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
source = parser.add_mutually_exclusive_group()
source.add_argument("--released", action="store_true", help="use each module's version from the release table")
source.add_argument("--version", help="override the version for all selected modules")
parser.add_argument("modules", nargs="*", help="module directories (default: all submodules, plus the root for --released)")
args = parser.parse_args()
modules = sorted(root.glob("contrib/*/go.mod")) + sorted(root.glob("storage/*/go.mod"))
core = root / "go.mod"
core_name = core.read_text().split()[1]
if args.modules:
    modules = [root / name / "go.mod" for name in args.modules]
elif args.released:
    modules.insert(0, core)
if core in modules and not (args.released or args.version):
    parser.error("the root module requires --released or --version")

# Only release mode depends on the version table. Fail before installing
# anything if a selected module has no unambiguous release.
releases = {}
if args.released:
    report = (root / "docs/RELEASE_CANDIDATE.md").read_text(encoding="utf-8")
    for mod in dict.fromkeys([core, *modules]):
        path = core_name if mod == core else mod.parent.relative_to(root).as_posix()
        versions = re.findall(rf"^\| *`{re.escape(path)}` *\| *`(v\d+\.\d+\.\d+)` *\|", report, re.M)
        if len(versions) != 1:
            parser.error(f"expected one release for {path} in docs/RELEASE_CANDIDATE.md")
        releases[mod] = versions[0]

settings = json.loads(subprocess.check_output(
    [os.environ.get("GO_BIN", "go"), "env", "-json", "GOMODCACHE", "GOROOT"],
    cwd=root / "contrib/fosite", env=dict(os.environ, GOWORK="off")))
go = Path(settings["GOROOT"]) / "bin/go"
cache = Path(settings["GOMODCACHE"]) / "cache/download"
base = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOROOT=settings["GOROOT"], GOFLAGS="")


def fixture(path):
    # The root release contains the matching consumer suite for both adapters.
    # Older adapter tags may predate the shared logout tests.
    if args.released or args.version:
        tag = releases[core] if args.released else f"contrib/fosite/{args.version}"
        return subprocess.check_output(["git", "show", f"refs/tags/{tag}:{path}"], cwd=root)
    return (root / path).read_bytes()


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
        version = releases[mod] if args.released else args.version
        mode = "-mod=readonly" if version else "-mod=mod"
        if version:
            subprocess.run([go, "get", f"{name}@{version}"], cwd=work, env=env, check=True)
        else:
            version = preview(mod, name, work, env)
        imports = f'package consumer\nimport _ "{name}"\n'
        if mod == core:
            imports += f'import _ "{name}/resource"\n'
        (work / "main.go").write_text(imports)
        tests = []
        expected = {name: version}
        if name.endswith("/contrib/fosite"):
            (work / "service_test.go").write_bytes(fixture("examples/service_test.go"))
            tests.append("Example_service")
        if not args.version and name.endswith(("/contrib/fosite", "/contrib/zitadel")):
            fixtures = Path("scripts/testdata")
            for src in (fixtures / "logout_test.go", fixtures / mod.parent.name / "provider_test.go"):
                (work / src.name).write_bytes(fixture(src))
            tests.append("TestLogoutFailure")
            if args.released:
                # Adapters are versioned independently and may pin different core releases.
                expected[core_name] = next(dep["Version"] for dep in manifest["Require"]
                                           if dep["Path"] == core_name)
        result = subprocess.run([go, "test", mode, "-count=1", "-v", "."],
                                cwd=work, env=env, text=True, stdout=subprocess.PIPE)
        if result.returncode:
            raise SystemExit(result.stdout or f"{name}: go test failed")
        for test in tests:
            if f"--- PASS: {test} " not in result.stdout:
                raise SystemExit(f"{name}: {test} did not run")
        for module, want in expected.items():
            selected = json.loads(subprocess.check_output([go, "list", "-m", "-json", module],
                                                          cwd=work, env=env))
            if selected.get("Replace") or selected["Version"] != want:
                raise SystemExit(f"{module}: expected {want} without replacement")
        if args.released:
            subprocess.run([go, "mod", "verify"], cwd=work, env=env, check=True)
        print("OK", *(f"{m}@{v}" for m, v in expected.items()), *tests, flush=True)
