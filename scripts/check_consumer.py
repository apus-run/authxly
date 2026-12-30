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
source.add_argument("--candidate", action="store_true", help="test the coordinated RC pinned by the adapters, including storetest and both engines")
source.add_argument("--migration", action="store_true", help="check version selection and rehearse an upgrade and rollback against the RC")
source.add_argument("--version", help="override the version for all selected modules")
parser.add_argument("modules", nargs="*", help="module directories (default: all submodules, plus the root for --released or --candidate)")
args = parser.parse_args()
modules = sorted(root.glob("contrib/*/go.mod")) + sorted(root.glob("storage/*/go.mod"))
core = root / "go.mod"
core_name = core.read_text().split()[1]
if args.modules:
    modules = [root / name / "go.mod" for name in args.modules]
elif args.released or args.candidate or args.migration:
    modules.insert(0, core)
if core in modules and not (args.released or args.candidate or args.migration or args.version):
    parser.error("the root module requires --released, --candidate or --version")

# Parse the maintenance versions once for installation and migration checks.
releases = {}
if args.released or args.migration:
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


def manifest_at(directory):
    return json.loads(subprocess.check_output([go, "mod", "edit", "-json"], cwd=directory, env=base))


if args.candidate or args.migration:
    if args.modules:
        parser.error("--candidate and --migration validate all public modules together")
    candidate = next(dep["Version"] for dep in manifest_at(root / "contrib/fosite")["Require"]
                     if dep["Path"] == core_name)
    if not re.fullmatch(r"v\d+\.\d+\.\d+-rc\.\d+", candidate):
        parser.error("contrib/fosite must pin a release candidate of the root module")
    if args.migration:
        from migration import run

        stable = {manifest_at(path.parent)["Module"]["Path"]: version for path, version in releases.items()}
        run(go, base, core_name, stable, candidate)
        raise SystemExit(0)
    releases = dict.fromkeys(modules, candidate)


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


def verify(work, env, mode, expected, tests):
    result = subprocess.run([go, "test", mode, *(["-race"] if args.candidate else []), "-count=1", "-v", "."],
                            cwd=work, env=env, text=True, stdout=subprocess.PIPE)
    if result.returncode:
        raise SystemExit(result.stdout or f"{work.name}: go test failed")
    for test in tests:
        if f"--- PASS: {test} " not in result.stdout:
            raise SystemExit(f"{work.name}: {test} did not run")
    for module, want in expected.items():
        selected = json.loads(subprocess.check_output([go, "list", "-m", "-json", module],
                                                      cwd=work, env=env))
        if selected.get("Replace") or selected["Version"] != want:
            raise SystemExit(f"{module}: expected {want} without replacement")
    if args.released or args.candidate:
        subprocess.run([go, "mod", "verify"], cwd=work, env=env, check=True)
    print("OK", *(f"{m}@{v}" for m, v in expected.items()), *tests, flush=True)


for mod in modules:
    manifest = manifest_at(mod.parent)
    name = manifest["Module"]["Path"]
    if manifest.get("Replace") or any(d["Version"] == "v0.0.0" for d in manifest.get("Require") or []):
        raise SystemExit(f"{name}: remove development overrides or placeholder versions")
    with tempfile.TemporaryDirectory(prefix="authxly-consumer-") as tmp:
        work = Path(tmp)
        env = base.copy()
        subprocess.run([go, "mod", "init", "example.org/consumer"], cwd=work, env=env, check=True)
        version = releases.get(mod, args.version)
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
        if args.candidate:
            for dep in manifest.get("Require") or []:
                if dep["Path"] == core_name or dep["Path"].startswith(core_name + "/"):
                    if dep["Version"] != version:
                        raise SystemExit(f"{name}: unexpected dependency {dep}")
                    expected[dep["Path"]] = version
            if mod == core:
                (work / "store_test.go").write_bytes(fixture("scripts/testdata/store_test.go"))
                tests.append("TestStore")
        if name.endswith("/contrib/fosite"):
            (work / "service_test.go").write_bytes(fixture("examples/service_test.go"))
            tests.append("Example_service")
        if not args.version and name.endswith(("/contrib/fosite", "/contrib/zitadel")):
            fixtures = Path("scripts/testdata")
            for src in (fixtures / "logout_test.go", fixtures / mod.parent.name / "provider_test.go"):
                (work / src.name).write_bytes(fixture(src))
            tests.append("TestLogoutFailure")
            if args.released:
                # The maintenance tags can pin different versions from the development tree.
                tag = f"{mod.parent.relative_to(root).as_posix()}/{version}"
                pinned = subprocess.check_output(["git", "show", f"refs/tags/{tag}:{mod.relative_to(root)}"],
                                                 cwd=root, text=True)
                expected[core_name] = re.search(rf"^\s*{re.escape(core_name)} (v\S+)", pinned, re.M)[1]

        verify(work, env, mode, expected, tests)


if args.candidate:
    # Use only the public APIs and explicit test dependencies. The host gets
    # neither providercheck's local replacements nor its module path.
    suite = root / "internal/providercheck"
    with tempfile.TemporaryDirectory(prefix="authxly-engines-") as tmp:
        work = Path(tmp)
        for src in suite.glob("*_test.go"):
            (work / src.name).write_bytes(src.read_bytes())
        deps = {d["Path"]: d["Version"] for d in manifest_at(suite)["Require"] if not d.get("Indirect")}
        expected = {name: candidate for name in deps if name == core_name or name.startswith(core_name + "/")}
        if any(deps[name] != candidate for name in expected):
            raise SystemExit("providercheck must pin the same candidate as the public modules")
        subprocess.run([go, "mod", "init", "example.org/engines"], cwd=work, env=base, check=True)
        subprocess.run([go, "mod", "edit", *(f"-require={name}@{version}" for name, version in deps.items())],
                       cwd=work, env=base, check=True)
        # Populate sums for packages used only by the host's tests.
        subprocess.run([go, "list", "-mod=mod", "-deps", "-test", "."], cwd=work, env=base,
                       stdout=subprocess.DEVNULL, check=True)
        verify(work, base, "-mod=readonly", expected, ["TestCompare", "TestDependencyOutages",
               "TestRegistryLogoutRecheck", "TestP1M2FositeEndToEnd", "TestP2RFCExtensionsFositeEndToEnd"])
