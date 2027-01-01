"""Check installation in empty Go projects, using local previews or published versions."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--preview", action="store_true", help="assemble all local modules in an isolated file proxy and rehearse upgrades")
source = parser.add_mutually_exclusive_group()
source.add_argument("--released", action="store_true", help="test the coordinated stable release pinned by the adapters")
source.add_argument("--candidate", action="store_true", help="test the coordinated RC pinned by the adapters, including storetest and both engines")
source.add_argument("--index-migration", action="store_true", help="rehearse the client-index cutover in independent SQLite hosts")
parser.add_argument("--patch-source", type=Path, help="include a v1.2.0 rollback and re-upgrade in the local rehearsal")
parser.add_argument("--index-source", type=Path, help="local v1.1.0 checkout for the resource rollback rehearsal")
parser.add_argument("--bridge-source", type=Path, help="local v1.0.2 checkout for the required compatibility step")
parser.add_argument("--previous-source", type=Path, help="local v1.0.1 checkout for --index-migration before publication")
source.add_argument("--migration", action="store_true", help="check mixed versions and rehearse migration from v0.1.x through v1.0.0-rc.2")
source.add_argument("--version", help="override the version for all selected modules")
parser.add_argument("modules", nargs="*", help="module directories (default: all public modules, submodules only for --version)")
args = parser.parse_args()
modules = sorted(root.glob("contrib/*/go.mod")) + sorted(root.glob("storage/*/go.mod"))
core = root / "go.mod"
core_name = core.read_text().split()[1]
if (args.previous_source or args.bridge_source or args.index_source or args.patch_source) and not (args.index_migration or args.preview):
    parser.error("historical sources require --index-migration or --preview")
if args.index_migration and (args.preview or args.modules):
    parser.error("--index-migration uses the local candidate and its SQL driver")
if args.preview and (args.released or args.candidate or args.version or args.modules):
    parser.error("--preview uses all local modules")
use_local = args.preview or not (args.released or args.candidate or args.migration or args.version)
coordinated = args.released or args.candidate or use_local
public_modules = [core, *modules]
if (args.migration or args.candidate) and args.modules:
    parser.error("--candidate and --migration validate all public modules together")
if args.modules:
    modules = [root / name / "go.mod" for name in args.modules]
elif coordinated or args.migration:
    modules.insert(0, core)
if use_local and any(mod not in public_modules for mod in modules):
    parser.error("select a public module directory")

settings = json.loads(subprocess.check_output(
    [os.environ.get("GO_BIN", "go"), "env", "-json", "GOMODCACHE", "GOROOT"],
    cwd=root / "contrib/fosite", env=dict(os.environ, GOWORK="off")))
go = Path(settings["GOROOT"]) / "bin/go"
cache = Path(settings["GOMODCACHE"]) / "cache/download"
base = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOROOT=settings["GOROOT"], GOFLAGS="")


def manifest_at(directory):
    return json.loads(subprocess.check_output([go, "mod", "edit", "-json"], cwd=directory, env=base))


target = args.version
if use_local:
    import preview as local

    sources = []
    if args.preview or args.index_migration:
        from migration import cutover_sources
        try:
            sources = cutover_sources(cache, core_name, args.previous_source, args.bridge_source, args.index_source,
                                      args.patch_source)
        except ValueError as err:
            parser.error(str(err))

    # Keep this alive until all subprocesses and temporary projects exit.
    sandbox = tempfile.TemporaryDirectory(prefix="authxly-preview-")
    base.update(local.prepare(root, public_modules, core_name, cache, Path(sandbox.name)))
    target = local.VERSION
    # Preload exact module paths. A package query alone may resolve the
    # root module before a nested module with the same prerelease version.
    paths = [f"{m.read_text().split()[1]}@{target}" for m in public_modules]
    subprocess.run([go, "mod", "download", *paths], cwd=sandbox.name, env=base, check=True)
elif coordinated or args.migration:
    target = next(dep["Version"] for dep in manifest_at(root / "contrib/fosite")["Require"]
                  if dep["Path"] == core_name)
    if not re.fullmatch(r"v\d+\.\d+\.\d+(-rc\.\d+)?", target):
        parser.error("expected a stable or RC root version in contrib/fosite")
    if target.startswith(("v0.3.", "v0.4.", "v0.5.", "v0.6.", "v0.7.", "v0.8.", "v0.9.")):
        parser.error("this checkout requires v0.10 or later interfaces. Use --preview or run release checks at the corresponding tag")
    if coordinated and args.candidate != ("-rc." in target):
        parser.error("choose --candidate for an RC or --released for a stable version")


def migrations(destination):
    from migration import BASELINES, run

    # The maintenance line used per-module versions. The next release was coordinated.
    report = (root / "docs/RELEASE_CANDIDATE.md").read_text(encoding="utf-8")
    legacy = {}
    for mod in modules:
        path = core_name if mod == core else mod.parent.relative_to(root).as_posix()
        versions = re.findall(rf"^\| *`{re.escape(path)}` *\| *`(v0\.1\.\d+)` *\|", report, re.M)
        if len(versions) != 1:
            parser.error(f"expected one maintenance version for {path}")
        legacy[manifest_at(mod.parent)["Module"]["Path"]] = versions[0]
    for version in BASELINES:
        if version == destination:
            continue
        baseline = dict.fromkeys(legacy, version) if version else legacy
        print("Migration", baseline[core_name], "->", destination, flush=True)
        if args.preview:
            local.stage_baseline(root, core_name, baseline, cache, Path(sandbox.name) / "proxy")
        run(go, base, core_name, baseline, destination)


def index_migration():
    from migration import index_cutover, previous_consumer
    if use_local:
        for tree, version in sources:
            prior = Path(sandbox.name) / version
            manifests = [tree / m.relative_to(root) for m in public_modules]
            local.prepare(tree, manifests, core_name, cache, prior, version=version)
            base["GOPROXY"] = (prior / "proxy").as_uri() + "," + base["GOPROXY"]
    resources = tuple(map(int, target[1:].split(".")[:2])) >= (1, 2)
    previous_consumer(go, base, core_name, target)
    index_cutover(go, base, core_name, target, resources, patch=bool(args.patch_source))


if args.index_migration:
    index_migration()
    raise SystemExit(0)

if args.migration:
    if tuple(map(int, target[1:].split(".")[:2])) >= (1, 1):
        index_migration()
        migrations("v1.0.2")
    else:
        migrations(target)
    raise SystemExit(0)


def verify(work, env, expected, tests):
    result = subprocess.run([go, "test", "-mod=readonly", *(["-race"] if coordinated else []), "-count=1", "-v", "./..."],
                            cwd=work, env=env, text=True, stdout=subprocess.PIPE)
    if result.returncode:
        raise SystemExit(result.stdout or f"{work.name}: go test failed")
    for test in tests:
        if f"--- PASS: {test} " not in result.stdout:
            raise SystemExit(f"{work.name}: {test} did not run")
    if coordinated and core_name + "/contrib/fosite" in expected:
        # The independent host must inherit the cache selection from the
        # adapter, without a workspace, local replacement or host-side pin.
        from dependencies import CACHE, validate_version

        for req in manifest_at(root / "contrib/fosite")["Require"]:
            if req["Path"] == CACHE:
                validate_version(work.name, CACHE, req["Version"])
                expected[CACHE] = req["Version"]
    for module, want in expected.items():
        selected = json.loads(subprocess.check_output([go, "list", "-m", "-json", module],
                                                      cwd=work, env=env))
        if selected.get("Replace") or selected["Version"] != want:
            raise SystemExit(f"{module}: expected {want} without replacement")
    if coordinated:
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
        version = target
        subprocess.run([go, "get", f"{name}@{version}"], cwd=work, env=env, check=True)
        imports = f'package consumer\nimport _ "{name}"\n'
        if mod == core:
            imports += f'import _ "{name}/resource"\n'
        (work / "main.go").write_text(imports)
        tests = []
        expected = {name: version}
        if coordinated:
            for dep in manifest.get("Require") or []:
                if dep["Path"] == core_name or dep["Path"].startswith(core_name + "/"):
                    if not use_local and dep["Version"] != version:
                        raise SystemExit(f"{name}: unexpected dependency {dep}")
                    expected[dep["Path"]] = version
            if mod == core:
                (work / "store_test.go").write_bytes((root / "scripts/testdata/store_test.go").read_bytes())
                ports = work / "ports"
                ports.mkdir()
                (ports / "ports_test.go").write_bytes((root / "ports_test.go").read_bytes())
                tests.extend(["TestStore", "TestStoreContracts", "TestHostContracts", "TestErrorContracts"])
        if name.endswith("/contrib/fosite"):
            example = "examples/service_test.go"
            source = (subprocess.check_output(["git", "show", f"refs/tags/contrib/fosite/{version}:{example}"], cwd=root)
                      if args.version else (root / example).read_bytes())
            (work / "service_test.go").write_bytes(source)
            tests.append("Example_service")
        if not args.version and name.endswith(("/contrib/fosite", "/contrib/zitadel")):
            fixtures = root / "scripts/testdata"
            for src in (fixtures / "logout_test.go", fixtures / mod.parent.name / "provider_test.go"):
                (work / src.name).write_bytes(src.read_bytes())
            tests.append("TestLogoutFailure")

        verify(work, env, expected, tests)


if coordinated and not args.modules:
    # Use only the public APIs and explicit test dependencies. The host gets
    # neither providercheck's local replacements nor its module path.
    suite = root / "internal/providercheck"
    with tempfile.TemporaryDirectory(prefix="authxly-engines-") as tmp:
        work = Path(tmp)
        for src in suite.glob("*_test.go"):
            (work / src.name).write_bytes(src.read_bytes())
        deps = {d["Path"]: d["Version"] for d in manifest_at(suite)["Require"] if not d.get("Indirect")}
        expected = {name: target for name in deps if name == core_name or name.startswith(core_name + "/")}
        if use_local:
            deps.update(expected)
        if any(deps[name] != target for name in expected):
            raise SystemExit("providercheck must pin the same target as the public modules")
        subprocess.run([go, "mod", "init", "example.org/engines"], cwd=work, env=base, check=True)
        subprocess.run([go, "mod", "edit", *(f"-require={name}@{version}" for name, version in deps.items())],
                       cwd=work, env=base, check=True)
        # Populate sums for packages used only by the host's tests.
        subprocess.run([go, "list", "-mod=mod", "-deps", "-test", "."], cwd=work, env=base,
                       stdout=subprocess.DEVNULL, check=True)
        verify(work, base, expected, ["TestResourceIndicators", "TestResourceContinuation", "TestResourceReconfiguration",
               "TestIndependentInteractions","TestRemoteSigning", "TestNamedEndpoints", "TestCompare", "TestPartialConsent", "TestSSOM14", "TestDiscoveryCapabilities", "TestDependencyOutages",
               "TestOfflineConsentSelection", "TestP2M3UpstreamOIDCFederation",
               "TestRegistryLogoutRecheck", "TestP1M2FositeEndToEnd", "TestP2RFCExtensionsFositeEndToEnd"])

if args.preview:
    # Legacy rollback probes require the last list-only writer. Test
    # the next hop separately, never send new indexes to a legacy host.
    index_migration()
    migrations("v1.0.2")
