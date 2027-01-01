"""Build a coordinated file proxy preview for independent consumers. Never publish it."""
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

VERSION = "v1.2.1"


def prepare(root, manifests, core, cache, work, version=VERSION):
    proxy = work / "proxy"
    # Include new, non-ignored Go files in the disposable working-tree preview.
    files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root).decode().split("\0")
    directories = {root / Path(f).parent for f in files if Path(f).name == "go.mod"}
    sources = {d: [] for d in directories}
    for f in files:
        if f.endswith(".go") and (root / f).is_file():
            path = root / f
            sources[next(d for d in path.parents if d in directories)].append(path)
    for mod in manifests:
        raw = mod.read_text()
        name = raw.split()[1]
        # Only change internal version requirements, in memory. Workspace
        # tests keep their own module files and replacements outside the proxy.
        raw = re.sub(rf"(?m)^(\s*{re.escape(core)}(?:/\S+)?\s+)v\S+", rf"\g<1>{version}", raw)
        dest = proxy / name / "@v"
        dest.mkdir(parents=True)
        (dest / "list").write_text(version + "\n")
        (dest / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}))
        (dest / f"{version}.mod").write_text(raw)
        prefix = f"{name}@{version}/"
        with zipfile.ZipFile(dest / f"{version}.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(prefix + "go.mod", raw)
            z.write(root / "LICENSE", prefix + "LICENSE")
            for path in sources[mod.parent]:
                z.write(path, prefix + path.relative_to(mod.parent).as_posix())
    # Reuse the downloaded dependencies without caching synthetic modules globally.
    if (cache / "sumdb").is_dir():
        shutil.copytree(cache / "sumdb", work / "mod/cache/download/sumdb")
    return dict(GOPROXY=f"{proxy.as_uri()},{cache.as_uri()}", GOMODCACHE=str(work / "mod"),
                GONOPROXY="none", GONOSUMDB=core, GOFLAGS="-modcacherw -p=2 -ldflags=-s")


def stage_baseline(root, core, baseline, cache, proxy):
    """Fill missing historical modules from their own tags in the disposable proxy."""
    for module, version in baseline.items():
        rel = module.removeprefix(core).lstrip("/")
        if (cache / module / "@v" / (version + ".zip")).is_file():
            continue
        tag = "refs/tags/" + (rel + "/" if rel else "") + version
        revision = tag + (":" + rel if rel else "")
        data = subprocess.check_output(["git", "archive", "--format=zip", revision], cwd=root)
        dest = proxy / module / "@v"
        dest.mkdir(parents=True, exist_ok=True)
        prefix = f"{module}@{version}/"
        with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(
                dest / (version + ".zip"), "w", zipfile.ZIP_DEFLATED) as out:
            manifest = src.read("go.mod")
            if manifest.split()[1].decode() != module:
                raise ValueError(f"{tag} does not declare {module}")
            nested = tuple(name[:-len("go.mod")] for name in src.namelist() if name.endswith("/go.mod"))
            for name in src.namelist():
                if not name.endswith("/") and not name.startswith(nested):
                    out.writestr(prefix + name, src.read(name))
            if rel and "LICENSE" not in src.namelist():
                out.writestr(prefix + "LICENSE", subprocess.check_output(["git", "show", tag + ":LICENSE"], cwd=root))
        (dest / (version + ".mod")).write_bytes(manifest)
        stamp = subprocess.check_output(["git", "log", "-1", "--format=%cI", tag], cwd=root, text=True).strip()
        (dest / (version + ".info")).write_text(json.dumps({"Version": version, "Time": stamp}))


def verify_fosite():
    """Exercise the adapter against its required core before coordinated publication."""
    import os
    import tempfile

    root = Path(__file__).resolve().parents[1]
    adapter = root / "contrib/fosite"
    core = (root / "go.mod").read_text().split()[1]
    settings = json.loads(subprocess.check_output(
        [os.environ.get("GO_BIN", "go"), "env", "-json", "GOROOT", "GOMODCACHE"], cwd=adapter))
    go = Path(settings["GOROOT"]) / "bin/go"
    with tempfile.TemporaryDirectory(prefix="authxly-adapter-") as tmp:
        work = Path(tmp)
        cache = Path(settings["GOMODCACHE"]) / "cache/download"
        modules = [root / "go.mod", root / "storage/db/go.mod", adapter / "go.mod"]
        env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOROOT=settings["GOROOT"])
        env.update(prepare(root, modules, core, cache, work))
        # Use the preview manifest without overwriting the checked-in release pins.
        manifest = work / "fosite.mod"
        shutil.copyfile(work / "proxy" / core / "contrib/fosite/@v" / (VERSION + ".mod"), manifest)
        shutil.copyfile(adapter / "go.sum", manifest.with_suffix(".sum"))
        env["GOFLAGS"] += f" -modfile={manifest}"
        subprocess.run([go, "mod", "download", core, core + "/storage/db"], cwd=adapter, env=env, check=True)
        subprocess.run([go, "vet", "-mod=readonly", "./..."], cwd=adapter, env=env, check=True)
        subprocess.run([go, "test", "-mod=readonly", "-race", "-count=1", "./..."],
                       cwd=adapter, env=env, check=True)


if __name__ == "__main__":
    verify_fosite()
