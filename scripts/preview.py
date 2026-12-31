"""Build a coordinated file proxy preview for independent consumers. Never publish it."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

VERSION = "v0.10.1-dev.0"


def prepare(root, manifests, core, cache, work):
    proxy = work / "proxy"
    # Only tracked source, with each nested module excluded from its parent.
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    directories = {root / Path(f).parent for f in files if Path(f).name == "go.mod"}
    sources = {d: [] for d in directories}
    for f in files:
        if f.endswith(".go"):
            path = root / f
            sources[next(d for d in path.parents if d in directories)].append(path)
    for mod in manifests:
        raw = mod.read_text()
        name = raw.split()[1]
        # Only change internal version requirements, in memory. Workspace
        # tests keep their own module files and replacements outside the proxy.
        raw = re.sub(rf"(?m)^(\s*{re.escape(core)}(?:/\S+)?\s+)v\S+", rf"\g<1>{VERSION}", raw)
        dest = proxy / name / "@v"
        dest.mkdir(parents=True)
        (dest / "list").write_text(VERSION + "\n")
        (dest / f"{VERSION}.info").write_text(json.dumps({"Version": VERSION, "Time": "2026-01-01T00:00:00Z"}))
        (dest / f"{VERSION}.mod").write_text(raw)
        prefix = f"{name}@{VERSION}/"
        with zipfile.ZipFile(dest / f"{VERSION}.zip", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(prefix + "go.mod", raw)
            z.write(root / "LICENSE", prefix + "LICENSE")
            for path in sources[mod.parent]:
                z.write(path, prefix + path.relative_to(mod.parent).as_posix())
    # Reuse the downloaded dependencies without caching synthetic modules globally.
    if (cache / "sumdb").is_dir():
        shutil.copytree(cache / "sumdb", work / "mod/cache/download/sumdb")
    return dict(GOPROXY=f"{proxy.as_uri()},{cache.as_uri()}", GOMODCACHE=str(work / "mod"),
                GONOPROXY="none", GONOSUMDB=core, GOFLAGS="-modcacherw -p=2 -ldflags=-s")
