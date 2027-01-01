"""Compile a matched probe against a source snapshot without touching the checkout."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

SCRIPTS = Path(__file__).resolve().parent


def build(source, output, linux=False, diagnostics=False, special=False):
    with tempfile.TemporaryDirectory(prefix="authxly-meter-") as tmp:
        tree = Path(tmp).resolve()
        tracked = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=source)
        for name in tracked.decode().split("\0"):
            path = source / name
            if path.is_file() and (name.endswith(".go") or path.name in ("go.mod", "go.sum", "go.work", "go.work.sum")):
                target = tree / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
        # This accessor exists only in the disposable compilation tree.
        (tree / "storage/kv/bench_backend.go").write_text(
            "package kv\nfunc BenchmarkBackend(s Source) Backend { return s.kvBackend() }\n")
        tests = ["scripts/testdata/protocol_bench_test.go", "scripts/testdata/r6_bench_test.go",
                 "scripts/testdata/r6_meter_test.go"]
        if special:
            diagnostics = True
            tests.extend(f"scripts/testdata/{name}_bench_test.go" for name in ("topology", "lifecycle", "backlog"))
            if (tree / "internal/exchangegate/gate.go").exists():
                tests.append("scripts/testdata/admission_bench_test.go")
        (tree / "r6bench").mkdir()
        for test in tests:
            shutil.copyfile(SCRIPTS.parent / test, tree / "r6bench" / Path(test).name)
        if diagnostics:
            from contention_probe import instrument
            instrument(tree)
        env = dict(os.environ, GOWORK=str(tree / "go.work"))
        subprocess.run(["go", "test", "-mod=readonly", "-count=1", "./r6bench"], cwd=tree, env=env, check=True)
        if linux:
            # Run the networked backends in the server's network namespace.
            # SQLite needs cgo and is always measured with the native binary.
            env.update(GOOS="linux", CGO_ENABLED="0")
        subprocess.run(["go", "test", "-c", "-mod=readonly", "-ldflags=-s", "-o", output, "./r6bench"],
                       cwd=tree, env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--linux", action="store_true", help="static Linux probe for network stores")
    parser.add_argument("--diagnostics", action="store_true", help="instrument v1.2.x publication and admission")
    parser.add_argument("--special", action="store_true", help="include B8-B10 and diagnostics")
    args = parser.parse_args()
    build(args.source.resolve(), args.output.resolve(), args.linux, args.diagnostics, args.special)
