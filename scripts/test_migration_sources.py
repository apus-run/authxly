from pathlib import Path
import tempfile
import unittest

from migration import cutover_sources


class CutoverSources(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.trees = []
        for version in ("1.0.1", "1.0.2", "1.1.0"):
            tree = self.root / version
            tree.mkdir()
            (tree / "CHANGELOG.md").write_text(f"## [{version}] - Unreleased\n")
            self.trees.append(tree)

    def test_required_versions(self):
        for i, version in enumerate(("v1.0.1", "v1.0.2", "v1.1.0")):
            with self.subTest(version=version):
                trees = self.trees.copy()
                trees[i] = None
                with self.assertRaisesRegex(ValueError, version):
                    cutover_sources(self.root, "core", *trees)

    def test_wrong_checkout(self):
        with self.assertRaisesRegex(ValueError, "v1.0.2"):
            cutover_sources(self.root, "core", self.trees[0], self.trees[2], self.trees[2])

    def test_patch_rollback_source(self):
        with self.assertRaisesRegex(ValueError, "v1.2.0"):
            cutover_sources(self.root, "core", *self.trees, self.trees[-1])
        patch = self.root / "patch"
        patch.mkdir()
        (patch / "CHANGELOG.md").write_text("## [1.2.0] - Unreleased\n")
        self.assertEqual(cutover_sources(self.root, "core", *self.trees, patch)[-1], (patch, "v1.2.0"))

    def test_cached_previous(self):
        for name in ("core", "core/storage/db"):
            cache = self.root / name / "@v"
            cache.mkdir(parents=True)
            (cache / "v1.0.1.zip").touch()
        result = cutover_sources(self.root, "core", None, *self.trees[1:])
        self.assertEqual(result, [(self.trees[1], "v1.0.2"), (self.trees[2], "v1.1.0")])


class HistoricalProxy(unittest.TestCase):
    def test_tagged_sources_keep_original_manifest(self):
        import subprocess
        import zipfile
        from preview import stage_baseline

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            repo = root / "repo"
            module = repo / "storage/db"
            module.mkdir(parents=True)
            core = "example.org/core"
            name = core + "/storage/db"
            version = "v0.3.0"
            original = f"module {name}\nrequire {core} v0.2.0\n"
            (repo / "LICENSE").write_text("license")
            (repo / "go.mod").write_text(f"module {core}\n")
            (module / "go.mod").write_text(original)
            (module / "db.go").write_text("package db\n")

            def git(*args):
                subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                                "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                               cwd=repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            git("init", "--quiet", "--template=")
            git("add", ".")
            git("commit", "-m", "fixture")
            git("tag", version)
            git("tag", "storage/db/" + version)
            (module / "go.mod").write_text("changed")
            proxy = root / "proxy"
            stage_baseline(repo, core, {name: version, core: version}, root / "cache", proxy)
            self.assertEqual((proxy / name / "@v" / (version + ".mod")).read_text(), original)
            with zipfile.ZipFile(proxy / name / "@v" / (version + ".zip")) as z:
                self.assertEqual(z.read(f"{name}@{version}/go.mod").decode(), original)
                self.assertEqual(z.read(f"{name}@{version}/LICENSE"), b"license")
            with zipfile.ZipFile(proxy / core / "@v" / (version + ".zip")) as z:
                self.assertFalse(any("/storage/db/" in path for path in z.namelist()))
