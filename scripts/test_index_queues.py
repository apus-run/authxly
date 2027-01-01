import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from check_index_queues import check_sqlite


class IndexQueueGate(unittest.TestCase):
    name = "index/client/v1/" + "a" * 64

    def test_sqlite_collision(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "queues.db"
            db = sqlite3.connect(path)
            try:
                for table in ("jobs", "order"):
                    db.execute(f"CREATE TABLE custom_{table} (ns TEXT, q TEXT)")
                for table in ("jobs", "order"):
                    db.execute(f"INSERT INTO custom_{table} VALUES ('another',?)", (self.name,))
                    db.commit()
                    before = path.read_bytes()
                    with self.assertRaisesRegex(ValueError, table):
                        check_sqlite(path, "custom")
                    self.assertEqual(path.read_bytes(), before)
                    db.execute(f"UPDATE custom_{table} SET q='index/host'")
                    db.commit()
                    check_sqlite(path, "custom")
            finally:
                db.close()

    def test_exported_inventories(self):
        with tempfile.TemporaryDirectory() as work:
            config, source = Path(work) / "config", Path(work) / "inventory"
            script = Path(__file__).with_name("check_index_queues.py")
            for flag, names, configured, blocked in (
                ("--queues", [], [self.name], True),
                ("--queues", [self.name], [], True),
                ("--queues", [self.name + "0", self.name[:-1] + "A"], ["index/host"], False),
                ("--redis-keys", ["{prefix:}:q:80:" + self.name], [], True),
                ("--redis-keys", ["{p:abcd}:q:80:" + self.name + ":order"], [], True),
                ("--redis-keys", ["{p:}:q:86:" + self.name + ":ready"], [], False),
            ):
                with self.subTest(flag=flag, names=names):
                    config.write_text(json.dumps(configured))
                    source.write_text(json.dumps(names))
                    result = subprocess.run([sys.executable, script, "--config", config, flag, source],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2 if blocked else 0, result.stderr)
                    if blocked:
                        self.assertIn("reserved client index queue", result.stderr)


if __name__ == "__main__":
    unittest.main()
