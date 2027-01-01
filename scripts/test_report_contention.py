from pathlib import Path
import tempfile
import unittest

from report_contention import add_write_metrics, read


class ContentionReport(unittest.TestCase):
    def test_write_units(self):
        row = {"success": 1000, "retries": 600,
               "subject-index-retries": 500, "client-index-retries": 300, "session-index-retries": 100,
               "kv-writes": 12000, "kv-bytes": 2100000, "index-writes": 7000, "index-bytes": 703000,
               "all-kv-writes": 19200, "all-kv-bytes": 3320000}
        add_write_metrics(row, "exchange")
        self.assertEqual(row["subject-index-retries/100requests"], 5)
        self.assertEqual(row["session-index-retries/100requests"], 1)
        self.assertEqual(row["kv-writes/success"], 12)
        self.assertEqual(row["index-bytes/success"], 703)
        self.assertEqual(row["all-kv-writes/success"], 19.2)
        # One approval observed an unchanged session and skipped both writes.
        add_write_metrics({**row, "kv-writes": 13998}, "approve")
        for writes in (11998, 13999, 14002):
            with self.subTest(writes=writes), self.assertRaises(ValueError):
                add_write_metrics({**row, "kv-writes": writes}, "approve")
        for name, bad in (("success", 0), ("client-index-retries", 601),
                          ("all-kv-writes", 11000), ("index-writes", 6999)):
            with self.subTest(field=name), self.assertRaises(ValueError):
                add_write_metrics({**row, name: bad}, "exchange")

    def test_archive_validation(self):
        raw = (Path(__file__).resolve().parents[1] / "docs/benchmarks/v1.1.0-contention.txt").read_text()
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "archive"
            path.write_text(raw)
            self.assertEqual(len(read(path, "after")), 180)
            with self.assertRaises(ValueError):
                read(path, "after", measured=True)
            for bad in (raw.replace("after_2.txt", "after_1.txt", 1),
                        raw.replace("PASS", "--- FAIL: sub-benchmark\nPASS", 1),
                        raw + "# unknown_approve_after_1.txt\nPASS\n",
                        raw.replace("PASS", "", 1), raw.replace("after_1.txt", "before_1.txt", 1)):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    read(path, "after")
