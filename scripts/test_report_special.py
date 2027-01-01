from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from report_special import batches, parse, validate


class SpecialReport(unittest.TestCase):
    def test_matrix(self):
        groups = list(batches())
        self.assertEqual(len({k for k, _, _ in groups}), len(groups))
        self.assertEqual(sum(len(names)*n for _, names, n in groups), 3004)

    def test_incomplete_fault_batch(self):
        name = "BenchmarkAdmissionFaults/redis-4"
        data = (f"# redis_faults_1.txt\n{name} 10000 5000 canceled 5000 timeouts "
                "10000 no-callback 1 fallback 1 unknown 1.002 fallback-s\nPASS\n")
        with tempfile.TemporaryDirectory() as work, patch("report_special.batches", return_value=[
                ("redis_faults", {name}, 1)]):
            source = Path(work) / "raw.txt"
            source.write_text(data)
            self.assertEqual(len(parse(source)), 1)
            for change in (data+data, data.replace("PASS", "SKIP"), data.replace("PASS", ""),
                           data.replace("5000 canceled", "4999 canceled"), data.replace("10000 ", "50 ", 1)):
                source.write_text(change)
                with self.assertRaises(ValueError):
                    parse(source)

    def test_process_totals(self):
        name = "BenchmarkTopology/mysql/p2/B4-16"
        m = {"success": 9800, "conflicts": 200, "p99-us": 18, "success/s": 10,
             "p0-conflicts": 110, "p1-conflicts": 90, "p0-workers": 8, "p1-workers": 8}
        self.assertTrue(validate("mysql_p2", name, m))
        for k in ("p1-workers", "p0-conflicts"):
            self.assertFalse(validate("mysql_p2", name, {**m, k: m[k]+1}))
