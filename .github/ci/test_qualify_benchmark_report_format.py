"""Native BenchmarkDotNet 0.15.8 exports compressed full JSON reports."""
import json
from pathlib import Path
import tempfile
import unittest
import qualify

class BenchmarkMeasuredJsonReports(unittest.TestCase):
    def fixture(self, root, names=("LoadCatalog","SelectMaximal"), suffix="-report-full-compressed.json", bad_mean="DEFAULT_MEAN"):
        dest=root/"results"
        dest.mkdir(parents=True,exist_ok=True)
        records=[{"Method":name,"Statistics":{"Mean": 200.0 if bad_mean == "DEFAULT_MEAN" else bad_mean}} for name in names]
        (dest/("NativeBenchmarks"+suffix)).write_text(json.dumps({"Benchmarks":records}),encoding="utf-8")

    def test_compressed_full_report_two_measured_methods(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.fixture(root)
            values=qualify.measured_benchmark_means(root,"reference")
            self.assertEqual({"LoadCatalog":200.0,"SelectMaximal":200.0},values)

    def test_legacy_full_report_still_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.fixture(root,suffix="-report-full.json")
            self.assertEqual(2,len(qualify.measured_benchmark_means(root,"candidate")))

    def test_two_full_reports_cannot_double_count(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.fixture(root)
            self.fixture(root,suffix="-report-full.json")
            with self.assertRaisesRegex(RuntimeError,"population"):
                qualify.measured_benchmark_means(root,"candidate")

    def test_duplicate_measured_methods_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.fixture(root,names=("A","A"))
            with self.assertRaisesRegex(RuntimeError,"Duplicate"):
                qualify.measured_benchmark_means(root,"reference")

    def test_missing_method_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.fixture(root,names=("A",))
            with self.assertRaisesRegex(RuntimeError,"both measured"):
                qualify.measured_benchmark_means(root,"reference")

    def test_nonfinite_or_nonpositive_means_denied(self):
        for value in (0.0,-1.0,float("nan"),float("inf"),None,False):
            with self.subTest(mean=value), tempfile.TemporaryDirectory() as temp:
                root=Path(temp);self.fixture(root,bad_mean=value)
                with self.assertRaisesRegex(RuntimeError,"nonfinite|nonpositive|Missing"):
                    qualify.measured_benchmark_means(root,"reference")
