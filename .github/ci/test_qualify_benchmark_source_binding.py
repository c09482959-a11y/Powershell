"""Regression controls for the actual native BenchmarkDotNet source paths."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import qualify

class RealBenchmarkRunnerContracts(unittest.TestCase):
    def exercise(self, ratio=1.1, missing_runner=False):
        with tempfile.TemporaryDirectory(prefix="wsh-benchmark-sourcebound-") as temp:
            root=Path(temp)/"NativeDotNet"
            baseline=Path(temp)/"Baseline"/"NativeDotNet"
            results=Path(temp)/"results"
            runner=root/"tests"/"Hardening.Benchmarks"
            workloads=root/"tests"/"Hardening.BenchmarkWorkloads"
            runner.mkdir(parents=True)
            workloads.mkdir(parents=True)
            baseline.mkdir(parents=True)
            (workloads/"Hardening.BenchmarkWorkloads.csproj").write_text("<Project/>",encoding="utf-8")
            (workloads/"NativeBenchmarks.cs").write_text("// inert",encoding="utf-8")
            if not missing_runner:
                (runner/"Hardening.Benchmarks.csproj").write_text("<Project/>",encoding="utf-8")
                (runner/"Program.cs").write_text("// inert",encoding="utf-8")
            calls=[]
            def fake_run(*args,**kwargs):
                calls.append(args)
                project=Path(args[args.index("--project")+1] if "--project" in args else args[2])
                self.assertTrue(project.is_file())
                self.assertEqual("Hardening.Benchmarks.csproj",project.name)
                if args[1]=="run":
                    target=Path(args[args.index("--artifacts")+1])
                    target.mkdir(parents=True)
                    multiplier=ratio if target.name=="bench-candidate" else 1.
                    (target/"inert-report-full.json").write_text(json.dumps({"Benchmarks":[
                        {"Method":"A","Statistics":{"Mean":100*multiplier}},
                        {"Method":"B","Statistics":{"Mean":200*multiplier}}
                    ]}),encoding="utf-8")
            with mock.patch.object(qualify,"ROOT",root),mock.patch.object(qualify,"RESULTS",results),mock.patch.object(qualify,"prepare_baseline",return_value=baseline),mock.patch.object(qualify,"run",side_effect=fake_run):
                if missing_runner:
                    with self.assertRaises((FileNotFoundError,RuntimeError)):
                        qualify.benchmarks()
                elif ratio>1.2:
                    with self.assertRaisesRegex(RuntimeError,"performance regression"):
                        qualify.benchmarks()
                else:
                    qualify.benchmarks()
                    report=json.loads((results/"benchmark-comparison.json").read_text(encoding="utf-8"))
                    self.assertEqual(1.2,report["provisional_threshold"])
                    self.assertEqual({"A","B"},set(report["ratios"]))
                    self.assertEqual(4,len(calls))
                    self.assertTrue((baseline/"tests/Hardening.Benchmarks/Program.cs").is_file())
    def test_real_executable_runner_selected_for_reference_and_candidate(self):
        self.exercise()
    def test_over_twenty_percent_regression_still_rejected(self):
        self.exercise(ratio=1.3)
    def test_missing_real_runner_fails_closed(self):
        self.exercise(missing_runner=True)
