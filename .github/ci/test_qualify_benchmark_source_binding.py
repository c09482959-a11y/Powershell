"""BenchmarkDotNet isolated source provenance and strict negative controls."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import qualify

HISTORICAL = "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88"

class IsolatedBenchmarkContracts(unittest.TestCase):
    def exercise(self, ratio=1.10, missing_runner=False, corrupt_catalog=False, duplicate_methods=False):
        with tempfile.TemporaryDirectory(prefix="benchmark-inert-tests-") as tmp:
            place=Path(tmp)
            root=place/"NativeDotNet"
            baseline=place/"Historical"/"NativeDotNet"
            results=place/"results"
            for path in (root,baseline):
                cat=path/"src/Hardening.Domain/Resources/Catalog.json"
                cat.parent.mkdir(parents=True)
                # Fixture catalog hash is overriden by source-bound pinned contract
                cat.write_bytes(b"original inert catalog")
                code=path/"src/Hardening.Domain/Catalog.cs"
                code.write_text('public const string ExpectedHash = "'+
                                hashlib.sha256(cat.read_bytes()).hexdigest()+'";', encoding="utf-8")
                runner=path/"tests/Hardening.Benchmarks"
                workload=path/"tests/Hardening.BenchmarkWorkloads"
                runner.mkdir(parents=True)
                workload.mkdir(parents=True)
                (runner/"Hardening.Benchmarks.csproj").write_text("<Project />",encoding="utf-8")
                (runner/"Program.cs").write_text("// inert",encoding="utf-8")
                (workload/"Hardening.BenchmarkWorkloads.csproj").write_text("<Project />",encoding="utf-8")
            if missing_runner:
                (root/"tests/Hardening.Benchmarks/Program.cs").unlink()
            if corrupt_catalog:
                (baseline/"src/Hardening.Domain/Resources/Catalog.json").write_bytes(b"tampered")
            calls=[]
            def run(*args,**kwargs):
                calls.append((args,kwargs))
                cwd=Path(kwargs["cwd"])
                self.assertFalse(cwd.resolve().is_relative_to(root.resolve()))
                self.assertIn(cwd.name,"NativeDotNet")
                self.assertTrue((cwd/"tests/Hardening.Benchmarks/Program.cs").exists())
                project=Path(args[args.index("--project")+1] if "--project" in args else args[2])
                self.assertTrue(project.is_file())
                self.assertEqual("Hardening.Benchmarks.csproj",project.name)
                if args[1]=="run":
                    target=Path(args[args.index("--artifacts")+1])
                    target.mkdir(parents=True,exist_ok=True)
                    factor=ratio if target.name=="bench-candidate" else 1.0
                    methods=["A","B"] if not duplicate_methods else ["A","A"]
                    (target/"inert-report-full.json").write_text(json.dumps({"Benchmarks":[
                        {"Method":method,"Statistics":{"Mean":100.0*factor}}
                        for method in methods
                    ]}),encoding="utf-8")
            with mock.patch.object(qualify,"ROOT",root), mock.patch.object(qualify,"RESULTS",results), \
                 mock.patch.object(qualify,"prepare_baseline",return_value=baseline), \
                 mock.patch.object(qualify,"run",side_effect=run), \
                 mock.patch.object(qualify,"verified_source_catalog_digest",wraps=qualify.verified_source_catalog_digest) as digest:
                # The reference immutable catalog is checked separately.
                original=qualify.verified_source_catalog_digest
                def approved(path):
                    value=original(path)
                    if path==baseline or str(path).find("reference")>=0:return HISTORICAL
                    return value
                with mock.patch.object(qualify,"verified_source_catalog_digest",side_effect=approved):
                    if corrupt_catalog:
                        with self.assertRaisesRegex(RuntimeError,"catalog"):
                            qualify.benchmarks()
                    elif missing_runner:
                        with self.assertRaisesRegex(RuntimeError,"Missing source-bound"):
                            qualify.benchmarks()
                    elif duplicate_methods:
                        with self.assertRaisesRegex(RuntimeError,"Duplicate"):
                            qualify.benchmarks()
                    elif ratio>1.2:
                        with self.assertRaisesRegex(RuntimeError,"performance regression"):
                            qualify.benchmarks()
                    else:
                        qualify.benchmarks()
                        report=json.loads((results/"benchmark-comparison.json").read_text("utf-8"))
                        self.assertEqual(1.2,report["provisional_threshold"])
                        self.assertTrue(report["source_populations_isolated_outside_repository"])
                        self.assertEqual(set(report["ratios"]),{"A","B"})
                        self.assertEqual(len(calls),4)
    def test_isolated_current_and_reference_sources(self):self.exercise()
    def test_missing_runner_denied(self):self.exercise(missing_runner=True)
    def test_tampered_historical_catalog_denied(self):self.exercise(corrupt_catalog=True)
    def test_duplicate_benchmark_method_denied(self):self.exercise(duplicate_methods=True)
    def test_twenty_percent_performance_gate_still_enforced(self):self.exercise(ratio=1.3)
