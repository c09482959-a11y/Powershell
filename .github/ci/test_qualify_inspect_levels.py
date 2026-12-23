"""REV016 fail-closed JetBrains SARIF level and source-bound quality gate."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class InspectSeverityContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.initial_cwd=Path.cwd()
        cls.tmp=tempfile.TemporaryDirectory(prefix="W1181_JB_SEVERITY_")
        cls.home=Path(cls.tmp.name)
        cls.ci=cls.home/".github"/"ci"
        cls.ci.mkdir(parents=True)
        (cls.ci/"qualify.py").write_bytes(Path(__file__).with_name("qualify.py").read_bytes())
        cls.native=cls.home/"NativeDotNet"
        cls.native.mkdir()
        spec=importlib.util.spec_from_file_location("w1181_ci",cls.ci/"qualify.py")
        cls.mod=importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(cls.mod)
        cls.report=cls.native/"qualification-results"/"inspect.sarif"

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.initial_cwd)
        cls.tmp.cleanup()

    def setUp(self):
        self.contents={"runs":[{"results":[{"level":"note","ruleId":"InternalInformation"} for _ in range(25)]}]}

    def inspect(self):
        self.report.write_text(json.dumps(self.contents),encoding="utf-8")
        with patch.object(self.mod,"restore"), patch.object(self.mod,"build"), \
                patch.object(self.mod,"pinned_jetbrains_executable",return_value=Path("jb.exe")), \
                patch.object(self.mod,"pinned_dotnet_msbuild_toolset",return_value=("10.0.204",Path("MSBuild.dll"))), \
                patch.object(self.mod.subprocess,"run",return_value=__import__("subprocess").CompletedProcess(["jb"],0)):
            return self.mod.inspect()

    def test_25_informational_notes_accepted(self):
        self.inspect()

    def test_warning_rejected(self):
        self.contents["runs"][0]["results"].append({"level":"warning"})
        with self.assertRaisesRegex(RuntimeError,"warning"):self.inspect()

    def test_error_rejected(self):
        self.contents["runs"][0]["results"].append({"level":"error"})
        with self.assertRaisesRegex(RuntimeError,"error"):self.inspect()

    def test_unknown_severity_rejected(self):
        self.contents["runs"][0]["results"].append({"level":"hostile"})
        with self.assertRaisesRegex(RuntimeError,"unknown"):self.inspect()

    def test_no_results_allowed_without_never_run(self):
        self.contents={"runs":[{"results":[]}]}
        self.inspect()

    def test_empty_runs_rejected(self):
        self.contents={"runs":[]}
        with self.assertRaisesRegex(RuntimeError,"no analysis runs"):self.inspect()

    def test_malformed_results_rejected(self):
        self.contents={"runs":[{"results":{}}]}
        with self.assertRaisesRegex(RuntimeError,"malformed"):self.inspect()

    def test_invalid_top_level_report_rejected(self):
        self.contents=["not a SARIF object"]
        with self.assertRaisesRegex(RuntimeError,"malformed"):self.inspect()

    def test_unknown_missing_level_rejected(self):
        self.contents={"runs":[{"results":[{"ruleId":"MissingLevel"}]}]}
        with self.assertRaisesRegex(RuntimeError,"unknown"):self.inspect()


if __name__=="__main__":
    unittest.main(verbosity=2)
