"""Exact SDK/MSBuild toolset and source-pinned JetBrains CI inspection contracts."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class JetBrainsToolsetContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.start=Path.cwd()
        cls.tmp=tempfile.TemporaryDirectory(prefix="W1187_JB_TOOLSET_")
        cls.home=Path(cls.tmp.name)
        cls.ci=cls.home/".github"/"ci"
        cls.ci.mkdir(parents=True)
        (cls.ci/"qualify.py").write_bytes(Path(__file__).with_name("qualify.py").read_bytes())
        cls.native=cls.home/"NativeDotNet"
        cls.native.mkdir()
        cls.version="10.0.204"
        cls.config=cls.native/"global.json"
        cls.config.write_text('{"sdk":{"version":"10.0.204","rollForward":"disable"}}',encoding="utf-8")
        cls.root_sdk=cls.home/"sdk"
        cls.msbuild=cls.root_sdk/cls.version/"MSBuild.dll"
        cls.msbuild.parent.mkdir(parents=True)
        cls.msbuild.write_bytes(b"MSBuild-fixture")
        cls.shim=cls.native/".ci-tools"/"jb.exe"
        cls.shim.parent.mkdir(parents=True)
        cls.original_shim=b"synthetic_jetbrains_pin_contract_fixture_not_executable"
        cls.shim.write_bytes(cls.original_shim)
        spec=importlib.util.spec_from_file_location("w1187_pinned_qualify",cls.ci/"qualify.py")
        cls.mod=importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(cls.mod)
        cls.production_pin=cls.mod.JETBRAINS_WINDOWS_SHA256
        assert cls.production_pin=="2062acc459ac20fc1ef3e37db47c3480746cda78abef9245da3eff760a16a187"
        cls.mod.JETBRAINS_WINDOWS_SHA256=hashlib.sha256(cls.original_shim).hexdigest()

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.start)
        cls.tmp.cleanup()

    def setUp(self):
        self.config.write_text('{"sdk":{"version":"10.0.204","rollForward":"disable"}}',encoding="utf-8")
        self.shim.write_bytes(self.original_shim)
        self.msbuild.write_bytes(b"MSBuild-fixture")

    def list_sdk(self,content=None):
        return subprocess.CompletedProcess(["dotnet","--list-sdks"],0,stdout=content or f"{self.version} [{self.root_sdk}]\n",stderr="")

    def test_production_pin_preserved_by_hermetic_fixture(self):
        self.assertEqual(self.production_pin,"2062acc459ac20fc1ef3e37db47c3480746cda78abef9245da3eff760a16a187")
        self.assertNotEqual(self.production_pin,hashlib.sha256(self.original_shim).hexdigest())

    def test_exact_sdk_toolset_resolved(self):
        with patch.object(self.mod.subprocess,"run",return_value=self.list_sdk()):
            ver,path=self.mod.pinned_dotnet_msbuild_toolset()
        self.assertEqual(self.version,ver)
        self.assertEqual(path,self.msbuild.resolve())

    def test_roll_forward_not_accepted(self):
        self.config.write_text('{"sdk":{"version":"10.0.204","rollForward":"latestMajor"}}',encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError,"roll-forward"):self.mod.pinned_dotnet_msbuild_toolset()

    def test_mismatched_sdk_version_rejected(self):
        self.config.write_text('{"sdk":{"version":"10.0.205","rollForward":"disable"}}',encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError,"10.0.204"):self.mod.pinned_dotnet_msbuild_toolset()

    def test_implicit_visual_studio_sdk_rejected(self):
        with patch.object(self.mod.subprocess,"run",return_value=self.list_sdk("10.0.203 [C:\\Temp\\SDK]\n")):
            with self.assertRaisesRegex(RuntimeError,"unavailable"):self.mod.pinned_dotnet_msbuild_toolset()

    def test_ambiguous_sdk_paths_rejected(self):
        text=f"{self.version} [{self.root_sdk}]\n{self.version} [{self.root_sdk}]\n"
        with patch.object(self.mod.subprocess,"run",return_value=self.list_sdk(text)):
            with self.assertRaisesRegex(RuntimeError,"ambiguous"):self.mod.pinned_dotnet_msbuild_toolset()

    def test_missing_msbuild_dll_rejected(self):
        self.msbuild.unlink()
        with patch.object(self.mod.subprocess,"run",return_value=self.list_sdk()):
            with self.assertRaisesRegex(RuntimeError,"MSBuild"):self.mod.pinned_dotnet_msbuild_toolset()

    def test_correct_installed_jetbrains_shim_reused_without_install(self):
        with patch.object(self.mod,"tool",side_effect=RuntimeError("should not reinstall")):
            p=self.mod.pinned_jetbrains_executable()
        self.assertEqual(p,self.shim)

    def test_corrupted_jetbrains_shim_rejected(self):
        self.shim.write_bytes(b"untrusted")
        with self.assertRaisesRegex(RuntimeError,"pin mismatch"):self.mod.pinned_jetbrains_executable()

    def test_cannot_silently_use_missing_jetbrains_shim(self):
        self.shim.unlink()
        with patch.object(self.mod,"tool",side_effect=RuntimeError("offline")):
            with self.assertRaisesRegex(RuntimeError,"offline"):self.mod.pinned_jetbrains_executable()

    def test_inspect_passes_exact_options_and_workload_setting(self):
        report=self.mod.RESULTS/"inspect.sarif"
        def mocked_run(args,**kwargs):
            self.assertIn("--no-build",args)
            self.assertIn("--no-updates",args)
            self.assertIn("--dotnetcoresdk=10.0.204",args)
            self.assertIn(f"--toolset-path={self.msbuild.resolve()}",args)
            self.assertEqual(kwargs["env"]["MSBuildEnableWorkloadResolver"],"false")
            report.write_text(json.dumps({"runs":[{"results":[{"level":"note"}]}]}),encoding="utf-8")
            return subprocess.CompletedProcess(args,0)
        with patch.object(self.mod,"restore"),patch.object(self.mod,"build"),patch.object(self.mod,"pinned_dotnet_msbuild_toolset",return_value=(self.version,self.msbuild.resolve())),patch.object(self.mod.subprocess,"run",side_effect=mocked_run):
            self.mod.inspect()


if __name__=="__main__":
    unittest.main(verbosity=2)
