"""Fail-closed native broker CLI identity/denial contracts for CI qualification."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class BrokerCliContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_cwd=Path.cwd()
        cls.temp=tempfile.TemporaryDirectory(prefix="REV016_W1176_BROKER_")
        cls.home=Path(cls.temp.name)
        cls.root=cls.home/"NativeDotNet"
        cls.root.mkdir()
        cls.ci=cls.home/".github"/"ci"
        cls.ci.mkdir(parents=True)
        (cls.ci/"qualify.py").write_bytes(Path(__file__).with_name("qualify.py").read_bytes())
        catalog=cls.root/"src"/"Hardening.Domain"/"Resources"/"Catalog.json"
        catalog.parent.mkdir(parents=True)
        catalog.write_bytes(b'[]')
        cls.broker=cls.root/"src"/"Hardening.Broker"/"bin"/"Release"/"net10.0-windows"/"WindowsSecurityHardening.Broker.exe"
        cls.broker.parent.mkdir(parents=True)
        cls.broker.write_bytes(b"MZ")
        spec=importlib.util.spec_from_file_location("w1176_broker",cls.ci/"qualify.py")
        cls.mod=importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(cls.mod)

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.old_cwd)
        cls.temp.cleanup()

    def setUp(self):
        self.calls=[]
        self.broker.write_bytes(b"MZ")

    def simulated(self,argv,*,input=None,**kwargs):
        self.calls.append((argv,input))
        command=argv[1:]
        allowed=command==["--broker-self-check"]
        return subprocess.CompletedProcess(argv,0 if allowed else 3,stdout=b"disabled" if allowed else b"",stderr=b"" if allowed else b"unavailable")

    def test_all_eight_native_broker_cases_pass(self):
        with patch.object(self.mod.subprocess,"run",side_effect=self.simulated):
            self.mod.broker_cli_contract()
        self.assertEqual(8,len(self.calls))
        commands=[args[0][1:] for args in self.calls]
        self.assertIn(["--broker-self-check"],commands)
        self.assertIn(["--apply","R001"],commands)
        self.assertIn(["--reset","R001"],commands)
        for argv,data in self.calls:
            if argv[1:]==["--inspect-request-stdin"] and data and data.startswith(b"{") and len(data)>100:
                try:obj=json.loads(data)
                except json.JSONDecodeError:continue
                self.assertEqual({"OperationId","Action","CatalogHash","ControlIds"},set(obj))
                self.assertIn(obj["Action"],("Apply","Reset"))
                self.assertEqual(["R001"],obj["ControlIds"])

    def test_wrong_broker_path_refused(self):
        self.broker.unlink()
        with self.assertRaisesRegex(RuntimeError,"broker executable"):self.mod.broker_cli_contract()

    def test_false_apply_success_refused(self):
        def wrong(argv,**kw):
            result=self.simulated(argv,**kw)
            if argv[1:]==["--inspect-request-stdin"] and kw.get("input",b"").find(b'"Action": "Apply"')>=0:
                result.returncode=0
            return result
        with patch.object(self.mod.subprocess,"run",side_effect=wrong):
            with self.assertRaisesRegex(RuntimeError,"Broker"):self.mod.broker_cli_contract()

    def test_missing_denial_stderr_refused(self):
        def wrong(argv,**kw):
            result=self.simulated(argv,**kw)
            if result.returncode==3:result.stderr=b""
            return result
        with patch.object(self.mod.subprocess,"run",side_effect=wrong):
            with self.assertRaisesRegex(RuntimeError,"denial"):self.mod.broker_cli_contract()

    def test_replayed_request_text_in_stderr_refused(self):
        def wrong(argv,**kw):
            result=self.simulated(argv,**kw)
            if result.returncode==3:result.stderr=b"unavailable R001"
            return result
        with patch.object(self.mod.subprocess,"run",side_effect=wrong):
            with self.assertRaisesRegex(RuntimeError,"caller"):self.mod.broker_cli_contract()

    def test_denied_stdout_leak_refused(self):
        def wrong(argv,**kw):
            result=self.simulated(argv,**kw)
            if result.returncode==3:result.stdout=b"not a diagnostic channel"
            return result
        with patch.object(self.mod.subprocess,"run",side_effect=wrong):
            with self.assertRaisesRegex(RuntimeError,"stdout"):self.mod.broker_cli_contract()

    def test_empty_self_check_disclaimer_refused(self):
        def wrong(argv,**kw):
            result=self.simulated(argv,**kw)
            if result.returncode==0:result.stdout=b""
            return result
        with patch.object(self.mod.subprocess,"run",side_effect=wrong):
            with self.assertRaisesRegex(RuntimeError,"self-check"):self.mod.broker_cli_contract()


if __name__=="__main__":unittest.main(verbosity=2)
