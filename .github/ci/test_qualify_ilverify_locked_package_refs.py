"""Exact locked managed Windows ILVerify references, including failure controls."""
import json
from pathlib import Path
import tempfile
import unittest
import qualify

class LockedIlverifyReferences(unittest.TestCase):
    def fixture(self, base, wrong_version=False, missing_binary=False):
        native=base/"NativeDotNet"
        path=native/"src/Hardening.Windows/packages.lock.json"
        path.parent.mkdir(parents=True)
        lock={"dependencies":{"net10.0-windows7.0":{
          "System.Management":{"resolved":"10.0.14","dependencies":{"System.CodeDom":"10.0.14"}},
          "System.CodeDom":{"resolved":"10.0.15" if wrong_version else "10.0.14"}
        }}}
        path.write_text(json.dumps(lock),encoding="utf-8")
        packages=base/"nuget"
        for name in ("System.Management","System.CodeDom"):
            if name=="System.CodeDom" and missing_binary:continue
            f=packages/name.casefold()/"10.0.14"/"lib/net10.0"/(name+".dll")
            f.parent.mkdir(parents=True)
            f.write_bytes(b"inert dll placeholder")
        return native,packages
    def test_exact_lockfile_population_includes_two_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            native,packages=self.fixture(Path(tmp))
            refs=qualify.locked_windows_ilverify_references(native,packages)
            self.assertEqual(["System.Management.dll","System.CodeDom.dll"],[p.name for p in refs])
    def test_missing_locked_dll_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            native,packages=self.fixture(Path(tmp),missing_binary=True)
            with self.assertRaisesRegex(RuntimeError,"not restored"):
                qualify.locked_windows_ilverify_references(native,packages)
    def test_mismatched_transitive_lock_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            native,packages=self.fixture(Path(tmp),wrong_version=True)
            with self.assertRaises(RuntimeError):
                qualify.locked_windows_ilverify_references(native,packages)
