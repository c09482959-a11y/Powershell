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
    def test_microsoft_framework_duplicate_prefers_desktop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            core = root/"NETCore/Microsoft.VisualBasic.dll"
            desktop = root/"WindowsDesktop/Microsoft.VisualBasic.dll"
            core.parent.mkdir(parents=True)
            desktop.parent.mkdir(parents=True)
            core.write_bytes(b"core")
            desktop.write_bytes(b"desktop")
            refs = qualify.compose_ilverify_references([core], [desktop], [], [])
            self.assertEqual(desktop, refs["microsoft.visualbasic.dll"])

    def test_pinned_system_management_assembly_conflict_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            framework = root/"Framework/System.Management.dll"
            pinned = root/"NuGet/System.Management.dll"
            framework.parent.mkdir(parents=True)
            pinned.parent.mkdir(parents=True)
            framework.write_bytes(b"framework")
            pinned.write_bytes(b"locked")
            with self.assertRaisesRegex(RuntimeError, "conflicting"):
                qualify.compose_ilverify_references([framework], [], [], [pinned])

    def test_exact_locked_codedom_package_supersedes_desktop_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            framework = root/"WindowsDesktop/System.CodeDom.dll"
            pinned = root/"nuget/system.codedom/10.0.14/lib/net10.0/System.CodeDom.dll"
            for path in (framework,pinned):
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(b"inert")
            result=qualify.compose_ilverify_references([], [framework], [], [pinned])
            self.assertEqual(pinned,result["system.codedom.dll"])

    def test_wrong_version_codedom_override_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            framework=root/"WindowsDesktop/System.CodeDom.dll"
            wrong=root/"nuget/system.codedom/10.0.15/lib/net10.0/System.CodeDom.dll"
            for f in (framework,wrong):
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_bytes(b"inert")
            with self.assertRaisesRegex(RuntimeError,"conflicting"):
                qualify.compose_ilverify_references([], [framework], [], [wrong])

    def test_duplicate_locked_codedom_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            ref=root/"nuget/system.codedom/10.0.14/lib/net10.0/System.CodeDom.dll"
            ref.parent.mkdir(parents=True)
            ref.write_bytes(b"inert")
            with self.assertRaisesRegex(RuntimeError,"Duplicate locked"):
                qualify.compose_ilverify_references([],[],[],[ref,ref])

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
