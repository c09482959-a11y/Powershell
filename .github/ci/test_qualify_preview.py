"""Independent adversarial proof of three-executable source-bound preview verification."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


class PreviewContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original_cwd=Path.cwd()
        cls.tmp=tempfile.TemporaryDirectory(prefix="REV016_W1169_preview_contract_")
        cls.home=Path(cls.tmp.name)
        cls.ci=cls.home/".github"/"ci"
        cls.ci.mkdir(parents=True)
        (cls.ci/"qualify.py").write_bytes(Path(__file__).with_name("qualify.py").read_bytes())
        cls.root=cls.home/"NativeDotNet"
        cls.root.mkdir()
        cls.source={
           "src/Hardening.Domain/Resources/Catalog.json":b"[]",
           "src/Hardening.Domain/Resources/RuleHelp.json":b'{"Schema":2}',
           "src/Hardening.Domain/Policy.cs":b"class Policy {}",
           "src/Hardening.Desktop/MainWindow.xaml":b"<Window />",
           "Directory.Build.props":b"<Project />",
        }
        for name,contents in cls.source.items():
            path=cls.root/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(contents)
        cls.preview=cls.root/"qualification-results"/"preview"
        cls.preview.mkdir(parents=True)
        cls.files={
           "GUI/WindowsSecurityHardening.Preview.exe":b"MZgui",
           "Broker/WindowsSecurityHardening.Broker.exe":b"MZbroker",
           "Recovery/WindowsSecurityHardening.RecoveryInspector.exe":b"MZrecovery",
        }
        for name,data in cls.files.items():
            path=cls.preview/name
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
        cls.manifest=cls.root/"qualification-results"/"preview-manifest.json"
        spec=importlib.util.spec_from_file_location("w1169_verified_preview",cls.ci/"qualify.py")
        cls.module=importlib.util.module_from_spec(spec)
        assert spec.loader
        spec.loader.exec_module(cls.module)
        cls.github_sha=os.environ.pop("GITHUB_SHA",None)

    @classmethod
    def tearDownClass(cls):
        if cls.github_sha is not None:os.environ["GITHUB_SHA"]=cls.github_sha
        os.chdir(cls.original_cwd)
        cls.tmp.cleanup()

    def setUp(self):
        for name,data in self.source.items():(self.root/name).write_bytes(data)
        for name,data in self.files.items():(self.preview/name).write_bytes(data)
        self.new=[]
        self.payload={
           "status":"ENGINEERING_PREVIEW_UNQUALIFIED_NOT_RELEASED",
           "gitCommit":None,
           "sourceFilesSha256":self.module.native_source_checksums(self.root),
           "catalogSha256":hashlib.sha256(self.source["src/Hardening.Domain/Resources/Catalog.json"]).hexdigest(),
           "files":[{"path":name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()} for name,b in self.files.items()],
        }
        self.save()

    def tearDown(self):
        for p in self.new:
            if p.is_file():p.unlink()

    def save(self):self.manifest.write_text(json.dumps(self.payload),encoding="utf-8")

    def test_valid_complete_three_executables(self):self.module.verify_preview()

    def test_recovery_executable_missing_in_manifest(self):
        self.payload["files"]=self.payload["files"][:2];self.save()
        with self.assertRaisesRegex(RuntimeError,"Recovery"):self.module.verify_preview()

    def test_broker_executable_removed_from_disk(self):
        (self.preview/"Broker/WindowsSecurityHardening.Broker.exe").unlink()
        with self.assertRaises(Exception):self.module.verify_preview()

    def test_corrupt_gui_binary_detected(self):
        (self.preview/"GUI/WindowsSecurityHardening.Preview.exe").write_bytes(b"MZforged")
        with self.assertRaisesRegex(RuntimeError,"digest"):self.module.verify_preview()

    def test_unlisted_executable_rejected(self):
        p=self.preview/"Extra"/"unlisted.dll";p.parent.mkdir()
        p.write_bytes(b"forged");self.new.append(p)
        with self.assertRaisesRegex(RuntimeError,"unmanifested"):self.module.verify_preview()

    def test_duplicate_manifest_identity_denied(self):
        self.payload["files"].append(dict(self.payload["files"][0]));self.save()
        with self.assertRaisesRegex(RuntimeError,"Duplicate"):self.module.verify_preview()

    def test_preview_path_traversal_denied(self):
        self.payload["files"][0]["path"]="../escape";self.save()
        with self.assertRaisesRegex(RuntimeError,"Invalid"):self.module.verify_preview()

    def test_missing_source_member_fails(self):
        self.payload["sourceFilesSha256"].pop("src/Hardening.Domain/Policy.cs");self.save()
        with self.assertRaisesRegex(RuntimeError,"source"):self.module.verify_preview()

    def test_modified_rule_help_content_fails(self):
        (self.root/"src/Hardening.Domain/Resources/RuleHelp.json").write_bytes(b"{}")
        with self.assertRaisesRegex(RuntimeError,"source"):self.module.verify_preview()

    def test_modified_directory_props_fails(self):
        (self.root/"Directory.Build.props").write_bytes(b"<Modified />")
        with self.assertRaisesRegex(RuntimeError,"source"):self.module.verify_preview()

    def test_catalog_digest_mismatch_fails(self):
        self.payload["catalogSha256"]="0"*64;self.save()
        with self.assertRaisesRegex(RuntimeError,"catalog"):self.module.verify_preview()

    def test_release_status_forgery_fails(self):
        self.payload["status"]="RELEASE";self.save()
        with self.assertRaisesRegex(RuntimeError,"release"):self.module.verify_preview()

    def test_wrong_hosted_sha_denied(self):
        os.environ["GITHUB_SHA"]="a"*40
        try:
            with self.assertRaisesRegex(RuntimeError,"commit"):self.module.verify_preview()
        finally:del os.environ["GITHUB_SHA"]


if __name__=="__main__":unittest.main(verbosity=2)
