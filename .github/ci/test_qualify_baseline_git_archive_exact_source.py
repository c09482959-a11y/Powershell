"""Original archived Git catalog must remain byte-exact on Windows checkout."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile
import qualify

PIN = "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88"

class HistoricalBaselineSourceArchiveContracts(unittest.TestCase):
    def exercise(self, tampered=False):
        original=qualify.ROOT/"src/Hardening.Domain/Resources/Catalog.json"
        contents=original.read_bytes()
        self.assertEqual(PIN, hashlib.sha256(contents).hexdigest())
        with tempfile.TemporaryDirectory(prefix="wsh-git-archive-contract-") as temp:
            root=Path(temp)/"NativeDotNet"
            root.mkdir(parents=True)
            results=Path(temp)/"results"
            results.mkdir()
            calls=[]
            def fake_run(*args,**kwargs):
                calls.append(tuple(str(x) for x in args))
                if "archive" not in args:return
                self.assertIn("core.autocrlf=false",args)
                self.assertIn("core.eol=lf",args)
                output=next(x for x in args if isinstance(x,str) and x.startswith("--output="))[9:]
                raw=(contents.replace(b"\n",b"\r\n") if tampered else contents)
                with zipfile.ZipFile(output,"w") as z:
                    z.writestr("NativeDotNet/src/Hardening.Domain/Resources/Catalog.json",raw)
            with mock.patch.object(qualify,"ROOT",root), \
                 mock.patch.object(qualify,"RESULTS",results), \
                 mock.patch.object(qualify,"run",side_effect=fake_run):
                if tampered:
                    with self.assertRaisesRegex(RuntimeError,"baseline catalog"):
                        qualify.prepare_baseline()
                else:
                    path=qualify.prepare_baseline()
                    self.assertEqual(contents,(path/"src/Hardening.Domain/Resources/Catalog.json").read_bytes())
            self.assertEqual(2,len(calls))
    def test_archive_has_exact_committed_lf_catalog_bytes(self):
        self.exercise()
    def test_crlf_archive_is_not_treated_as_qualified_original(self):
        self.exercise(tampered=True)
