"""Adversarial tests of source-identity, independent shard, and evidence completeness."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from result_reconciler import reconcile, ReconcileError

HEAD = "a" * 40
SOURCE = "b" * 64


class HostedResultIntakeContracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="W1065_hosted_ingest_")
        self.path = Path(self.tmp.name)
        self.flow = self.path / "workflow.yml"
        self.flow.write_text("name: qualified\non:\n  workflow_dispatch:\njobs:\n  build:\n    runs-on: windows-latest\n  security:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        self.results = self.path / "results"
        self.results.mkdir()
        self.manifest = self.path / "manifest.json"
        self.spec = {"schema":1,"lanes":["PRIMARY","IDENTICAL"],"head_sha":HEAD,
                     "source_manifest_sha256":SOURCE,"workflow_sha256":self.sha(self.flow),
                     "expected_jobs":["build","security"],"run_ids":{"PRIMARY":17,"IDENTICAL":18}}
        self.manifest.write_text(json.dumps(self.spec))
        for lane, run in (("PRIMARY",17),("IDENTICAL",18)):
            for job in ("build","security"):
                proof = self.results / f"{lane}__{job}.txt"
                proof.write_text("fixture:"+lane+":"+job)
                rec = {"schema":1,"lane":lane,"job":job,"run_id":run,
                       "head_sha":HEAD,"source_manifest_sha256":SOURCE,
                       "workflow_sha256":self.spec["workflow_sha256"],
                       "expected_count":10,"passed_count":10,"failed_count":0,"skipped_count":0,
                       "actionable_findings":0,"status":"completed","conclusion":"success","exit_code":0,
                       "artifact_name":proof.name,"artifact_sha256":self.sha(proof)}
                (self.results / f"{lane}__{job}.json").write_text(json.dumps(rec))

    @staticmethod
    def sha(f):
        return hashlib.sha256(f.read_bytes()).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_jobs_complete_remain_untrusted_until_github_authenticated(self):
        report = reconcile(self.manifest,self.flow,self.results)
        self.assertEqual("COMPLETE_UNTRUSTED",report["structural_readiness"])
        self.assertEqual(4,len(report["results"]))
        self.assertFalse(report["hosted_authenticated"])
        self.assertFalse(report["release_authorized"])

    def test_missing_job_is_blocker(self):
        (self.results/"IDENTICAL__security.json").unlink()
        report=reconcile(self.manifest,self.flow,self.results)
        self.assertFalse(report["complete"])
        self.assertIn("MISSING",[x["state"] for x in report["results"]])

    def test_foreign_digest_is_quarantined(self):
        p=self.results/"PRIMARY__build.json"
        record=json.loads(p.read_text())
        record["head_sha"]="c"*40
        p.write_text(json.dumps(record))
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])

    def test_artifact_mutation_is_quarantined(self):
        (self.results/"PRIMARY__build.txt").write_text("tampered")
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])

    def test_duplicate_json_field_is_quarantined(self):
        p=self.results/"PRIMARY__build.json"
        data=p.read_text()
        p.write_text(data[:-1]+', "schema": 1}')
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])

    def test_unknown_job_record_fails_closed(self):
        (self.results/"PRIMARY__unexpected.json").write_text("{}")
        with self.assertRaisesRegex(ReconcileError,"foreign"):
            reconcile(self.manifest,self.flow,self.results)

    def test_modified_workflow_sha_is_rejected(self):
        self.flow.write_text(self.flow.read_text()+"\n# stale")
        with self.assertRaisesRegex(ReconcileError,"pinned"):
            reconcile(self.manifest,self.flow,self.results)

    def test_one_lane_cannot_impersonate_other_run(self):
        p=self.results/"IDENTICAL__build.json"
        x=json.loads(p.read_text())
        x["run_id"]=17
        p.write_text(json.dumps(x))
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])

    def test_unreconciled_skips_and_findings_are_blockers(self):
        p=self.results/"PRIMARY__security.json"
        x=json.loads(p.read_text())
        x["skipped_count"]=1
        x["actionable_findings"]=1
        p.write_text(json.dumps(x))
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])

    def test_false_success_with_test_denominator_mismatch_is_blocked(self):
        p=self.results/"PRIMARY__security.json"
        x=json.loads(p.read_text())
        x["passed_count"]=9
        p.write_text(json.dumps(x))
        self.assertFalse(reconcile(self.manifest,self.flow,self.results)["complete"])


    def test_boolean_manifest_schema_cannot_impersonate_integer(self):
        self.spec["schema"] = True
        self.manifest.write_text(json.dumps(self.spec))
        with self.assertRaises(ReconcileError):
            reconcile(self.manifest, self.flow, self.results)

    def test_boolean_job_schema_is_quarantined(self):
        p = self.results / "PRIMARY__build.json"
        data = json.loads(p.read_text())
        data["schema"] = True
        p.write_text(json.dumps(data))
        self.assertFalse(reconcile(self.manifest, self.flow, self.results)["complete"])

    def test_nonfinite_manifest_json_constant_rejected(self):
        self.manifest.write_text(self.manifest.read_text()[:-1] + ', "untrusted": NaN}')
        with self.assertRaises(ReconcileError):
            reconcile(self.manifest, self.flow, self.results)

    def test_nonfinite_job_json_constant_quarantined(self):
        p = self.results / "PRIMARY__build.json"
        p.write_text(p.read_text()[:-1] + ', "untrusted": Infinity}')
        report = reconcile(self.manifest, self.flow, self.results)
        self.assertFalse(report["complete"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
