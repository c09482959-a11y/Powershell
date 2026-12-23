"""Mutation-report admission rejects empty, surviving or stale/foreign mutant evidence."""
import json
from pathlib import Path
import tempfile
import unittest
import qualify


class ScopedStrykerAdmissionContracts(unittest.TestCase):
    @staticmethod
    def report(status="Killed", number=28, target="MutationEnvelopeInspector.cs",
               duplicate=False):
        mutants = [{"id": str(i), "status": "Killed"} for i in range(number)]
        if mutants:
            mutants[-1]["status"] = status
        if duplicate and len(mutants) > 1:
            mutants[-1]["id"] = mutants[0]["id"]
        return {"files": {target: {"mutants": mutants}}}

    def check(self, payload):
        with tempfile.TemporaryDirectory(prefix="hardening-mutation-report-") as path:
            report = Path(path) / "mutation-report.json"
            report.write_text(json.dumps(payload), encoding="utf-8")
            return qualify.verify_validator_mutation_report(report)

    def test_28_actual_killed_mutants_admitted_as_scoped_only(self):
        record = self.check(self.report())
        self.assertEqual(28, record["mutants_killed"])
        self.assertFalse(record["full_product_mutation_qualified"])

    def test_surviving_mutant_blocks_admission(self):
        with self.assertRaises(RuntimeError):
            self.check(self.report(status="Survived"))

    def test_ignored_and_compilation_error_mutants_cannot_substitute_for_tests(self):
        for status in ("Ignored", "CompileError"):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                self.check(self.report(status=status))

    def test_foreign_mutation_file_is_not_accepted(self):
        with self.assertRaises(RuntimeError):
            self.check(self.report(target="DifferentSafetyBoundary.cs"))

    def test_duplicate_mutant_identity_is_rejected(self):
        with self.assertRaises(RuntimeError):
            self.check(self.report(duplicate=True))

    def test_empty_zero_mutants_is_not_an_admissible_score(self):
        with self.assertRaises(RuntimeError):
            self.check(self.report(number=0))


if __name__ == "__main__":
    unittest.main()
