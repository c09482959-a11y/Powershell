"""Fail-closed CI admission for Coyote actor scheduling and fault detectors."""
import json
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import qualify


def coyote_output(kind, corrupt=None):
    journal = kind.startswith("journal")
    negative = kind.endswith("negative")
    name = "journal-generation" if journal else "preset-selection"
    detector = "negative" if negative else "normal"
    count = 4 if negative else 400
    paths = 1 if negative else 100
    bugs = 1 if negative else 0
    if corrupt == "missing-negative" and negative:
        bugs = 0
    if corrupt == "fake-iteration" and not negative:
        return "Iteration #100\n"
    if corrupt == "wrong-identity" and journal:
        name = "preset-selection"
    text = json.dumps({"scenario": name, "detector": detector},
                      separators=(",", ":"))
    return (
        text + "\n"
        + f"COYOTE_CONTROLLED_OPERATIONS={count}\n"
        + f"COYOTE_EXPLORED_FAIR_PATHS={paths}\n"
        + f"COYOTE_FOUND_BUGS={bugs}\n"
    )


class CoyoteAdmissionContracts(unittest.TestCase):
    def exercise(self, corrupt=None):
        seen = []
        with tempfile.TemporaryDirectory(prefix="hardening-coyote-gate-") as temp:
            def fake_subprocess(command, **kwargs):
                suffix = command[-1]
                kind = {
                    "--negative-control": "preset-negative",
                    "--journal-admission": "journal",
                    "--journal-negative-control": "journal-negative",
                }.get(suffix, "preset")
                seen.append((kind, tuple(command)))
                output = coyote_output(kind, corrupt)
                if corrupt == "duplicate-metric" and kind == "preset":
                    output += "COYOTE_FOUND_BUGS=0\n"
                return type("Completed", (), {"returncode": 0, "stdout": output})()

            with mock.patch.object(qualify, "RESULTS", Path(temp)), \
                 mock.patch.object(qualify, "subprocess") as process:
                process.run.side_effect = fake_subprocess
                if corrupt is None:
                    qualify.concurrency()
                    manifest = json.loads((Path(temp) / "coyote-scenarios.json").read_text())
                    self.assertEqual(4, len(manifest["scenarios"]))
                    self.assertFalse(manifest["full_product_concurrency_qualified"])
                    for scenario, details in manifest["scenarios"].items():
                        persisted = (Path(temp) / ("coyote-" + scenario + ".txt")).read_bytes()
                        self.assertEqual(
                            hashlib.sha256(persisted).hexdigest(),
                            details["log_sha256"],
                        )
                else:
                    with self.assertRaises(RuntimeError):
                        qualify.concurrency()
        return seen

    def test_four_positive_and_negative_scenarios_required(self):
        seen = self.exercise()
        self.assertEqual(
            ["preset", "preset-negative", "journal", "journal-negative"],
            [row[0] for row in seen],
        )

    def test_injected_journal_and_preset_detector_must_fire(self):
        self.exercise(corrupt="missing-negative")

    def test_a_printed_iteration_marker_does_not_prove_scheduler_coverage(self):
        self.exercise(corrupt="fake-iteration")

    def test_scenario_identity_cannot_be_swapped(self):
        self.exercise(corrupt="wrong-identity")

    def test_duplicated_metrics_fail_admission(self):
        self.exercise(corrupt="duplicate-metric")


if __name__ == "__main__":
    unittest.main()
