"""Independent source-bound regression tests of framework, property and coverage gates."""

from pathlib import Path
import tempfile
import unittest
from unittest import mock

import qualify


class CoveragePathMapContracts(unittest.TestCase):
    """Both actual test populations must be admitted separately."""

    @staticmethod
    def exercise(*, framework_total=2925, qualification_total=10, valid_coverage=True):
        with tempfile.TemporaryDirectory(prefix="hardening-coverlet-gates-") as temporary:
            calls = []

            def fake_run(*args, **_kwargs):
                calls.append(tuple(args))
                if args[:2] != ("dotnet", "test"):
                    return
                output = Path(args[args.index("--results-directory") + 1])
                output.mkdir(parents=True, exist_ok=True)
                is_framework = "Hardening.Framework.Tests" in str(args[2])
                count = framework_total if is_framework else qualification_total
                (output / "cases.trx").write_text(
                    '<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
                    '<ResultSummary><Counters total="' + str(count)
                    + '" passed="' + str(count) + '" failed="0" notExecuted="0" /></ResultSummary></TestRun>',
                    encoding="utf-8",
                )
                if is_framework:
                    covered = "23" if valid_coverage else "0"
                    (output / "coverage.cobertura.xml").write_text(
                        '<coverage lines-covered="' + covered + '" lines-valid="46"'
                        + ' branches-covered="' + covered + '" branches-valid="46"'
                        + ' line-rate="0.5" branch-rate="0.5">'
                        + '<packages><package name="Hardening.Privileged" /></packages></coverage>',
                        encoding="utf-8",
                    )

            with mock.patch.object(qualify, "RESULTS", Path(temporary)),                  mock.patch.object(qualify, "restore"),                  mock.patch.object(qualify, "build"),                  mock.patch.object(qualify, "broker_cli_contract"),                  mock.patch.object(qualify, "run", side_effect=fake_run):
                if framework_total == 2925 and qualification_total == 10 and valid_coverage:
                    qualify.tests()
                else:
                    with unittest.TestCase().assertRaises(RuntimeError):
                        qualify.tests()
            return [call for call in calls if call[:2] == ("dotnet", "test")]

    def test_source_resolvable_framework_pdb_and_separate_qualification_suite(self):
        commands = self.exercise()
        self.assertEqual(2, len(commands))
        self.assertIn("Hardening.Framework.Tests", str(commands[0][2]))
        self.assertIn("-p:PathMap=", commands[0])
        self.assertNotIn("--no-build", commands[0])
        self.assertIn("XPlat Code Coverage", commands[0])
        self.assertIn("Hardening.Qualification", str(commands[1][2]))
        self.assertIn("--no-build", commands[1])
        self.assertNotIn("XPlat Code Coverage", commands[1])

    def test_zero_coverage_is_rejected(self):
        self.exercise(valid_coverage=False)

    def test_prior_2122_framework_population_is_no_longer_accepted(self):
        # Earlier hosted CI expected only 2122; current exact source has 2925.
        self.exercise(framework_total=2122)

    def test_prior_2550_framework_population_is_no_longer_accepted(self):
        self.exercise(framework_total=2550)

    def test_one_extra_framework_test_is_not_admitted(self):
        self.exercise(framework_total=2926)

    def test_missing_framework_tests_are_rejected(self):
        self.exercise(framework_total=2093)

    def test_missing_qualification_tests_are_rejected(self):
        self.exercise(qualification_total=9)


if __name__ == "__main__":
    unittest.main()
