"""Negative-control and preservation tests for pinned analyzer target overlays."""
from pathlib import Path
import hashlib
import unittest
import xml.etree.ElementTree as ET

from source_bound_analyzer_targets import (
    EXACT_ANALYZERS, EXACT_SONAR_ANALYZERS, PINNED_TARGET_SHA256, overlay_exact_pinned_targets,
)


class PinnedAnalyzerTargetsContracts(unittest.TestCase):
    def setUp(self):
        self.path = Path(__file__).resolve().parents[2] / "NativeDotNet" / "Directory.Build.targets"
        self.original = self.path.read_bytes()
        self.assertEqual(PINNED_TARGET_SHA256, hashlib.sha256(self.original).hexdigest())

    def test_existing_source_boundary_preserved_with_exact_three_packages(self):
        updated = overlay_exact_pinned_targets(self.original, list(EXACT_ANALYZERS))
        self.assertIn(b"Source-bound import boundary", updated)
        self.assertNotEqual(self.original, updated)
        root = ET.fromstring(updated)
        self.assertEqual("Project", root.tag)
        self.assertEqual("true", root.findtext("./PropertyGroup/GenerateDocumentationFile"))
        values = [(x.get("Include"), x.get("Version"), x.get("PrivateAssets"))
                  for x in root.findall("./ItemGroup/PackageReference")]
        self.assertEqual([(n, v, "all") for n, v in EXACT_ANALYZERS], values)

    def test_exact_sonar_single_analyzer_population_is_isolated_and_pinned(self):
        updated = overlay_exact_pinned_targets(self.original, list(EXACT_SONAR_ANALYZERS))
        root = ET.fromstring(updated)
        packages = root.findall("./ItemGroup/PackageReference")
        self.assertEqual(
            [("SonarAnalyzer.CSharp", "10.38.0.16364", "all")],
            [(p.get("Include"), p.get("Version"), p.get("PrivateAssets")) for p in packages],
        )
        self.assertEqual("true", root.findtext("./PropertyGroup/GenerateDocumentationFile"))

    def test_sonar_version_change_and_mixed_analyzer_groups_denied(self):
        invalid = [
            [("SonarAnalyzer.CSharp", "10.38.0.16365")],
            [*EXACT_ANALYZERS, *EXACT_SONAR_ANALYZERS],
            list(EXACT_SONAR_ANALYZERS) + list(EXACT_SONAR_ANALYZERS),
        ]
        for packages in invalid:
            with self.subTest(packages=packages):
                with self.assertRaisesRegex(ValueError, "identity/version"):
                    overlay_exact_pinned_targets(self.original, packages)

    def test_isolated_analyzer_build_enables_compiler_documentation_mode(self):
        entrypoint = Path(__file__).with_name("qualify.py").read_text(encoding="utf-8")
        method = entrypoint.split("def extra_analyzers(packages):", 1)[1].split(
            "def verify_no_powershell_runtime(", 1)[0]
        self.assertIn('"p:GenerateDocumentationFile=true"', method.replace("-p:", "p:"))
        self.assertIn("cwd=isolated", method)

    def test_pure_overlay_does_not_write_canonical_file(self):
        old = hashlib.sha256(self.path.read_bytes()).hexdigest()
        overlay_exact_pinned_targets(self.original, list(EXACT_ANALYZERS))
        self.assertEqual(old, hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_modified_existing_targets_denied_before_mutation(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            overlay_exact_pinned_targets(self.original + b"\n<!-- invalid mutation -->", list(EXACT_ANALYZERS))

    def test_mismatched_tool_version_denied(self):
        wrong = list(EXACT_ANALYZERS)
        wrong[0] = ("Meziantou.Analyzer", "999.999.999")
        with self.assertRaisesRegex(ValueError, "identity/version"):
            overlay_exact_pinned_targets(self.original, wrong)

    def test_empty_and_reordered_tool_population_denied(self):
        for packages in ([], list(reversed(EXACT_ANALYZERS))):
            with self.subTest(packages=packages):
                with self.assertRaises(ValueError):
                    overlay_exact_pinned_targets(self.original, packages)


if __name__ == "__main__":
    unittest.main()
