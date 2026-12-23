"""The original native three-assembly verifier must resolve its full product dependency graph."""
from pathlib import Path
import tempfile
import unittest
import qualify

FILES = (
    ("Hardening.Domain", "Hardening.Domain.dll"),
    ("Hardening.Windows", "Hardening.Windows.dll"),
    ("Hardening.Desktop", "WindowsSecurityHardening.Preview.dll"),
    ("Hardening.Application", "Hardening.Application.dll"),
    ("Hardening.Persistence", "Hardening.Persistence.dll"),
)

class SourceBoundManagedAssemblyGraph(unittest.TestCase):
    def fixture(self, base):
        root = base / "NativeDotNet"
        files = {}
        for project, filename in FILES:
            path = root/"src"/project/"bin/Release/net10.0-windows"/filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"inert managed assembly placeholder")
            files[project] = path
        return root, files

    def test_all_five_exact_managed_assemblies_present(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, files = self.fixture(Path(temporary))
            verification, dependencies = qualify.resolve_ilverify_product_assembly_graph(root)
            self.assertEqual(3, len(verification))
            self.assertEqual(2, len(dependencies))
            self.assertEqual([files[name] for name,_ in FILES[:3]], verification)
            self.assertEqual([files[name] for name,_ in FILES[3:]], dependencies)

    def test_missing_application_dependency_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, files = self.fixture(Path(temporary))
            files["Hardening.Application"].unlink()
            with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                qualify.resolve_ilverify_product_assembly_graph(root)

    def test_missing_persistence_dependency_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, files = self.fixture(Path(temporary))
            files["Hardening.Persistence"].unlink()
            with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                qualify.resolve_ilverify_product_assembly_graph(root)

    def test_duplicate_assembly_population_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, files = self.fixture(Path(temporary))
            extra = files["Hardening.Windows"].parent.parent/"net10.0"/"Hardening.Windows.dll"
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(b"inert duplicate")
            with self.assertRaisesRegex(RuntimeError, "missing or ambiguous"):
                qualify.resolve_ilverify_product_assembly_graph(root)
