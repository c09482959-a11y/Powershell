"""Fail-closed source-only regression gates for native .NET and malformed C# newlines."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "NativeDotNet"
POLICY_SOURCE = NATIVE / "src"
WPF_CODE = POLICY_SOURCE / "Hardening.Desktop" / "MainWindow.xaml.cs"

def has_malformed_csharp_newline(raw: bytes) -> bool:
    return b"\r\r\n" in raw

def has_excess_file_scoped_namespace_blank(raw: bytes) -> bool:
    return bool(re.search(rb"(?m)^namespace [A-Za-z][A-Za-z0-9_.]*;\r?\n(?:\r?\n){2,}", raw))

class NativeSourceInvariants(unittest.TestCase):
    def test_native_app_has_no_direct_powershell_runtime_or_build_invocation(self):
        forbidden = (
            b"system.management.automation",
            b"microsoft.powershell.sdk",
            b"powershell.exe",
            b"pwsh.exe",
            b"ps2exe",
            b"system.automation.runspaces",
        )
        files = [
            path for path in POLICY_SOURCE.rglob("*")
            if path.is_file() and path.suffix.casefold()
            in {".cs", ".csproj", ".xaml", ".props", ".targets"}
        ]
        self.assertGreaterEqual(len(files), 175)
        offending = [
            str(path.relative_to(NATIVE))
            for path in files
            if any(term in path.read_bytes().lower() for term in forbidden)
        ]
        self.assertEqual([], offending)

    def test_all_native_csharp_sources_reject_duplicate_carriage_return(self):
        files = list(NATIVE.rglob("*.cs"))
        self.assertGreaterEqual(len(files), 200)
        corrupt = [
            str(path.relative_to(NATIVE))
            for path in files if has_malformed_csharp_newline(path.read_bytes())
        ]
        self.assertEqual([], corrupt)

    def test_main_window_has_no_crcrlf_in_source(self):
        self.assertTrue(WPF_CODE.is_file())
        self.assertFalse(has_malformed_csharp_newline(WPF_CODE.read_bytes()))

    def test_malformed_line_ending_fixture_is_detected(self):
        self.assertTrue(has_malformed_csharp_newline(b"namespace Check;\r\r\nclass C {}\r\n"))

    def test_native_csharp_file_scoped_namespaces_reject_excess_blank_lines(self):
        files = list(NATIVE.rglob("*.cs"))
        self.assertGreaterEqual(len(files), 200)
        malformed = [
            str(path.relative_to(NATIVE))
            for path in files if has_excess_file_scoped_namespace_blank(path.read_bytes())
        ]
        self.assertEqual([], malformed)

    def test_namespace_excess_blank_negative_and_normal_fixtures(self):
        self.assertTrue(has_excess_file_scoped_namespace_blank(b"namespace Check;\n\n\npublic class C {}\n"))
        self.assertTrue(has_excess_file_scoped_namespace_blank(b"namespace Check;\r\n\r\n\r\nclass C {}\r\n"))
        self.assertFalse(has_excess_file_scoped_namespace_blank(b"namespace Check;\n\npublic class C {}\n"))
        self.assertFalse(has_excess_file_scoped_namespace_blank(b"namespace Check;\r\n\r\nclass C {}\r\n"))

    def test_ordinary_crlf_and_lf_source_are_accepted(self):
        self.assertFalse(has_malformed_csharp_newline(b"namespace Check;\r\nclass C {}\r\n"))
        self.assertFalse(has_malformed_csharp_newline(b"namespace Check;\nclass C {}\n"))
