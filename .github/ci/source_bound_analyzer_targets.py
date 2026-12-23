"""Pure, source-bound CI-only analyzer overlay; never edit canonical targets."""
from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET

PINNED_TARGET_SHA256 = "4b99a52b0aec5941f25458aacf8a00696d3a9fdc90a2683c079c97c5530d97e7"
EXACT_ANALYZERS = (
    ("Meziantou.Analyzer", "3.0.357"),
    ("Roslynator.Analyzers", "5.1.0"),
    ("StyleCop.Analyzers", "1.3.180"),
)


EXACT_SONAR_ANALYZERS = (("SonarAnalyzer.CSharp", "10.38.0.16364"),)
ALLOWED_ANALYZER_POPULATIONS = (EXACT_ANALYZERS, EXACT_SONAR_ANALYZERS)


def overlay_exact_pinned_targets(original: bytes, packages: list[tuple[str, str]]) -> bytes:
    """Preserve original build import boundary and add only approved scoped analyzers."""
    if not isinstance(original, bytes) or hashlib.sha256(original).hexdigest() != PINNED_TARGET_SHA256:
        raise ValueError("Source-bound Directory.Build.targets digest mismatch")
    if tuple(packages) not in ALLOWED_ANALYZER_POPULATIONS:
        raise ValueError("Analyzer identity/version mismatch")
    text = original.decode("utf-8-sig")
    if "<!DOCTYPE" in text.upper() or text.count("<Project>") != 1 or text.count("</Project>") != 1:
        raise ValueError("Unrecognized original build target structure")
    prior = ET.fromstring(text)
    if prior.tag != "Project" or list(prior):
        raise ValueError("Unexpected active original build target elements")
    refs = "".join(
        '    <PackageReference Include="' + name + '" Version="' + version + '" PrivateAssets="all" />\n'
        for name, version in packages
    )
    docs = (
        '  <PropertyGroup Label="CI-only-XML-documentation-check">'
        '<GenerateDocumentationFile>true</GenerateDocumentationFile></PropertyGroup>\n'
    )
    overlay = docs + "  <ItemGroup Label=\"CI-only-scoped-analyzer-overlay\">\n" + refs + "  </ItemGroup>\n"
    updated = text.replace("</Project>", overlay + "</Project>", 1)
    parsed = ET.fromstring(updated)
    if parsed.tag != "Project":
        raise ValueError("Resulting build target root changed")
    actual = [(e.get("Include"), e.get("Version"), e.get("PrivateAssets"))
              for e in parsed.findall("./ItemGroup/PackageReference")]
    if actual != [(name, version, "all") for name, version in packages]:
        raise ValueError("Analyzer package population mismatch")
    if parsed.findtext("./PropertyGroup/GenerateDocumentationFile") != "true":
        raise ValueError("CI-only XML documentation analyzer flag missing")
    if any(element.tag == "Import" for element in parsed.iter()):
        raise ValueError("Analyzer overlay imported unapproved external targets")
    return updated.encode("utf-8")
