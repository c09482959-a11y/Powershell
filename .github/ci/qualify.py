"""CI-only orchestration. No policy writes or PowerShell runtime dependency."""
from pathlib import Path
import hashlib
import math
import json
import os
import subprocess
import re
import shutil
import tempfile
import uuid
import zipfile
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2] / "NativeDotNet"
RESULTS = ROOT / "qualification-results"
TOOLS = ROOT / ".ci-tools"
SOLUTION = "Hardening.slnx"
TEST = "tests/Hardening.Qualification/Hardening.Qualification.csproj"
DOMAIN = "src/Hardening.Domain/Hardening.Domain.csproj"
DESKTOP = "src/Hardening.Desktop/Hardening.Desktop.csproj"
os.chdir(ROOT)
RESULTS.mkdir(exist_ok=True)

def run(*args, cwd=ROOT):
    print("Executing:", args[0], args[1] if len(args) > 1 else "", flush=True)
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)

def restore():
    run("dotnet", "restore", SOLUTION, "--locked-mode", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low")

def build(*args):
    run("dotnet", "build", SOLUTION, "-c", "Release", "--no-restore", *args)

def tool(package, version, executable):
    run("dotnet", "tool", "install", package, "--version", version, "--tool-path", TOOLS)
    return TOOLS / (executable + (".exe" if os.name == "nt" else ""))

def isolated_source_copy(destination):
    # Build-time tool overlays must never touch canonical source or lockfiles.
    return Path(shutil.copytree(
        ROOT, destination,
        ignore=shutil.ignore_patterns("bin", "obj", ".ci-tools", "qualification-results")
    ))

def extra_analyzers(packages):
    # Each analyzer lane owns a clean temporary copy, not the canonical writer.
    with tempfile.TemporaryDirectory(prefix="hardening-analyzer-") as temporary:
        isolated = isolated_source_copy(Path(temporary) / "NativeDotNet")
        targets = isolated / "Directory.Build.targets"
        if not targets.is_file():
            raise RuntimeError("Pinned Directory.Build.targets is missing from isolated source")
        from source_bound_analyzer_targets import overlay_exact_pinned_targets
        targets.write_bytes(overlay_exact_pinned_targets(targets.read_bytes(), packages))
        run("dotnet", "restore", SOLUTION, "--force-evaluate",
            "-p:RestoreLockedMode=false", cwd=isolated)
        run("dotnet", "build", SOLUTION, "-c", "Release",
            "--no-restore", "-warnaserror",
            "-p:GenerateDocumentationFile=true", cwd=isolated)

def verify_no_powershell_runtime(source_root=ROOT):
    """Fail qualification on direct PowerShell runtime or compiler dependencies."""
    forbidden = (
        "system.management.automation", "powershell.exe",
        "pwsh.exe", "ps2exe"
    )
    source_files = [
        path for path in (source_root / "src").rglob("*")
        if path.is_file() and path.suffix.casefold() in
        {".cs", ".csproj", ".props", ".targets", ".xaml"}
        and not any(part.casefold() in {"bin", "obj"} for part in path.parts)
    ]
    source_files.append(source_root / "Directory.Build.props")
    for path in source_files:
        if not path.is_file():
            raise RuntimeError(f"Expected source/build configuration missing: {path}")
        text = path.read_text(encoding="utf-8-sig").casefold()
        matches = [value for value in forbidden if value in text]
        if matches:
            raise RuntimeError(
                f"PowerShell runtime/build dependency in {path.relative_to(source_root)}:"
                f" {matches}"
            )
    print("PASS: no direct PowerShell runtime/build dependencies in native sources", flush=True)


def strict():
    verify_no_powershell_runtime()
    restore()
    build("-t:Rebuild", "-warnaserror", "-p:EnableNETAnalyzers=true", "-p:RunAnalyzers=true", "-p:RunAnalyzersDuringBuild=true", "-p:AnalysisLevel=10.0-all", "-p:EnforceCodeStyleInBuild=true")
    run("dotnet", "format", SOLUTION, "--verify-no-changes", "--no-restore")

def analyzers():
    extra_analyzers([("Meziantou.Analyzer", "3.0.357"), ("Roslynator.Analyzers", "5.1.0"), ("StyleCop.Analyzers", "1.3.180")])

JETBRAINS_WINDOWS_SHA256 = "2062acc459ac20fc1ef3e37db47c3480746cda78abef9245da3eff760a16a187"


def pinned_jetbrains_executable():
    """Reuse only a SHA-pinned existing 2026.3.1 Windows tool; otherwise install it."""
    executable = TOOLS / ("jb.exe" if os.name == "nt" else "jb")
    if not executable.is_file():
        executable = tool("JetBrains.ReSharper.GlobalTools", "2026.3.1", "jb")
    if not executable.is_file():
        raise RuntimeError("Pinned JetBrains executable not installed")
    if os.name == "nt" and hashlib.sha256(executable.read_bytes()).hexdigest() != JETBRAINS_WINDOWS_SHA256:
        raise RuntimeError("JetBrains executable pin mismatch")
    return executable


def pinned_dotnet_msbuild_toolset():
    """Select the exact frozen SDK's MSBuild.dll, never Visual Studio's implicit host."""
    config = json.loads((ROOT / "global.json").read_text(encoding="utf-8"))
    version = config["sdk"]["version"]
    if version != "10.0.204" or config["sdk"].get("rollForward") != "disable":
        raise RuntimeError("Frozen .NET SDK is not 10.0.204 without roll-forward")
    result = subprocess.run(
        ["dotnet", "--list-sdks"], cwd=ROOT, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="strict", timeout=35,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    roots = [
        Path(line.split("[", 1)[1][:-1].strip())
        for line in result.stdout.splitlines()
        if line.startswith(version + " [") and line.endswith("]")
    ]
    if len(roots) != 1 or not roots[0].is_absolute():
        raise RuntimeError("Exact pinned .NET SDK toolset unavailable or ambiguous")
    msbuild = roots[0] / version / "MSBuild.dll"
    if not msbuild.is_file():
        raise RuntimeError("Pinned MSBuild.dll missing")
    return version, msbuild.resolve(strict=True)


def inspect():
    restore()
    # Hosted jobs run in fresh workspaces; a full solution build is mandatory
    # before InspectCode so WPF generated projects and reference assemblies exist.
    build("-warnaserror", "-p:EnforceCodeStyleInBuild=true")
    jb = pinned_jetbrains_executable()
    sdk_version, msbuild = pinned_dotnet_msbuild_toolset()
    report = RESULTS / "inspect.sarif"
    command = [
        str(jb), "inspectcode", SOLUTION, "--no-build", "--format=Sarif",
        f"--output={report}", f"--toolset-path={msbuild}",
        f"--dotnetcoresdk={sdk_version}", "--no-updates",
    ]
    environ = os.environ.copy()
    environ["MSBuildEnableWorkloadResolver"] = "false"
    print("Executing: pinned JetBrains InspectCode with exact .NET toolset", flush=True)
    subprocess.run(
        command, cwd=ROOT, env=environ, check=True, timeout=280,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    data = json.loads(report.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise RuntimeError("InspectCode produced malformed analysis runs")
    runs = data["runs"]
    if not runs:
        raise RuntimeError("InspectCode produced no analysis runs")
    counts = {"error": 0, "warning": 0, "note": 0, "none": 0}
    for analysis_run in runs:
        if not isinstance(analysis_run, dict) or not isinstance(analysis_run.get("results", []), list):
            raise RuntimeError("InspectCode produced malformed analysis results")
        for finding in analysis_run.get("results", []):
            if not isinstance(finding, dict):
                raise RuntimeError("InspectCode produced malformed analysis findings")
            severity = finding.get("level")
            if severity not in counts:
                raise RuntimeError("InspectCode returned unknown severity: " + str(severity))
            counts[severity] += 1
    print("InspectCode SARIF severity counts:", counts, flush=True)
    if counts["warning"] or counts["error"]:
        raise RuntimeError(
            f"InspectCode warning or error findings: {counts['warning']} warning, {counts['error']} error")

def sonar():
    token = os.environ.get("SONAR_TOKEN")
    key = os.environ.get("SONAR_PROJECT_KEY")
    host = os.environ.get("SONAR_HOST_URL")
    if not all((token, key, host)):
        extra_analyzers([("SonarAnalyzer.CSharp", "10.38.0.16364")])
        raise RuntimeError("BLOCKED: remote Sonar quality gate needs authorized SONAR_TOKEN, SONAR_PROJECT_KEY and SONAR_HOST_URL")
    scanner = tool("dotnet-sonarscanner", "12.1.0", "dotnet-sonarscanner")
    args = [f"/k:{key}", f"/d:sonar.host.url={host}", f"/d:sonar.token={token}", "/d:sonar.qualitygate.wait=true"]
    org = os.environ.get("SONAR_ORGANIZATION")
    if org:
        args.append(f"/o:{org}")
    run(scanner, "begin", *args)
    restore()
    build()
    run(scanner, "end", f"/d:sonar.token={token}")

def validate_nuget_audit(report):
    """Require exact native-project coverage and fail closed on reported advisories."""
    if not isinstance(report, dict) or report.get("version") != 1:
        raise RuntimeError("Unknown NuGet package audit report schema")
    projects = report.get("projects")
    if not isinstance(projects, list):
        raise RuntimeError("NuGet audit projects must be an array")

    # Paths come from the tool output, but must identify actual members of
    # THIS frozen source tree. Ten fabricated or cross-tree projects must not
    # count as qualification of the exact solution.
    solution_path = (ROOT / SOLUTION).resolve(strict=True)
    solution = ET.parse(solution_path).getroot()
    records = list(solution.iter("Project"))
    if not records:
        raise RuntimeError("NuGet audit solution project manifest is empty")
    expected = set()
    for project in records:
        raw = project.get("Path")
        if not isinstance(raw, str) or not raw.lower().endswith(".csproj") or Path(raw).is_absolute():
            raise RuntimeError("NuGet audit solution declares an invalid project path")
        target = (ROOT / raw).resolve(strict=False)
        if not target.is_relative_to(ROOT.resolve(strict=True)):
            raise RuntimeError("NuGet audit solution project escaped repository")
        if not target.is_file():
            raise RuntimeError("NuGet audit solution references an absent project")
        key = str(target.resolve(strict=True)).casefold()
        if key in expected:
            raise RuntimeError("NuGet audit solution contains duplicate project identities")
        expected.add(key)
    discovered = {
        str(path.resolve(strict=True)).casefold()
        for path in ROOT.rglob("*.csproj")
        if not any(part.casefold() in {"obj", "bin", "qualification-results", ".ci-tools"}
                   for part in path.relative_to(ROOT).parts)
    }
    if expected != discovered:
        raise RuntimeError("NuGet audit solution and source project population differ")
    observed = set()
    findings = []
    for project in projects:
        if not isinstance(project, dict):
            raise RuntimeError("Malformed NuGet audit project")
        raw_path = project.get("path")
        if not isinstance(raw_path, str) or not raw_path.lower().endswith(".csproj"):
            raise RuntimeError("NuGet audit project identity is missing")
        try:
            path = str(Path(raw_path).resolve(strict=True)).casefold()
        except (OSError, RuntimeError, ValueError) as error:
            raise RuntimeError("NuGet audit references an unresolvable project") from error
        if path not in expected or path in observed:
            raise RuntimeError("NuGet audit contains an unknown or duplicate project")
        observed.add(path)
        frameworks = project.get("frameworks", [])
        if not isinstance(frameworks, list):
            raise RuntimeError("Malformed NuGet framework collection")
        for framework in frameworks:
            if not isinstance(framework, dict):
                raise RuntimeError("Malformed NuGet framework")
            for kind in ("topLevelPackages", "transitivePackages"):
                packages = framework.get(kind, [])
                if not isinstance(packages, list):
                    raise RuntimeError("Malformed NuGet package collection")
                for package in packages:
                    if not isinstance(package, dict):
                        raise RuntimeError("Malformed NuGet package")
                    vulnerabilities = package.get("vulnerabilities", [])
                    if not isinstance(vulnerabilities, list):
                        raise RuntimeError("Malformed NuGet vulnerabilities")
                    for vulnerability in vulnerabilities:
                        if not isinstance(vulnerability, dict):
                            raise RuntimeError("Malformed NuGet vulnerability")
                        findings.append({
                            "project": raw_path, "package": package.get("id"),
                            "severity": vulnerability.get("severity"),
                            "advisory": vulnerability.get("advisoryurl")
                        })
    if observed != expected:
        raise RuntimeError("NuGet audit did not cover the exact ten solution projects")
    if findings:
        raise RuntimeError("NuGet audit vulnerabilities found: " + json.dumps(findings))
    print(f"PASS: NuGet audit covers exactly {len(expected)} source-bound solution projects; no listed advisories", flush=True)


def audit():
    restore()
    result = subprocess.run(
        ["dotnet", "list", SOLUTION, "package", "--vulnerable",
         "--include-transitive", "--format", "json"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=True, text=True, encoding="utf-8", errors="strict"
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("NuGet vulnerability audit did not produce valid JSON") from error
    validate_nuget_audit(report)

def broker_cli_contract():
    """Confirm the compiled native broker rejects every privileged policy request."""
    executable = ROOT / "src/Hardening.Broker/bin/Release/net10.0-windows/WindowsSecurityHardening.Broker.exe"
    if not executable.is_file():
        raise RuntimeError("Expected native broker executable is missing")

    catalog_hash = hashlib.sha256(
        (ROOT / "src/Hardening.Domain/Resources/Catalog.json").read_bytes()
    ).hexdigest()

    def intent(action):
        return json.dumps({
            "OperationId": str(uuid.uuid4()),
            "Action": action,
            "CatalogHash": catalog_hash,
            "ControlIds": ["R001"],
        }).encode("utf-8")

    scenarios = [
        ("read-only-self-check", ["--broker-self-check"], None, 0),
        ("unknown-command", ["--unsupported"], None, 3),
        ("unqualified-apply", ["--inspect-request-stdin"], intent("Apply"), 3),
        ("unqualified-reset", ["--inspect-request-stdin"], intent("Reset"), 3),
        ("invalid-json", ["--inspect-request-stdin"], b"{", 3),
        ("oversized-request", ["--inspect-request-stdin"], b"x" * 8193, 3),
        ("direct-apply", ["--apply", "R001"], None, 3),
        ("direct-reset", ["--reset", "R001"], None, 3),
    ]
    for name, arguments, payload, expected_exit in scenarios:
        finished = subprocess.run(
            [str(executable), *arguments], input=payload, timeout=20,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if finished.returncode != expected_exit:
            raise RuntimeError(
                f"Broker {name}: expected {expected_exit}, got {finished.returncode}"
            )
        if expected_exit == 0 and not finished.stdout:
            raise RuntimeError("Broker self-check did not identify blocked operations")
        if expected_exit == 3:
            if finished.stdout:
                raise RuntimeError("Denied broker operation wrote unexpected stdout")
            if not finished.stderr:
                raise RuntimeError("Broker denial omitted diagnostic stderr")
            if b"R001" in finished.stderr or (payload and payload in finished.stderr):
                raise RuntimeError("Broker denial echoed caller-controlled policy identity")
        print("PASS broker:", name, flush=True)


def tests():
    restore()
    build()
    for name in ("Hardening.Domain.Checks", "Hardening.Windows.Checks"):
        run("dotnet", "run", "--project", f"tests/{name}", "-c", "Release", "--no-build")

    # The frozen 2925-test framework is the native production coverage instrument.
    # The 10-test independent property/architecture project has its own
    # admission denominator; neither can substitute for the other.
    result_dir = RESULTS / ("test-" + uuid.uuid4().hex)
    result_dir.mkdir()
    suites = (
        ("framework", "tests/Hardening.Framework.Tests/Hardening.Framework.Tests.csproj", 2925),
        ("qualification", TEST, 10),
    )
    for label, project, required_count in suites:
        suite_dir = result_dir / label
        suite_dir.mkdir()
        if label == "framework":
            # Deterministic release PathMap stays intact. Physical PDB source
            # paths are required for Coverlet only within this test build.
            run("dotnet", "test", project, "-c", "Release", "--no-restore",
                "-p:PathMap=", "--logger", "trx", "--collect",
                "XPlat Code Coverage", "--results-directory", suite_dir)
        else:
            run("dotnet", "test", project, "-c", "Release",
                "--no-build", "--no-restore", "--logger", "trx",
                "--results-directory", suite_dir)

        trx = list(suite_dir.rglob("*.trx"))
        if len(trx) != 1:
            raise RuntimeError("Missing or duplicated test population report: " + label)
        counters = ET.parse(trx[0]).getroot().find(".//{*}Counters")
        if counters is None:
            raise RuntimeError("Missing or failed tests: " + label)
        if (int(counters.get("total", "-1")) != required_count or
                int(counters.get("passed", "-1")) != required_count or
                int(counters.get("failed", "-1")) != 0 or
                int(counters.get("notExecuted", "-1")) != 0):
            raise RuntimeError("Missing or failed tests: " + label)

        if label == "framework":
            coverage = list(suite_dir.rglob("coverage.cobertura.xml"))
            if not coverage:
                raise RuntimeError("No framework Coverlet report")
            for item in coverage:
                report = ET.parse(item).getroot()
                if (int(report.get("lines-covered", "0")) <= 0 or
                        int(report.get("branches-covered", "0")) <= 0 or
                        int(report.get("lines-valid", "0")) <= 0 or
                        int(report.get("branches-valid", "0")) <= 0 or
                        not report.findall("./packages/package")):
                    raise RuntimeError("Empty line or branch coverage")
                print("Coverlet framework line rate:", report.get("line-rate"),
                      "branch rate:", report.get("branch-rate"))

    broker_cli_contract()


def verify_validator_mutation_report(report_path):
    """Admit real killed mutants only; a passing Stryker exit is insufficient."""
    path = Path(report_path)
    if not path.is_file() or path.stat().st_size not in range(1, 8 * 1024 * 1024):
        raise RuntimeError("Missing, empty or oversized Stryker evidence.")
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(report, dict) or not isinstance(report.get("files"), dict):
        raise RuntimeError("Malformed Stryker report.")
    target = []
    other_tested = 0
    for name, entry in report["files"].items():
        if not isinstance(name, str) or not isinstance(entry, dict) or not isinstance(entry.get("mutants"), list):
            raise RuntimeError("Malformed mutation file inventory.")
        base = Path(name.replace(chr(92), "/")).name
        if base == "MutationEnvelopeInspector.cs":
            target.extend(entry["mutants"])
        else:
            other_tested += sum(
                item.get("status") not in ("Ignored", "CompileError")
                for item in entry["mutants"] if isinstance(item, dict)
            )
    if other_tested or len(target) < 28:
        raise RuntimeError("Missing expected validator scope or unexpected mutation target.")
    seen = set()
    counts = {}
    for mutation in target:
        if not isinstance(mutation, dict) or not isinstance(mutation.get("id"), str):
            raise RuntimeError("Missing mutation identity.")
        identifier = mutation["id"]
        if not identifier or identifier in seen:
            raise RuntimeError("Duplicate or empty mutation identifier.")
        seen.add(identifier)
        status = mutation.get("status")
        if status not in ("Killed", "Ignored", "CompileError"):
            raise RuntimeError("Unkilled or unqualified validator mutant: " + str(status))
        counts[status] = counts.get(status, 0) + 1
    if counts.get("Killed", 0) < 28:
        raise RuntimeError("Insufficient executable validator mutation denominator.")
    return {
        "scope": "Hardening.Privileged/MutationEnvelopeInspector.cs",
        "mutants_killed": counts["Killed"],
        "mutants_ignored": counts.get("Ignored", 0),
        "mutants_compile_error": counts.get("CompileError", 0),
        "raw_report_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "full_product_mutation_qualified": False,
    }


def mutation():
    restore()
    stryker = tool("dotnet-stryker", "5.2.0", "dotnet-stryker")
    output = RESULTS / ("mutation-validator-" + uuid.uuid4().hex)
    output.mkdir()
    run(
        stryker,
        "--project", "Hardening.Privileged.csproj",
        "--test-project", "Hardening.Framework.Tests.csproj",
        "--mutate", "**/MutationEnvelopeInspector.cs",
        "--mutation-level", "Basic",
        "--concurrency", "2",
        "--reporter", "Json",
        "--break-at", "0",
        "--skip-version-check",
        "--configuration", "Release",
        "--output", output,
        cwd=ROOT / "tests/Hardening.Framework.Tests",
    )
    reports = list(output.rglob("mutation-report.json"))
    if len(reports) != 1:
        raise RuntimeError("Missing or duplicated exact-run Stryker report.")
    summary = verify_validator_mutation_report(reports[0])
    (RESULTS / "mutation-validator-summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8",
    )
    print("SCOPED Stryker validator mutation:", summary, flush=True)
    # This does not claim whole-product VQ03 MUTATION_QUALIFIED.


def locked_windows_ilverify_references(native_root, nuget_root):
    """Resolve exact versions of the two Windows-only IL references from the lock."""
    path = native_root / "src/Hardening.Windows/packages.lock.json"
    lock = json.loads(path.read_text(encoding="utf-8-sig"))
    targets = lock.get("dependencies", {})
    if set(targets) != {"net10.0-windows7.0"}:
        raise RuntimeError("Unexpected locked Windows target population")
    deps = targets["net10.0-windows7.0"]
    expected = ("System.Management", "System.CodeDom")
    refs = []
    for name in expected:
        item = deps.get(name)
        if not isinstance(item, dict):
            raise RuntimeError("Missing locked ILVerify reference: " + name)
        version = item.get("resolved")
        if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise RuntimeError("Invalid locked ILVerify version: " + name)
        package = nuget_root / name.casefold() / version
        variants = (
            package / "runtimes/win/lib/net10.0" / (name + ".dll"),
            package / "lib/net10.0" / (name + ".dll"),
        )
        selected = next((p for p in variants if p.is_file()), None)
        if selected is None:
            raise RuntimeError("Locked ILVerify dependency not restored: " + name)
        if name == "System.Management" and item.get("dependencies", {}).get("System.CodeDom") != deps["System.CodeDom"].get("resolved"):
            raise RuntimeError("Transitive locked CodeDom version mismatch")
        refs.append(selected)
    if len(refs) != 2 or refs[0].resolve() == refs[1].resolve():
        raise RuntimeError("Incomplete or duplicate locked ILVerify references")
    return refs


def compose_ilverify_references(runtime, desktop, assemblies, pinned):
    """Allow framework overlap; prohibit conflicting product or locked identities."""
    refs = {}
    for ref in runtime:
        refs[ref.name.casefold()] = ref
    # Microsoft.WindowsDesktop.App can legitimately include duplicate framework
    # assembly names; retain original deterministic desktop-over-core precedence.
    for ref in desktop:
        refs[ref.name.casefold()] = ref
    for ref in assemblies:
        key = ref.name.casefold()
        if key in refs and refs[key].resolve() != ref.resolve():
            raise RuntimeError("Duplicate conflicting ILVerify product identity: " + ref.name)
        refs[key] = ref
    seen_locked = set()
    for ref in pinned:
        key = ref.name.casefold()
        if key in seen_locked:
            raise RuntimeError("Duplicate locked ILVerify assembly reference: " + ref.name)
        seen_locked.add(key)
        if key in refs and refs[key].resolve() != ref.resolve():
            # A locked CodeDom package is a legitimate explicit Windows
            # project reference even if WindowsDesktop.App includes CodeDom.
            # Only the exact restored locked package identity can override it.
            expected_parts = ("system.codedom", "10.0.14", "lib", "net10.0", "system.codedom.dll")
            path_parts = tuple(part.casefold() for part in ref.parts[-5:])
            if key != "system.codedom.dll" or path_parts != expected_parts:
                raise RuntimeError("Duplicate conflicting ILVerify locked/product identity: " + ref.name)
        refs[key] = ref
    return refs


def resolve_ilverify_product_assembly_graph(native_root):
    """Pin all five native managed product identities for the three ILVerify targets."""
    exact = (
        ("Hardening.Domain", "Hardening.Domain.dll"),
        ("Hardening.Windows", "Hardening.Windows.dll"),
        ("Hardening.Desktop", "WindowsSecurityHardening.Preview.dll"),
        ("Hardening.Application", "Hardening.Application.dll"),
        ("Hardening.Persistence", "Hardening.Persistence.dll"),
    )
    root = native_root.resolve(strict=True)
    resolved = []
    for project, filename in exact:
        directory = native_root / "src" / project / "bin/Release"
        matches = sorted(directory.rglob(filename)) if directory.is_dir() else []
        if len(matches) != 1:
            raise RuntimeError("ILVerify product dependency missing or ambiguous: " + project)
        path = matches[0].resolve(strict=True)
        if not path.is_relative_to(root):
            raise RuntimeError("ILVerify product dependency escaped source root: " + project)
        if any(path == other for other in resolved):
            raise RuntimeError("Duplicate ILVerify product assembly path: " + project)
        resolved.append(path)
    return resolved[:3], resolved[3:]


def verify_il():
    verify = tool("dotnet-ilverify", "10.0.16", "ilverify")
    # Inspect managed domain, Windows and WPF assemblies with real runtime references.
    dotnet = Path(os.environ.get("DOTNET_ROOT", r"C:\Program Files\dotnet"))
    runtime = sorted((dotnet / "shared/Microsoft.NETCore.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    desktop = sorted((dotnet / "shared/Microsoft.WindowsDesktop.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    assemblies, dependent_assemblies = resolve_ilverify_product_assembly_graph(ROOT)
    package_root = Path(os.environ.get("NUGET_PACKAGES") or (Path.home() / ".nuget/packages"))
    pinned_references = locked_windows_ilverify_references(ROOT, package_root)
    refs = compose_ilverify_references(
        runtime.glob("*.dll"), desktop.glob("*.dll"),
        [*assemblies, *dependent_assemblies], pinned_references
    )
    for assembly in assemblies:
        args = []
        for ref in refs.values():
            if ref != assembly:
                args.extend(["-r", ref])
        run(verify, assembly, "-s", "System.Private.CoreLib", *args)
def prepare_baseline():
    # The first independently byte-verified published native source is a
    # provisional regression reference, not a qualified or released binary.
    commit = "d014df8d1619a213950263879cf2a958a37434e2"
    base = RESULTS / "reference-source"
    archive = RESULTS / "reference-source.zip"
    if not base.exists():
        run("git", "fetch", "--depth=1", "origin", commit, cwd=ROOT.parent)
        # Windows Git with core.autocrlf=true changes the historical LF JSON
        # resource in git archive. Disable transformation for this invocation.
        run("git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
            "archive", "--format=zip", f"--output={archive}", commit, "NativeDotNet",
            cwd=ROOT.parent)
        with zipfile.ZipFile(archive) as source:
            source.extractall(base)
    catalog = base / "NativeDotNet/src/Hardening.Domain/Resources/Catalog.json"
    if not catalog.is_file() or hashlib.sha256(catalog.read_bytes()).hexdigest() != (
        "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88"
    ):
        raise RuntimeError("Historical Git baseline catalog bytes mismatch pinned source SHA-256")
    return base / "NativeDotNet"

def api_compat():
    base = prepare_baseline()
    compat = tool("Microsoft.DotNet.ApiCompat.Tool", "10.0.405", "apicompat")
    for name in ("Hardening.Domain", "Hardening.Windows"):
        project = base / "src" / name / (name + ".csproj")
        run("dotnet", "restore", project, "-p:RestoreLockedMode=false", cwd=base)
        run("dotnet", "build", project, "-c", "Release", "--no-restore", cwd=base)
        left = next((base / "src" / name / "bin/Release").rglob(name + ".dll"))
        right = next((ROOT / "src" / name / "bin/Release").rglob(name + ".dll"))
        run(compat, "--left", left, "--right", right)
    print("API compatibility checked against the initial public source commit, not a released baseline.")

def concurrency():
    # The locked Hardening.Concurrency project uses Microsoft.Coyote
    # TestingEngine on actual actor/journal code. The CLI rewriter is not
    # a substitute for measured scheduling, and must not be inferred
    # from a printable 'Iteration #100' marker alone.
    scenarios = (
        ("preset", (), "preset-selection", "normal"),
        ("preset-negative", ("--negative-control",), "preset-selection", "negative"),
        ("journal", ("--journal-admission",), "journal-generation", "normal"),
        ("journal-negative", ("--journal-negative-control",), "journal-generation", "negative"),
    )
    results = {}
    for name, arguments, scenario, detector in scenarios:
        command = [
            "dotnet", "run", "--project",
            "tests/Hardening.Concurrency/Hardening.Concurrency.csproj",
            "-c", "Release", "--no-build", "--no-restore",
            *([ "--", *arguments ] if arguments else []),
        ]
        completed = subprocess.run(
            command, cwd=ROOT, check=False, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
            errors="replace", timeout=120,
        )
        log = completed.stdout
        (RESULTS / ("coyote-" + name + ".txt")).write_text(
            log, encoding="utf-8",
        )
        if completed.returncode != 0:
            raise RuntimeError("Coyote " + name + " returned nonzero exit.")

        fields = (
            "COYOTE_CONTROLLED_OPERATIONS",
            "COYOTE_EXPLORED_FAIR_PATHS",
            "COYOTE_FOUND_BUGS",
        )
        measurements = {}
        for field in fields:
            matches = re.findall(
                r"(?m)^" + field + r"=([0-9]+)$", log,
            )
            if len(matches) != 1:
                raise RuntimeError("Missing or duplicated Coyote metric: " + field)
            measurements[field] = int(matches[0])
        identities = []
        for line in log.splitlines():
            if line.startswith('{"scenario":'):
                try:
                    identities.append(json.loads(line))
                except (ValueError, TypeError) as error:
                    raise RuntimeError("Invalid Coyote identity JSON.") from error
        if len(identities) != 1 or identities[0] != {
            "scenario": scenario, "detector": detector,
        }:
            raise RuntimeError("Coyote scenario or detector identity mismatch.")

        operations = measurements["COYOTE_CONTROLLED_OPERATIONS"]
        paths = measurements["COYOTE_EXPLORED_FAIR_PATHS"]
        bugs = measurements["COYOTE_FOUND_BUGS"]
        if detector == "normal":
            if paths != 100 or operations < 300 or bugs != 0:
                raise RuntimeError("Coyote normal scheduling qualification failed.")
        elif paths < 1 or operations < 1 or bugs < 1:
            raise RuntimeError("Coyote deliberately faulty detector was not triggered.")
        results[name] = {
            "scenario": scenario,
            "detector": detector,
            "metrics": measurements,
            "log_sha256": hashlib.sha256((RESULTS / ("coyote-" + name + ".txt")).read_bytes()).hexdigest(),
            "exit_code": completed.returncode,
        }
    (RESULTS / "coyote-scenarios.json").write_text(
        json.dumps({
            "status": "SCOPED_LOCAL_OR_HOSTED_ACTOR_SCHEDULING_ONLY",
            "full_product_concurrency_qualified": False,
            "scenarios": results,
        }, indent=2), encoding="utf-8",
    )
    print("Coyote four-scenario positive/negative evidence:", results, flush=True)


def verified_source_catalog_digest(native_root):
    """Reject stale or transformed embedded catalogs before measuring performance."""
    catalog = native_root / "src/Hardening.Domain/Resources/Catalog.json"
    code = native_root / "src/Hardening.Domain/Catalog.cs"
    if not catalog.is_file() or not code.is_file():
        raise RuntimeError("Missing source-bound embedded catalog input")
    matches = re.findall(
        r'ExpectedHash\s*=\s*"([0-9a-fA-F]{64})"', code.read_text(encoding="utf-8-sig")
    )
    if len(matches) != 1:
        raise RuntimeError("Missing or ambiguous embedded catalog SHA-256 constant")
    digest = hashlib.sha256(catalog.read_bytes()).hexdigest()
    if digest != matches[0].lower():
        raise RuntimeError("Embedded catalog source hash mismatch")
    return digest


def measured_benchmark_means(folder, name):
    """Require exactly one complete actual BenchmarkDotNet measured report."""
    reports = sorted(folder.rglob("*-report-full.json")) + sorted(
        folder.rglob("*-report-full-compressed.json")
    )
    if len(reports) != 1:
        raise RuntimeError("BenchmarkDotNet exact full report population invalid: " + name)
    doc = json.loads(reports[0].read_text(encoding="utf-8-sig"))
    benchmarks = doc.get("Benchmarks")
    if not isinstance(benchmarks, list) or len(benchmarks) != 2:
        raise RuntimeError("BenchmarkDotNet did not produce both measured methods: " + name)
    means = {}
    for entry in benchmarks:
        if not isinstance(entry, dict):
            raise RuntimeError("Invalid BenchmarkDotNet measurement record")
        key = entry.get("Method") or entry.get("FullName")
        stats = entry.get("Statistics")
        mean = stats.get("Mean") if isinstance(stats, dict) else None
        if not isinstance(key, str) or not key or key in means:
            raise RuntimeError("Duplicate or invalid BenchmarkDotNet measured method")
        if isinstance(mean, bool) or not isinstance(mean, (int, float)) or not math.isfinite(mean) or mean <= 0:
            raise RuntimeError("Missing, nonfinite, or nonpositive BenchmarkDotNet mean")
        means[key] = mean
    return means


def benchmarks():
    base = prepare_baseline()
    # An archived reference below ROOT used to make BenchmarkDotNet discover
    # two identically named projects and mix in an incompatible catalog assembly.
    # Run both source populations outside ROOT, each with exactly one project tree.
    reference_catalog_sha = verified_source_catalog_digest(base)
    candidate_catalog_sha = verified_source_catalog_digest(ROOT)
    if reference_catalog_sha != "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88":
        raise RuntimeError("Original published benchmark reference catalog changed")
    with tempfile.TemporaryDirectory(prefix="hardening-benchmark-isolated-") as temporary:
        outer = Path(temporary).resolve(strict=True)
        if outer.is_relative_to(ROOT.resolve(strict=True)):
            raise RuntimeError("Benchmark isolation escaped the disposable workspace")
        reference = outer / "reference/NativeDotNet"
        candidate = outer / "candidate/NativeDotNet"
        shutil.copytree(base, reference, ignore=shutil.ignore_patterns(
            "bin", "obj", ".ci-tools", "qualification-results", "BenchmarkDotNet.Artifacts"
        ))
        shutil.copytree(ROOT, candidate, ignore=shutil.ignore_patterns(
            "bin", "obj", ".ci-tools", "qualification-results", "BenchmarkDotNet.Artifacts"
        ))
        workloads = "tests/Hardening.BenchmarkWorkloads"
        runner = "tests/Hardening.Benchmarks"
        for directory in (workloads, runner):
            shutil.copytree(ROOT / directory, reference / directory, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("bin", "obj", "BenchmarkDotNet.Artifacts"))
        if verified_source_catalog_digest(reference) != reference_catalog_sha:
            raise RuntimeError("Isolated historical benchmark catalog changed")
        if verified_source_catalog_digest(candidate) != candidate_catalog_sha:
            raise RuntimeError("Isolated current benchmark catalog changed")
        for name, path in (("reference", reference), ("candidate", candidate)):
            project = path / runner / "Hardening.Benchmarks.csproj"
            workload = path / workloads / "Hardening.BenchmarkWorkloads.csproj"
            if not project.is_file() or not workload.is_file() or not (path / runner / "Program.cs").is_file():
                raise RuntimeError("Missing source-bound native BenchmarkDotNet runner or workload")
            if (path / "qualification-results/reference-source").exists():
                raise RuntimeError("Nested benchmark reference source was not isolated")
            run("dotnet", "restore", project,
                "-p:RestoreLockedMode=false" if name == "reference" else "--locked-mode",
                cwd=path)
            run("dotnet", "run", "--project", project, "-c", "Release", "--no-restore", "--",
                "--filter", "*", "--job", "short", "--exporters", "json",
                "--artifacts", RESULTS / ("bench-" + name), cwd=path)

    baseline = measured_benchmark_means(RESULTS / "bench-reference", "reference")
    candidate = measured_benchmark_means(RESULTS / "bench-candidate", "candidate")
    if baseline.keys() != candidate.keys():
        raise RuntimeError("Benchmark method population mismatch")
    ratios = {k: candidate[k] / baseline[k] for k in baseline}
    (RESULTS / "benchmark-comparison.json").write_text(json.dumps({
        "reference": baseline, "candidate": candidate, "ratios": ratios,
        "provisional_threshold": 1.20,
        "historical_catalog_sha256": reference_catalog_sha,
        "candidate_catalog_sha256": candidate_catalog_sha,
        "source_populations_isolated_outside_repository": True
    }, indent=2), encoding="utf-8")
    print("Benchmark candidate/reference ratios:", ratios)
    if any(r > 1.20 for r in ratios.values()):
        raise RuntimeError("Provisional performance regression exceeds 20%; investigate and reproduce on a controlled runner")


def architecture():
    restore()
    build()
    checks = [
        ("architecture-and-properties", lambda: run("dotnet", "test", TEST, "-c", "Release", "--no-build", "--logger", "trx", "--results-directory", RESULTS)),
        ("ILVerify", verify_il),
        ("APICompat", api_compat),
        ("Coyote", concurrency),
        ("BenchmarkDotNet", benchmarks),
    ]
    failures = {}
    for name, check in checks:
        try:
            check()
            print("PASS:", name, flush=True)
        except Exception as error:
            failures[name] = type(error).__name__ + ": " + str(error)
            print("FAIL:", name, failures[name], flush=True)
    (RESULTS / "architecture-summary.json").write_text(json.dumps({"checks": [name for name, _ in checks], "failures": failures}, indent=2), encoding="utf-8")
    if failures:
        raise RuntimeError("Architecture qualification failures: " + ", ".join(failures))


def native_source_checksums(source_root):
    """Pin product code, resource and build inputs, excluding RID-expanded packages.lock.json."""
    allowed = {".cs", ".csproj", ".xaml", ".props", ".targets", ".resx", ".json", ".xml"}
    files = [
        file for file in (source_root / "src").rglob("*")
        if file.is_file() and file.suffix.casefold() in allowed
        and file.name != "packages.lock.json"
        and not any(part.casefold() in {"obj", "bin"} for part in file.relative_to(source_root).parts)
    ]
    for name in ("Directory.Build.props", "Directory.Build.targets"):
        file = source_root / name
        if file.is_file():
            files.append(file)
    return {
        file.relative_to(source_root).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted(files)
    }


def verify_preview():
    """Check manifest consistency before provenance attestations are issued."""
    output = RESULTS / "preview"
    manifest_path = RESULTS / "preview-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("status") != "ENGINEERING_PREVIEW_UNQUALIFIED_NOT_RELEASED":
        raise RuntimeError("Preview must never be misrepresented as a release")

    expected = {
        "GUI/WindowsSecurityHardening.Preview.exe",
        "Broker/WindowsSecurityHardening.Broker.exe",
        "Recovery/WindowsSecurityHardening.RecoveryInspector.exe",
    }
    if manifest.get("sourceFilesSha256") != native_source_checksums(ROOT):
        raise RuntimeError("Preview source member set or digest differs from canonical source")
    actual_files = {}
    for entry in manifest["files"]:
        relative = entry["path"]
        path = Path(relative)
        if not isinstance(relative, str) or not relative or path.is_absolute() or (
            any(part in (".", "..") for part in path.parts)
        ) or "\\" in relative:
            raise RuntimeError("Invalid preview manifest path")
        qualified_path = (output / path).resolve(strict=True)
        if not qualified_path.is_relative_to(output.resolve()) or not qualified_path.is_file():
            raise RuntimeError("Preview file escaped expected artifact directory")
        if relative.casefold() in actual_files:
            raise RuntimeError("Duplicate preview file manifest identity")
        if (output / path).is_symlink():
            raise RuntimeError("Symlink is not an acceptable preview artifact")
        actual_hash = hashlib.sha256(qualified_path.read_bytes()).hexdigest()
        if actual_hash != entry["sha256"] or qualified_path.stat().st_size != entry["bytes"]:
            raise RuntimeError("Preview artifact digest/size mismatch: " + relative)
        actual_files[relative.casefold()] = relative

    if not expected.issubset(set(actual_files.values())):
        raise RuntimeError("GUI, broker or Recovery Inspector executable missing from preview manifest")
    observed = {
        p.relative_to(output).as_posix().casefold()
        for p in output.rglob("*") if p.is_file()
    }
    if observed != set(actual_files):
        raise RuntimeError("Preview directory contains unmanifested or missing files")

    for relative, expected_digest in manifest["sourceFilesSha256"].items():
        source = (ROOT / relative).resolve(strict=True)
        if not source.is_relative_to(ROOT.resolve()) or not source.is_file():
            raise RuntimeError("Preview source identity escaped repository")
        if hashlib.sha256(source.read_bytes()).hexdigest() != expected_digest:
            raise RuntimeError("Preview source drift: " + relative)

    catalog = ROOT / "src/Hardening.Domain/Resources/Catalog.json"
    if hashlib.sha256(catalog.read_bytes()).hexdigest() != manifest["catalogSha256"]:
        raise RuntimeError("Preview catalog identity changed")
    if os.getenv("GITHUB_SHA") and manifest.get("gitCommit") != os.environ["GITHUB_SHA"]:
        raise RuntimeError("Preview source commit differs from the hosted checkout")

    print("PASS: source-bound preview manifest and all three executables verified", flush=True)


def publish():
    """Build unqualified GUI, broker and Recovery Inspector artifacts from the same isolated source set."""
    verify_no_powershell_runtime()
    restore()
    build("-warnaserror")
    broker_cli_contract()
    run("dotnet", "run", "--project", "tests/Hardening.Domain.Checks",
        "-c", "Release", "--no-build", "--no-restore")

    output = RESULTS / "preview"
    if output.exists() and any(output.iterdir()):
        raise RuntimeError("Refusing to replace an existing preview artifact")
    output.mkdir(parents=True, exist_ok=True)

    canonical_sources = native_source_checksums(ROOT)
    projects = (
        ("GUI", DESKTOP, "WindowsSecurityHardening.Preview.exe"),
        ("Broker", "src/Hardening.Broker/Hardening.Broker.csproj",
         "WindowsSecurityHardening.Broker.exe"),
        ("Recovery", "src/Hardening.Recovery/Hardening.Recovery.csproj",
         "WindowsSecurityHardening.RecoveryInspector.exe"),
    )
    with tempfile.TemporaryDirectory(prefix="hardening-publish-") as temporary:
        isolated = isolated_source_copy(Path(temporary) / "NativeDotNet")
        if native_source_checksums(isolated) != canonical_sources:
            raise RuntimeError("Isolated publish input does not match canonical source")
        for _, project, _ in projects:
            run("dotnet", "restore", project, "-r", "win-x64",
                "--force-evaluate", "-p:RestoreLockedMode=false",
                "-p:NuGetAudit=true", "-p:NuGetAuditMode=all",
                "-p:NuGetAuditLevel=low", cwd=isolated)
        for _, project, _ in projects:
            run("dotnet", "restore", project, "-r", "win-x64",
                "--locked-mode", cwd=isolated)
        for directory, project, executable_name in projects:
            folder = output / directory
            run("dotnet", "publish", project, "-r", "win-x64",
                "--self-contained", "true", "-c", "Release", "--no-restore",
                "-warnaserror", "-p:PublishSingleFile=true",
                "-p:IncludeNativeLibrariesForSelfExtract=true",
                "-p:PublishTrimmed=false", "-o", folder, cwd=isolated)
            if not (folder / executable_name).is_file():
                raise RuntimeError("Expected " + directory + " executable not produced")
        if native_source_checksums(ROOT) != canonical_sources:
            raise RuntimeError("Canonical source changed during artifact production")

    artifacts = [{
        "path": file.relative_to(output).as_posix(),
        "bytes": file.stat().st_size,
        "sha256": hashlib.sha256(file.read_bytes()).hexdigest()
    } for file in sorted(output.rglob("*")) if file.is_file()]
    manifest = {
        "status": "ENGINEERING_PREVIEW_UNQUALIFIED_NOT_RELEASED",
        "gitCommit": os.getenv("GITHUB_SHA"),
        "githubRunId": os.getenv("GITHUB_RUN_ID"),
        "githubJob": os.getenv("GITHUB_JOB"),
        "sourceFilesSha256": canonical_sources,
        "catalogSha256": hashlib.sha256(
            (ROOT / "src/Hardening.Domain/Resources/Catalog.json").read_bytes()
        ).hexdigest(),
        "files": artifacts,
        "requiredGatesRemaining": [
            "protected UAC broker and durable journal",
            "independently qualified per-policy Windows-default reset",
            "interactive WPF reference-image visual and help content",
            "disposable VM recovery and clean installation",
            "independent hosted end-to-end release security qualification"
        ]
    }
    (RESULTS / "preview-manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    (RESULTS / "SHA256SUMS.txt").write_text(
        "\n".join(f"{entry['sha256']}  {entry['path']}" for entry in artifacts) + "\n",
        encoding="utf-8"
    )


if __name__ == "__main__":
    jobs = {name: globals()[name] for name in ("strict","analyzers","inspect","sonar","audit","tests","mutation","architecture","publish","verify_preview")}
    jobs[sys.argv[1]]()
