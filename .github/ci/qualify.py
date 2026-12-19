"""CI-only orchestration. No policy writes or PowerShell runtime dependency."""
from pathlib import Path
import hashlib
import json
import math
import os
import subprocess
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
        if targets.exists():
            raise RuntimeError("Existing Directory.Build.targets requires explicit reconciliation")
        targets.write_text("<Project><ItemGroup>" + "".join(
            f'<PackageReference Include="{name}" Version="{version}" PrivateAssets="all" />'
            for name, version in packages) + "</ItemGroup></Project>", encoding="utf-8")
        run("dotnet", "restore", SOLUTION, "--force-evaluate",
            "-p:RestoreLockedMode=false", "-p:GenerateDocumentationFile=true", cwd=isolated)
        run("dotnet", "build", SOLUTION, "-c", "Release",
            "--no-restore", "-warnaserror", "-p:GenerateDocumentationFile=true", cwd=isolated)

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

def inspect():
    restore()
    build("-warnaserror")
    pinned_sdk = json.loads((ROOT / "global.json").read_text(encoding="utf-8"))["sdk"]["version"]
    discovered = subprocess.run(
        ["dotnet", "--list-sdks"], text=True, capture_output=True, check=True,
        encoding="utf-8", errors="replace"
    )
    matching = [
        Path(line[len(pinned_sdk) + 2:-1]) / pinned_sdk / "MSBuild.dll"
        for line in discovered.stdout.splitlines()
        if line.startswith(pinned_sdk + " [") and line.endswith("]")
    ]
    dotnet_executable = shutil.which("dotnet")
    if len(matching) != 1 or not matching[0].is_file() or not dotnet_executable:
        raise RuntimeError("Pinned .NET SDK/MSBuild unavailable for full JetBrains inspection")
    jb = tool("JetBrains.ReSharper.GlobalTools", "2026.3.1", "jb")
    report = RESULTS / "inspect.sarif"
    run(
        jb, "inspectcode", SOLUTION, "--format=Sarif", f"--output={report}",
        "--no-build", "--jobs=2", f"--toolset-path={matching[0]}",
        f"--dotnetcore={dotnet_executable}", f"--dotnetcoresdk={pinned_sdk}"
    )
    data = json.loads(report.read_text(encoding="utf-8-sig"))
    runs = data.get("runs", [])
    if not runs:
        raise RuntimeError("InspectCode produced no analysis runs")
    findings = sum(len(r.get("results", [])) for r in runs)
    if findings:
        raise RuntimeError(f"InspectCode findings: {findings}")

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

    # Require precisely the source-bound solution members, not an arbitrary
    # number of discovered projects or stale members from a different revision.
    solution = ET.parse(ROOT / SOLUTION).getroot()
    paths = [item.get("Path") for item in solution.iter("Project")]
    if not paths or any(not name or not name.lower().endswith(".csproj") for name in paths):
        raise RuntimeError("Unexpected native solution project population")
    base = ROOT.resolve(strict=True)
    expected = set()
    for name in paths:
        project_path = (base / name).resolve(strict=True)
        if not project_path.is_relative_to(base):
            raise RuntimeError("Solution project escapes the native source root")
        expected.add(str(project_path).casefold())
    if len(expected) != len(paths):
        raise RuntimeError("Duplicate native solution projects")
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
        raise RuntimeError("NuGet audit did not cover the exact solution projects")
    if findings:
        raise RuntimeError("NuGet audit vulnerabilities found: " + json.dumps(findings))
    print("PASS: NuGet audit covers every exact source-bound solution project; no listed advisories", flush=True)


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
    """Verify that the actual native broker denies all unqualified mutations."""
    executable = ROOT / "src/Hardening.Broker/bin/Release/net10.0-windows/WindowsSecurityHardening.Broker.exe"
    if not executable.is_file():
        raise RuntimeError("Expected native engineering broker executable is missing")

    scenarios = [
        ("read-only-self-check", ["--broker-self-check"], None, 0),
        ("unknown-command", ["--unsupported"], None, 3),
        ("unqualified-apply", ["--apply"], None, 3),
        ("unqualified-reset", ["--reset-to-windows-defaults"], None, 3),
        ("untrusted-request", ["--validate-untrusted-request"], b"{}", 3),
        ("invalid-json", ["--validate-untrusted-request"], b"{", 3),
        ("oversized-request", ["--validate-untrusted-request"], b"x" * 20000, 3),
        ("no-command", [], None, 3),
        ("unqualified-restore", ["--restore-original-state"], None, 3),
        ("unqualified-repair", ["--repair"], None, 3),
        ("apply-inline-payload", ["--apply", '{"Policy":"Registry"}'], None, 3),
        ("self-check-plus-apply", ["--broker-self-check", "--apply"], None, 3),
        ("apply-plus-self-check", ["--apply", "--broker-self-check"], None, 3),
        ("duplicate-self-check", ["--broker-self-check", "--broker-self-check"], None, 3),
        ("uppercase-self-check", ["--BROKER-SELF-CHECK"], None, 3),
        ("leading-whitespace", [" --broker-self-check"], None, 3),
        ("trailing-whitespace", ["--broker-self-check "], None, 3),
        ("blank-trailing-argument", ["--broker-self-check", ""], None, 3),
        ("unicode-em-dash", ["—broker-self-check"], None, 3),
        ("windows-switch-syntax", ["/broker-self-check"], None, 3),
        ("empty-request", ["--validate-untrusted-request"], b"", 3),
        ("array-request", ["--validate-untrusted-request"], b"[]", 3),
        ("null-request", ["--validate-untrusted-request"], b"null", 3),
        ("escaped-nul-request", ["--validate-untrusted-request"], b'{"a":\\u0000}', 3),
        ("extra-argument-request", ["--validate-untrusted-request", "--apply"], b"{}", 3),
        ("reset-force", ["--reset-to-windows-defaults", "--force"], None, 3),
        ("apply-verbose", ["--apply", "--verbose"], None, 3),
        ("mixed-case-self-check", ["--broker-self-CheCk"], None, 3),
    ]
    for name, arguments, payload, expected_exit in scenarios:
        finished = subprocess.run(
            [str(executable), *arguments], input=payload, timeout=20,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False
        )
        if finished.returncode != expected_exit:
            raise RuntimeError(
                f"Broker {name}: expected {expected_exit}, got {finished.returncode}"
            )
        if name == "read-only-self-check" and not finished.stdout.strip():
            raise RuntimeError("Broker self-check produced no denial diagnostic")
        if name != "read-only-self-check" and not finished.stderr.strip():
            raise RuntimeError("Denied broker request produced no diagnostic")
        print("PASS broker:", name, flush=True)


def tests():
    restore()
    build()
    for name in ("Hardening.Domain.Checks", "Hardening.Windows.Checks", "Hardening.Persistence.Checks"):
        run("dotnet", "run", "--project", f"tests/{name}", "-c", "Release", "--no-build")

    # Require precisely the cases discovered from this compiled solution revision.
    # Never silently undercount framework tests or use a stale constant.
    projects = (
        ("framework", "tests/Hardening.Framework.Tests/Hardening.Framework.Tests.csproj"),
        ("qualification", TEST),
    )
    for label, project in projects:
        discovered = subprocess.run(
            ["dotnet", "test", project, "-c", "Release", "--no-restore",
             "--no-build", "--list-tests"], cwd=ROOT, check=True,
            text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=110,
        )
        marker = "The following Tests are available:"
        if marker not in discovered.stdout:
            raise RuntimeError(f"{label}: no test discovery marker")
        cases = [
            line.strip() for line in discovered.stdout.split(marker, 1)[1].splitlines()
            if line.startswith(("    ", "\t")) and line.strip()
        ]
        expected = len(cases)
        if expected <= 0 or len(set(cases)) != expected:
            raise RuntimeError(f"{label}: no cases or duplicate discovered cases")
        print("Discovered", label, expected, "exact-source xUnit cases", flush=True)

        result_dir = RESULTS / ("test-" + label + "-" + uuid.uuid4().hex)
        result_dir.mkdir()
        run("dotnet", "test", project, "-c", "Release", "--no-build",
            "--no-restore", "--logger", "trx", "--collect",
            "XPlat Code Coverage", "--results-directory", result_dir)
        trx = list(result_dir.rglob("*.trx"))
        coverage = list(result_dir.rglob("coverage.cobertura.xml"))
        if len(trx) != 1 or not coverage:
            raise RuntimeError(f"{label}: missing or ambiguous TRX/Coverlet report")
        counters = ET.parse(trx[0]).getroot().find(".//{*}Counters")
        if counters is None:
            raise RuntimeError(f"{label}: missing xUnit test counters")
        total = int(counters.get("total", "0"))
        executed = int(counters.get("executed", "0"))
        passed = int(counters.get("passed", "0"))
        failed = int(counters.get("failed", "1"))
        if total != expected or executed != expected or passed != expected or failed != 0:
            raise RuntimeError(
                f"{label}: incomplete tests: discovered={expected}, "
                f"total={total}, executed={executed}, passed={passed}, failed={failed}"
            )
        for path in coverage:
            report = ET.parse(path).getroot()
            if int(report.get("lines-covered", "0")) <= 0 or int(report.get("branches-covered", "0")) <= 0:
                raise RuntimeError(f"{label}: empty Coverlet line or branch coverage")
            print(label, "Coverlet line rate:", report.get("line-rate"),
                  "branch rate:", report.get("branch-rate"), flush=True)

    broker_cli_contract()


def mutation():
    restore()
    stryker = tool("dotnet-stryker", "5.2.0", "dotnet-stryker")
    # Use explicit xUnit test-project selection; preserve the existing hosted artifact output location.
    framework = ROOT / "tests/Hardening.Framework.Tests/Hardening.Framework.Tests.csproj"
    run(stryker, "--project", "Hardening.Domain.csproj", "--test-project", framework, "--reporter", "json", "--reporter", "html", "--break-at", "60", "--concurrency", "2", "--break-on-initial-test-failure", cwd=ROOT / "tests/Hardening.Qualification")
    reports = list((ROOT / "tests/Hardening.Qualification/StrykerOutput").rglob("mutation-report.json"))
    if not reports:
        raise RuntimeError("No mutation report")
    report = json.loads(reports[-1].read_text(encoding="utf-8-sig"))
    mutants = [m for file in report.get("files", {}).values() for m in file.get("mutants", [])]
    if not mutants:
        raise RuntimeError("Stryker produced zero mutants")
    print("Mutants:", len(mutants))

def mutation_preview():
    """Full Framework xUnit test suite: independently qualify all preview mutants."""
    restore()
    stryker = tool("dotnet-stryker", "5.2.0", "dotnet-stryker")
    target = ROOT / "tests/Hardening.Framework.Tests"
    run(stryker, "--project", "Hardening.Domain.csproj", "--mutate",
        "**/SelectionPreview.cs", "--reporter", "json",
        "--break-at", "60", "--concurrency", "2",
        "--break-on-initial-test-failure", cwd=target)
    reports = list((target / "StrykerOutput").rglob("mutation-report.json"))
    if len(reports) != 1:
        raise RuntimeError("Preview mutation report missing or ambiguous")
    data = json.loads(reports[0].read_text(encoding="utf-8-sig"))
    mutants = [m for f in data.get("files", {}).values() for m in f.get("mutants", [])]
    counts = {status: sum(m.get("status") == status for m in mutants)
              for status in ("Killed", "Survived", "NoCoverage", "Timeout")}
    eligible = sum(counts.values())
    if eligible < 30 or counts["Timeout"] or 100 * counts["Killed"] < 60 * eligible:
        raise RuntimeError(f"Preview mutation below strict threshold: {counts}")
    (RESULTS / "selection-preview-mutation.json").write_text(
        json.dumps({"target": "SelectionPreview.cs", "counts": counts,
                    "eligible": eligible,
                    "scorePercent": round(100 * counts["Killed"] / eligible, 2)},
                   indent=2), encoding="utf-8")
    print("Preview mutation full-framework census:", counts, flush=True)


def verify_il():
    verify = tool("dotnet-ilverify", "10.0.16", "ilverify")
    # Inspect managed domain, Windows and WPF assemblies with real runtime references.
    dotnet = Path(os.environ.get("DOTNET_ROOT", r"C:\Program Files\dotnet"))
    runtime = sorted((dotnet / "shared/Microsoft.NETCore.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    desktop = sorted((dotnet / "shared/Microsoft.WindowsDesktop.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    assemblies = [next((ROOT / "src" / n / "bin/Release").rglob(n+".dll")) for n in ("Hardening.Domain","Hardening.Windows")]
    assemblies.append(next((ROOT / "src/Hardening.Desktop/bin/Release").rglob("WindowsSecurityHardening.Preview.dll")))
    refs = {}
    # ILVerify must resolve the actual restored Windows-specific managed package.
    # This is a verifier input, not a PowerShell/runtime dependency.
    assets = json.loads((ROOT / "src/Hardening.Windows/obj/project.assets.json").read_text(encoding="utf-8"))
    packages = [row for name, row in assets["libraries"].items() if name.startswith("System.Management/")]
    if len(packages) != 1:
        raise RuntimeError("Expected exactly one locked System.Management package")
    management_paths = [
        Path(folder) / packages[0]["path"] / "lib/net10.0/System.Management.dll"
        for folder in assets["packageFolders"]
    ]
    management_refs = [path for path in management_paths if path.is_file()]
    if len(management_refs) != 1:
        raise RuntimeError("Locked System.Management managed reference is missing")
    # Resolve all compiled application-owned dependencies used by the WPF host.
    native_dependencies = [
        next((ROOT / "src" / name / "bin/Release").rglob(name + ".dll"))
        for name in ("Hardening.Application", "Hardening.Persistence", "Hardening.Privileged")
    ]
    for p in [*runtime.glob("*.dll"), *desktop.glob("*.dll"), *assemblies,
              *management_refs, *native_dependencies]:
        refs[p.name.casefold()] = p
    for assembly in assemblies:
        args = []
        for ref in refs.values():
            if ref != assembly:
                args.extend(["-r", ref])
        run(verify, assembly, "-s", "System.Private.CoreLib", *args)
def prepare_baseline(commit="d014df8d1619a213950263879cf2a958a37434e2"):
    # Keep benchmark references outside NativeDotNet: BenchmarkDotNet recursively
    # discovers project files and must never see a duplicate candidate project.
    # API compatibility retains the original trusted public reference commit.
    base = ROOT.parent / ".qualification-reference-source" / commit
    archive = base.parent / (commit + ".zip")
    if not base.exists():
        base.parent.mkdir(parents=True, exist_ok=True)
        run("git", "fetch", "--depth=1", "origin", commit, cwd=ROOT.parent)
        run("git", "archive", "--format=zip", f"--output={archive}", commit,
            "NativeDotNet", cwd=ROOT.parent)
        with zipfile.ZipFile(archive) as source:
            if any(
                not item.filename.startswith("NativeDotNet/")
                or ".." in Path(item.filename).parts
                for item in source.infolist()
            ):
                raise RuntimeError("Unexpected source path in trusted Git archive")
            source.extractall(base)
        archive.unlink()
    output = base / "NativeDotNet"
    if not output.is_dir():
        raise RuntimeError("The exact Git benchmark reference was not extracted")
    return output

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
    coyote = tool("Microsoft.Coyote.CLI", "1.8.0", "coyote")
    build_dir = ROOT / "tests/Hardening.Concurrency/bin/Release/net10.0"
    # Rewrite copies only; never modify the production output assemblies.
    isolated = RESULTS / "coyote"
    shutil.copytree(build_dir, isolated, dirs_exist_ok=True)
    for name in ("Hardening.Concurrency", "Hardening.Domain"):
        run(coyote, "rewrite", isolated / (name + ".dll"), "-v", "info")
    completed = subprocess.run(["dotnet", str(isolated / "Hardening.Concurrency.dll")], cwd=isolated, check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    print(completed.stdout)
    (RESULTS / "coyote.txt").write_text(completed.stdout, encoding="utf-8")
    if "Iteration #100" not in completed.stdout:
        raise RuntimeError("Coyote did not demonstrate all 100 scheduled iterations")

def benchmarks():
    # Use the previously SHA-qualified WAVE34 source with matching embedded catalog.
    base = prepare_baseline("c3f6e060e636d489b1843ed72094c9bd4aaf9db1")
    harness = "tests/Hardening.BenchmarkWorkloads"
    runner = "tests/Hardening.Benchmarks"
    # Refresh the baseline's benchmark harness so an obsolete top-level
    # executable Program.cs cannot turn the benchmark library into an app.
    obsolete_program = base / harness / "Program.cs"
    if obsolete_program.exists():
        obsolete_program.unlink()
    for directory in (harness, runner):
        shutil.copytree(ROOT / directory, base / directory, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("bin", "obj", "BenchmarkDotNet.Artifacts"))
    for name, path in (("reference", base), ("candidate", ROOT)):
        project = path / runner / "Hardening.Benchmarks.csproj"
        run("dotnet", "restore", project, "-p:RestoreLockedMode=false" if name == "reference" else "--locked-mode", cwd=path)
        run("dotnet", "run", "--project", project, "-c", "Release", "--no-restore", "--", "--filter", "*",
            "--job", "short", "--exporters", "json", "--artifacts", RESULTS / ("bench-" + name), cwd=path)
    def means(name):
        output = {}
        for report in (RESULTS / ("bench-" + name)).rglob("*-report-full-compressed.json"):
            for bench in json.loads(report.read_text(encoding="utf-8-sig")).get("Benchmarks", []):
                statistics = bench.get("Statistics") or {}
                mean = statistics.get("Mean")
                if isinstance(mean, (int, float)) and math.isfinite(mean) and mean > 0:
                    method = bench.get("Method") or bench.get("FullName")
                    if not isinstance(method, str) or not method or method in output:
                        raise RuntimeError("Benchmark report contains duplicate or unnamed methods")
                    output[method] = mean
        if len(output) != 2:
            raise RuntimeError("BenchmarkDotNet did not produce both measured methods: " + name)
        return output
    baseline, candidate = means("reference"), means("candidate")
    if baseline.keys() != candidate.keys():
        raise RuntimeError("Benchmark method population mismatch")
    ratios = {k: candidate[k] / baseline[k] for k in baseline}
    (RESULTS / "benchmark-comparison.json").write_text(json.dumps({"reference": baseline, "candidate": candidate, "ratios": ratios, "provisional_threshold": 1.20}, indent=2), encoding="utf-8")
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


def verify_preview():
    """Check manifest consistency before provenance attestations are issued."""
    output = RESULTS / "preview"
    manifest_path = RESULTS / "preview-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("status") != "ENGINEERING_PREVIEW_UNQUALIFIED_NOT_RELEASED":
        raise RuntimeError("Preview must never be misrepresented as a release")

    expected = {
        "GUI/WindowsSecurityHardening.Preview.exe",
        "Broker/WindowsSecurityHardening.Broker.exe"
    }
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
        raise RuntimeError("GUI or broker executable missing from preview manifest")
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

    print("PASS: source-bound preview manifest and both executables verified", flush=True)


def publish():
    """Build unqualified GUI+broker artifacts from the same isolated source set."""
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

    def source_checksums(path):
        return {
            file.relative_to(path).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
            for file in sorted((path / "src").rglob("*"))
            if file.is_file() and file.suffix.casefold() in {".cs", ".csproj", ".xaml"}
            and not any(component.casefold() in {"obj", "bin"} for component in file.parts)
        }

    canonical_sources = source_checksums(ROOT)
    projects = (
        ("GUI", DESKTOP, "WindowsSecurityHardening.Preview.exe"),
        ("Broker", "src/Hardening.Broker/Hardening.Broker.csproj",
         "WindowsSecurityHardening.Broker.exe")
    )
    with tempfile.TemporaryDirectory(prefix="hardening-publish-") as temporary:
        isolated = isolated_source_copy(Path(temporary) / "NativeDotNet")
        if source_checksums(isolated) != canonical_sources:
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
        if source_checksums(ROOT) != canonical_sources:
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
    jobs = {name: globals()[name] for name in ("strict","analyzers","inspect","sonar","audit","tests","mutation","mutation_preview","architecture","publish","verify_preview")}
    jobs[sys.argv[1]]()
