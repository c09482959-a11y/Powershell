"""CI-only orchestration. No policy writes or PowerShell runtime dependency."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import shutil
import tempfile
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

def extra_analyzers(packages):
    # Separate analyzer lane: isolated checkout, never rewrite canonical lockfiles.
    targets = ROOT / "Directory.Build.targets"
    if targets.exists():
        raise RuntimeError("Existing Directory.Build.targets requires explicit reconciliation")
    targets.write_text("<Project><ItemGroup>" + "".join(
        f'<PackageReference Include="{name}" Version="{version}" PrivateAssets="all" />'
        for name, version in packages) + "</ItemGroup></Project>", encoding="utf-8")
    try:
        run("dotnet", "restore", SOLUTION, "--force-evaluate", "-p:RestoreLockedMode=false")
        build("-warnaserror", "-p:GenerateDocumentationFile=true")
    finally:
        targets.unlink()

def strict():
    restore()
    build("-warnaserror", "-p:EnableNETAnalyzers=true", "-p:AnalysisLevel=10.0-all", "-p:EnforceCodeStyleInBuild=true")
    run("dotnet", "format", SOLUTION, "--verify-no-changes", "--no-restore")

def analyzers():
    extra_analyzers([("Meziantou.Analyzer", "3.0.357"), ("Roslynator.Analyzers", "5.1.0"), ("StyleCop.Analyzers", "1.3.180")])

def inspect():
    restore()
    jb = tool("JetBrains.ReSharper.GlobalTools", "2026.3.1", "jb")
    report = RESULTS / "inspect.sarif"
    run(jb, "inspectcode", SOLUTION, "--format=Sarif", f"--output={report}")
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

def audit():
    restore()
    run("dotnet", "list", SOLUTION, "package", "--vulnerable", "--include-transitive")

def tests():
    restore()
    build()
    for name in ("Hardening.Domain.Checks", "Hardening.Windows.Checks"):
        run("dotnet", "run", "--project", f"tests/{name}", "-c", "Release", "--no-build")
    run("dotnet", "test", TEST, "-c", "Release", "--no-build", "--logger", "trx", "--collect", "XPlat Code Coverage", "--results-directory", RESULTS)
    trx = list(RESULTS.rglob("*.trx"))
    coverage = list(RESULTS.rglob("coverage.cobertura.xml"))
    if not trx or not coverage:
        raise RuntimeError("No test or Coverlet report")
    for p in trx:
        root = ET.parse(p).getroot()
        counters = root.find(".//{*}Counters")
        if counters is None or int(counters.get("total", "0")) < 6 or int(counters.get("failed", "1")):
            raise RuntimeError("Missing or failed tests")
    for p in coverage:
        root = ET.parse(p).getroot()
        if int(root.get("lines-covered", "0")) <= 0 or int(root.get("branches-covered", "0")) <= 0:
            raise RuntimeError("Empty line or branch coverage")
        print("Coverlet line rate:", root.get("line-rate"), "branch rate:", root.get("branch-rate"))

def mutation():
    restore()
    stryker = tool("dotnet-stryker", "5.2.0", "dotnet-stryker")
    run(stryker, "--project", "Hardening.Domain.csproj", "--reporter", "json", "--reporter", "html", "--break-at", "60", "--break-on-initial-test-failure", cwd=ROOT / "tests/Hardening.Qualification")
    reports = list((ROOT / "tests/Hardening.Qualification/StrykerOutput").rglob("mutation-report.json"))
    if not reports:
        raise RuntimeError("No mutation report")
    report = json.loads(reports[-1].read_text(encoding="utf-8-sig"))
    mutants = [m for file in report.get("files", {}).values() for m in file.get("mutants", [])]
    if not mutants:
        raise RuntimeError("Stryker produced zero mutants")
    print("Mutants:", len(mutants))

def verify_il():
    verify = tool("dotnet-ilverify", "10.0.16", "ilverify")
    # Inspect managed domain, Windows and WPF assemblies with real runtime references.
    dotnet = Path(os.environ.get("DOTNET_ROOT", r"C:\Program Files\dotnet"))
    runtime = sorted((dotnet / "shared/Microsoft.NETCore.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    desktop = sorted((dotnet / "shared/Microsoft.WindowsDesktop.App").glob("10.0.*"), key=lambda p: tuple(map(int,p.name.split("."))))[-1]
    assemblies = [next((ROOT / "src" / n / "bin/Release").rglob(n+".dll")) for n in ("Hardening.Domain","Hardening.Windows")]
    assemblies.append(next((ROOT / "src/Hardening.Desktop/bin/Release").rglob("WindowsSecurityHardening.Preview.dll")))
    refs = {}
    for p in [*runtime.glob("*.dll"), *desktop.glob("*.dll"), *assemblies]:
        refs[p.name.casefold()] = p
    # WMI implementation is supplied by the locked System.Management NuGet package,
    # not the Microsoft.NETCore.App shared framework. Never skip verification.
    packages = Path(os.environ.get("NUGET_PACKAGES", Path.home() / ".nuget/packages"))
    management = sorted(packages.glob("system.management/*/runtimes/win/lib/net10.0/System.Management.dll"))
    if not management:
        raise RuntimeError("ILVerify requires the restored System.Management runtime assembly")
    refs["system.management.dll"] = management[-1]
    # Verify the desktop against the exact built first-party dependency graph.
    # The desktop consumes Persistence and Application in addition to Domain/Windows.
    for p in sorted(ROOT.glob("src/*/bin/Release/**/*.dll")):
        if p.name.startswith(("Hardening.", "WindowsSecurityHardening.")):
            refs[p.name.casefold()] = p
    for assembly in assemblies:
        args = []
        for ref in refs.values():
            if ref != assembly:
                args.extend(["-r", ref])
        run(verify, assembly, "-s", "System.Private.CoreLib", *args)
# A private external staging root prevents BenchmarkDotNet MSBuild discovery from
# mistaking nested reference projects for duplicate canonical project identities.
_BASELINE_SOURCE: Path | None = None

def prepare_baseline():
    global _BASELINE_SOURCE
    if _BASELINE_SOURCE is not None:
        return _BASELINE_SOURCE
    # This commit is the pinned provisional reference, not a released binary.
    commit = "d014df8d1619a213950263879cf2a958a37434e2"
    workspace = Path(tempfile.mkdtemp(prefix="hardening-reference-"))
    archive = workspace / "reference-source.zip"
    extract = workspace / "source"
    run("git", "fetch", "--depth=1", "origin", commit, cwd=ROOT.parent)
    run("git", "archive", "--format=zip", f"--output={archive}", commit, "NativeDotNet", cwd=ROOT.parent)
    with zipfile.ZipFile(archive) as source:
        source.extractall(extract)
    _BASELINE_SOURCE = extract / "NativeDotNet"
    if not _BASELINE_SOURCE.is_dir():
        raise RuntimeError("Exact pinned reference source absent after extraction")
    return _BASELINE_SOURCE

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
    base = prepare_baseline()
    harness = "tests/Hardening.Benchmarks"
    for relative in (harness, "tests/Hardening.BenchmarkWorkloads"):
        shutil.copytree(ROOT / relative, base / relative, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("bin", "obj", "BenchmarkDotNet.Artifacts"))
    for name, path in (("reference", base), ("candidate", ROOT)):
        project = path / harness / "Hardening.Benchmarks.csproj"
        run("dotnet", "restore", project, "-p:RestoreLockedMode=false" if name == "reference" else "--locked-mode", cwd=path)
        run("dotnet", "run", "--project", project, "-c", "Release", "--no-restore", "--", "--filter", "*",
            "--job", "short", "--exporters", "json", "--artifacts", RESULTS / ("bench-" + name), cwd=path)
    def means(name):
        output = {}
        for report in (RESULTS / ("bench-" + name)).rglob("*-report-full.json"):
            for bench in json.loads(report.read_text(encoding="utf-8-sig")).get("Benchmarks", []):
                stats = bench.get("Statistics") or {}
                if stats.get("Mean"):
                    output[bench.get("Method") or bench["FullName"]] = stats["Mean"]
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


def publish():
    # Runtime-specific restore is deliberately separate from normal locked test restore.
    # Until a runtime-specific lock is admitted, this is only an unqualified preview.
    output = RESULTS / "preview"
    restore()
    build()
    run("dotnet", "run", "--project", "tests/Hardening.Domain.Checks", "-c", "Release", "--no-build")
    run("dotnet", "restore", DESKTOP, "-r", "win-x64", "-p:RestoreLockedMode=false", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low")
    run("dotnet", "publish", DESKTOP, "-r", "win-x64", "--self-contained", "true", "-c", "Release", "--no-restore", "-p:PublishSingleFile=true", "-o", output)
    exe = output / "WindowsSecurityHardening.Preview.exe"
    if not exe.is_file():
        raise RuntimeError("Expected executable not produced")
    (RESULTS / "SHA256SUMS.txt").write_text("\n".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(output).as_posix()}" for p in sorted(output.rglob("*")) if p.is_file()) + "\n", encoding="utf-8")

if __name__ == "__main__":
    jobs = {name: globals()[name] for name in ("strict","analyzers","inspect","sonar","audit","tests","mutation","architecture","publish")}
    jobs[sys.argv[1]]()
