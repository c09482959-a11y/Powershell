"""CI-only orchestration. No policy writes or PowerShell runtime dependency."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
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
        build("-warnaserror")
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
    run(stryker, "--project", "Hardening.Domain.csproj", "--reporter", "json", "--reporter", "html", "--threshold-break", "60", cwd=ROOT / "tests/Hardening.Qualification")
    reports = list((ROOT / "tests/Hardening.Qualification/StrykerOutput").rglob("mutation-report.json"))
    if not reports:
        raise RuntimeError("No mutation report")

def architecture():
    restore()
    build()
    run("dotnet", "test", TEST, "-c", "Release", "--no-build", "--logger", "trx", "--results-directory", RESULTS)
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
    for assembly in assemblies:
        args = []
        for ref in refs.values():
            if ref != assembly:
                args.extend(["-r", ref])
        run(verify, assembly, "-s", "System.Private.CoreLib", *args)
    # No invented comparison release, concurrency harness, or performance baseline.
    raise RuntimeError("BLOCKED: APICompat admitted baseline, Coyote concurrency harness and BenchmarkDotNet baseline are not yet implemented")

def publish():
    # Runtime-specific restore is deliberately separate from normal locked test restore.
    # Until a runtime-specific lock is admitted, this is only an unqualified preview.
    output = RESULTS / "preview"
    run("dotnet", "restore", DESKTOP, "-r", "win-x64", "-p:RestoreLockedMode=false", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low")
    run("dotnet", "publish", DESKTOP, "-r", "win-x64", "--self-contained", "true", "-c", "Release", "--no-restore", "-p:PublishSingleFile=true", "-o", output)
    exe = output / "WindowsSecurityHardening.Preview.exe"
    if not exe.is_file():
        raise RuntimeError("Expected executable not produced")
    (RESULTS / "SHA256SUMS.txt").write_text("\n".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(output).as_posix()}" for p in sorted(output.rglob("*")) if p.is_file()) + "\n", encoding="utf-8")

if __name__ == "__main__":
    jobs = {name: globals()[name] for name in ("strict","analyzers","inspect","sonar","audit","tests","mutation","architecture","publish")}
    jobs[sys.argv[1]]()
