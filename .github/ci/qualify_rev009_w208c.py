#!/usr/bin/env python3
"""REV009 W208C exact-source GitHub qualification. UNADMITTED; never runs on Chris-PC."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "UnadmittedCandidates" / "REV009_W208C"
MANIFEST = Path(__file__).with_name("rev009-w208c-source-manifest.json")
RESULTS = CANDIDATE / "qualification-results"
EXPECTED_SOURCE_FILES = 199


def check_source() -> None:
    """Verify all exact SHA-256 source members before any lane executes."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("Qualification must run in GitHub Actions, never on Chris-PC.")
    if not os.environ.get("GITHUB_SHA"):
        raise RuntimeError("Missing exact GitHub commit identity.")
    expected = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if len(expected) != EXPECTED_SOURCE_FILES:
        raise RuntimeError("Source membership changed without independent approval.")
    for name, digest in expected.items():
        path = CANDIDATE.joinpath(*name.replace("\\", "/").split("/"))
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise RuntimeError(f"Source SHA-256 mismatch: {name}")
    found = {
        p.relative_to(CANDIDATE).as_posix().casefold()
        for p in CANDIDATE.rglob("*")
        if p.is_file()
        and not any(part.casefold() in {"bin", "obj", ".vs", "qualification-results"} for part in p.relative_to(CANDIDATE).parts)
    }
    named = {name.replace("\\", "/").casefold() for name in expected}
    if found != named:
        raise RuntimeError(f"Source membership mismatch: added={len(found - named)} omitted={len(named - found)}")
    print(f"EXACT_SOURCE_VERIFIED files={len(named)} commit={os.environ['GITHUB_SHA']}", flush=True)


def invoke(*args: str, timeout: int = 540) -> str:
    print("+", " ".join(args), flush=True)
    start = time.monotonic()
    result = subprocess.run(
        args,
        cwd=CANDIDATE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    print(result.stdout[-18000:], flush=True)
    print(f"EXIT={result.returncode} ELAPSED={time.monotonic() - start:.1f}s", flush=True)
    if result.returncode:
        raise RuntimeError(f"Gate failed: {' '.join(args)} (exit {result.returncode})")
    return result.stdout


def restore() -> None:
    invoke("dotnet", "restore", "Hardening.sln", "--locked-mode")


def publish() -> None:
    for project, label in (
        ("src/Hardening.Desktop/Hardening.Desktop.csproj", "Desktop"),
        ("src/Hardening.Recovery/Hardening.Recovery.csproj", "Recovery"),
    ):
        flags = (
            "-r", "win-x64",
            "-p:HardeningPublish=true",
            "-p:PublishSingleFile=true",
            "-p:PublishTrimmed=false",
            "-p:SelfContained=true",
        )
        invoke("dotnet", "restore", project, "--locked-mode", *flags)
        output_dir = RESULTS / "unadmitted" / label
        invoke(
            "dotnet", "publish", project, "-c", "Release",
            "--self-contained", "true", "--no-restore",
            *flags, "-o", str(output_dir),
            timeout=900,
        )
    report: dict[str, str] = {}
    for file in sorted((RESULTS / "unadmitted").rglob("*")):
        if file.is_file():
            report[file.relative_to(RESULTS).as_posix()] = hashlib.sha256(file.read_bytes()).hexdigest()
    if len(report) < 2:
        raise RuntimeError("Compiled output is missing.")
    (RESULTS / "PUBLISH_SHA256.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 2:
        raise RuntimeError("Exactly one mandatory qualification lane is required.")
    lane = sys.argv[1]
    check_source()
    if lane == "source":
        return
    if lane == "strict":
        restore()
        invoke("dotnet", "build", "Hardening.sln", "-c", "Release", "--no-restore", "-warnaserror")
    elif lane == "analyzers":
        restore()
        invoke(
            "dotnet", "build", "Hardening.sln", "-c", "Release", "--no-restore",
            "-warnaserror", "-p:EnableNETAnalyzers=true",
            "-p:AnalysisLevel=latest-all", "-p:EnforceCodeStyleInBuild=true",
        )
    elif lane == "format":
        restore()
        invoke("dotnet", "format", "Hardening.sln", "--verify-no-changes", "--no-restore")
    elif lane == "framework":
        restore()
        invoke("dotnet", "test", "tests/Hardening.Framework.Tests", "-c", "Release", "--no-restore")
    elif lane in {"domain", "persistence", "windows"}:
        restore()
        project = {
            "domain": "Hardening.Domain.Checks",
            "persistence": "Hardening.Persistence.Checks",
            "windows": "Hardening.Windows.Checks",
        }[lane]
        invoke("dotnet", "run", "--project", f"tests/{project}", "-c", "Release", "--no-restore")
    elif lane == "ui":
        restore()
        invoke(
            "dotnet", "run", "--project", "src/Hardening.Desktop",
            "-c", "Release", "--no-restore", "--", "--ui-self-check",
        )
    elif lane == "recovery":
        restore()
        invoke(
            "dotnet", "run", "--project", "src/Hardening.Recovery",
            "-c", "Release", "--no-restore", "--", "--self-check",
        )
    elif lane == "nuget":
        restore()
        raw = invoke(
            "dotnet", "list", "Hardening.sln", "package",
            "--vulnerable", "--include-transitive", "--no-restore", "--format", "json",
        )
        package_data = json.loads(raw)
        findings = [
            package["id"]
            for project in package_data.get("projects", [])
            for framework in project.get("frameworks", [])
            for package in framework.get("topLevelPackages", []) + framework.get("transitivePackages", [])
            if package.get("vulnerabilities")
        ]
        if findings:
            raise RuntimeError(f"NuGet advisories: {findings}")
    elif lane == "publish":
        publish()
    elif lane == "architecture":
        if not any("ArchUnitNET" in file.read_text(encoding="utf-8") for file in CANDIDATE.rglob("*.csproj")):
            raise RuntimeError("BLOCKED: exact candidate ArchUnitNET/NetArchTest/ILVerify gates not implemented.")
        restore()
        invoke("dotnet", "test", "Hardening.sln", "-c", "Release", "--no-restore")
    elif lane == "mutation":
        if not (CANDIDATE / ".config" / "dotnet-tools.json").is_file():
            raise RuntimeError("BLOCKED: exact candidate Stryker.NET tool manifest and mutation admission absent.")
        restore()
        invoke("dotnet", "tool", "restore")
        invoke("dotnet", "stryker", "--project", "Hardening.Domain.csproj", timeout=900)
    elif lane == "performance":
        if not any("BenchmarkDotNet" in file.read_text(encoding="utf-8") for file in CANDIDATE.rglob("*.csproj")):
            raise RuntimeError("BLOCKED: exact candidate BenchmarkDotNet baseline and Q-PERF lanes absent.")
        raise RuntimeError("BLOCKED: verified reference/candidate runtime-performance acceptance still required.")
    else:
        raise RuntimeError(f"Unknown lane: {lane}")


if __name__ == "__main__":
    main()
