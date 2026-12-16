import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import time

root = pathlib.Path(__file__).resolve().parent
out = pathlib.Path(os.environ["GITHUB_WORKSPACE"]) / "benchmark-results"
out.mkdir(exist_ok=False)
manifest = json.loads((root / "inputs.json").read_text(encoding="utf-8"))
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def execute(args, cwd, label, timeout=600):
    with (out / (label + ".log")).open("wb") as log:
        result = subprocess.run(args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{label}: exit {result.returncode}")
for name, expected in manifest["files"].items():
    if digest(root / name) != expected:
        raise RuntimeError("Source hash mismatch: " + name)
if platform.system() != "Windows" or platform.machine().lower() not in ("amd64", "x86_64"):
    raise RuntimeError("Windows x64 required")
sdk = subprocess.check_output(["dotnet", "--version"], cwd=root, text=True).strip()
if sdk != "10.0.204":
    raise RuntimeError("Unexpected SDK " + sdk)
meta = {"scope": manifest["scope"], "input_manifest_sha256": digest(root / "inputs.json"),
        "commit": os.environ["GITHUB_SHA"], "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "runner_os": os.environ.get("RUNNER_OS"),
        "runner_arch": os.environ.get("RUNNER_ARCH"), "image": os.environ.get("ImageOS"),
        "image_version": os.environ.get("ImageVersion"), "platform": platform.platform(),
        "cpu": os.environ.get("PROCESSOR_IDENTIFIER"), "sdk": sdk,
        "logical_cpus": os.cpu_count(), "performance_gate": "DESCRIPTIVE_ONLY_NO_APPROVED_THRESHOLD",
        "runs": []}
(out / "provenance.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
shutil.copyfile(root / "inputs.json", out / "inputs.json")
execute(["dotnet", "--info"], root, "dotnet-info")
execute(["powercfg", "/getactivescheme"], root, "power-plan-before")
work = pathlib.Path(os.environ["RUNNER_TEMP"]) / "rev004-domain"
work.mkdir(exist_ok=False)
for label in ("baseline", "candidate"):
    folder = work / label
    folder.mkdir()
    for name in manifest["files"]:
        dest = folder / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, dest)
        if digest(dest) != manifest["files"][name]:
            raise RuntimeError("Copied input mismatch")
    execute(["dotnet", "restore", "Harness.csproj", "--locked-mode", "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low"], folder, label + "-restore")
    execute(["dotnet", "build", "Harness.csproj", "-c", "Release", "--no-restore", "-warnaserror"], folder, label + "-build")
    exe = folder / "bin" / "Release" / "net10.0" / "Harness.dll"
    execute(["dotnet", str(exe), "--validate"], folder, label + "-validate")
    if "Catalog=342; Minimum=73; Maximal=337" not in (out / (label + "-validate.log")).read_text():
        raise RuntimeError("Incorrect benchmark output")
# Verify the exact restored lock graph before timing.
packages = pathlib.Path(os.environ.get("NUGET_PACKAGES", pathlib.Path.home() / ".nuget" / "packages"))
lock = json.loads((root / "packages.lock.json").read_text())
seen = set()
for dependencies in lock["dependencies"].values():
    for name, detail in dependencies.items():
        version = detail["resolved"]
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        nupkg = packages / key[0] / version / (key[0] + "." + version + ".nupkg")
        execute(["dotnet", "nuget", "verify", str(nupkg), "--all", "--verbosity", "normal"], root, "signature-" + key[0] + "-" + version)
meta["verified_packages"] = len(seen)
# All builds and package checks finish before measurement. ABBA order within one allocation.
for index, label in enumerate(("baseline", "candidate", "candidate", "baseline"), 1):
    run = out / (f"{index:02d}-" + label)
    run.mkdir()
    dll = work / label / "bin" / "Release" / "net10.0" / "Harness.dll"
    start = time.time()
    execute(["dotnet", str(dll)], run, run.name, timeout=900)
    reports = sorted(run.rglob("*-report-full.json"))
    csvs = sorted(run.rglob("*-report.csv"))
    if len(reports) != 1 or len(csvs) != 1:
        raise RuntimeError("Missing full JSON or CSV report")
    data = json.loads(reports[0].read_text(encoding="utf-8-sig"))
    benchmarks = data.get("Benchmarks", [])
    if len(benchmarks) != 3 or any(not item.get("Statistics") for item in benchmarks):
        raise RuntimeError("Invalid benchmark report")
    meta["runs"].append({"order": index, "label": label, "seconds": time.time()-start,
                         "assembly_sha256": digest(dll),
                         "json": str(reports[0].relative_to(out)), "json_sha256": digest(reports[0]),
                         "csv": str(csvs[0].relative_to(out)), "csv_sha256": digest(csvs[0])})
    (out / "provenance.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
execute(["powercfg", "/getactivescheme"], root, "power-plan-after")
if (out / "power-plan-before.log").read_bytes() != (out / "power-plan-after.log").read_bytes():
    raise RuntimeError("Power plan changed during measurements")
(out / "SHA256SUMS.txt").write_text("".join(digest(f) + "  " + f.relative_to(out).as_posix() + "\n" for f in sorted(out.rglob("*")) if f.is_file()), encoding="utf-8")
print("Four sequential benchmark executions completed; scoped noise calibration only.")
