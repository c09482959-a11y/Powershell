"""REV016 source- and workflow-bound GitHub qualification result admission.

This is a LOCAL structural verifier, not a substitute for authenticated GitHub
API provenance or an attested hosted result. Never authorizes a product release.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

SCHEMA = 1
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
JOB = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
LANES = ("PRIMARY", "IDENTICAL")
MAX_RECORD_BYTES = 1_000_000


class ReconcileError(RuntimeError):
    """Untrusted, incomplete or corrupt evidence is not release evidence."""


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReconcileError("Duplicate JSON field: " + key)
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ReconcileError("Non-finite JSON constant: " + value)


def _read_json(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_RECORD_BYTES:
        raise ReconcileError("Input is missing, redirected or oversized.")
    try:
        obj = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_nonfinite)
    except (OSError, UnicodeError, ValueError) as ex:
        raise ReconcileError("Malformed qualification evidence.") from ex
    if not isinstance(obj, dict):
        raise ReconcileError("Expected a structured JSON object.")
    return obj


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(65536), b""):
            h.update(part)
    return h.hexdigest()


def _require_hash(value: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ReconcileError("Invalid " + label + " identity.")
    return value


def _expected_jobs(workflow: Path) -> tuple[str, ...]:
    if workflow.is_symlink() or not workflow.is_file() or workflow.stat().st_size > 500_000:
        raise ReconcileError("Workflow missing or redirected.")
    s = workflow.read_text(encoding="utf-8-sig")
    after_jobs = s.split("\njobs:\n", 1)
    if len(after_jobs) != 2:
        raise ReconcileError("Workflow job block unavailable.")
    ids = re.findall(r"(?m)^  ([a-z][a-z0-9_-]*):(?:[ \t]*)$", after_jobs[1])
    if not ids or len(ids) > 50 or len(ids) != len(set(ids)):
        raise ReconcileError("Workflow job inventory inconsistent.")
    return tuple(ids)


def _artifact(results_dir: Path, name: object, want_sha: object) -> bool:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
        return False
    if not isinstance(want_sha, str) or not HEX64.fullmatch(want_sha):
        return False
    target = results_dir / name
    if target.is_symlink() or not target.is_file() or target.stat().st_size > 32_000_000:
        return False
    return _digest(target) == want_sha


def reconcile(manifest_path: Path, workflow_path: Path, results_dir: Path) -> dict[str, Any]:
    """Validate every expected lane/job without declaring remote provenance."""
    manifest = _read_json(manifest_path)
    jobs = _expected_jobs(workflow_path)
    if (type(manifest.get("schema")) is not int or manifest.get("schema") != SCHEMA
            or manifest.get("lanes") != list(LANES)):
        raise ReconcileError("Manifest schema or independent lanes missing.")
    head = _require_hash(manifest.get("head_sha"), HEX40, "Git commit")
    source = _require_hash(manifest.get("source_manifest_sha256"), HEX64, "source")
    workflow_digest = _require_hash(manifest.get("workflow_sha256"), HEX64, "workflow")
    if _digest(workflow_path) != workflow_digest:
        raise ReconcileError("Workflow does not match the pinned revision.")
    if manifest.get("expected_jobs") != list(jobs):
        raise ReconcileError("Mandatory workflow job inventory differs.")
    run_ids = manifest.get("run_ids")
    if (not isinstance(run_ids, dict) or set(run_ids) != set(LANES) or
        any(type(v) is not int or v <= 0 for v in run_ids.values()) or
        run_ids["PRIMARY"] == run_ids["IDENTICAL"]):
        raise ReconcileError("Independent run identifiers are invalid.")
    expected = {f"{lane}__{job}.json" for lane in LANES for job in jobs}
    if not results_dir.is_dir() or results_dir.is_symlink():
        raise ReconcileError("Results root inaccessible or redirected.")
    actual = {p.name for p in results_dir.iterdir() if p.suffix == ".json"}
    if actual - expected:
        raise ReconcileError("Unexpected or duplicate foreign job records.")
    report = {"schema": SCHEMA, "head_sha": head, "source_manifest_sha256": source,
              "workflow_sha256": workflow_digest, "complete": True, "results": [],
              "hosted_authenticated": False, "release_authorized": False}
    for lane in LANES:
        for job in jobs:
            name = f"{lane}__{job}.json"
            if name not in actual:
                report["complete"] = False
                report["results"].append({"lane": lane, "job": job, "state": "MISSING"})
                continue
            try:
                record = _read_json(results_dir / name)
                identity_ok = (
                    type(record.get("schema")) is int and record.get("schema") == SCHEMA and
                    record.get("lane") == lane and
                    record.get("job") == job and
                    record.get("head_sha") == head and
                    record.get("source_manifest_sha256") == source and
                    record.get("workflow_sha256") == workflow_digest and
                    type(record.get("run_id")) is int and record["run_id"] == run_ids[lane]
                )
                denominator_ok = (
                    type(record.get("expected_count")) is int and record["expected_count"] >= 0 and
                    type(record.get("passed_count")) is int and record["passed_count"] == record["expected_count"] and
                    record.get("failed_count") == 0 and record.get("skipped_count") == 0 and
                    type(record.get("failed_count")) is int and type(record.get("skipped_count")) is int
                )
                status_ok = (
                    record.get("status") == "completed" and record.get("conclusion") == "success"
                    and type(record.get("exit_code")) is int and record["exit_code"] == 0
                    and type(record.get("actionable_findings")) is int and record["actionable_findings"] == 0
                )
                proof_ok = _artifact(results_dir, record.get("artifact_name"), record.get("artifact_sha256"))
                state = "INPUT_COMPLETE_UNAUTHENTICATED" if identity_ok and denominator_ok and status_ok and proof_ok else "QUARANTINED"
            except (ReconcileError, OSError, KeyError, TypeError):
                state = "QUARANTINED"
            if state != "INPUT_COMPLETE_UNAUTHENTICATED":
                report["complete"] = False
            report["results"].append({"lane": lane, "job": job, "state": state})
    report["structural_readiness"] = "COMPLETE_UNTRUSTED" if report["complete"] else "BLOCKED"
    return report


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: result_reconciler.py MANIFEST WORKFLOW RESULTS_DIR", file=sys.stderr)
        sys.exit(3)
    try:
        outcome = reconcile(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
        print(json.dumps(outcome, indent=2, sort_keys=True))
        sys.exit(0 if outcome["complete"] else 3)
    except ReconcileError as error:
        print("QUALIFICATION_QUARANTINED: " + str(error), file=sys.stderr)
        sys.exit(3)
