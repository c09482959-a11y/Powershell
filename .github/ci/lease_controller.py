"""REV016 local engineering worker-slot admission; never a privileged policy executor."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import json
import msvcrt
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

MAX_LOCAL_WORKERS = 12
STATE_VERSION = 1
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x100000
WAIT_OBJECT_0 = 0
ERROR_INVALID_PARAMETER = 87


class AdmissionError(RuntimeError):
    """No implicit admission on invalid, conflicting, or missing evidence."""


def _process_birth(pid: int) -> str | None:
    """Return kernel process creation time; unknown access is never 'dead'."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME))
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    if pid <= 0:
        raise AdmissionError("Invalid worker process identity.")
    handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
    if not handle:
        if ctypes.get_last_error() == ERROR_INVALID_PARAMETER:
            return None
        raise AdmissionError("Worker identity cannot be independently inspected.")
    try:
        created, exited, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
        if not kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                      ctypes.byref(kernel_time), ctypes.byref(user_time)):
            raise AdmissionError("Worker process creation identity unreadable.")
        return str((created.dwHighDateTime << 32) | created.dwLowDateTime)
    finally:
        kernel.CloseHandle(handle)


def _still_alive(pid: int, birth: str) -> bool:
    """Use a signalled process HANDLE, not only the creation timestamp."""
    try:
        value = _process_birth(pid)
    except AdmissionError:
        return True
    if value is None or value != birth:
        return False
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenProcess(SYNCHRONIZE, False, pid)
    if not handle:
        return ctypes.get_last_error() != ERROR_INVALID_PARAMETER
    try:
        return kernel.WaitForSingleObject(handle, 0) != WAIT_OBJECT_0
    finally:
        kernel.CloseHandle(handle)


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise AdmissionError("Invalid task, dependency, or conflict identity.")
    return value


class LeaseRegistry:
    """Cross-process Windows byte-lock and atomic source-bound local lease ledger."""

    def __init__(self, root: str | Path, capacity: int = MAX_LOCAL_WORKERS):
        if capacity != MAX_LOCAL_WORKERS:
            raise AdmissionError("Project-wide worker capacity must be exactly 12.")
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir() or self.root.is_symlink():
            raise AdmissionError("Ledger directory must exist and not be redirected.")
        self.state_path = self.root / "local_worker_state.json"
        self.lock_path = self.root / "local_worker_state.lock"

    @contextmanager
    def _locked(self):
        with self.lock_path.open("a+b") as f:
            # Windows refuses even a read of another process's exclusively
            # locked byte. Acquire the one-byte OS lock before inspecting it.
            # Locking beyond EOF is supported and keeps first-use atomic.
            deadline = time.monotonic() + 24
            while True:
                try:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise AdmissionError("Worker ledger lock unavailable.") from exc
                    time.sleep(.04)
            try:
                f.seek(0, os.SEEK_END)
                if f.tell() == 0:
                    f.write(b"\0")
                    f.flush()
                yield
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)

    def _load(self) -> dict:
        if not self.state_path.exists():
            return {"schema": STATE_VERSION, "active": {}, "closed": {}, "events": []}
        if self.state_path.is_symlink():
            raise AdmissionError("Redirected worker ledger forbidden.")
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if (not isinstance(data, dict) or data.get("schema") != STATE_VERSION
                    or not all(isinstance(data.get(k), dict) for k in ("active", "closed"))
                    or not isinstance(data.get("events"), list)):
                raise ValueError("ledger schema")
            for token, entry in data["active"].items():
                if not isinstance(token, str) or not isinstance(entry, dict):
                    raise ValueError("ledger entry")
                if not isinstance(entry.get("owner_pid"), int) or not isinstance(entry.get("owner_birth"), str):
                    raise ValueError("lease identity")
                if not isinstance(entry.get("conflicts"), list) or not isinstance(entry.get("depends_on"), list):
                    raise ValueError("lease dependencies")
            return data
        except (ValueError, OSError, TypeError, UnicodeError) as exc:
            raise AdmissionError("Worker ledger invalid; cannot authorize new work.") from exc

    def _save(self, state: dict) -> None:
        temp = self.root / (".local-worker-" + secrets.token_hex(12) + ".tmp")
        try:
            with temp.open("x", encoding="utf-8", newline="\n") as f:
                json.dump(state, f, sort_keys=True, separators=(",", ":"))
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.state_path)
        finally:
            temp.unlink(missing_ok=True)

    @staticmethod
    def _log(state: dict, event: str, task: str):
        state["events"] = (state["events"] + [{"utc": time.time(), "event": event, "task": task}])[-256:]

    def _reconcile(self, state: dict) -> int:
        reclaimed = 0
        for token, lease in list(state["active"].items()):
            parent_alive = _still_alive(lease["owner_pid"], lease["owner_birth"])
            child = lease.get("child")
            child_alive = bool(child and _still_alive(child["pid"], child["birth"]))
            if not parent_alive and not child_alive:
                state["active"].pop(token)
                state["closed"][lease["task"]] = "reclaimed"
                self._log(state, "reclaimed-dead-owner", lease["task"])
                reclaimed += 1
        return reclaimed

    def snapshot(self) -> dict:
        with self._locked():
            state = self._load()
            if self._reconcile(state):
                self._save(state)
            return {"capacity": MAX_LOCAL_WORKERS, "active": len(state["active"]),
                    "tasks": sorted(v["task"] for v in state["active"].values()),
                    "closed": dict(state["closed"])}

    def admit(self, task: str, *, conflicts: tuple[str, ...] = (),
              depends_on: tuple[str, ...] = (), parent: str | None = None,
              integrator: bool = False) -> str:
        task = _identifier(task)
        if len(conflicts) > 32 or len(depends_on) > 32:
            raise AdmissionError("Unbounded conflict or dependency inventory.")
        conflict_set = {_identifier(v) for v in conflicts}
        dependencies = {_identifier(v) for v in depends_on}
        if task in dependencies:
            raise AdmissionError("Self dependency forbidden.")
        if integrator:
            conflict_set.add("CANONICAL_WRITE")
        pid = os.getpid()
        birth = _process_birth(pid)
        if birth is None:
            raise AdmissionError("Worker identity unavailable.")
        with self._locked():
            state = self._load()
            self._reconcile(state)
            if task in state["closed"] or any(v["task"] == task for v in state["active"].values()):
                raise AdmissionError("Duplicate task identity.")
            if not all(state["closed"].get(dep) == "passed" for dep in dependencies):
                raise AdmissionError("Unqualified dependency; task not admitted.")
            if parent is not None and parent not in state["active"]:
                raise AdmissionError("Unknown/inactive parent worker.")
            if len(state["active"]) >= MAX_LOCAL_WORKERS:
                raise AdmissionError("REV016 hard limit: thirteenth local worker denied.")
            if any(conflict_set.intersection(lease["conflicts"]) for lease in state["active"].values()):
                raise AdmissionError("Conflicting owner or canonical writer.")
            token = secrets.token_hex(24)
            state["active"][token] = {
                "task": task, "owner_pid": pid, "owner_birth": birth, "parent": parent,
                "conflicts": sorted(conflict_set), "depends_on": sorted(dependencies),
                "started": time.time(), "child": None,
            }
            self._log(state, "admitted", task)
            self._save(state)
            return token

    def attach_child(self, token: str, pid: int) -> None:
        birth = _process_birth(pid)
        if birth is None:
            raise AdmissionError("Cannot attach dead child.")
        with self._locked():
            state = self._load()
            lease = state["active"].get(token)
            if not lease or lease["owner_pid"] != os.getpid() or lease["owner_birth"] != _process_birth(os.getpid()):
                raise AdmissionError("Only the owning worker may attach its child.")
            if lease.get("child") is not None:
                raise AdmissionError("Child already attached.")
            lease["child"] = {"pid": pid, "birth": birth}
            self._save(state)

    def finish(self, token: str, passed: bool = True) -> None:
        with self._locked():
            state = self._load()
            lease = state["active"].get(token)
            if not lease or lease["owner_pid"] != os.getpid() or lease["owner_birth"] != _process_birth(os.getpid()):
                raise AdmissionError("Cannot complete another process's lease.")
            child = lease.get("child")
            if child and _still_alive(child["pid"], child["birth"]):
                raise AdmissionError("Cannot release an active child task.")
            state["active"].pop(token)
            state["closed"][lease["task"]] = "passed" if passed else "failed"
            self._log(state, state["closed"][lease["task"]], lease["task"])
            self._save(state)


def main() -> int:
    ap = argparse.ArgumentParser(description="REV016 bounded Windows local engineering task controller")
    ap.add_argument("--ledger-root", type=Path, required=True)
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("status")
    runner = sub.add_parser("run")
    runner.add_argument("--task", required=True)
    runner.add_argument("--conflict", action="append", default=[])
    runner.add_argument("--requires", action="append", default=[])
    runner.add_argument("--parent")
    runner.add_argument("--integrator", action="store_true")
    runner.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    reg = LeaseRegistry(args.ledger_root)
    if args.action == "status":
        print(json.dumps(reg.snapshot(), sort_keys=True))
        return 0
    if not args.command:
        raise AdmissionError("No worker command supplied.")
    cmd = args.command[1:] if args.command[0] == "--" else args.command
    token = reg.admit(args.task, conflicts=tuple(args.conflict),
                      depends_on=tuple(args.requires), parent=args.parent,
                      integrator=args.integrator)
    passed = False
    try:
        proc = subprocess.Popen(cmd, cwd=os.getcwd())
        reg.attach_child(token, proc.pid)
        exit_code = proc.wait()
        passed = exit_code == 0
        return exit_code
    finally:
        # Fail closed if child survives an interrupt; a lease is retained until it exits.
        reg.finish(token, passed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AdmissionError as exc:
        print("ADMISSION_BLOCKED: " + str(exc), file=sys.stderr)
        sys.exit(3)
