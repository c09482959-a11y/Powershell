"""Isolated cross-process negative qualification for the REV016 local slot controller."""
import json
import multiprocessing as mp
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from lease_controller import AdmissionError, LeaseRegistry, MAX_LOCAL_WORKERS


def hold_worker(root, task, ready, stop):
    try:
        reg = LeaseRegistry(root)
        token = reg.admit(task, conflicts=("file-" + task,))
        ready.put(("PASS", task))
        stop.wait(15)
        reg.finish(token)
    except Exception as exc:
        ready.put(("FAIL", task, repr(exc)))


class LeaseControllerContracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wsh_REV016_leases_")
        self.path = Path(self.tmp.name)
        self.registry = LeaseRegistry(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_hard_cap_thirteen_denied_and_release(self):
        tokens = [self.registry.admit(f"worker-{i}") for i in range(MAX_LOCAL_WORKERS)]
        self.assertEqual(12, self.registry.snapshot()["active"])
        with self.assertRaisesRegex(AdmissionError, "thirteenth"):
            self.registry.admit("worker-12")
        self.registry.finish(tokens.pop(), True)
        token = self.registry.admit("worker-12")
        self.assertEqual(12, self.registry.snapshot()["active"])
        self.registry.finish(token)
        for token in tokens:
            self.registry.finish(token)

    def test_conflict_and_single_canonical_writer(self):
        token = self.registry.admit("integration-A", integrator=True)
        with self.assertRaisesRegex(AdmissionError, "Conflicting"):
            self.registry.admit("integration-B", integrator=True)
        self.registry.finish(token, True)
        other = self.registry.admit("integration-B", integrator=True)
        self.registry.finish(other, True)

    def test_dependency_and_duplicate_identity(self):
        with self.assertRaisesRegex(AdmissionError, "dependency"):
            self.registry.admit("later", depends_on=("first",))
        token = self.registry.admit("first")
        self.registry.finish(token, True)
        later = self.registry.admit("later", depends_on=("first",))
        self.registry.finish(later)
        with self.assertRaisesRegex(AdmissionError, "Duplicate"):
            self.registry.admit("first")

    def test_failed_dependency_blocks_downstream(self):
        token = self.registry.admit("first")
        self.registry.finish(token, False)
        with self.assertRaisesRegex(AdmissionError, "dependency"):
            self.registry.admit("later", depends_on=("first",))

    def test_nested_workers_also_consume_capacity(self):
        root = self.registry.admit("root")
        children = [self.registry.admit(f"nested-{n}", parent=root) for n in range(11)]
        self.assertEqual(12, self.registry.snapshot()["active"])
        with self.assertRaisesRegex(AdmissionError, "thirteenth"):
            self.registry.admit("nested-12", parent=root)
        for token in children:
            self.registry.finish(token)
        self.registry.finish(root)

    def test_invalid_identity_and_unknown_parent_denied(self):
        for item in ("../path", "", "name with spaces", "A"*129):
            with self.assertRaises(AdmissionError):
                self.registry.admit(item)
        with self.assertRaisesRegex(AdmissionError, "parent"):
            self.registry.admit("child", parent="unknown")

    def test_ledger_corruption_fails_closed(self):
        (self.path / "local_worker_state.json").write_text('{"schema":1,"active":"forged"}')
        with self.assertRaisesRegex(AdmissionError, "invalid"):
            self.registry.admit("nope")

    def test_independent_processes_contend_for_single_writer(self):
        ctx = mp.get_context("spawn")
        ready = ctx.Queue()
        stop = ctx.Event()
        p = ctx.Process(target=hold_worker, args=(str(self.path), "external", ready, stop))
        p.start()
        try:
            item = ready.get(timeout=8)
            self.assertEqual("PASS", item[0], item)
            self.assertEqual(1, self.registry.snapshot()["active"])
            with self.assertRaisesRegex(AdmissionError, "Conflicting"):
                self.registry.admit("conflict", conflicts=("file-external",))
        finally:
            stop.set()
            p.join(timeout=10)
            if p.is_alive():
                p.terminate()
                p.join(5)
        self.assertEqual(0, self.registry.snapshot()["active"])

    def test_crashed_owner_reclaimed_without_duplicate_admission(self):
        ctx = mp.get_context("spawn")
        ready = ctx.Queue()
        stop = ctx.Event()
        p = ctx.Process(target=hold_worker, args=(str(self.path), "crash", ready, stop))
        p.start()
        item = ready.get(timeout=8)
        self.assertEqual("PASS", item[0], item)
        p.terminate()
        p.join(timeout=8)
        self.assertFalse(p.is_alive())
        state = self.registry.snapshot()
        self.assertEqual(0, state["active"])
        self.assertEqual("reclaimed", state["closed"]["crash"])
        with self.assertRaisesRegex(AdmissionError, "Duplicate"):
            self.registry.admit("crash")

    def test_cli_run_completion(self):
        runner = Path(__file__).with_name("lease_controller.py")
        result = subprocess.run(
            [sys.executable, str(runner), "--ledger-root", str(self.path),
             "run", "--task", "cli-run", "--", sys.executable, "-c", "print('safe')"],
            text=True, capture_output=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("passed", self.registry.snapshot()["closed"]["cli-run"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
