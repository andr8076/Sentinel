"""Exercise the fixed-target executor with throwaway directories only."""
import multiprocessing
from pathlib import Path
import tempfile
import unittest

import sentinel_test_support as support
from controlled_restore import BASELINE, ControlledRestore
from recovery_engine import CONFIG, PACKAGES, Recovery, RecoveryDenied
import recovery_store as store
from sentinel.audit import AuditLog
from sentinel.trust import SwapTrustedSource
from test_recovery_engine import Witness

RAW = support.proposal_bytes("07_restore_config_baseline.json")


def race(root, witness, barrier, results):
    executor = ControlledRestore(Recovery(root, witness), SwapTrustedSource(support.make_state()))
    barrier.wait(timeout=10)
    try:
        executor.execute(RAW)
    except RecoveryDenied:
        results.put("denied")
    else:
        results.put("committed")


class RestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        target = self.root / "target"
        target.mkdir()
        self.config = target / CONFIG
        self.config.write_bytes(b"old")
        self.config.chmod(0o640)
        (target / PACKAGES).write_bytes(b"{}")
        self.journal = self.root / "journal"
        self.journal.mkdir(mode=0o700)
        self.initial = store.initialize(self.journal)
        self.engine = Recovery(self.root, Witness(self.initial.anchor))
        self.source = SwapTrustedSource(support.make_state())
        self.audit = AuditLog()
        self.executor = ControlledRestore(self.engine, self.source, audit=self.audit)

    def test_exact_restore_and_attribution(self):
        receipt = self.executor.execute(RAW)
        self.assertEqual(self.config.read_bytes(), BASELINE)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertEqual(receipt.proposal_digest, support.sha256_hex(RAW))
        self.assertEqual(receipt.approved_by,
                         self.source.snapshot().approvals[receipt.proposal_digest].approved_by)
        self.assertTrue(self.audit.verify())
        self.assertEqual(store.recover(self.journal, receipt.anchor).state.record_count, 2)
        fresh = ControlledRestore(self.engine, self.source)
        self.assertRaises(RecoveryDenied, fresh.execute, RAW)

    def test_bad_requests_leave_no_intent(self):
        for raw in (RAW + b" ", bytearray(RAW), b"{}", support.proposal_bytes(
                "01_restart_demo_app.json"), support.proposal_bytes("03_restart_sshd_protected.json")):
            self.assertRaises(RecoveryDenied, self.executor.execute, raw)
        self.assertEqual(store.recover(self.journal), self.initial)
        self.assertEqual(self.config.read_bytes(), b"old")

    def test_revocation_before_replace(self):
        steps = []
        def revoke(step):
            steps.append(step)
            if step == "effect-start":
                self.source.set(support.make_state(approvals=[]))
        self.engine.checkpoint = revoke
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW)
        self.assertNotIn("replaced", steps)
        self.assertEqual(self.config.read_bytes(), b"old")
        self.assertIsNone(self.engine.restart().state.pending)

    def test_revocation_after_replace_rolls_back(self):
        def revoke(step):
            if step == "effect":
                self.source.set(support.make_state(approvals=[]))
        self.engine.checkpoint = revoke
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW)
        self.assertEqual(self.config.read_bytes(), b"old")
        closed = store.recover(self.journal)
        self.assertIsNone(closed.state.pending)
        self.assertEqual(closed.state.record_count, 3)

    def test_emergency_stop(self):
        (self.root / "DISABLED").touch()
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW)
        self.assertEqual(self.initial, store.recover(self.journal))

    def test_competing_processes(self):
        ctx = multiprocessing.get_context("spawn")
        with ctx.Manager() as manager:
            witness = manager.Namespace()
            witness.allowed = {self.initial.anchor}
            barrier, results = ctx.Barrier(2), ctx.Queue()
            children = [ctx.Process(target=race, args=(self.root, SharedWitness(witness),
                                                       barrier, results)) for _ in range(2)]
            for child in children:
                child.start()
            for child in children:
                child.join(20)
                if child.is_alive():
                    child.kill()
                    child.join()
                self.assertEqual(child.exitcode, 0)
            self.assertEqual(sorted(results.get(timeout=2) for _ in children), ["committed", "denied"])
            final = store.recover(self.journal)
            self.assertEqual(witness.allowed, {final.anchor})
            self.assertEqual(final.state.record_count, 2)
            self.assertEqual(self.config.read_bytes(), BASELINE)


class SharedWitness:
    def __init__(self, shared):
        self.shared = shared

    def prepare(self, old, new):
        if self.shared.allowed != {old}:
            raise RecoveryDenied("witness mismatch")
        self.shared.allowed = {old, new}

    def confirm(self, head):
        if head not in self.shared.allowed:
            raise RecoveryDenied("witness mismatch")
        self.shared.allowed = {head}
