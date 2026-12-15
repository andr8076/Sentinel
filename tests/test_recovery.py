"""Crash boundaries for the synthetic demo-app configuration."""
from dataclasses import replace
from hashlib import sha256
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.jsonutil import canonical_json
from sentinel.recovery import (
    GENESIS, MAX_CONFIG_BYTES, MAX_RECORDS, Record, RecoveryDenied, capture,
    reconcile, replay, request_rollback, simulate_rollback, verify_point,
)


def digest(data):
    return sha256(data).hexdigest()


BEGIN = Record("BEGIN", "1"*64, "2"*64, digest(b"old"), digest(b"new"))
COMMIT = replace(BEGIN, phase="COMMIT")
ABORT = replace(BEGIN, phase="ABORT")


def anchor(rows):
    head = GENESIS
    for row in rows:
        head = digest(bytes.fromhex(head) + canonical_json(vars(row)))
    return len(rows), head


class RecoveryTests(unittest.TestCase):
    def test_crash_before_intent(self):
        state = replay((), (0, GENESIS))
        self.assertFalse(state.consumed)
        self.assertIsNone(state.pending)

    def test_restart_before_and_after_effect(self):
        for observed, expected in ((b"old", ABORT), (b"new", COMMIT)):
            state = replay((BEGIN,), anchor((BEGIN,)))
            self.assertIn(BEGIN.approval, state.consumed)
            terminal = reconcile(state, observed)
            self.assertEqual(terminal, expected)
            self.assertEqual(reconcile(state, observed), terminal)
            rows = (BEGIN, terminal)
            closed = replay(rows, anchor(rows))
            self.assertEqual(closed.last_verified, digest(observed))
            self.assertIn(BEGIN.approval, closed.consumed)
            self.assertRaises(RecoveryDenied, reconcile, closed, observed)

    def test_unknown_or_invalid_observations_stay_pending(self):
        state = replay((BEGIN,), anchor((BEGIN,)))
        for data in (b"partial", None, b"x"*65537, bytearray(b"old")):
            self.assertRaises(RecoveryDenied, reconcile, state, data)
        self.assertEqual(state.pending, BEGIN)

    def test_rejects_tampering_and_truncation(self):
        saved = anchor((BEGIN, COMMIT))
        for rows in ((), (BEGIN,), (BEGIN, ABORT)):
            self.assertRaises(RecoveryDenied, replay, rows, saved)
        self.assertRaises(RecoveryDenied, replay, (), (False, GENESIS))
        self.assertRaises(RecoveryDenied, replay, None, (0, GENESIS))
        self.assertRaises(RecoveryDenied, replay, (BEGIN,)*4097, (4097, GENESIS))

    def test_invalid_histories_even_with_matching_hashes(self):
        for rows in (
            (COMMIT,), (BEGIN, BEGIN), (BEGIN, COMMIT, COMMIT),
            (BEGIN, replace(COMMIT, approval="3"*64)),
            (BEGIN, ABORT, replace(BEGIN, tx="3"*64)),
            (BEGIN, ABORT, replace(BEGIN, approval="3"*64)),
            (BEGIN, COMMIT, replace(BEGIN, tx="3"*64, approval="4"*64)),
            (replace(BEGIN, phase="EXECUTE"),), (replace(BEGIN, tx="bad"),),
            (replace(BEGIN, after=BEGIN.before),),
        ):
            with self.subTest(rows=rows):
                self.assertRaises(RecoveryDenied, replay, rows, anchor(rows))


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.point = capture(BEGIN.tx, BEGIN.approval, b"old", b"new")
        self.open = replay((BEGIN,), anchor((BEGIN,)))
        self.intent = request_rollback(self.open, self.point, b"new")
        self.rows = (BEGIN, self.intent)
        self.restoring = replay(self.rows, anchor(self.rows))

    def test_restart_at_each_rollback_boundary(self):
        self.assertEqual(self.point.begin, BEGIN)
        verify_point(self.open, self.point)
        self.assertRaises(RecoveryDenied, simulate_rollback, self.open, self.point, b"new")
        self.assertRaises(RecoveryDenied, reconcile, self.restoring, b"new")
        restored = simulate_rollback(self.restoring, self.point, b"new")
        self.assertEqual(restored, b"old")
        restarted = replay(self.rows, anchor(self.rows))
        self.assertIs(simulate_rollback(restarted, self.point, restored), restored)
        terminal = reconcile(restarted, restored)
        self.assertEqual(terminal, ABORT)
        rows = self.rows + (terminal,)
        closed = replay(rows, anchor(rows))
        self.assertIsNone(closed.pending)
        self.assertFalse(closed.rollback_requested)
        self.assertIn(BEGIN.approval, closed.consumed)
        self.assertRaises(RecoveryDenied, simulate_rollback, closed, self.point, restored)
        following = replace(BEGIN, tx="3"*64, approval="4"*64)
        rows += (following, replace(following, phase="COMMIT"))
        self.assertEqual(replay(rows, anchor(rows)).last_verified, BEGIN.after)

    def test_missing_corrupt_or_unrelated_snapshot(self):
        for point in (None, replace(self.point, original=b"bad"),
                      replace(self.point, original=bytearray(b"old")),
                      replace(self.point, begin=replace(BEGIN, tx="9"*64)),
                      replace(self.point, begin=replace(BEGIN, approval="8"*64)),
                      replace(self.point, begin=replace(BEGIN, after="7"*64))):
            self.assertRaises(RecoveryDenied, request_rollback, self.open, point, b"new")
            self.assertRaises(RecoveryDenied, simulate_rollback, self.restoring, point, b"new")

    def test_drift_never_gets_overwritten(self):
        for data in (b"partial", None, bytearray(b"new")):
            self.assertRaises(RecoveryDenied, request_rollback, self.open, self.point, data)
            self.assertRaises(RecoveryDenied, simulate_rollback, self.restoring, self.point, data)
            self.assertRaises(RecoveryDenied, reconcile, self.restoring, data)

    def test_invalid_transitions_and_capacity(self):
        for rows in ((self.intent,), self.rows + (COMMIT,), self.rows + (self.intent,),
                     (BEGIN, replace(self.intent, tx="9"*64))):
            self.assertRaises(RecoveryDenied, replay, rows, anchor(rows))
        for state in (self.restoring, replace(self.open, record_count=MAX_RECORDS-1)):
            self.assertRaises(RecoveryDenied, request_rollback, state, self.point, b"new")

    def test_capture_is_bounded_and_immutable(self):
        limit = bytes(MAX_CONFIG_BYTES)
        self.assertEqual(capture(BEGIN.tx, BEGIN.approval, limit, b"").original, limit)
        for data in (limit + b"x", bytearray(), None, b"new"):
            self.assertRaises(RecoveryDenied, capture, BEGIN.tx, BEGIN.approval, data, b"new")
        self.assertRaises(RecoveryDenied, capture, "bad", BEGIN.approval, b"a", b"b")
        self.assertRaises(RecoveryDenied, capture, BEGIN.tx, BEGIN.approval, b"", limit + b"x")
