"""Crash boundaries for the synthetic demo-app configuration."""
from dataclasses import replace
from hashlib import sha256
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.jsonutil import canonical_json
from sentinel.recovery import GENESIS, Record, RecoveryDenied, replay, reconcile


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
