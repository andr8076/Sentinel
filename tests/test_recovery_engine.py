"""Disk-backed Stage 3 recovery, using only private temporary fixtures."""
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import recovery_store as store
from recovery_engine import CONFIG, PACKAGES, Recovery, RecoveryDenied, image


class Witness:
    def __init__(self, anchor):
        self.allowed = {anchor}

    def prepare(self, old, new):
        if self.allowed != {old}:
            raise RecoveryDenied("witness mismatch")
        self.allowed.add(new)

    def confirm(self, head):
        if head not in self.allowed:
            raise RecoveryDenied("witness mismatch")
        self.allowed = {head}


class RecoveryEngineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "target"
        self.target.mkdir()
        self.config = self.target / CONFIG
        self.config.write_bytes(b"old\n\x00")
        self.config.chmod(0o640)
        self.packages = self.target / PACKAGES
        self.packages.write_bytes(b'{"demo":1}')
        self.packages.chmod(0o600)
        self.journal = self.root / "journal"
        self.journal.mkdir(mode=0o700)
        self.witness = Witness(store.initialize(self.journal).anchor)
        self.engine = Recovery(self.root, self.witness)
        self.args = ("1"*64, "2"*64, b"new")
        self.old = image(self.target)

    def test_automatic_restore_preserves_metadata_and_inventory(self):
        self.engine.begin(*self.args)
        final = self.engine.restart()
        self.assertEqual(self.old, image(self.target))
        self.assertIsNone(final.state.pending)
        self.assertEqual(self.engine.restart(), final)
        self.assertRaises(RecoveryDenied, self.engine.begin, *self.args)

    def test_commit_and_followup_rollback(self):
        self.engine.begin(*self.args)
        committed = self.engine.restart(approve_after=self.args[0])
        self.assertEqual(self.config.read_bytes(), b"new")
        self.engine.begin("3"*64, "4"*64, b"third")
        self.assertEqual(self.engine.restart().state.last_verified, committed.state.last_verified)
        self.assertEqual(self.config.read_bytes(), b"new")

    def test_inventory_drift_blocks_restore(self):
        self.engine.begin(*self.args)
        self.packages.write_bytes(b"changed")
        self.assertRaises(RecoveryDenied, self.engine.restart)
        self.assertEqual(self.config.read_bytes(), b"new")
        self.assertIsNotNone(store.recover(self.journal).state.pending)

    def test_emergency_stop_before_and_during_replacement(self):
        stop = self.root / "DISABLED"
        stop.touch()
        self.assertRaises(RecoveryDenied, self.engine.begin, *self.args)
        stop.unlink()
        self.engine.checkpoint = lambda step: stop.touch() if step == "effect-start" else None
        self.assertRaises(RecoveryDenied, self.engine.begin, *self.args)
        self.assertRaises(RecoveryDenied, self.engine.restart)
        self.assertEqual(image(self.target), self.old)
        stop.unlink()
        self.assertIsNone(self.engine.restart().state.pending)

    def test_rewound_journal_fails_even_with_consistent_local_hashes(self):
        path = next(self.journal.iterdir())
        initial = path.read_bytes()
        self.engine.begin(*self.args)
        path.write_bytes(initial)
        self.assertRaises(RecoveryDenied, self.engine.restart)
        self.assertEqual(self.config.read_bytes(), b"new")

    def test_bad_snapshot_and_missing_witness_prevent_effect(self):
        other = self.root / "other"
        other.mkdir()
        (other / CONFIG).write_bytes(b"wrong")
        (other / PACKAGES).write_bytes(b"wrong")
        self.assertRaises(RecoveryDenied, self.engine.begin, *self.args, snapshot=lambda: other)
        with patch.object(self.witness, "prepare", side_effect=OSError):
            self.assertRaises(OSError, self.engine.begin, *self.args)
        self.assertEqual(self.old, image(self.target))

    def test_symlink_and_hardlink_rejected(self):
        self.config.unlink()
        self.config.symlink_to(self.packages)
        self.assertRaises(OSError, self.engine.begin, *self.args)
        self.config.unlink()
        self.config.hardlink_to(self.packages)
        self.assertRaises(RecoveryDenied, self.engine.begin, *self.args)

    def test_durable_rollback_intent_overrides_late_approval(self):
        self.engine.begin(*self.args)
        def interrupt(name):
            if name == "ROLLBACK":
                raise OSError("interruption")
        self.engine.checkpoint = interrupt
        self.assertRaises(OSError, self.engine.restart)
        fresh = Recovery(self.root, self.witness)
        fresh.restart(approve_after=self.args[0])
        self.assertEqual(image(self.target), self.old)

    def test_existing_mode_drift_blocks_rollback(self):
        self.engine.begin(*self.args)
        self.config.chmod(0o600)
        self.assertRaises(RecoveryDenied, self.engine.restart)
        self.assertEqual(self.config.read_bytes(), b"new")

    def test_capacity_reserved_before_change(self):
        with patch("recovery_engine.MAX_RECORDS", 2):
            self.assertRaises(RecoveryDenied, self.engine.begin, *self.args)
        self.assertEqual(image(self.target), self.old)
        self.assertEqual(store.recover(self.journal).state.record_count, 0)
