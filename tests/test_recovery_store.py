"""Only disposable directories and synthetic bytes are used here."""
import multiprocessing
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import recovery_store as store
from sentinel.recovery import (
    RecoveryDenied, capture, reconcile, request_rollback, simulate_rollback,
)

POINT = capture("a"*64, "b"*64, b"old", b"new")


def writer(directory, expected, crash):
    replace = os.replace

    def publish(*args, **kwargs):
        if crash == "before":
            os._exit(41)
        replace(*args, **kwargs)
        if crash == "after":
            os._exit(42)

    with patch.object(os, "replace", publish):
        try:
            store.append(directory, expected, POINT.begin, POINT)
        except RecoveryDenied:
            sys.exit(43)


class PersistentRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.initial = store.initialize(self.root)
        self.file = self.root / store._NAME

    def begin(self):
        return store.append(self.root, self.initial.anchor, POINT.begin, POINT)

    def test_rollback_reopens_and_consumes_approval(self):
        first = self.begin()
        reopened = store.recover(self.root, first.anchor)
        intent = request_rollback(reopened.state, reopened.point, b"new")
        second = store.append(self.root, reopened.anchor, intent)
        pending = store.recover(self.root, second.anchor)
        restored = simulate_rollback(pending.state, pending.point, b"new")
        closed = store.append(self.root, pending.anchor, reconcile(pending.state, restored))
        final = store.recover(self.root, closed.anchor)
        self.assertIsNone(final.point)
        self.assertIn(POINT.begin.approval, final.state.consumed)
        other = capture("c"*64, POINT.begin.approval, restored, b"next")
        self.assertRaises(RecoveryDenied, store.append, self.root, final.anchor, other.begin, other)

    def test_external_anchor_rejects_rewound_file(self):
        old = self.file.read_bytes()
        first = self.begin()
        self.file.write_bytes(old)
        self.assertRaises(RecoveryDenied, store.recover, self.root, first.anchor)

    def test_missing_corrupt_or_substituted(self):
        self.begin()
        data = self.file.read_bytes()
        for bad in (data[:-1], data + b" ", data.replace(b"6f6c64", b"616263"),
                    data.replace(b"BEGIN", b"ABORT"), b"x"*(store._LIMIT+1)):
            self.file.write_bytes(bad)
            self.assertRaises(RecoveryDenied, store.recover, self.root)
        self.file.unlink()
        self.assertRaises(FileNotFoundError, store.recover, self.root)
        self.file.symlink_to("missing")
        self.assertRaises(OSError, store.recover, self.root)

    def test_no_reset_or_snapshotless_begin(self):
        self.assertRaises(RecoveryDenied, store.initialize, self.root)
        self.assertRaises(RecoveryDenied, store.append, self.root, self.initial.anchor, POINT.begin)
        self.assertEqual(store.recover(self.root), self.initial)

    def test_sync_errors_are_never_acknowledged(self):
        with patch.object(os, "fsync", side_effect=OSError):
            self.assertRaises(OSError, self.begin)
        self.assertEqual(store.recover(self.root), self.initial)
        with patch.object(os, "fsync", side_effect=[None, OSError()]):
            self.assertRaises(OSError, self.begin)
        self.assertEqual(store.recover(self.root).point, POINT)
        self.assertRaises(RecoveryDenied, self.begin)

    def writers(self, *modes):
        ctx = multiprocessing.get_context("spawn")
        children = [ctx.Process(target=writer, args=(self.root, self.initial.anchor, mode))
                    for mode in modes]
        for child in children:
            child.start()
        for child in children:
            child.join(10)
            if child.is_alive():
                child.kill()
                child.join()
                self.fail("writer timed out")
        return sorted(child.exitcode for child in children)

    def test_process_exit_either_side_of_rename(self):
        self.assertEqual(self.writers("before"), [41])
        self.assertEqual(store.recover(self.root), self.initial)
        self.assertEqual(self.writers("after"), [42])
        self.assertEqual(store.recover(self.root).point, POINT)

    def test_two_processes_one_winner(self):
        self.assertEqual(self.writers(None, None), [0, 43])
        first = store.recover(self.root)
        self.assertEqual(first.state.record_count, 1)
        commit = reconcile(first.state, b"new")
        closed = store.append(self.root, first.anchor, commit)
        self.assertEqual(store.recover(self.root).state.last_verified, POINT.begin.after)
        self.assertIsNone(closed.point)
