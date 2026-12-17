"""Input boundaries and fixture trust changes at the signed-request guard."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import sentinel_test_support as support
import service_guard as guard
import guard_authority as authority
from sentinel.recovery import RecoveryDenied
from service_gateway import ServiceUncertain


class GuardTests(unittest.TestCase):
    def test_exact_packet_preserves_bytes_and_framing(self):
        controller = Mock()
        packet = guard.execute_packet(b"a\x00b", b"cd")
        self.assertEqual(guard.handle(controller, packet), b"confirmed")
        controller.execute.assert_called_once_with(b"a\x00b", b"cd")

    def test_malformed_frames_cannot_call_controller(self):
        controller = Mock()
        for packet in (b"", b"?extra", b"R", b"R" + bytes(guard.MAX_APPROVAL_EVIDENCE + 1),
                       b"E", guard.HEADER.pack(b"E", 0) + b"x",
                       guard.HEADER.pack(b"E", 1) + b"x",
                       guard.HEADER.pack(b"E", 1) + bytes(guard.MAX_APPROVAL_EVIDENCE + 2),
                       guard.HEADER.pack(b"X", 1) + b"ab", bytes(guard.LIMIT + 1)):
            with self.assertRaises(RecoveryDenied):
                guard.handle(controller, packet)
        self.assertFalse(controller.mock_calls)

    def test_changed_operator_key_invalidates_inflight_snapshot(self):
        with (patch.object(guard, "TRUST", support.FIXTURES_ROOT),
              patch.object(guard, "provisioning", side_effect=[
                  ("a", b"first", b"boot"), ("a", b"second", b"boot")])):
            self.assertRaises(RecoveryDenied, guard.GuardSource().snapshot)

    def test_lost_reply_is_uncertain_and_never_resent(self):
        with (patch("service_guard.socket.socket") as factory,
              patch.object(guard, "peer", return_value=(1, 0, 0))):
            connection = factory.return_value.__enter__.return_value
            connection.recv.return_value = b""
            self.assertRaises(ServiceUncertain, guard.request, b"packet")
            connection.sendall.assert_called_once_with(b"packet")


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "clock.db"
        authority.initialize_clock(self.path)
        self.utc = 1_800_000_000_000_000_000
        self.record = authority.Authority("a"*64, "b"*64, "previous", 1, self.utc, 100)

    def read(self, record, wall, ticks, boot):
        with (patch.object(authority, "read_authority", return_value=record),
              patch.object(authority, "elapsed", return_value=ticks),
              patch.object(authority.time, "time_ns", return_value=wall),
              patch.object(authority, "BOOT") as source):
            source.read_text.return_value = boot
            return authority.AttestedClock(record, self.path).now_ns()

    def test_clock_reversal_latches_until_new_generation(self):
        self.read(self.record, self.utc + 10, 110, "previous")
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc + 5, 120, "previous")
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc + 30, 130, "previous")
        fresh = authority.Authority("a"*64, "b"*64, "previous", 2, self.utc + 50, 150)
        self.assertEqual(self.read(fresh, self.utc + 52, 152, "previous"), self.utc + 52)

    def test_reboot_rejects_stale_and_backdated_attestation(self):
        self.read(self.record, self.utc + 10, 110, "previous")
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc + 20, 1, "new")
        old = authority.Authority("a"*64, "b"*64, "new", 2, self.utc, 1)
        self.assertRaises(RecoveryDenied, self.read, old, self.utc + 1, 2, "new")
        fresh = authority.Authority("a"*64, "b"*64, "new", 3, self.utc + 30, 3)
        self.read(fresh, self.utc + 31, 4, "new")

    def test_expired_attestation_denied(self):
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc + authority.LEASE + 1,
                          101 + authority.LEASE, "previous")

    def test_disappearing_clock_database_never_reinitialized(self):
        self.path.unlink()
        self.assertRaises(FileNotFoundError, self.read, self.record, self.utc, 100, "previous")
        self.assertFalse(self.path.exists())

    def test_clock_rejects_replaced_database_link(self):
        real = self.path.rename(self.path.parent / "other.db")
        self.path.symlink_to(real)
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc, 100, "previous")

    def test_time_jump_and_elapsed_regression_each_fail_closed(self):
        self.read(self.record, self.utc + 10, 110, "previous")
        self.assertRaises(RecoveryDenied, self.read, self.record, self.utc + 20, 109, "previous")
        fresh = authority.Authority("a"*64, "b"*64, "previous", 2, self.utc + 50, 150)
        self.assertRaises(RecoveryDenied, self.read, fresh, self.utc + 10**11, 155, "previous")
