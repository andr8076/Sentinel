"""Input boundaries and fixture trust changes at the signed-request guard."""
import unittest
from unittest.mock import Mock, patch

import sentinel_test_support as support
import service_guard as guard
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

    def test_different_boot_denies_clock_read(self):
        with patch.object(guard, "BOOT") as boot:
            boot.read_bytes.return_value = b"new"
            self.assertRaises(RecoveryDenied, guard.BootClock(b"old").now_ns)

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
