"""Check denial and uncertain systemd outcomes without starting host services."""
from unittest.mock import patch
import unittest

import sentinel_test_support  # adds src to sys.path
import service_gateway as gateway


class GatewayTests(unittest.TestCase):
    def test_untyped_input_fails_without_dispatch(self):
        with patch.object(gateway, "_request") as request:
            self.assertRaises(gateway.ServiceDenied, gateway.apply, "reload")
        request.assert_not_called()

    def test_precondition_failure_denies_before_dispatch(self):
        with (patch.object(gateway, "_check_identity"),
              patch.object(gateway, "observe", side_effect=gateway.ServiceDenied),
              patch.object(gateway, "_request") as request):
            self.assertRaises(gateway.ServiceDenied, gateway.apply, gateway.Operation.RELOAD)
        request.assert_not_called()

    def test_connection_error_does_not_retry(self):
        before = gateway.Snapshot("1"*32, 0)
        with (patch.object(gateway, "_check_identity"),
              patch.object(gateway, "observe", return_value=before),
              patch.object(gateway, "_request", side_effect=TimeoutError) as request):
            self.assertRaises(gateway.ServiceUncertain, gateway.apply, gateway.Operation.RESTART)
        request.assert_called_once_with(gateway.Operation.RESTART)

    def test_restart_and_reload_verify_different_postconditions(self):
        before = gateway.Snapshot("1"*32, 2)
        restart = gateway.Snapshot("2"*32, 0)
        reload = gateway.Snapshot("1"*32, 3)
        for verb, valid, invalid in ((gateway.Operation.RESTART, restart, reload),
                                     (gateway.Operation.RELOAD, reload, restart)):
            with (patch.object(gateway, "_check_identity"),
                  patch.object(gateway, "observe", side_effect=[before, valid, before, invalid]),
                  patch.object(gateway, "_request") as request):
                self.assertEqual(gateway.apply(verb).after, valid)
                self.assertRaises(gateway.ServiceUncertain, gateway.apply, verb)
            self.assertEqual(request.call_count, 2)
