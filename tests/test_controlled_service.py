"""Signed service intent, replay and conservative interruption recovery."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sentinel_test_support as support
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from controlled_restore import authorize_operator
from controlled_service import ControlledService, DOMAIN, service_binding
from sentinel.clock import ManualClock
from sentinel.jsonutil import canonical_json
from sentinel.recovery import RecoveryDenied
from sentinel.trust import SwapTrustedSource
from service_gateway import Operation, ServiceDenied, ServiceReceipt, ServiceUncertain, Snapshot
from service_journal import ServiceJournal
from signed_restore import ApprovalKeys

RAW = support.proposal_bytes("01_restart_demo_app.json")
AUDIENCE = "b" * 64
OLD = Snapshot("1" * 32, 1)
NEW = Snapshot("2" * 32, 0)
RECEIPT = ServiceReceipt(Operation.RESTART, OLD, NEW)


class ControlledServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.journal = ServiceJournal(self.directory)
        self.journal.initialize()
        self.clock = ManualClock()
        self.source = SwapTrustedSource(support.make_state())
        self.signer = Ed25519PrivateKey.generate()
        public = self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = ApprovalKeys(AUDIENCE, {"synthetic-admin": public})
        self.executor = self.fresh()

    def fresh(self):
        return ControlledService(ServiceJournal(self.directory), self.source,
                                 keys=self.keys, clock=self.clock)

    def envelope(self, *, before=OLD, domain=DOMAIN):
        auth, actor = authorize_operator(self.executor.broker, RAW)
        claims = {
            **service_binding(auth, before), "audience": AUDIENCE, "actor": actor,
            "trusted_digest": auth.trusted_digest, "expires_ns": 10,
        }
        signature = self.signer.sign(domain + canonical_json(claims))
        return canonical_json({"claims": claims, "signature": signature.hex()})

    def test_confirmed_service_operation_cannot_replay_after_restart(self):
        envelope = self.envelope()
        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply", return_value=RECEIPT) as dispatch):
            self.assertEqual(self.executor.execute(RAW, envelope), RECEIPT)
            self.assertRaises(RecoveryDenied, self.fresh().execute, RAW, envelope)
        dispatch.assert_called_once_with(Operation.RESTART, expected=OLD)
        row, = self.journal.history()
        self.assertEqual(row["approval"], envelope)
        self.assertEqual(row["proposal"], RAW)
        self.assertEqual(row["state"], "confirmed")
        self.assertEqual(row["after_invocation"], NEW.invocation_id)

    def test_mismatch_and_disabled_do_not_record_or_dispatch(self):
        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply") as dispatch):
            for envelope in (b"{}", self.envelope(before=NEW), self.envelope(domain=b"other")):
                self.assertRaises(RecoveryDenied, self.executor.execute, RAW, envelope)
            self.assertRaises(RecoveryDenied, self.executor.execute, RAW+b" ", self.envelope())
            (self.directory / "DISABLED").touch()
            self.assertRaises(RecoveryDenied, self.executor.execute, RAW, self.envelope())
        dispatch.assert_not_called()
        self.assertEqual(self.journal.history(), ())

    def test_interruption_before_dispatch_is_cancelled(self):
        envelope = self.envelope()
        check = self.executor._check

        def interrupted(raw, signed, before):
            if called[0]:
                raise SystemExit(4)
            called[0] = True
            return check(raw, signed, before)

        called = [False]
        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply") as dispatch,
              patch.object(self.executor, "_check", side_effect=interrupted)):
            self.assertRaises(SystemExit, self.executor.execute, RAW, envelope)
            self.assertEqual(self.fresh().reconcile(), "cancelled")
            self.assertIsNone(self.fresh().reconcile())
        dispatch.assert_not_called()
        self.assertEqual(self.journal.history()[0]["state"], "cancelled")

    def test_uncertain_dispatch_never_retries_or_attributes_an_observation(self):
        envelope = self.envelope()
        with (patch("service_gateway.observe", side_effect=[OLD, NEW]),
              patch("service_gateway.apply", side_effect=ServiceUncertain) as dispatch):
            self.assertRaises(ServiceUncertain, self.executor.execute, RAW, envelope)
            self.assertEqual(self.fresh().reconcile(), "needs_review")
            self.assertEqual(self.fresh().reconcile(), "needs_review")
            self.assertRaises(RecoveryDenied, self.fresh().execute, RAW, envelope)
        dispatch.assert_called_once()
        row, = self.journal.history()
        self.assertEqual(row["state"], "needs_review")
        self.assertEqual(row["after_invocation"], NEW.invocation_id)

    def test_gateway_precondition_denial_is_cancelled(self):
        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply", side_effect=ServiceDenied)):
            self.assertRaises(ServiceDenied, self.executor.execute, RAW, self.envelope())
        self.assertEqual(self.journal.history()[0]["state"], "cancelled")
        self.assertIsNone(self.fresh().reconcile())
