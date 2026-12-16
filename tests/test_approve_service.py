"""Fixture operator review must bind exact evidence and a fresh observation."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import sentinel_test_support as support
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from approve_service import prepare_review
from controlled_service import ControlledService, DOMAIN, REVIEW_DOMAIN
from sentinel.clock import ManualClock
from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.recovery import RecoveryDenied
from sentinel.trust import StaticTrustedSource, load_trusted_state
from service_gateway import ServiceDenied, ServiceUncertain, Snapshot
from service_journal import ServiceJournal
from service_witness import Ledger, provision
from signed_restore import ApprovalKeys

RAW = support.proposal_bytes("01_restart_demo_app.json")
OLD = Snapshot("1" * 32, 0)
NEW = Snapshot("2" * 32, 0)


class ServiceSigningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = SimpleNamespace(mode="authorize", trusted_root=support.FIXTURES_ROOT,
                                    instance_id="a"*64, expires_ns=100,
                                    incident=None, approval=None, public_key=None)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = ApprovalKeys(self.args.instance_id, {"synthetic-admin": self.public})
        journal = ServiceJournal(self.root)
        journal.initialize()
        provision(self.root / "audit.db")
        self.executor = ControlledService(
            journal, StaticTrustedSource(load_trusted_state(self.args.trusted_root)),
            keys=self.keys, clock=ManualClock(), witness=Ledger(self.root / "audit.db"))

    def incident(self):
        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply", side_effect=ServiceUncertain)):
            review = prepare_review(RAW, self.args)
            self.assertEqual(review.domain, DOMAIN)
            signature = self.key.sign(DOMAIN + review.claims)
            original = canonical_json({"claims": loads_strict(review.claims),
                                       "signature": signature.hex()})
            self.assertRaises(ServiceUncertain, self.executor.execute, RAW, original)
        self.executor.reconcile()
        binding, _, _ = self.executor.review_binding()
        self.args.mode = "acknowledge-unknown"
        for name, data in (("approval", original), ("public_key", self.public),
                           ("incident", canonical_json(binding))):
            path = self.root / name
            path.write_bytes(data)
            setattr(self.args, name, path)
        return binding

    def test_action_rejects_unapproved_or_modified_requests_before_observation(self):
        with patch("service_gateway.observe") as observe:
            for raw in (RAW+b" ", support.proposal_bytes("02_reload_demo_app_unapproved.json"),
                        support.proposal_bytes("07_restore_config_baseline.json")):
                self.assertRaises(RecoveryDenied, prepare_review, raw, self.args)
            observe.assert_not_called()

    def test_incident_is_distinct_and_cannot_authorize_an_action(self):
        with (patch("service_gateway.observe", return_value=NEW),
              patch("service_gateway.require_drained")):
            binding = self.incident()
            review = prepare_review(RAW, self.args)
            self.assertEqual(review.domain, REVIEW_DOMAIN)
            self.assertIn("Outcome unknown", review.details)
            self.args.mode = "authorize"
            self.assertRaises(RecoveryDenied, prepare_review, RAW, self.args)
            self.args.mode = "acknowledge-unknown"
            for change in ({"decision": "confirmed"}, {"extra": True},
                           {"at_recovery": {"invocation_id": "1"*32, "reload_count": False}}):
                self.args.incident.write_bytes(canonical_json({**binding, **change}))
                self.assertRaises(RecoveryDenied, prepare_review, RAW, self.args)

    def test_rejects_live_gateway_drift_and_wrong_original_key(self):
        with (patch("service_gateway.observe", return_value=NEW) as observe,
              patch("service_gateway.require_drained") as drain):
            self.incident()
            drain.side_effect = ServiceDenied
            self.assertRaises(ServiceDenied, prepare_review, RAW, self.args)
            drain.side_effect = None
            observe.return_value = OLD
            self.assertRaises(RecoveryDenied, prepare_review, RAW, self.args)
            observe.return_value = NEW
            self.args.public_key.write_bytes(b"b"*32)
            self.assertRaises(RecoveryDenied, prepare_review, RAW, self.args)
