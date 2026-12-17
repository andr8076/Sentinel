"""Exercise signed approvals and audit replay with fresh in-test Ed25519 keys."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import sentinel_test_support as support
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from controlled_restore import BASELINE
from approve_restore import prepare_review
from recovery_engine import CONFIG, PACKAGES, Recovery, RecoveryDenied, image
import recovery_store as store
from sentinel.clock import ManualClock
from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.trust import SwapTrustedSource
from signed_restore import ApprovalKeys, DOMAIN, SignedControlledRestore
from test_recovery_engine import Witness

RAW = support.proposal_bytes("07_restore_config_baseline.json")
AUDIENCE = "a" * 64
ACTOR = "synthetic-admin"


class SignedRestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        (self.target / CONFIG).write_bytes(b"old")
        (self.target / PACKAGES).write_bytes(b"{}")
        self.journal = self.root / "journal"
        self.journal.mkdir(mode=0o700)
        self.initial = store.initialize(self.journal)
        self.witness = Witness(self.initial.anchor)
        self.engine = Recovery(self.root, self.witness)
        self.source = SwapTrustedSource(support.make_state())
        self.clock = ManualClock()
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = ApprovalKeys(AUDIENCE, {ACTOR: self.public, "other": self.public})
        self.executor = SignedControlledRestore(self.engine, self.source,
                                                keys=self.keys, clock=self.clock)

    def envelope(self, *, signing_key=None, **changes):
        proposal = loads_strict(RAW)
        fields = {
            "audience": AUDIENCE,
            "actor": ACTOR,
            "expires_ns": 10,
            "trusted_digest": self.source.snapshot().digest,
            "transaction": sha256(proposal["proposal_id"].encode("ascii")).hexdigest(),
            "proposal_digest": sha256(RAW).hexdigest(),
            "before": sha256(image(self.target)).hexdigest(),
            "after": sha256(image(self.target, BASELINE)).hexdigest(),
        } | changes
        key = self.key if signing_key is None else signing_key
        signature = key.sign(DOMAIN + canonical_json(fields))
        return canonical_json({"claims": fields, "signature": signature.hex()})

    def test_signed_restore_survives_restart_with_attribution(self):
        envelope = self.envelope()
        receipt = self.executor.execute(RAW, envelope)
        recovery = Recovery(self.root, self.witness)
        self.assertEqual(recovery.restart().anchor, receipt.anchor)
        begin, terminal = store.history(self.journal, receipt.anchor)
        self.assertEqual(begin.evidence.encode("ascii"), envelope)
        self.assertEqual(self.keys.verify_record(begin),
                         (ACTOR, receipt.trusted_digest, 10))
        self.assertEqual(terminal.phase, "COMMIT")
        self.assertRaises(RecoveryDenied, store.history, self.journal, self.initial.anchor)
        self.assertRaises(RecoveryDenied, store.history, self.journal, None)
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW, envelope)

    def test_invalid_approval_never_reaches_begin(self):
        valid = self.envelope()
        doc = loads_strict(valid)
        doc["signature"] = "0"*128
        for envelope in (None, b"", bytearray(valid), canonical_json(doc), valid+b" ",
                         self.envelope(signing_key=Ed25519PrivateKey.generate()),
                         self.envelope(audience="b"*64), self.envelope(actor="other"),
                         self.envelope(expires_ns=True),
                         self.envelope(transaction="2"*64), self.envelope(after="3"*64),
                         self.envelope(trusted_digest="4"*64)):
            self.assertRaises(RecoveryDenied, self.executor.execute, RAW, envelope)
        self.assertEqual(store.recover(self.journal), self.initial)

    def test_changed_bytes_or_target_state_reject_existing_signature(self):
        envelope = self.envelope()
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW+b" ", envelope)
        (self.target / PACKAGES).write_bytes(b'{"changed":true}')
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW, envelope)
        self.assertEqual(store.recover(self.journal), self.initial)

    def test_expiry_after_begin_denies_the_write(self):
        self.engine.checkpoint = lambda step: (
            self.clock.advance_ns(10) if step == "effect-start" else None)
        self.assertRaises(RecoveryDenied, self.executor.execute, RAW, self.envelope())
        self.assertEqual((self.target / CONFIG).read_bytes(), b"old")
        final = self.engine.restart()
        begin, terminal = store.history(self.journal, final.anchor)
        self.assertEqual(self.keys.verify_record(begin)[0], ACTOR)
        self.assertEqual(terminal.phase, "ABORT")

    def test_tampering_with_stored_evidence_invalidates_the_anchor(self):
        receipt = self.executor.execute(RAW, self.envelope())
        path = self.journal / store._NAME
        original = path.read_bytes()
        modified = original.replace(b"synthetic-admin", b"fabricated-actor")
        self.assertNotEqual(modified, original)
        path.write_bytes(modified)
        self.assertRaises(RecoveryDenied, store.history, self.journal, receipt.anchor)

    def prepare_reversal(self):
        proposal = support.proposal_document("config.restore", "demo-app", {"snapshot": "last-known-good"})
        undo = canonical_json(proposal)
        state = support.state_document()
        state["approvals"].append(support.approval_for(undo))
        self.source.set(support.make_state(approvals=state["approvals"]))
        (self.root / "state.json").write_bytes(canonical_json(state))
        (self.root / "policy.json").write_bytes(support.policy_bytes())
        original = image(self.target)
        first = self.executor.execute(RAW, self.envelope())
        review = prepare_review(undo, self.root, self.root, AUDIENCE, 100)
        signature = self.key.sign(DOMAIN + review.claims)
        envelope = canonical_json({"claims": loads_strict(review.claims), "signature": signature.hex()})
        return original, first, undo, envelope

    def test_signed_reversal_after_commit_restores_exact_image(self):
        (self.target / CONFIG).chmod(0o640)
        original, first, undo, signed = self.prepare_reversal()
        fresh = SignedControlledRestore(Recovery(self.root, self.witness), self.source,
                                        keys=self.keys, clock=self.clock)
        self.assertRaises(RecoveryDenied, fresh.execute, undo, self.envelope())
        second = fresh.execute(undo, signed)
        self.assertEqual(image(self.target), original)
        rows = store.history(self.journal, second.anchor)
        self.assertEqual([r.phase for r in rows], ["BEGIN", "COMMIT", "BEGIN", "COMMIT"])
        self.assertEqual(rows[0].before, rows[2].after)
        self.assertNotEqual(first.transaction, second.transaction)
        self.assertEqual(self.keys.verify_record(rows[2])[0], ACTOR)
        self.assertRaises(RecoveryDenied, fresh.execute, undo, signed)

    def test_reversal_rejects_modified_backup(self):
        original, first, undo, signed = self.prepare_reversal()
        (self.journal / ("before-" + sha256(original).hexdigest())).write_bytes(b"modified")
        self.assertRaises(RecoveryDenied, self.executor.execute, undo, signed)
        self.assertEqual((self.target / CONFIG).read_bytes(), BASELINE)
        self.assertEqual(store.recover(self.journal).anchor, first.anchor)

    def test_guard_key_requires_bounded_signed_issue_time(self):
        keys = ApprovalKeys(AUDIENCE, {ACTOR: self.public}, require_issue=True)
        executor = SignedControlledRestore(self.engine, self.source, keys=keys, clock=self.clock)
        for envelope in (self.envelope(), self.envelope(issued_ns=1),
                         self.envelope(issued_ns=True), self.envelope(issued_ns=10),
                         self.envelope(issued_ns=1, expires_ns=700_000_000_001)):
            self.assertRaises(RecoveryDenied, executor.execute, RAW, envelope)
        self.clock.advance_ns(2)
        executor.execute(RAW, self.envelope(issued_ns=1))
