"""Signed service intent, replay and conservative interruption recovery."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import ANY, patch

import sentinel_test_support as support
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from controlled_restore import authorize_operator
from controlled_service import ControlledService, DOMAIN, REVIEW_DOMAIN, service_binding
from sentinel.clock import ManualClock
from sentinel.jsonutil import canonical_json
from sentinel.recovery import RecoveryDenied
from sentinel.trust import SwapTrustedSource
from service_gateway import Operation, ServiceDenied, ServiceReceipt, ServiceUncertain, Snapshot
from service_checkpoint import checkpoint, restore_checkpoint
from service_journal import ServiceJournal
from service_witness import EVENT, Ledger, STATES, provision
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
        self.audit = self.directory / "audit.db"
        provision(self.audit)
        self.clock = ManualClock()
        self.source = SwapTrustedSource(support.make_state())
        self.signer = Ed25519PrivateKey.generate()
        public = self.signer.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.keys = ApprovalKeys(AUDIENCE, {"synthetic-admin": public})
        self.executor = self.fresh()

    def fresh(self):
        return ControlledService(ServiceJournal(self.directory), self.source,
                                 keys=self.keys, clock=self.clock, witness=Ledger(self.audit))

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
        dispatch.assert_called_once_with(Operation.RESTART, expected=OLD, authorize=ANY)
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

    def hold(self):
        envelope = self.envelope()
        with (patch("service_gateway.observe", side_effect=[OLD, NEW]),
              patch("service_gateway.apply", side_effect=ServiceUncertain)):
            self.assertRaises(ServiceUncertain, self.executor.execute, RAW, envelope)
            self.assertEqual(self.fresh().reconcile(), "needs_review")
        return envelope

    def review(self, **changes):
        binding, actor, digest = self.fresh().review_binding()
        claims = {**binding, "actor": actor, "trusted_digest": digest,
                  "audience": AUDIENCE, "expires_ns": 20, **changes}
        signature = self.signer.sign(REVIEW_DOMAIN + canonical_json(claims))
        return canonical_json({"claims": claims, "signature": signature.hex()})

    def test_signed_review_keeps_evidence_and_consumes_request(self):
        original = self.hold()
        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply") as dispatch):
            signed = self.review()
            self.assertEqual(self.fresh().resolve(signed), "reviewed_unknown")
            self.assertIsNone(self.fresh().reconcile())
            self.assertRaises(RecoveryDenied, self.fresh().resolve, signed)
            self.assertRaises(RecoveryDenied, self.fresh().execute, RAW, original)
        dispatch.assert_not_called()
        row, = self.journal.history()
        self.assertEqual(row["approval"], original)
        self.assertEqual(row["resolution"], signed)
        self.assertEqual(row["after_invocation"], NEW.invocation_id)

    def test_review_denies_changed_evidence_expiry_and_wrong_purpose(self):
        original = self.hold()
        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=NEW)):
            for bad in (original, self.review(approval_digest="0"*64),
                        self.review(decision="confirmed"), self.review(audience="c"*64),
                        self.review(trusted_digest="0"*64), self.review(at_recovery=None)):
                self.assertRaises(RecoveryDenied, self.fresh().resolve, bad)
            signed = self.review()
            self.clock.advance_ns(20)
            self.assertRaises(RecoveryDenied, self.fresh().resolve, signed)
        self.assertEqual(self.fresh().reconcile(), "needs_review")

    def test_pending_job_or_state_drift_keeps_hold(self):
        self.hold()
        with (patch("service_gateway.require_drained") as drain,
              patch("service_gateway.observe", return_value=NEW) as observe):
            signed = self.review()
            drain.side_effect = ServiceDenied
            self.assertRaises(ServiceDenied, self.fresh().resolve, signed)
            drain.side_effect = None
            observe.side_effect = [NEW, OLD]
            self.assertRaises(RecoveryDenied, self.fresh().resolve, signed)
        self.assertEqual(self.fresh().reconcile(), "needs_review")
        self.assertIsNone(self.journal.history()[0]["resolution"])

    def test_v1_journal_migration_preserves_open_incident(self):
        original = self.hold()
        with self.journal.locked() as db:
            db.executescript("""
                ALTER TABLE operations RENAME TO saved;
                DROP INDEX one_open_service_operation;
                CREATE TABLE operations (
                    proposal_id TEXT PRIMARY KEY NOT NULL,
                    proposal_digest TEXT NOT NULL UNIQUE,
                    action TEXT NOT NULL CHECK (action IN ('service.reload', 'service.restart')),
                    approval BLOB NOT NULL,
                    proposal BLOB NOT NULL,
                    before_invocation TEXT NOT NULL,
                    before_reloads INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK (state IN
                        ('prepared', 'dispatching', 'confirmed', 'cancelled', 'needs_review')),
                    after_invocation TEXT,
                    after_reloads INTEGER
                );
                CREATE UNIQUE INDEX one_open_service_operation ON operations ((1))
                WHERE state IN ('prepared', 'dispatching', 'needs_review');
                INSERT INTO operations SELECT proposal_id, proposal_digest, action, approval,
                    proposal, before_invocation, before_reloads, state, after_invocation,
                    after_reloads FROM saved;
                DROP TABLE saved;
                PRAGMA user_version = 1;
            """)
        self.assertEqual(self.fresh().reconcile(), "needs_review")
        row, = self.journal.history()
        self.assertEqual(row["proposal"], RAW)
        self.assertEqual(row["approval"], original)
        self.assertIsNone(row["resolution"])
        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=NEW)):
            self.assertEqual(self.fresh().resolve(self.review()), "reviewed_unknown")

    def test_drain_rejects_live_handlers_and_outstanding_jobs(self):
        from service_gateway import require_drained

        def inactive(verb):
            return [f"Id=sentinel-phase4-{verb}.socket", "LoadState=loaded",
                    "ActiveState=inactive", "SubState=dead"]

        for remaining in ([["sentinel-phase4-reload@1.service"]],
                          [[], ["123 sentinel-phase4-fixture.service restart running"]]):
            with patch("service_gateway._manager_lines",
                       side_effect=[inactive("restart"), inactive("reload"), *remaining]):
                self.assertRaises(ServiceDenied, require_drained)

    def test_only_one_concurrent_reviewer_can_close_the_hold(self):
        from concurrent.futures import ThreadPoolExecutor

        self.hold()

        def attempt(signed):
            try:
                return self.fresh().resolve(signed)
            except RecoveryDenied:
                return "denied"

        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=NEW),
              ThreadPoolExecutor(max_workers=2) as pool):
            signed = self.review()
            self.assertCountEqual(pool.map(attempt, [signed, signed]), ["denied", "reviewed_unknown"])
        self.assertEqual(self.journal.history()[0]["resolution"], signed)

    def test_witness_detects_mutation_of_prior_evidence(self):
        self.hold()
        with self.journal.locked() as db:
            db.execute("UPDATE operations SET approval = ?", (b"{}",))
        for check in (self.fresh().reconcile, self.fresh().review_binding, self.fresh().history):
            self.assertRaises(RecoveryDenied, check)
        with patch("service_gateway.observe") as observe:
            self.assertRaises(RecoveryDenied, self.fresh().execute, RAW, self.envelope())
        observe.assert_not_called()

    def test_witness_loss_cannot_bootstrap_from_executor_history(self):
        self.hold()
        self.audit.unlink()
        self.assertRaises(RecoveryDenied, self.fresh().reconcile)
        self.assertFalse(self.audit.exists())
        provision(self.audit)
        self.assertRaises(RecoveryDenied, self.fresh().reconcile)

    def test_unavailable_witness_rolls_back_before_dispatch(self):
        exchange = self.executor.witness.exchange

        def unavailable(packet):
            if packet.startswith(b"S"):
                raise RecoveryDenied("witness offline")
            exchange(packet)

        with (patch.object(self.executor.witness, "exchange", side_effect=unavailable),
              patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply") as dispatch):
            self.assertRaises(RecoveryDenied, self.executor.execute, RAW, self.envelope())
            self.assertIsNone(self.fresh().reconcile())
        dispatch.assert_not_called()
        self.assertEqual(self.journal.history(), ())

    def test_witness_rejects_repeated_and_skipped_transitions(self):
        from service_witness import EVENT, projection

        self.hold()
        with self.journal.locked() as db:
            head, last = projection(db)
        ledger = Ledger(self.audit)
        ledger.exchange(b"?" + head)
        self.assertRaises(RecoveryDenied, ledger.exchange, b"S" + last)
        parts = list(EVENT.unpack(last))
        for state in (0, 1, 2, 3, 5):
            parts[4] = state
            self.assertRaises(RecoveryDenied, ledger.exchange, b"S" + EVENT.pack(*parts))
        ledger.exchange(b"?" + head)

    def test_missing_intermediate_witness_event_blocks_reads(self):
        self.hold()
        with closing(sqlite3.connect(self.audit, isolation_level=None)) as db:
            db.execute("DELETE FROM events WHERE seq = 2")
        self.assertRaises(RecoveryDenied, self.fresh().history)

    def test_expiry_during_last_observation_cancels_before_socket_connect(self):
        def observe():
            if calls[0]:
                self.clock.advance_ns(10)
            calls[0] += 1
            return OLD

        calls = [0]
        with (patch("service_gateway.observe", side_effect=observe),
              patch("service_gateway._check_identity"),
              patch("service_gateway._request") as connect):
            self.assertRaises(RecoveryDenied, self.executor.execute, RAW, self.envelope())
        connect.assert_not_called()
        self.assertEqual(self.fresh().history()[0]["state"], "cancelled")

    def test_lost_confirmation_is_uncertain_after_dispatch(self):
        exchange = self.executor.witness.exchange

        def fail_confirmation(packet):
            if packet[:1] == b"S" and STATES[EVENT.unpack(packet[1:])[4]] == "confirmed":
                raise RecoveryDenied("offline")
            exchange(packet)

        with (patch("service_gateway.observe", return_value=OLD),
              patch("service_gateway.apply", return_value=RECEIPT) as dispatch,
              patch.object(self.executor.witness, "exchange", side_effect=fail_confirmation)):
            self.assertRaises(ServiceUncertain, self.executor.execute, RAW, self.envelope())
        dispatch.assert_called_once()
        with patch("service_gateway.observe", return_value=NEW):
            self.assertEqual(self.fresh().reconcile(), "needs_review")

    def interrupt(self, state, window):
        if state == "reviewed_unknown":
            self.hold()
            with (patch("service_gateway.require_drained"),
                  patch("service_gateway.observe", return_value=OLD)):
                envelope = self.review()
        else:
            envelope = self.envelope()
        exchange = self.executor.witness.exchange
        staged = None

        def crash(packet):
            nonlocal staged
            if packet[:1] == b"S":
                staged = STATES[EVENT.unpack(packet[1:])[4]]
            if staged == state and packet[:1] == b"!" and window == "local":
                os._exit(47)
            exchange(packet)
            if staged == state and ((window == "stage" and packet[:1] == b"S")
                                    or (window == "reply" and packet[:1] == b"!")):
                os._exit(47)

        pid = os.fork()
        if pid == 0:
            try:
                with (patch("service_gateway.observe", return_value=OLD),
                      patch("service_gateway.apply", return_value=RECEIPT),
                      patch("service_gateway.require_drained"),
                      patch.object(self.executor.witness, "exchange", side_effect=crash)):
                    if state == "reviewed_unknown":
                        self.executor.resolve(envelope)
                    else:
                        self.executor.execute(RAW, envelope)
            finally:
                os._exit(48)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 47)
        return envelope

    def recover(self, expected):
        with (patch("service_gateway.observe", return_value=NEW),
              patch("service_gateway.apply") as dispatch):
            self.fresh().reconcile()
            self.fresh().reconcile()
            self.assertEqual([row["state"] for row in self.fresh().history()], expected)
        dispatch.assert_not_called()
        with closing(sqlite3.connect(self.audit)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM staged").fetchone()[0], 0)
            return db.execute("SELECT count(*) FROM abandoned").fetchone()[0]

    def test_loss_before_first_local_commit_retains_abandoned_evidence(self):
        self.interrupt("prepared", "stage")
        self.assertEqual(self.recover([]), 1)

    def test_loss_after_first_local_commit_cancels_without_dispatch(self):
        self.interrupt("prepared", "local")
        self.assertEqual(self.recover(["cancelled"]), 0)

    def test_loss_before_dispatch_commit_cancels_prepared(self):
        self.interrupt("dispatching", "stage")
        self.assertEqual(self.recover(["cancelled"]), 1)

    def test_loss_after_dispatch_commit_holds_for_review(self):
        self.interrupt("dispatching", "local")
        self.assertEqual(self.recover(["needs_review"]), 0)

    def test_loss_before_confirmation_commit_does_not_infer_success(self):
        self.interrupt("confirmed", "stage")
        self.assertEqual(self.recover(["needs_review"]), 1)

    def test_loss_after_confirmation_commit_keeps_exact_receipt(self):
        original = self.interrupt("confirmed", "local")
        self.assertEqual(self.recover(["confirmed"]), 0)
        self.assertEqual(self.fresh().history()[0]["approval"], original)

    def test_loss_after_witness_commit_is_idempotent(self):
        self.interrupt("confirmed", "reply")
        self.assertEqual(self.recover(["confirmed"]), 0)

    def test_divergence_during_pending_commit_keeps_both_histories_frozen(self):
        self.interrupt("confirmed", "local")
        with self.journal.locked() as db:
            db.execute("UPDATE operations SET after_reloads = 999")
        for _ in range(2):
            self.assertRaises(RecoveryDenied, self.fresh().reconcile)
        with closing(sqlite3.connect(self.audit)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM staged").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 2)
        self.assertEqual(self.journal.history()[0]["after_reloads"], 999)

    def truncate(self):
        with self.journal.locked() as db:
            db.execute("DELETE FROM operations")

    def test_exact_checkpoint_restores_hold_and_preserves_conflict(self):
        self.hold()
        original = self.executor.history()
        checkpoint(self.executor)
        self.assertRaises(FileExistsError, checkpoint, self.executor)
        self.truncate()
        with patch("service_gateway.apply") as dispatch:
            path = restore_checkpoint(self.fresh(), lambda: None)
            self.assertEqual(self.fresh().reconcile(), "needs_review")
            self.assertEqual(self.fresh().history(), original)
            self.assertEqual(ServiceJournal(path).history(), ())
            self.assertRaises(RecoveryDenied, restore_checkpoint, self.fresh(), lambda: None)
        dispatch.assert_not_called()

    def test_stale_checkpoint_cannot_reopen_signed_resolution(self):
        self.hold()
        checkpoint(self.executor)
        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=NEW)):
            self.executor.resolve(self.review())
        self.assertRaises(RecoveryDenied, restore_checkpoint, self.fresh(), lambda: None)
        self.assertEqual(self.fresh().history()[0]["state"], "reviewed_unknown")

    def test_altered_checkpoint_cannot_seed_witness(self):
        self.hold()
        checkpoint(self.executor)
        with ServiceJournal(self.directory / "checkpoint").locked() as db:
            db.execute("UPDATE operations SET approval = ?", (b"{}",))
        self.truncate()
        self.assertRaises(RecoveryDenied, restore_checkpoint, self.fresh(), lambda: None)
        self.assertEqual(self.journal.history(), ())
        self.assertRaises(RecoveryDenied, self.fresh().reconcile)

    def test_lost_maintenance_stop_rolls_back_repair(self):
        self.hold()
        checkpoint(self.executor)
        self.truncate()
        with patch("service_gateway.require_drained", side_effect=[None, ServiceDenied]) as offline:
            self.assertRaises(ServiceDenied, restore_checkpoint, self.fresh(), offline)
        self.assertEqual(self.journal.history(), ())
        self.assertRaises(RecoveryDenied, self.fresh().reconcile)

    def test_migration_of_legacy_witness_keeps_evidence(self):
        self.hold()
        original = self.executor.history()
        with closing(sqlite3.connect(self.audit)) as db:
            db.executescript("DROP TABLE staged; DROP TABLE abandoned; PRAGMA user_version=0;")
        self.assertEqual(self.fresh().history(), original)
        self.assertEqual(self.fresh().reconcile(), "needs_review")

    def test_interrupted_review_before_commit_does_not_clear_hold(self):
        self.interrupt("reviewed_unknown", "stage")
        self.assertEqual(self.recover(["needs_review"]), 1)
        self.assertIsNone(self.fresh().history()[0]["resolution"])

    def test_interrupted_review_after_commit_retains_acknowledgement(self):
        signed = self.interrupt("reviewed_unknown", "local")
        self.assertEqual(self.recover(["reviewed_unknown"]), 0)
        self.assertEqual(self.fresh().history()[0]["resolution"], signed)

    def test_pending_transition_prevents_checkpoint_replacement(self):
        self.hold()
        checkpoint(self.executor)
        with (patch("service_gateway.require_drained"),
              patch("service_gateway.observe", return_value=NEW)):
            signed = self.review()
            exchange = self.executor.witness.exchange

            def drop(packet):
                if packet[:1] == b"!":
                    raise RecoveryDenied("before witness confirmation")
                exchange(packet)

            with patch.object(self.executor.witness, "exchange", side_effect=drop):
                self.assertRaises(RecoveryDenied, self.executor.resolve, signed)
        self.assertRaises(RecoveryDenied, restore_checkpoint, self.fresh(), lambda: None)
        self.assertEqual(self.recover(["reviewed_unknown"]), 0)
