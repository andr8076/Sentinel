"""Stage 1B finding 4: what is *not* durable yet, pinned as explicit known limitations.

Consumed approvals, rate-limit memory and the audit log live in the broker
process.  The tests below document the consequences so that the limitations
are visible, testable and impossible to forget.  They are expected to be
rewritten when durable, transactional replay protection and audit exist
(design: ``docs/durability.md``).  They are not a substitute for that work.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.audit import GENESIS_HASH, AuditLog  # noqa: E402
from sentinel.clock import ManualClock  # noqa: E402
from sentinel.codes import Code  # noqa: E402

APPROVED = "01_restart_demo_app.json"
DURABILITY_DOC = support.ROOT / "docs" / "durability.md"


class KnownRestartLimitations(unittest.TestCase):
    """Each test here documents a limitation; none of them is a desired property."""

    def test_known_limitation_replay_protection_is_lost_on_restart(self) -> None:
        state = support.make_state()
        raw = support.proposal_bytes(APPROVED)
        first = support.make_broker(state, clock=ManualClock())
        self.assertEqual(first.process(raw).status, Code.SIMULATED_APPLIED)
        self.assertEqual(first.process(raw).code, Code.APPROVAL_REPLAY)
        restarted = support.make_broker(state, clock=ManualClock())  # same trusted state, new process
        again = restarted.process(raw)
        self.assertEqual(again.status, Code.SIMULATED_APPLIED)  # KNOWN LIMITATION: the approval is reusable after a restart

    def test_known_limitation_audit_log_does_not_survive_a_restart(self) -> None:
        state = support.make_state()
        raw = support.proposal_bytes(APPROVED)
        first = support.make_broker(state, clock=ManualClock())
        first.process(raw)
        self.assertEqual([record["event"] for record in first.audit.records], ["BROKER_START", "BEGIN", "COMMIT"])
        restarted = support.make_broker(state, clock=ManualClock())
        self.assertEqual([record["event"] for record in restarted.audit.records], ["BROKER_START"])  # the earlier effect is unrecorded

    def test_known_limitation_rate_limit_memory_resets_on_restart(self) -> None:
        state = support.make_state()
        raw = support.encode(support.proposal_document("diagnostics.capture", "demo-app"))
        other = support.encode(support.proposal_document("diagnostics.capture", "demo-app", proposal_id="f" * 32))
        first = support.make_broker(state, clock=ManualClock(), max_executions_per_window=1)
        self.assertEqual(first.process(raw).status, Code.SIMULATED_APPLIED)
        self.assertEqual(first.process(other).code, Code.RATE_LIMITED)  # budget exhausted at clock 0
        restarted = support.make_broker(state, clock=ManualClock(), max_executions_per_window=1)
        self.assertEqual(restarted.process(other).status, Code.SIMULATED_APPLIED)  # KNOWN LIMITATION: budget refilled by the restart

    def test_known_limitation_cross_process_locking_is_not_implemented(self) -> None:
        # Two brokers in one process stand in for two processes: they share nothing, so the same
        # approved proposal is applied once by each.  A cross-process lock or a durable journal is
        # required before more than one broker may exist.
        state = support.make_state()
        raw = support.proposal_bytes(APPROVED)
        brokers = [support.make_broker(state, clock=ManualClock()) for _ in range(4)]
        statuses = [broker.process(raw).status for broker in brokers]
        self.assertEqual(statuses, [Code.SIMULATED_APPLIED] * 4)  # KNOWN LIMITATION


class AuditChainScopeTests(unittest.TestCase):
    def test_hash_chain_does_not_protect_against_the_log_owner(self) -> None:
        original = AuditLog()
        original.append("BEGIN", proposal_digest="a" * 64)
        original.append("COMMIT", proposal_digest="a" * 64)
        self.assertTrue(original.verify())
        independent_anchor = original.anchor

        # The owner of the log can rewrite history consistently: drop the records and re-chain.
        rewritten = AuditLog()
        rewritten.append("BEGIN", proposal_digest="b" * 64)
        self.assertTrue(rewritten.verify())  # a consistent chain on its own proves nothing
        self.assertEqual(rewritten.anchor, (rewritten.head, 1))

        # Only a party that kept the earlier anchor independently can tell.
        self.assertFalse(AuditLog.verify_records(rewritten.records, anchor=independent_anchor))
        self.assertEqual(GENESIS_HASH, AuditLog().head)

    def test_verify_is_self_consistency_not_tamper_proof(self) -> None:
        log = AuditLog()
        log.append("X")
        # Re-chaining a modified record by hand yields a log that verifies: the owner can always do this.
        import hashlib

        from sentinel.jsonutil import canonical_json

        forged = {"seq": 0, "event": "Y"}
        digest = hashlib.sha256(GENESIS_HASH.encode("ascii") + canonical_json(forged)).hexdigest()
        self.assertTrue(AuditLog.verify_records((dict(forged, hash=digest),)))
        self.assertFalse(AuditLog.verify_records(log.records, anchor=(digest, 1)))


class DurabilityDocumentationTests(unittest.TestCase):
    def test_durability_design_lists_the_production_blockers(self) -> None:
        text = DURABILITY_DOC.read_text(encoding="utf-8")
        for required in (
            "cross-process",
            "reboot",
            "replay",
            "fail closed",
            "Production blockers",
            "write-ahead",
            "anchor",
        ):
            with self.subTest(required=required):
                self.assertIn(required.lower(), text.lower())

    def test_readme_and_threat_model_do_not_overclaim(self) -> None:
        readme = (support.ROOT / "README.md").read_text(encoding="utf-8")
        threat_model = (support.ROOT / "docs" / "threat_model.md").read_text(encoding="utf-8")
        for text in (readme, threat_model):
            self.assertIn("docs/durability.md", text)
            self.assertNotIn("Tamper-evident audit", text)  # replaced by an accurate description
        self.assertIn("not durable", readme)
        self.assertIn("log's owner", threat_model.lower())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
