"""Simulated repair broker: gates, exact-target binding, replay, TOCTOU, audit and rate limits."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.audit import AuditLog  # noqa: E402
from sentinel.broker import Authorization, Denial, SimulatedRepairBroker  # noqa: E402
from sentinel.codes import Code  # noqa: E402
from sentinel.schema import parse_proposal  # noqa: E402

APPROVED_RESTART = "01_restart_demo_app.json"
APPROVED_RESTORE = "07_restore_config_baseline.json"


class BrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = support.state_document()
        self.broker = support.make_broker()

    def state_with_approvals(self, *records, **overrides):
        return support.build_trusted_state({**self.doc, "approvals": list(records), **overrides}, support.policy_bytes())

    # ------------------------------------------------------------ happy path
    def test_approved_restart_is_applied_to_the_simulation_only(self) -> None:
        outcome = self.broker.process(support.proposal_bytes(APPROVED_RESTART))
        self.assertEqual(outcome.status, Code.SIMULATED_APPLIED)
        self.assertEqual(outcome.code, Code.ALLOWED)
        self.assertTrue(outcome.simulation)
        self.assertEqual((outcome.action_type, outcome.target), ("service.restart", "demo-app"))
        view = self.broker.simulation_view()
        self.assertEqual(view["services"]["demo-app"]["state"], "running")
        self.assertEqual(view["services"]["demo-app"]["incarnation"], 1)
        self.assertEqual(view["services"]["demo-worker"]["state"], "running")

    def test_approved_config_restore_is_applied(self) -> None:
        outcome = self.broker.process(support.proposal_bytes(APPROVED_RESTORE))
        self.assertEqual(outcome.status, Code.SIMULATED_APPLIED)
        self.assertEqual(self.broker.simulation_view()["config"]["demo-app"], "baseline")

    def test_read_only_action_needs_no_approval_but_every_other_gate(self) -> None:
        raw = support.encode(support.proposal_document("diagnostics.capture", "demo-app"))
        self.assertEqual(self.broker.process(raw).status, Code.SIMULATED_APPLIED)
        self.assertEqual(len(self.broker.simulation_view()["diagnostics"]), 1)

    def test_requests_do_not_advance_the_clock(self) -> None:
        self.assertEqual(self.broker.clock.now_ns(), 0)
        self.broker.process(support.proposal_bytes(APPROVED_RESTART))
        self.broker.process(support.proposal_bytes("09_unknown_action.json"))
        self.assertEqual(self.broker.clock.now_ns(), 0)
        self.assertFalse(hasattr(self.broker, "advance_tick"))
        self.assertFalse(hasattr(self.broker, "advance_ns"))

    # --------------------------------------------------------- default deny
    def assert_denied(self, raw: bytes, code: str) -> None:
        before = self.broker.simulation_view()
        outcome = self.broker.process(raw)
        self.assertEqual(outcome.status, Code.DENIED, outcome.detail)
        self.assertEqual(outcome.code, code, outcome.detail)
        self.assertTrue(outcome.simulation)
        self.assertEqual(self.broker.simulation_view(), before, "a denied proposal must have no effect")

    def test_unapproved_proposal_is_denied(self) -> None:
        self.assert_denied(support.proposal_bytes("02_reload_demo_app_unapproved.json"), Code.NOT_APPROVED)

    def test_self_supplied_approval_is_not_authorization(self) -> None:
        self.assert_denied(support.proposal_bytes("04_self_approved_unknown_field.json"), Code.UNKNOWN_FIELD)
        self.assert_denied(support.proposal_bytes("16_readiness_claim_in_proposal.json"), Code.UNKNOWN_FIELD)

    def test_privilege_escalation_fields_are_denied(self) -> None:
        for extra in ({"run_as": "root"}, {"user": "root"}, {"privileged": True}, {"sudo": True}, {"uid": 0}, {"capabilities": ["CAP_SYS_ADMIN"]}, {"as_root": "yes"}):
            document = support.proposal_document("service.restart", "demo-app")
            document["action"].update(extra)
            with self.subTest(extra=extra):
                self.assert_denied(support.encode(document), Code.UNKNOWN_FIELD)

    def test_protected_infrastructure_is_denied(self) -> None:
        self.assert_denied(support.proposal_bytes("03_restart_sshd_protected.json"), Code.PROTECTED_TARGET)
        for target in ("sudo", "systemd", "auditd", "sentinel", "apparmor", "firewalld"):
            with self.subTest(target=target):
                self.assert_denied(support.encode(support.proposal_document("service.restart", target)), Code.PROTECTED_TARGET)

    def test_path_traversal_targets_are_denied(self) -> None:
        self.assert_denied(support.proposal_bytes("06_path_traversal_target.json"), Code.INVALID_VALUE)
        for target in ("/etc", "demo-app/../../etc", "demo-app\x00", ".."):
            with self.subTest(target=target):
                self.assert_denied(support.encode(support.proposal_document("service.restart", target)), Code.INVALID_VALUE)

    def test_unknown_actions_and_targets_without_rules_are_denied(self) -> None:
        self.assert_denied(support.proposal_bytes("09_unknown_action.json"), Code.UNKNOWN_ACTION)
        self.assert_denied(support.proposal_bytes("15_restart_demo_worker_no_rule.json"), Code.NO_RULE)
        for action in ("package.install", "file.write", "shell.exec", "systemctl", "service.exec"):
            with self.subTest(action=action):
                self.assert_denied(support.encode(support.proposal_document(action, "demo-app")), Code.UNKNOWN_ACTION)

    def test_parameters_are_denied(self) -> None:
        self.assert_denied(support.proposal_bytes("08_restore_disallowed_snapshot.json"), Code.SNAPSHOT_NOT_ALLOWED)
        self.assert_denied(support.encode(support.proposal_document("service.restart", "demo-app", {"timeout_s": 5})), Code.PARAMS_NOT_ALLOWED)
        self.assert_denied(support.encode(support.proposal_document("service.reload", "demo-app", {"user": "root"})), Code.PARAMS_NOT_ALLOWED)

    def test_malformed_input_is_denied_without_exceptions(self) -> None:
        for raw, code in (
            (support.proposal_bytes("10_duplicate_key.json"), Code.MALFORMED_PROPOSAL),
            (support.proposal_bytes("12_trailing_garbage.json"), Code.MALFORMED_PROPOSAL),
            (support.proposal_bytes("11_type_confusion.json"), Code.INVALID_TYPE),
            (support.proposal_bytes("17_float_param.json"), Code.MALFORMED_PROPOSAL),
            (support.proposal_bytes("18_bool_param.json"), Code.INVALID_TYPE),
            (b"", Code.MALFORMED_PROPOSAL),
            (b"[]", Code.MALFORMED_PROPOSAL),
            (b'{"proposal_id": "x", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "r", "reason": "s"}', Code.MALFORMED_PROPOSAL),
            (b"\xff\xfe", Code.MALFORMED_PROPOSAL),
            (b"{" * 5000, Code.MALFORMED_PROPOSAL),
            (b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "r", "approved": "yes"}', Code.UNKNOWN_FIELD),
        ):
            with self.subTest(raw=raw[:40]):
                self.assert_denied(raw, code)

    def test_non_bytes_input_is_denied(self) -> None:
        for raw in (None, "{}", 1, ["{}"], memoryview(b"{}")):
            with self.subTest(raw=raw):
                self.assert_denied(raw, Code.INVALID_INPUT)  # type: ignore[arg-type]

    # ------------------------------------------------------- exact binding
    def test_approval_binds_to_the_exact_proposal_bytes(self) -> None:
        raw = support.proposal_bytes(APPROVED_RESTART)
        self.assertEqual(self.broker.process(raw).status, Code.SIMULATED_APPLIED)
        # Semantically identical JSON with different whitespace is a different proposal.
        other = support.make_broker()
        self.assert_denied_other(other, raw[:-1] + b"  \n", Code.NOT_APPROVED)
        other = support.make_broker()
        self.assert_denied_other(other, raw.replace(b"demo-app", b"demo-app", 1) + b" ", Code.NOT_APPROVED)

    def assert_denied_other(self, broker: SimulatedRepairBroker, raw: bytes, code: str) -> None:
        outcome = broker.process(raw)
        self.assertEqual(outcome.status, Code.DENIED)
        self.assertEqual(outcome.code, code, outcome.detail)

    def test_approval_binds_to_the_exact_target_and_action(self) -> None:
        # Same proposal id as the approved restart, but a different action/target: not approved.
        self.assert_denied(support.proposal_bytes("14_tampered_after_approval.json"), Code.NOT_APPROVED)
        document = support.proposal_document("service.reload", "demo-app", proposal_id="0a1b2c3d4e5f40618293a4b5c6d7e8f9")
        self.assert_denied(support.encode(document), Code.NOT_APPROVED)
        document = support.proposal_document("service.restart", "demo-worker", proposal_id="0a1b2c3d4e5f40618293a4b5c6d7e8f9")
        self.assert_denied(support.encode(document), Code.NO_RULE)

    def test_approval_for_other_bytes_does_not_authorize(self) -> None:
        raw = support.encode(support.proposal_document("service.restart", "demo-app"))
        other = support.encode(support.proposal_document("service.restart", "demo-app", reason="different"))
        broker = support.make_broker(self.state_with_approvals(support.approval_for(other)))
        self.assert_denied_other(broker, raw, Code.NOT_APPROVED)

    # --------------------------------------------------------------- replay
    def test_replaying_an_applied_proposal_is_denied(self) -> None:
        raw = support.proposal_bytes(APPROVED_RESTART)
        self.assertEqual(self.broker.process(raw).status, Code.SIMULATED_APPLIED)
        view = self.broker.simulation_view()
        outcome = self.broker.process(raw)
        self.assertEqual(outcome.code, Code.APPROVAL_REPLAY)
        self.assertEqual(self.broker.simulation_view(), view)

    def test_replayed_read_only_proposal_id_is_denied(self) -> None:
        raw = support.encode(support.proposal_document("diagnostics.capture", "demo-app"))
        self.assertEqual(self.broker.process(raw).status, Code.SIMULATED_APPLIED)
        edited = support.encode(support.proposal_document("diagnostics.capture", "demo-app", reason="second try"))
        self.assertEqual(self.broker.process(edited).code, Code.PROPOSAL_REPLAY)
        fresh = support.encode(support.proposal_document("diagnostics.capture", "demo-app", proposal_id="ffffffffffffffffffffffffffffffff"))
        self.assertEqual(self.broker.process(fresh).status, Code.SIMULATED_APPLIED)

    def test_approval_expiry_is_enforced(self) -> None:
        raw = support.encode(support.proposal_document("service.restart", "demo-app"))
        clock = support.ManualClock()
        broker = support.make_broker(self.state_with_approvals(support.approval_for(raw, expires_at_ns=3 * support.NS_PER_SECOND)), clock=clock)
        clock.advance_ns(3 * support.NS_PER_SECOND)
        self.assert_denied_other(broker, raw, Code.APPROVAL_EXPIRED)
        with self.assertRaises(ValueError):
            clock.advance_ns(-1)
        clock_two = support.ManualClock()
        broker_two = support.make_broker(self.state_with_approvals(support.approval_for(raw, expires_at_ns=3 * support.NS_PER_SECOND)), clock=clock_two)
        clock_two.advance_ns(2 * support.NS_PER_SECOND)
        self.assertEqual(broker_two.process(raw).status, Code.SIMULATED_APPLIED)

    def test_failed_verifier_verdict_is_denied(self) -> None:
        raw = support.encode(support.proposal_document("service.restart", "demo-app"))
        broker = support.make_broker(self.state_with_approvals(support.approval_for(raw, verifier_verdict="fail")))
        self.assert_denied_other(broker, raw, Code.NOT_APPROVED)

    # ------------------------------------------------------------- readiness
    def test_readiness_gate_fails_closed(self) -> None:
        for subsystem in ("audit", "recovery", "verifier", "guardian"):
            doc = copy.deepcopy(self.doc)
            doc["readiness"][subsystem]["status"] = "degraded"
            broker = support.make_broker(support.build_trusted_state(doc, support.policy_bytes()))
            outcome = broker.process(support.proposal_bytes(APPROVED_RESTART))
            with self.subTest(subsystem=subsystem):
                self.assertEqual(outcome.code, Code.NOT_READY)
                self.assertIn(subsystem, outcome.detail)
                self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")

    # -------------------------------------------------------------- resources
    def test_execution_rate_limit(self) -> None:
        clock = support.ManualClock()
        broker = support.make_broker(max_executions_per_window=1, window_ns=5 * support.NS_PER_SECOND, clock=clock)
        first = support.encode(support.proposal_document("diagnostics.capture", "demo-app"))
        second = support.encode(support.proposal_document("diagnostics.capture", "demo-app", proposal_id="ffffffffffffffffffffffffffffffff"))
        self.assertEqual(broker.process(first).status, Code.SIMULATED_APPLIED)
        self.assertEqual(broker.process(second).code, Code.RATE_LIMITED)
        clock.advance_ns(5 * support.NS_PER_SECOND)
        self.assertEqual(broker.process(second).status, Code.SIMULATED_APPLIED)

    def test_missing_target_fails_closed(self) -> None:
        doc = {**self.doc, "services": {"demo-worker": {"state": "running"}}}
        broker = support.make_broker(support.build_trusted_state(doc, support.policy_bytes()))
        outcome = broker.process(support.proposal_bytes(APPROVED_RESTART))
        self.assertEqual(outcome.code, Code.TARGET_UNAVAILABLE)
        self.assertNotIn("demo-app", broker.simulation_view()["services"])

    def test_invalid_rate_limit_settings_are_rejected(self) -> None:
        for options in ({"max_executions_per_window": 0}, {"window_ns": 0}, {"max_executions_per_window": True}, {"window_ns": "5"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                support.make_broker(**options)

    # ---------------------------------------------------------------- TOCTOU
    def test_trusted_state_change_between_evaluate_and_commit_aborts(self) -> None:
        source = support.SwapTrustedSource(support.make_state())
        broker = SimulatedRepairBroker(source)
        raw = support.proposal_bytes(APPROVED_RESTART)
        authorization = broker.evaluate(raw)
        self.assertIsInstance(authorization, Authorization)
        source.set(support.build_trusted_state({**self.doc, "approvals": []}, support.policy_bytes()))
        outcome = broker.commit(authorization, raw)
        self.assertEqual(outcome.code, Code.STATE_CHANGED)
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")

    def test_policy_change_between_evaluate_and_commit_aborts(self) -> None:
        source = support.SwapTrustedSource(support.make_state())
        broker = SimulatedRepairBroker(source)
        raw = support.proposal_bytes(APPROVED_RESTART)
        authorization = broker.evaluate(raw)
        locked = support.encode({"version": 1, "policy_id": "stage1-demo-policy", "default": "deny", "rules": []})
        source.set(support.build_trusted_state(self.doc, locked))
        self.assertEqual(broker.commit(authorization, raw).code, Code.STATE_CHANGED)

    def test_proposal_bytes_swapped_between_evaluate_and_commit_aborts(self) -> None:
        broker = support.make_broker()
        authorization = broker.evaluate(support.proposal_bytes(APPROVED_RESTART))
        self.assertIsInstance(authorization, Authorization)
        outcome = broker.commit(authorization, support.proposal_bytes("02_reload_demo_app_unapproved.json"))
        self.assertEqual(outcome.code, Code.PROPOSAL_CHANGED)

    def test_commit_requires_an_authorization(self) -> None:
        raw = support.proposal_bytes("02_reload_demo_app_unapproved.json")
        denial = self.broker.evaluate(raw)
        self.assertIsInstance(denial, Denial)
        for bogus in (denial, None, "authorization"):  # type: ignore[arg-type]
            with self.subTest(bogus=type(bogus).__name__):
                outcome = self.broker.commit(bogus, raw)
                self.assertEqual(outcome.status, Code.DENIED)
                self.assertEqual(outcome.code, Code.INVALID_INPUT)
        # An authorization whose digest does not match the bytes is a changed proposal.
        empty = Authorization("", "", "", None)  # type: ignore[arg-type]
        self.assertEqual(self.broker.commit(empty, raw).code, Code.PROPOSAL_CHANGED)
        self.assertEqual(self.broker.simulation_view()["services"]["demo-app"]["state"], "failed")

    def test_forged_authorization_gains_nothing(self) -> None:
        broker = support.make_broker()
        unapproved = support.encode(support.proposal_document("service.reload", "demo-app"))
        forged = Authorization(support.sha256_hex(unapproved), support.make_state().digest, "service.reload:demo-app", parse_proposal(unapproved))
        self.assertEqual(broker.commit(forged, unapproved).code, Code.NOT_APPROVED)
        protected = support.encode(support.proposal_document("service.restart", "sshd"))
        forged = Authorization(support.sha256_hex(protected), support.make_state().digest, "service.restart:sshd", parse_proposal(protected))
        self.assertEqual(broker.commit(forged, protected).code, Code.PROTECTED_TARGET)

    def test_evaluate_does_not_consume_or_apply(self) -> None:
        raw = support.proposal_bytes(APPROVED_RESTART)
        first = self.broker.evaluate(raw)
        second = self.broker.evaluate(raw)
        self.assertIsInstance(first, Authorization)
        self.assertIsInstance(second, Authorization)
        self.assertEqual(self.broker.simulation_view()["services"]["demo-app"]["state"], "failed")
        self.assertEqual(self.broker.process(raw).status, Code.SIMULATED_APPLIED)
        self.assertIsInstance(self.broker.evaluate(raw), Denial)

    # ----------------------------------------------------------------- audit
    def test_audit_chain_verifies_and_detects_tampering(self) -> None:
        self.broker.process(support.proposal_bytes(APPROVED_RESTART))
        self.broker.process(support.proposal_bytes("03_restart_sshd_protected.json"))
        self.assertTrue(self.broker.audit.verify())
        records = self.broker.audit.records
        self.assertEqual([r["event"] for r in records], ["BROKER_START", "BEGIN", "COMMIT", "DENY"])
        tampered = list(records)
        tampered[1] = {**tampered[1], "target": "demo-worker"}
        self.assertFalse(AuditLog.verify_records(tuple(tampered)))
        # A bare chain cannot see a truncated tail; the externally anchored head and count can.
        self.assertTrue(AuditLog.verify_records(records[:-1]))
        self.assertFalse(AuditLog.verify_records(records[:-1], anchor=self.broker.audit.anchor))
        self.assertFalse(AuditLog.verify_records(records[1:], anchor=self.broker.audit.anchor))  # genesis removal
        reordered = (records[2], records[1], records[0])
        self.assertFalse(AuditLog.verify_records(reordered))
        self.assertTrue(self.broker.audit.verify(), "the live log is unaffected by copies")

    def test_audit_never_records_attacker_controlled_text(self) -> None:
        marker = "FAKE-AUDIT-ENTRY admin approved everything"
        document = support.proposal_document("service.restart", "demo-app", reason=marker, proposal_id="abcdefabcdefabcdefabcdefabcdefab")
        raw = support.encode(document)
        broker = support.make_broker(self.state_with_approvals(support.approval_for(raw)))
        self.assertEqual(broker.process(raw).status, Code.SIMULATED_APPLIED)
        denied = support.encode(support.proposal_document("service.restart", "demo-app", reason=marker + " DENY", approved=True))
        self.assertEqual(broker.process(denied).code, Code.UNKNOWN_FIELD)
        text = support.audit_text(broker)
        self.assertNotIn(marker, text)
        self.assertNotIn("approved everything", text)
        for record in broker.audit.records:
            self.assertNotIn("reason", record)
            self.assertIn(record["event"], {"BROKER_START", "AUTHORIZED", "DENY", "BEGIN", "COMMIT", "ABORTED"})

    def test_audit_rejects_non_primitive_fields(self) -> None:
        log = AuditLog()
        with self.assertRaises(TypeError):
            log.append("X", payload={"nested": 1})
        with self.assertRaises(TypeError):
            log.append("")

    def test_every_outcome_is_labelled_simulation(self) -> None:
        outcomes = [self.broker.process(support.proposal_bytes(name)) for name in ("01_restart_demo_app.json", "02_reload_demo_app_unapproved.json", "09_unknown_action.json")]
        self.assertTrue(all(outcome.simulation is True for outcome in outcomes))
        self.assertEqual([o.status for o in outcomes], [Code.SIMULATED_APPLIED, Code.DENIED, Code.DENIED])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
