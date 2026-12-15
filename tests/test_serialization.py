"""Regression tests for Stage 1B finding 1.

One transaction per process (check, commit, effect, replay bookkeeping, clock
and audit are serialized), input buffers are frozen once, the size is bounded
before hashing, a bad trusted snapshot or an unavailable audit log fails
closed, and action dispatch is exhaustive.
"""
from __future__ import annotations

import hashlib
import sys
import threading
from pathlib import Path
from types import MappingProxyType
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel import broker as broker_module  # noqa: E402
from sentinel.audit import AuditLog, AuditUnavailable  # noqa: E402
from sentinel.broker import EFFECTS, SimulatedRepairBroker  # noqa: E402
from sentinel.clock import ManualClock  # noqa: E402
from sentinel.codes import Code  # noqa: E402
from sentinel.jsonutil import MAX_DOCUMENT_BYTES  # noqa: E402
from sentinel.schema import ActionType, ProposalError, parse_proposal  # noqa: E402
from sentinel.trust import TrustError  # noqa: E402

APPROVED = "01_restart_demo_app.json"
THREADS = 32


class RaisingSource:
    def snapshot(self):
        raise RuntimeError("trusted store offline")


class GarbageSource:
    def __init__(self, value) -> None:
        self.value = value

    def snapshot(self):
        return self.value


class SwitchSource:
    """Returns a good snapshot until it is switched to another object (or an exception)."""

    def __init__(self, state) -> None:
        self.current = state

    def snapshot(self):
        if isinstance(self.current, Exception):
            raise self.current
        return self.current


class RecordingSink:
    """Audit sink that can be told to reject every record from the n-th one onwards."""

    def __init__(self) -> None:
        self.seen: list = []
        self.reject_from: int | None = None

    def __call__(self, record) -> None:
        if self.reject_from is not None and len(self.seen) + 1 >= self.reject_from:
            raise OSError("audit storage unavailable")
        self.seen.append(record)


def broker_with_sink(state=None, **options) -> tuple[SimulatedRepairBroker, RecordingSink]:
    sink = RecordingSink()
    broker = support.make_broker(state, audit=AuditLog(sink=sink), **options)
    return broker, sink


class SerializationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = support.proposal_bytes(APPROVED)

    def test_simultaneous_duplicate_requests_execute_once(self) -> None:
        broker = support.make_broker()
        start = threading.Barrier(THREADS)
        outcomes = [None] * THREADS

        def submit(index: int) -> None:
            start.wait()
            outcomes[index] = broker.process(self.raw)

        threads = [threading.Thread(target=submit, args=(index,)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        statuses = [outcome.status for outcome in outcomes]
        self.assertEqual(statuses.count(Code.SIMULATED_APPLIED), 1, statuses)
        self.assertEqual(statuses.count(Code.DENIED), THREADS - 1)
        self.assertEqual({outcome.code for outcome in outcomes if outcome.status == Code.DENIED}, {Code.APPROVAL_REPLAY})
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["incarnation"], 1)
        events = [record["event"] for record in broker.audit.records]
        self.assertEqual(events.count("COMMIT"), 1)
        self.assertEqual(events.count("BEGIN"), 1)
        self.assertTrue(broker.audit.verify())

    def test_simultaneous_mixed_requests_keep_every_invariant(self) -> None:
        broker = support.make_broker(max_executions_per_window=2)
        approved_restart = self.raw
        approved_restore = support.proposal_bytes("07_restore_config_baseline.json")
        denied = support.proposal_bytes("03_restart_sshd_protected.json")
        payloads = [approved_restart, approved_restore, denied] * 8
        start = threading.Barrier(len(payloads))
        outcomes = [None] * len(payloads)

        def submit(index: int, payload: bytes) -> None:
            start.wait()
            outcomes[index] = broker.process(payload)

        threads = [threading.Thread(target=submit, args=(index, payload)) for index, payload in enumerate(payloads)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        applied = [outcome for outcome in outcomes if outcome.status == Code.SIMULATED_APPLIED]
        self.assertEqual(len(applied), 2)  # the rate limit admits two effects in the window
        self.assertEqual(len({outcome.proposal_digest for outcome in applied}), 2)
        view = broker.simulation_view()
        self.assertEqual(view["services"]["demo-app"]["incarnation"], 1)
        self.assertTrue(broker.audit.verify())
        self.assertEqual([record["event"] for record in broker.audit.records].count("COMMIT"), 2)

    def test_mutable_input_is_frozen_once_before_digest_and_parse(self) -> None:
        buffer = bytearray(self.raw)
        outcome = support.make_broker().process(buffer)
        self.assertEqual(outcome.status, Code.SIMULATED_APPLIED)
        self.assertEqual(outcome.proposal_digest, support.sha256_hex(self.raw))
        buffer[:] = b"{}"  # mutating the caller's buffer afterwards changes nothing
        self.assertEqual(outcome.proposal_digest, support.sha256_hex(self.raw))
        self.assertEqual(parse_proposal(bytearray(self.raw)).digest, support.sha256_hex(self.raw))

    def test_oversized_input_is_rejected_before_hashing_or_copying(self) -> None:
        hashed_sizes: list[int] = []
        real_sha256 = hashlib.sha256

        def counting_sha256(data):
            hashed_sizes.append(len(data))
            return real_sha256(data)

        broker = support.make_broker()
        oversized = b"x" * (MAX_DOCUMENT_BYTES + 1)
        with mock.patch.object(broker_module.hashlib, "sha256", side_effect=counting_sha256):
            outcome = broker.process(oversized)
            with self.assertRaises(ProposalError) as caught:
                parse_proposal(oversized)
        self.assertEqual(outcome.code, Code.MALFORMED_PROPOSAL)
        self.assertEqual(caught.exception.code, Code.MALFORMED_PROPOSAL)
        self.assertTrue(hashed_sizes)  # the denial itself was audited
        self.assertLessEqual(max(hashed_sizes), 1024)  # only small audit records were hashed

        class LyingBuffer(bytearray):
            def __len__(self) -> int:  # pretends to be small
                return 10

        # A buffer subclass is not an accepted input type at all: exact types only.
        self.assertEqual(broker.process(LyingBuffer(oversized)).code, Code.INVALID_INPUT)

    def test_trusted_source_returning_garbage_fails_closed(self) -> None:
        for garbage in (None, "state", {}, 123, object(), MappingProxyType({})):
            with self.subTest(garbage=type(garbage).__name__):
                source = SwitchSource(support.make_state())
                broker = SimulatedRepairBroker(source, clock=ManualClock())
                source.current = garbage
                outcome = broker.process(self.raw)
                self.assertEqual(outcome.status, Code.DENIED)
                self.assertEqual(outcome.code, Code.TRUSTED_STATE_INVALID)
                self.assertTrue(outcome.audited)
                self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")
                self.assertIn(Code.TRUSTED_STATE_INVALID, [record.get("code") for record in broker.audit.records])

    def test_trusted_source_raising_fails_closed(self) -> None:
        source = SwitchSource(support.make_state())
        broker = SimulatedRepairBroker(source, clock=ManualClock())
        source.current = RuntimeError("store offline")
        outcome = broker.process(self.raw)
        self.assertEqual(outcome.code, Code.TRUSTED_STATE_UNAVAILABLE)
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")

    def test_tampered_snapshot_is_rejected_at_use_time(self) -> None:
        state = support.make_state()
        broker = support.make_broker(state)
        object.__setattr__(state, "label", "forged-label")
        self.assertEqual(broker.process(self.raw).code, Code.TRUSTED_STATE_INVALID)

        state = support.make_state()
        broker = support.make_broker(state)
        object.__setattr__(state, "approvals", MappingProxyType({}))
        self.assertEqual(broker.process(self.raw).code, Code.TRUSTED_STATE_INVALID)

        state = support.make_state()
        broker = support.make_broker(state)
        object.__setattr__(state.policy, "digest", "0" * 64)
        self.assertEqual(broker.process(self.raw).code, Code.TRUSTED_STATE_INVALID)

        state = support.make_state()
        broker = support.make_broker(state)
        object.__setattr__(state.readiness["guardian"], "status", "ready")
        object.__setattr__(state.readiness["guardian"], "evidence_id", "forged")
        self.assertEqual(broker.process(self.raw).code, Code.TRUSTED_STATE_INVALID)

    def test_constructor_refuses_an_unusable_snapshot(self) -> None:
        for source in (GarbageSource(None), GarbageSource({}), RaisingSource()):
            with self.subTest(source=type(source).__name__), self.assertRaises(TrustError):
                SimulatedRepairBroker(source, clock=ManualClock())
        tampered = support.make_state()
        object.__setattr__(tampered, "services", MappingProxyType({}))
        with self.assertRaises(TrustError):
            support.make_broker(tampered)


class AuditFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = support.proposal_bytes(APPROVED)

    def test_unavailable_audit_means_no_effect_and_stays_closed(self) -> None:
        broker, sink = broker_with_sink()
        records_before = len(broker.audit.records)
        sink.reject_from = records_before + 1  # the BEGIN record of the first effect
        outcome = broker.process(self.raw)
        self.assertEqual(outcome.status, Code.DENIED)
        self.assertEqual(outcome.code, Code.AUDIT_UNAVAILABLE)
        self.assertFalse(outcome.audited)
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")
        self.assertFalse(broker.audit.healthy)
        sink.reject_from = None  # even if storage recovers, the broker stays closed until an administrator intervenes
        again = broker.process(support.encode(support.proposal_document("diagnostics.capture", "demo-app")))
        self.assertEqual(again.code, Code.AUDIT_UNAVAILABLE)
        self.assertEqual(again.status, Code.DENIED)
        self.assertFalse(broker.audit.healthy)
        denied = broker.process(b"not json")
        self.assertEqual(denied.status, Code.DENIED)
        self.assertFalse(denied.audited)
        self.assertIn("not audited", denied.detail)

    def test_audit_failure_at_commit_rolls_back_the_effect(self) -> None:
        broker, sink = broker_with_sink()
        sink.reject_from = 3  # BROKER_START=1, BEGIN=2, COMMIT=3 is rejected
        outcome = broker.process(self.raw)
        self.assertEqual(outcome.code, Code.AUDIT_UNAVAILABLE)
        view = broker.simulation_view()
        self.assertEqual(view["services"]["demo-app"]["state"], "failed")
        self.assertEqual(view["services"]["demo-app"]["incarnation"], 0)
        events = [record["event"] for record in broker.audit.records]
        self.assertEqual(events, ["BROKER_START", "BEGIN"])  # the journal shows an aborted transaction

    def test_effects_are_journalled_begin_then_commit(self) -> None:
        broker, sink = broker_with_sink()
        self.assertEqual(broker.process(self.raw).status, Code.SIMULATED_APPLIED)
        events = [record["event"] for record in sink.seen]
        self.assertEqual(events, ["BROKER_START", "BEGIN", "COMMIT"])
        begin = sink.seen[1]
        commit = sink.seen[2]
        self.assertEqual((begin["action_type"], begin["target"]), ("service.restart", "demo-app"))
        self.assertEqual(begin["proposal_digest"], support.sha256_hex(self.raw))
        self.assertEqual(begin["clock_ns"], 0)
        self.assertEqual(commit["clock_ns"], 0)
        self.assertNotIn("reason", begin)

    def test_audit_log_becomes_sticky_unavailable_when_its_sink_fails(self) -> None:
        def failing_sink(record) -> None:
            raise OSError("full")

        log = AuditLog(sink=failing_sink)
        self.assertTrue(log.healthy)
        with self.assertRaises(AuditUnavailable):
            log.append("Y")
        self.assertFalse(log.healthy)
        with self.assertRaises(AuditUnavailable):
            log.append("Z")  # sticky: later records are refused without consulting the sink
        self.assertEqual(log.records, ())
        plain = AuditLog()
        plain.append("Y")
        self.assertTrue(plain.healthy)




class DispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = support.proposal_bytes(APPROVED)

    def test_effect_table_covers_exactly_the_action_types(self) -> None:
        self.assertEqual(set(EFFECTS), {member.value for member in ActionType})
        self.assertEqual(len(EFFECTS), len(ActionType))
        for effect in EFFECTS.values():
            self.assertTrue(callable(effect))

    def test_action_without_effect_can_never_be_applied(self) -> None:
        broker = support.make_broker()
        without_restart = MappingProxyType(
            {key: effect for key, effect in EFFECTS.items() if key != ActionType.SERVICE_RESTART.value}
        )
        with mock.patch.object(broker_module, "EFFECTS", without_restart):
            outcome = broker.process(self.raw)
        self.assertEqual(outcome.status, Code.DENIED)
        self.assertEqual(outcome.code, Code.UNKNOWN_ACTION)
        self.assertTrue(outcome.audited)
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")
        self.assertIn(Code.UNKNOWN_ACTION, [record.get("code") for record in broker.audit.records])

    def test_effect_failure_is_rolled_back_and_audited(self) -> None:
        broker = support.make_broker()
        baseline = broker.simulation_view()

        def failing_effect(simulation, proposal):
            simulation.restart(proposal.target)  # mutate first, so rollback is observable
            raise RuntimeError("simulated effect failed")

        broken = MappingProxyType({**EFFECTS, ActionType.SERVICE_RESTART.value: failing_effect})
        with mock.patch.object(broker_module, "EFFECTS", broken):
            outcome = broker.process(self.raw)
        self.assertEqual(outcome.status, Code.DENIED)
        self.assertEqual(outcome.code, Code.EFFECT_FAILED)
        self.assertTrue(outcome.audited)
        self.assertEqual(broker.simulation_view(), baseline)
        events = [record["event"] for record in broker.audit.records]
        self.assertEqual(events, ["BROKER_START", "BEGIN", "ABORTED", "DENY"])
        self.assertTrue(broker.audit.verify())

    def test_denial_output_is_bounded_and_control_free(self) -> None:
        broker = support.make_broker()
        hostile = "x" * 5000 + "\n\x1b[31mFAKE LINE\x00"
        with mock.patch.object(
            broker_module,
            "parse_proposal",
            side_effect=ProposalError(Code.MALFORMED_PROPOSAL, hostile),
        ):
            outcome = broker.process(b"{}")
            evaluated = broker.evaluate(b"{}")
        self.assertLessEqual(len(outcome.detail), broker_module.MAX_DENIAL_DETAIL_CHARS)
        self.assertNotIn("\n", outcome.detail)
        self.assertNotIn("\x1b", outcome.detail)
        self.assertNotIn("\x00", outcome.detail)
        self.assertTrue(outcome.detail.endswith("..."))
        self.assertTrue(outcome.audited)
        self.assertLessEqual(len(evaluated.detail), broker_module.MAX_DENIAL_DETAIL_CHARS)
        self.assertNotIn("\n", evaluated.detail)
        self.assertNotIn("\x1b", evaluated.detail)
        self.assertNotIn("\x00", evaluated.detail)
        self.assertTrue(evaluated.detail.endswith("..."))
        self.assertNotIn("FAKE LINE", support.audit_text(broker))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
