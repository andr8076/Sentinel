"""Regression tests for Stage 1B finding 3: time comes from an injected clock, never from requests.

Before Stage 1B the broker advanced a logical tick on every request, so an
attacker could refill the rate-limit budget or wait out an approval simply by
sending denials.  Time now comes from an injected clock that only the trusted
harness advances.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.broker import SimulatedRepairBroker  # noqa: E402
from sentinel.clock import NS_PER_MINUTE, NS_PER_SECOND, ManualClock  # noqa: E402
from sentinel.codes import Code  # noqa: E402

FLOOD = 2000


class BrokenClock:
    """Clock stub with a scripted reading."""

    def __init__(self, readings) -> None:
        self.readings = list(readings)
        self.calls = 0

    def now_ns(self):
        self.calls += 1
        reading = self.readings.pop(0)
        if isinstance(reading, Exception):
            raise reading
        return reading


def diagnostics(proposal_id: str) -> bytes:
    return support.encode(support.proposal_document("diagnostics.capture", "demo-app", proposal_id=proposal_id))


class ClockTests(unittest.TestCase):
    def test_requests_do_not_advance_the_clock(self) -> None:
        clock = ManualClock()
        broker = support.make_broker(clock=clock)
        payloads = [
            b"",
            b"{",
            b"[]",
            support.proposal_bytes("02_reload_demo_app_unapproved.json"),
            support.proposal_bytes("03_restart_sshd_protected.json"),
            support.proposal_bytes("09_unknown_action.json"),
        ]
        for index in range(FLOOD):
            self.assertEqual(broker.process(payloads[index % len(payloads)]).status, Code.DENIED)
        self.assertEqual(clock.now_ns(), 0)
        self.assertEqual(broker.last_clock_ns, 0)

    def test_flood_of_denied_requests_does_not_replenish_rate_limit_budget(self) -> None:
        clock = ManualClock()
        broker = support.make_broker(clock=clock, max_executions_per_window=1, window_ns=10 * NS_PER_SECOND)
        self.assertEqual(broker.process(diagnostics("0" * 31 + "1")).status, Code.SIMULATED_APPLIED)
        denied = support.proposal_bytes("02_reload_demo_app_unapproved.json")
        for _ in range(FLOOD):
            broker.process(denied)
        self.assertEqual(broker.process(diagnostics("0" * 31 + "2")).code, Code.RATE_LIMITED)
        clock.advance_ns(10 * NS_PER_SECOND - 1)  # one nanosecond short: still limited
        self.assertEqual(broker.process(diagnostics("0" * 31 + "2")).code, Code.RATE_LIMITED)
        clock.advance_ns(1)  # only now does the window close
        self.assertEqual(broker.process(diagnostics("0" * 31 + "2")).status, Code.SIMULATED_APPLIED)

    def test_flood_of_denied_requests_does_not_expire_approvals(self) -> None:
        raw = support.encode(support.proposal_document("service.restart", "demo-app"))
        state = support.make_state(approvals=[support.approval_for(raw, expires_at_ns=60 * NS_PER_SECOND)])
        clock = ManualClock()
        broker = support.make_broker(state, clock=clock)
        denied = b"{}"
        for _ in range(FLOOD):
            broker.process(denied)
        self.assertEqual(broker.process(raw).status, Code.SIMULATED_APPLIED)

        clock_late = ManualClock()
        late = support.make_broker(state, clock=clock_late)
        clock_late.advance_ns(60 * NS_PER_SECOND)
        self.assertEqual(late.process(raw).code, Code.APPROVAL_EXPIRED)

    def test_default_clock_never_moves(self) -> None:
        broker = SimulatedRepairBroker(support.StaticTrustedSource(support.make_state()))
        self.assertEqual(broker.process(diagnostics("0" * 31 + "1")).status, Code.SIMULATED_APPLIED)
        for _ in range(FLOOD):
            broker.process(b"{}")
        self.assertEqual(broker.clock.now_ns(), 0)

    def test_clock_moving_backwards_fails_closed(self) -> None:
        raw = support.proposal_bytes("01_restart_demo_app.json")
        clock = BrokenClock([0, 5 * NS_PER_SECOND, 1 * NS_PER_SECOND, 6 * NS_PER_SECOND])
        broker = support.make_broker(clock=clock)
        self.assertEqual(broker.process(diagnostics("0" * 31 + "1")).status, Code.SIMULATED_APPLIED)
        self.assertEqual(broker.process(b"{}").code, Code.MISSING_FIELD)
        backwards = broker.process(raw)
        self.assertEqual(backwards.code, Code.CLOCK_INVALID)
        self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")
        self.assertTrue(backwards.audited)
        self.assertEqual(broker.process(raw).status, Code.SIMULATED_APPLIED)  # a later valid reading resumes service

    def test_broken_clock_fails_closed(self) -> None:
        raw = support.proposal_bytes("01_restart_demo_app.json")
        for reading in (RuntimeError("clock lost"), True, -1, 1.0, "0", None):
            with self.subTest(reading=repr(reading)):
                broker = support.make_broker(clock=BrokenClock([reading]))
                outcome = broker.process(raw)
                self.assertEqual(outcome.status, Code.DENIED)
                self.assertEqual(outcome.code, Code.CLOCK_INVALID)
                self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")

    def test_manual_clock_validates_its_arguments(self) -> None:
        with self.assertRaises(ValueError):
            ManualClock(-1)
        with self.assertRaises(ValueError):
            ManualClock(True)
        clock = ManualClock()
        for bad in (0, -1, 1.5, "1", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                clock.advance_ns(bad)
        clock.advance_ns(NS_PER_MINUTE)
        self.assertEqual(clock.now_ns(), NS_PER_MINUTE)

    def test_broker_exposes_no_way_to_change_time(self) -> None:
        broker = support.make_broker(clock=ManualClock())
        self.assertFalse([name for name in dir(broker) if name.startswith("advance") or "tick" in name])
        self.assertIs(broker.clock, broker.clock)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
