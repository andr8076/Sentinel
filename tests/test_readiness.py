"""Readiness gate: audit, recovery, verifier and guardian must all be ready; fail closed."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.codes import Code  # noqa: E402
from sentinel.readiness import check_readiness  # noqa: E402
from sentinel.trust import SUBSYSTEMS  # noqa: E402


class _ExplodingMapping:
    def __getitem__(self, key):
        raise RuntimeError("evidence store unavailable")


class _BrokenState:
    """Stand-in for a trusted state whose evidence store fails."""

    readiness = _ExplodingMapping()


class ReadinessTests(unittest.TestCase):
    def test_fixture_state_is_ready(self) -> None:
        report = check_readiness(support.make_state())
        self.assertTrue(report.ready)
        self.assertEqual(report.failed, ())
        self.assertEqual(set(report.statuses), set(SUBSYSTEMS))
        self.assertTrue(report.simulated)

    def test_every_subsystem_is_required(self) -> None:
        doc = support.state_document()
        for subsystem in SUBSYSTEMS:
            degraded = copy.deepcopy(doc)
            degraded["readiness"][subsystem]["status"] = "degraded"
            report = check_readiness(build_state(degraded))
            with self.subTest(subsystem=subsystem):
                self.assertFalse(report.ready)
                self.assertEqual(report.failed, (subsystem,))

    def test_report_is_labelled_as_simulation(self) -> None:
        report = check_readiness(support.make_state())
        self.assertTrue(report.simulated)
        with self.assertRaises(TypeError):
            report.statuses["x"] = "ready"  # type: ignore[index]

    def test_fails_closed_when_evidence_store_fails(self) -> None:
        report = check_readiness(_BrokenState())  # type: ignore[arg-type]
        self.assertFalse(report.ready)
        self.assertEqual(report.failed, SUBSYSTEMS)
        self.assertEqual(dict(report.statuses), {})

    def test_readiness_is_derived_from_trusted_state_only(self) -> None:
        # A proposal cannot influence readiness: the claim is an unknown field and is rejected.
        doc = support.state_document()
        doc["readiness"]["guardian"]["status"] = "degraded"
        broker = support.make_broker(build_state(doc))
        document = support.proposal_document("service.restart", "demo-app")
        document["readiness"] = {name: "ready" for name in SUBSYSTEMS}
        outcome = broker.process(support.encode(document))
        self.assertEqual(outcome.code, Code.UNKNOWN_FIELD)
        self.assertFalse(check_readiness(build_state(doc)).ready)

    def test_status_values_outside_the_closed_set_are_rejected_at_load(self) -> None:
        doc = support.state_document()
        doc["readiness"]["audit"]["status"] = "ready!"
        with self.assertRaises(ValueError):
            build_state(doc)


def build_state(doc):
    return support.build_trusted_state(doc, support.policy_bytes())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
