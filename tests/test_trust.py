"""Trusted state: simulation labelling, evidence, immutability and approval binding."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.trust import (  # noqa: E402
    SUBSYSTEMS,
    StaticTrustedSource,
    TrustError,
    build_trusted_state,
    load_trusted_state,
    trusted_state_intact,
)


class TrustedStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = support.state_document()
        self.policy_raw = support.policy_bytes()

    def build(self, **overrides):
        return build_trusted_state({**self.doc, **overrides}, self.policy_raw)

    def assert_invalid(self, doc) -> None:
        with self.assertRaises(TrustError):
            build_trusted_state(doc, self.policy_raw)

    def test_fixture_state_loads(self) -> None:
        state = load_trusted_state(support.FIXTURES_ROOT)
        self.assertEqual(state.label, "SYNTHETIC-TRUSTED-TEST-STATE")
        self.assertEqual(len(state.digest), 64)
        self.assertEqual(set(state.readiness), set(SUBSYSTEMS))
        self.assertEqual(len(state.approvals), 2)
        self.assertEqual(state.services["demo-app"]["state"], "failed")
        self.assertEqual(state.policy.policy_id, "stage1-demo-policy")

    def test_rejects_state_that_claims_real_authority(self) -> None:
        for value in (False, "true", 1, None):
            with self.subTest(simulation=value), self.assertRaises(TrustError):
                self.build(simulation=value)
        doc = copy.deepcopy(self.doc)
        del doc["simulation"]
        self.assert_invalid(doc)

    def test_rejects_evidence_that_claims_real_verification(self) -> None:
        doc = copy.deepcopy(self.doc)
        doc["readiness"]["audit"]["simulated"] = False
        self.assert_invalid(doc)
        doc = copy.deepcopy(self.doc)
        del doc["readiness"]["verifier"]["simulated"]
        self.assert_invalid(doc)

    def test_rejects_missing_or_unknown_subsystem(self) -> None:
        doc = copy.deepcopy(self.doc)
        del doc["readiness"]["guardian"]
        self.assert_invalid(doc)
        doc = copy.deepcopy(self.doc)
        doc["readiness"]["extra"] = {"status": "ready", "simulated": True, "evidence_id": "x"}
        self.assert_invalid(doc)
        doc = copy.deepcopy(self.doc)
        doc["readiness"] = []
        self.assert_invalid(doc)

    def test_rejects_invalid_status_values(self) -> None:
        for status in ("ok", "READY", True, None):
            with self.subTest(status=status), self.assertRaises(TrustError):
                self.build(readiness={**self.doc["readiness"], "guardian": {"status": status, "simulated": True, "evidence_id": "x"}})

    def test_rejects_approvals_that_are_not_simulated_or_malformed(self) -> None:
        good = self.doc["approvals"][0]
        for broken in (
            {**good, "simulated": False},
            {**good, "proposal_digest": "abc"},
            {**good, "proposal_digest": good["proposal_digest"].upper()},
            {**good, "expires_at_ns": True},
            {**good, "expires_at_ns": -1},
            {**good, "expires_at_ns": 1.5},
            {**good, "verifier_verdict": "maybe"},
            {**good, "approved_by": ""},
            {key: value for key, value in good.items() if key != "verifier_verdict"},
            {**good, "extra": 1},
        ):
            with self.subTest(broken=broken), self.assertRaises(TrustError):
                self.build(approvals=[broken])
        self.assert_invalid({**self.doc, "approvals": [good, good]})  # duplicate digest
        self.assert_invalid({**self.doc, "approvals": {}})

    def test_rejects_unknown_or_missing_top_level_fields(self) -> None:
        self.assert_invalid({**self.doc, "privileged": True})
        self.assert_invalid({key: value for key, value in self.doc.items() if key != "services"})

    def test_rejects_invalid_policy_reference(self) -> None:
        for name in ("../policy.json", "/etc/passwd", "policy", "Policy.json", "sub/policy.json", None, 1):
            with self.subTest(name=name), self.assertRaises(TrustError):
                self.build(policy_file=name)

    def test_rejects_invalid_policy_content(self) -> None:
        bad_policy = support.encode({"version": 1, "policy_id": "x", "default": "deny", "rules": [{"action": "service.restart", "target": "sshd", "approval": "required"}]})
        with self.assertRaises(TrustError):
            build_trusted_state(self.doc, bad_policy)
        with self.assertRaises(TrustError):
            build_trusted_state(self.doc, b"not json")

    def test_rejects_protected_or_invalid_services(self) -> None:
        for services in ({"sshd": {"state": "running"}}, {"demo-app": {"state": "stopped"}}, {"demo-app": {}}, {"demo-app": {"state": "running", "extra": 1}}, {"../x": {"state": "running"}}, []):
            with self.subTest(services=services), self.assertRaises(TrustError):
                self.build(services=services)

    def test_digest_tracks_content(self) -> None:
        base = self.build()
        self.assertEqual(self.build().digest, base.digest)
        other = self.build(services={"demo-app": {"state": "running"}})
        self.assertNotEqual(other.digest, base.digest)
        other_policy = build_trusted_state(self.doc, support.encode({"version": 1, "policy_id": "x", "default": "deny", "rules": []}))
        self.assertNotEqual(other_policy.digest, base.digest)

    def test_trusted_state_is_immutable(self) -> None:
        state = self.build()
        with self.assertRaises(TypeError):
            state.approvals["x"] = None  # type: ignore[index]
        with self.assertRaises(TypeError):
            state.services["demo-app"]["state"] = "running"  # type: ignore[index]
        with self.assertRaises(TypeError):
            state.readiness["audit"] = None  # type: ignore[index]
        with self.assertRaises(AttributeError):
            state.label = "other"  # type: ignore[misc]

    def test_sources_return_snapshots(self) -> None:
        state = self.build()
        self.assertIs(StaticTrustedSource(state).snapshot(), state)
        swap = support.SwapTrustedSource(state)
        self.assertIs(swap.snapshot(), state)
        other = self.build(approvals=[])
        swap.set(other)
        self.assertIs(swap.snapshot(), other)

    def test_load_trusted_state_refuses_symlinked_policy(self) -> None:
        sandbox = support.Sandbox()
        try:
            sandbox.write("state.json", support.encode(self.doc))
            sandbox.write("../outside/policy.json", support.policy_bytes())
            (sandbox.root / "policy.json").symlink_to(sandbox.outside / "policy.json")
            with self.assertRaises(TrustError):
                load_trusted_state(sandbox.root)
        finally:
            sandbox.cleanup()

    def test_load_trusted_state_refuses_non_simulation_state_file(self) -> None:
        sandbox = support.Sandbox()
        try:
            sandbox.write("state.json", support.encode({**self.doc, "simulation": False}))
            sandbox.write("policy.json", support.policy_bytes())
            with self.assertRaises(TrustError):
                load_trusted_state(sandbox.root)
        finally:
            sandbox.cleanup()


class StrictFieldTypeTests(unittest.TestCase):
    """Stage 1B finding 5: wrong-type and unhashable values are TrustError, never an incidental TypeError."""

    def setUp(self) -> None:
        self.doc = support.state_document()

    def build(self, document):
        return support.build_trusted_state(document, support.policy_bytes())

    def assert_trust_error(self, document, where: str) -> None:
        with self.assertRaises(TrustError) as caught:
            self.build(document)
        self.assertNotIsInstance(caught.exception, TypeError, where)
        self.assertLess(len(str(caught.exception)), 300, "trust errors must be bounded")

    def test_unhashable_values_in_every_scalar_field_are_rejected(self) -> None:
        approval = self.doc["approvals"][0]
        for field in ("verifier_verdict", "approved_by", "proposal_digest", "expires_at_ns", "simulated"):
            for value in ([], {}):
                with self.subTest(field=field, value=value):
                    self.assert_trust_error({**self.doc, "approvals": [{**approval, field: value}]}, field)
        for field, value in (("status", []), ("status", {}), ("evidence_id", []), ("simulated", [])):
            with self.subTest(field=field, value=value):
                readiness = copy.deepcopy(self.doc["readiness"])
                readiness["verifier"][field] = value
                self.assert_trust_error({**self.doc, "readiness": readiness}, field)
        for value in ([], {}, [["running"]]):
            with self.subTest(services=value):
                self.assert_trust_error({**self.doc, "services": {"demo-app": {"state": value}}}, "services")

    def test_wrong_containers_and_nested_structures_are_rejected(self) -> None:
        for broken in (
            {**self.doc, "approvals": [[]]},
            {**self.doc, "approvals": [[["x"]]]},
            {**self.doc, "readiness": {"audit": [[[[[]]]]]}},
            {**self.doc, "services": {"demo-app": [[{"state": "running"}]]}},
            {**self.doc, "label": []},
            {**self.doc, "policy_file": {}},
            {**self.doc, "simulation": []},
        ):
            with self.subTest(broken=str(broken)[:60]):
                self.assert_trust_error(broken, "container")

    def test_trusted_state_intact_accepts_valid_snapshots(self) -> None:
        self.assertTrue(trusted_state_intact(support.make_state()))
        self.assertTrue(trusted_state_intact(support.load_trusted_state(support.FIXTURES_ROOT)))

    def test_trusted_state_intact_rejects_tampered_snapshots(self) -> None:
        state = support.make_state()
        self.assertTrue(trusted_state_intact(state))
        object.__setattr__(state, "label", "changed")
        self.assertFalse(trusted_state_intact(state))
        state = support.make_state()
        object.__setattr__(state, "digest", "0" * 64)
        self.assertFalse(trusted_state_intact(state))
        state = support.make_state()
        object.__setattr__(state.policy, "policy_id", "changed")
        self.assertFalse(trusted_state_intact(state))

    def test_trusted_state_intact_rejects_wrong_types(self) -> None:
        for value in (None, {}, "state", 1, [], object()):
            with self.subTest(value=type(value).__name__):
                self.assertFalse(trusted_state_intact(value))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
