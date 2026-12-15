"""Administrator policy loading and the default-deny evaluator."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.codes import Code  # noqa: E402
from sentinel.jsonutil import StrictJsonError  # noqa: E402
from sentinel.policy import PolicyError, decide, load_policy, policy_is_intact  # noqa: E402
from sentinel.schema import PROTECTED_TARGET_IDS  # noqa: E402


def rule(action: str, target: str, approval: str = "required", **extra) -> dict:
    return {"action": action, "target": target, "approval": approval, **extra}


def document(rules: list[dict], **overrides) -> dict:
    doc = {"version": 1, "policy_id": "test-policy", "default": "deny", "rules": rules}
    doc.update(overrides)
    return doc


class Hostile:
    """Object that raises on any comparison, hashing or iteration."""

    def __eq__(self, other):  # type: ignore[override]
        raise RuntimeError("hostile __eq__")

    def __hash__(self):  # type: ignore[override]
        raise RuntimeError("hostile __hash__")

    def __len__(self):  # type: ignore[override]
        raise RuntimeError("hostile __len__")

    def __iter__(self):  # type: ignore[override]
        raise RuntimeError("hostile __iter__")


class PolicyLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = support.load_strict_under(support.FIXTURES_ROOT, "policy.json")
        self.policy = load_policy(support.policy_bytes())

    def assert_invalid(self, doc) -> None:
        with self.assertRaises(PolicyError):
            load_policy(support.encode(doc))

    def test_fixture_policy_loads(self) -> None:
        self.assertEqual(self.policy.policy_id, "stage1-demo-policy")
        self.assertEqual(len(self.policy.rules), 4)
        self.assertEqual(len(self.policy.digest), 64)
        self.assertIn("config.restore:demo-app", {r.rule_id for r in self.policy.rules.values()})

    def test_empty_policy_loads_and_denies_everything(self) -> None:
        policy = load_policy(support.encode(document([])))
        self.assertEqual(len(policy.rules), 0)
        self.assertFalse(decide(policy, "service.restart", "demo-app", {}).allowed)

    def test_rejects_lenient_default(self) -> None:
        for default in ("allow", "ALLOW", True, None):
            with self.subTest(default=default):
                self.assert_invalid(document([rule("service.restart", "demo-app")], default=default))

    def test_rejects_unknown_or_missing_top_level_fields(self) -> None:
        self.assert_invalid({**self.doc, "allow_shell": True})
        self.assert_invalid({key: value for key, value in self.doc.items() if key != "rules"})

    def test_rejects_rule_for_protected_infrastructure(self) -> None:
        for target in ("sshd", "sudo", "systemd", "sentinel", "auditd", "apparmor"):
            with self.subTest(target=target):
                self.assert_invalid(document([rule("service.restart", target)]))
        self.assert_invalid(document([rule("config.restore", "polkit", snapshots=["baseline"])]))

    def test_rejects_automatic_approval_for_mutating_actions(self) -> None:
        for action in ("service.restart", "service.reload", "config.restore"):
            with self.subTest(action=action):
                self.assert_invalid(document([rule(action, "demo-app", approval="auto", **({"snapshots": ["baseline"]} if action == "config.restore" else {}))]))

    def test_rejects_unknown_action_and_bad_approval(self) -> None:
        self.assert_invalid(document([rule("shell.exec", "demo-app")]))
        self.assert_invalid(document([rule("service.restart", "demo-app", approval="yes")]))
        self.assert_invalid(document([rule("service.restart", "demo-app", approval=True)]))

    def test_rejects_duplicate_rules(self) -> None:
        self.assert_invalid(document([rule("service.restart", "demo-app"), rule("service.restart", "demo-app")]))

    def test_rejects_malformed_snapshot_lists(self) -> None:
        self.assert_invalid(document([rule("config.restore", "demo-app")]))  # missing
        self.assert_invalid(document([rule("config.restore", "demo-app", snapshots=[])]))
        self.assert_invalid(document([rule("config.restore", "demo-app", snapshots=["a", "a"])]))
        self.assert_invalid(document([rule("config.restore", "demo-app", snapshots=["../etc"])]))
        self.assert_invalid(document([rule("config.restore", "demo-app", snapshots="baseline")]))
        self.assert_invalid(document([rule("service.restart", "demo-app", snapshots=["baseline"])]))

    def test_rejects_type_confusion_in_version_and_rules(self) -> None:
        self.assert_invalid(document([rule("service.restart", "demo-app")], version=True))
        self.assert_invalid(document([rule("service.restart", "demo-app")], version=2))
        self.assert_invalid(document({"action": "service.restart"}))  # rules not a list
        self.assert_invalid(document(["service.restart"]))
        self.assert_invalid(document([{"action": "service.restart", "target": "demo-app"}]))

    def test_rejects_non_strict_json(self) -> None:
        with self.assertRaises(PolicyError):
            load_policy(b'{"version": 1, "version": 1}')
        with self.assertRaises(PolicyError):
            load_policy(b"[]")
        with self.assertRaises(PolicyError):
            load_policy(b'{"version": 1, "policy_id": "x", "default": "deny", "rules": [], "rules": []}')

    def test_policy_objects_are_immutable(self) -> None:
        with self.assertRaises(TypeError):
            self.policy.rules[("service.restart", "x")] = None  # type: ignore[index]
        with self.assertRaises(AttributeError):  # FrozenInstanceError
            self.policy.policy_id = "other"  # type: ignore[misc]

    def test_policy_digest_is_canonical(self) -> None:
        reversed_rules = copy.deepcopy(self.doc)
        reversed_rules["rules"].reverse()
        self.assertEqual(load_policy(support.encode(reversed_rules)).digest, self.policy.digest)
        changed = copy.deepcopy(self.doc)
        changed["rules"].pop()
        self.assertNotEqual(load_policy(support.encode(changed)).digest, self.policy.digest)

    def test_rejects_unhashable_and_wrong_type_values_without_type_error(self) -> None:
        for item in (
            {"action": "service.restart", "target": "demo-app", "approval": []},
            {"action": "service.restart", "target": "demo-app", "approval": {}},
            {"action": [], "target": "demo-app", "approval": "required"},
            {"action": "service.restart", "target": {}, "approval": "required"},
            {"action": "config.restore", "target": "demo-app", "approval": "required", "snapshots": [{}]},
            {"action": "config.restore", "target": "demo-app", "approval": "required", "snapshots": [[["baseline"]]]},
        ):
            with self.subTest(item=str(item)):
                with self.assertRaises(PolicyError) as caught:
                    load_policy(support.encode(document([item])))
                self.assertNotIsInstance(caught.exception, TypeError)
                self.assertLess(len(str(caught.exception)), 300)
        for top_level in ({"default": []}, {"version": []}, {"policy_id": {}}, {"rules": [[]]}, {"rules": {}}):
            with self.subTest(top_level=top_level), self.assertRaises(PolicyError) as caught:
                load_policy(support.encode({**document([]), **top_level}))
            self.assertNotIsInstance(caught.exception, TypeError)

    def test_policy_is_intact_detects_tampering(self) -> None:
        policy = load_policy(support.policy_bytes())
        self.assertTrue(policy_is_intact(policy))
        self.assertFalse(policy_is_intact("policy"))
        self.assertFalse(policy_is_intact(None))
        object.__setattr__(policy, "policy_id", "changed")
        self.assertFalse(policy_is_intact(policy))

    def test_decoded_policy_is_revalidated_not_trusted(self) -> None:
        # A document that bypassed load_policy is still checked by policy_from_document
        from sentinel.policy import policy_from_document

        with self.assertRaises(PolicyError):
            policy_from_document(document([rule("service.restart", "sshd")]))


class DecideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(support.policy_bytes())
        self.empty = load_policy(support.encode(document([])))

    def test_allows_only_exact_action_and_target(self) -> None:
        decision = decide(self.policy, "service.restart", "demo-app", {})
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.code, Code.ALLOWED)
        self.assertEqual(decision.rule_id, "service.restart:demo-app")
        self.assertTrue(decide(self.policy, "config.restore", "demo-app", {"snapshot": "last-known-good"}).allowed)

    def test_default_deny_with_empty_policy(self) -> None:
        for action in ("service.restart", "service.reload", "config.restore", "diagnostics.capture"):
            decision = decide(self.empty, action, "demo-app", {})
            self.assertFalse(decision.allowed, action)
            self.assertEqual(decision.code, Code.NO_RULE)

    def test_deny_is_case_sensitive_and_whitespace_sensitive(self) -> None:
        for action, target in (("SERVICE.RESTART", "demo-app"), ("service.restart", "Demo-App"), ("service.restart", "demo-app "), ("service.restart", " demo-app"), ("service.restart ", "demo-app")):
            with self.subTest(action=action, target=target):
                self.assertFalse(decide(self.policy, action, target, {}).allowed)

    def test_deny_unknown_action(self) -> None:
        for action in ("shell.exec", "package.install", "file.write", "service.restart\x00", "servicerestart"):
            with self.subTest(action=action):
                self.assertEqual(decide(self.policy, action, "demo-app", {}).code, Code.UNKNOWN_ACTION)

    def test_deny_path_traversal_and_grammar_violations_in_target(self) -> None:
        for target in ("../demo-app", "demo-app/..", "/demo-app", "demo/app", "demo-app/", "..", "", "demo-app\x00", "demo-app\n", "a" * 200):
            with self.subTest(target=target):
                self.assertEqual(decide(self.policy, "service.restart", target, {}).code, Code.INVALID_TARGET)

    def test_deny_protected_infrastructure_regardless_of_rules(self) -> None:
        for target in sorted(PROTECTED_TARGET_IDS):
            with self.subTest(target=target):
                self.assertEqual(decide(self.policy, "service.restart", target, {}).code, Code.PROTECTED_TARGET)
                self.assertEqual(decide(self.policy, "config.restore", target, {"snapshot": "baseline"}).code, Code.PROTECTED_TARGET)

    def test_deny_unlisted_target(self) -> None:
        self.assertEqual(decide(self.policy, "service.restart", "demo-worker", {}).code, Code.NO_RULE)
        self.assertEqual(decide(self.policy, "service.restart", "demo-ap", {}).code, Code.NO_RULE)
        self.assertEqual(decide(self.policy, "diagnostics.capture", "demo-worker", {}).code, Code.NO_RULE)

    def test_deny_any_parameter_on_parameterless_actions(self) -> None:
        for params in ({"user": "root"}, {"timeout_s": 5}, {"run_as": "root", "privileged": 1}, {"snapshot": "baseline"}):
            with self.subTest(params=params):
                self.assertEqual(decide(self.policy, "service.restart", "demo-app", params).code, Code.PARAMS_NOT_ALLOWED)
        self.assertEqual(decide(self.policy, "diagnostics.capture", "demo-app", {"full": 1}).code, Code.PARAMS_NOT_ALLOWED)

    def test_deny_disallowed_or_mistyped_snapshot(self) -> None:
        for params in ({"snapshot": "evil"}, {"snapshot": "../baseline"}, {"snapshot": 1}, {"snapshot": True}, {}, {"snapshot": "baseline", "force": 1}):
            with self.subTest(params=params):
                self.assertFalse(decide(self.policy, "config.restore", "demo-app", params).allowed)
        self.assertEqual(decide(self.policy, "config.restore", "demo-app", {"snapshot": "evil"}).code, Code.SNAPSHOT_NOT_ALLOWED)

    def test_read_only_params_are_mapping_only(self) -> None:
        for params in ([], "snapshot=baseline", None, 1, b""):
            with self.subTest(params=params):
                self.assertEqual(decide(self.policy, "config.restore", "demo-app", params).code, Code.INVALID_INPUT)

    def test_evaluator_is_total_for_hostile_input(self) -> None:
        hostile = Hostile()
        for bad in (None, 1, True, [], b"x", "", hostile, "x" * 100000, 1e308):
            with self.subTest(bad=type(bad).__name__):
                for decision in (
                    decide(self.policy, bad, bad, bad),
                    decide(self.policy, "service.restart", bad, {}),
                    decide(self.policy, "service.restart", "demo-app", bad),
                    decide(self.policy, bad, "demo-app", {"snapshot": hostile}),
                ):
                    self.assertFalse(decision.allowed)
                    self.assertIn(decision.code, Code.DENIALS)
        self.assertEqual(decide(self.policy, "service.restart", "demo-app", {"x": hostile}).code, Code.PARAMS_NOT_ALLOWED)

    def test_evaluator_fails_closed_without_a_real_policy(self) -> None:
        for fake in (None, "policy", {}, self.policy.rules, Hostile()):
            with self.subTest(fake=type(fake).__name__):
                self.assertEqual(decide(fake, "service.restart", "demo-app", {}).code, Code.EVALUATOR_ERROR)

    def test_decision_has_no_default_allow(self) -> None:
        from sentinel.policy import Decision

        self.assertFalse(Decision(False, Code.NO_RULE).allowed)
        self.assertIsNone(Decision(False, Code.NO_RULE).rule_id)

    def test_load_policy_rejects_non_bytes(self) -> None:
        for bad in (None, "{}", 1):
            with self.subTest(bad=bad), self.assertRaises((PolicyError, StrictJsonError)):
                load_policy(bad)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
