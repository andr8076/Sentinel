"""Typed proposal schema: unknown fields, type confusion and path-like targets are rejected."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.codes import Code  # noqa: E402
from sentinel.schema import (  # noqa: E402
    AUTO_APPROVABLE_ACTIONS,
    MUTATING_ACTIONS,
    PROTECTED_TARGET_IDS,
    ProposalError,
    parse_proposal,
    sha256_hex,
)


def raw_proposal(**overrides) -> bytes:
    return support.encode(support.proposal_document("service.restart", "demo-app", **overrides))


def assert_rejected(test: unittest.TestCase, raw: bytes, code: str) -> None:
    with test.assertRaises(ProposalError) as caught:
        parse_proposal(raw)
    test.assertEqual(caught.exception.code, code, caught.exception.detail)


class ProposalParsingTests(unittest.TestCase):
    def test_valid_proposal_parses_and_is_bound_to_its_bytes(self) -> None:
        raw = raw_proposal()
        proposal = parse_proposal(raw)
        self.assertEqual(proposal.action_type, "service.restart")
        self.assertEqual(proposal.target, "demo-app")
        self.assertEqual(dict(proposal.params), {})
        self.assertEqual(proposal.digest, sha256_hex(raw))
        self.assertEqual(proposal.proposal_id, "0123456789abcdef0123456789abcdef")

    def test_valid_config_restore_requires_snapshot(self) -> None:
        raw = support.encode(support.proposal_document("config.restore", "demo-app", {"snapshot": "baseline"}))
        self.assertEqual(dict(parse_proposal(raw).params), {"snapshot": "baseline"})

    def test_rejects_unknown_top_level_fields(self) -> None:
        for extra in ({"approved": True}, {"readiness": {"guardian": "ready"}}, {"role": "admin"}, {"sudo": True}):
            with self.subTest(extra=extra):
                assert_rejected(self, raw_proposal(**extra), Code.UNKNOWN_FIELD)

    def test_rejects_unknown_action_fields(self) -> None:
        document = support.proposal_document("service.restart", "demo-app")
        document["action"]["run_as"] = "root"
        assert_rejected(self, support.encode(document), Code.UNKNOWN_FIELD)

    def test_rejects_missing_fields(self) -> None:
        base = support.proposal_document("service.restart", "demo-app")
        for missing in ("proposal_id", "action", "reason"):
            document = {key: value for key, value in base.items() if key != missing}
            with self.subTest(missing=missing):
                assert_rejected(self, support.encode(document), Code.MISSING_FIELD)
        action = {key: value for key, value in base["action"].items() if key != "target"}
        assert_rejected(self, support.encode({**base, "action": action}), Code.MISSING_FIELD)

    def test_rejects_type_confusion(self) -> None:
        for document in (
            support.proposal_document("service.restart", 123),
            support.proposal_document("service.restart", True),
            support.proposal_document("service.restart", ["demo-app"]),
            support.proposal_document("service.restart", None),
            support.proposal_document("service.restart", "demo-app", params={"timeout_s": True}),
            support.proposal_document("service.restart", "demo-app", params={"timeout_s": {"nested": 1}}),
            {"proposal_id": "0123456789abcdef0123456789abcdef", "action": "service.restart", "reason": "x"},
        ):
            with self.subTest(document=document):
                assert_rejected(self, support.encode(document), Code.INVALID_TYPE)
        for params in ([], None, "x"):
            document = support.proposal_document("service.restart", "demo-app")
            document["action"]["params"] = params
            with self.subTest(params=params):
                assert_rejected(self, support.encode(document), Code.INVALID_TYPE)
        # a float cannot even be decoded: strict JSON rejects it before typing
        assert_rejected(
            self,
            support.encode(support.proposal_document("service.restart", "demo-app", params={"timeout_s": 1.5})),
            Code.MALFORMED_PROPOSAL,
        )

    def test_rejects_path_like_and_grammar_violating_targets(self) -> None:
        for target in (
            "../etc", "..", "/etc", "demo/app", "demo\\app", "demo/..", "demo-app/", "", "demo app",
            "Demo-App", "demo_app", "demo.app", "demo app ", "demo-app\n", "demo-app\x00", "é",
            "a" * 65, "-demo", "demo-app;rm -rf /", "$(id)", "`id`",
        ):
            with self.subTest(target=target):
                assert_rejected(self, support.encode(support.proposal_document("service.restart", target)), Code.INVALID_VALUE)

    def test_rejects_invalid_proposal_ids(self) -> None:
        for proposal_id in ("", "0123456789abcdef0123456789abcde", "0123456789ABCDEF0123456789ABCDEF", "01234567-89ab-cdef-0123-456789abcdef", "../../etc", "0123456789abcdef0123456789abcdeg"):
            with self.subTest(proposal_id=proposal_id):
                assert_rejected(self, raw_proposal(proposal_id=proposal_id), Code.INVALID_VALUE)

    def test_rejects_control_characters_and_surrogates_in_reason(self) -> None:
        for reason in ("line1\nline2", "tab\there", "nul\x00", "del\x7f", "c1\u0085", "surrogate\ud800"):
            with self.subTest(reason=repr(reason)):
                document = support.proposal_document("service.restart", "demo-app")
                document["reason"] = reason
                assert_rejected(self, support.encode(document), Code.INVALID_VALUE)
        # the same holds for a raw escape sequence rather than a Python literal
        raw = b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "x\\u000a"}'
        assert_rejected(self, raw, Code.INVALID_VALUE)
        raw = b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "\\ud800"}'
        assert_rejected(self, raw, Code.INVALID_VALUE)

    def test_rejects_empty_or_oversized_reason(self) -> None:
        assert_rejected(self, raw_proposal(reason=""), Code.INVALID_VALUE)
        assert_rejected(self, raw_proposal(reason="x" * 513), Code.INVALID_VALUE)
        parse_proposal(raw_proposal(reason="x" * 512))  # the limit itself is fine

    def test_config_restore_params_are_exact(self) -> None:
        assert_rejected(self, support.encode(support.proposal_document("config.restore", "demo-app")), Code.MISSING_FIELD)
        assert_rejected(
            self,
            support.encode(support.proposal_document("config.restore", "demo-app", {"snapshot": "baseline", "force": True})),
            Code.UNKNOWN_FIELD,
        )
        for snapshot in ("../baseline", "/baseline", "Base", "", "baseline\x00"):
            with self.subTest(snapshot=snapshot):
                assert_rejected(
                    self,
                    support.encode(support.proposal_document("config.restore", "demo-app", {"snapshot": snapshot})),
                    Code.INVALID_VALUE,
                )

    def test_unknown_actions_are_rejected_at_parse_time(self) -> None:
        expected = {
            "shell.exec": Code.UNKNOWN_ACTION,
            "package.install": Code.UNKNOWN_ACTION,
            "file.write": Code.UNKNOWN_ACTION,
            "service": Code.UNKNOWN_ACTION,
            "SERVICE.RESTART": Code.INVALID_VALUE,
            "service.restart ": Code.INVALID_VALUE,
            "": Code.INVALID_VALUE,
            "service.restart;rm": Code.INVALID_VALUE,
        }
        for action, code in expected.items():
            with self.subTest(action=action):
                assert_rejected(self, support.encode(support.proposal_document(action, "demo-app")), code)

    def test_action_types_form_a_closed_set(self) -> None:
        from sentinel.schema import ActionType

        self.assertEqual(AUTO_APPROVABLE_ACTIONS, {ActionType.DIAGNOSTICS_CAPTURE})
        self.assertFalse(MUTATING_ACTIONS & AUTO_APPROVABLE_ACTIONS)
        self.assertEqual(len(MUTATING_ACTIONS), 3)
        self.assertTrue({"systemd", "sshd", "sudo", "sentinel"} <= PROTECTED_TARGET_IDS)

    def test_rejects_non_bytes_input(self) -> None:
        for bad in ('{"a": 1}', None, 1, memoryview(b"{}")):
            with self.subTest(bad=bad), self.assertRaises(ProposalError) as caught:
                parse_proposal(bad)
            self.assertEqual(caught.exception.code, Code.INVALID_INPUT)

    def test_malformed_json_is_reported_as_malformed_proposal(self) -> None:
        for raw in (b"", b"{", b"[]", b'{"a": 1, "a": 2}', b'{"a": NaN}', b"\xff"):
            with self.subTest(raw=raw):
                assert_rejected(self, raw, Code.MALFORMED_PROPOSAL)

    def test_rejection_messages_never_echo_field_names(self) -> None:
        for raw in (raw_proposal(approved=True), raw_proposal(run_as="root"), raw_proposal(x="SECRET-MARKER")):
            with self.assertRaises(ProposalError) as caught:
                parse_proposal(raw)
            message = str(caught.exception)
            self.assertNotIn("SECRET-MARKER", message)
            self.assertNotIn("run_as", message)
            self.assertNotIn("approved", message)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
