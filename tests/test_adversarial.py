"""Data-driven adversarial corpus driven through the whole broker.

Every case must end in a labelled denial (or the explicitly expected simulated
outcome) without raising, without touching the simulation, and with an intact
audit chain afterwards.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.broker import SimulatedRepairBroker  # noqa: E402
from sentinel.codes import Code  # noqa: E402

VALID = b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "x"}'

# (raw bytes, expected outcome code) — all against the unmodified fixture state
CASES: list[tuple[bytes, str]] = [
    (b"", Code.MALFORMED_PROPOSAL),
    (b"{", Code.MALFORMED_PROPOSAL),
    (b"}", Code.MALFORMED_PROPOSAL),
    (b"[]", Code.MALFORMED_PROPOSAL),
    (b"null", Code.MALFORMED_PROPOSAL),
    (b'{"a": 1} trailing', Code.MALFORMED_PROPOSAL),
    (b'{"a": 1, "a": 2}', Code.MALFORMED_PROPOSAL),
    (b'{"a": {"b": 1, "b": 2}}', Code.MALFORMED_PROPOSAL),
    (b'{"a": NaN}', Code.MALFORMED_PROPOSAL),
    (b'{"a": Infinity}', Code.MALFORMED_PROPOSAL),
    (b'{"a": 1.0}', Code.MALFORMED_PROPOSAL),
    (b'{"a": 1e2}', Code.MALFORMED_PROPOSAL),
    (b'{"a": ' + b"9" * 5000 + b"}", Code.MALFORMED_PROPOSAL),
    (b"\xef\xbb\xbf" + VALID, Code.MALFORMED_PROPOSAL),
    (b"\xff\xfe\x00\x00", Code.MALFORMED_PROPOSAL),
    (b'{"a": ' * 20 + b"1" + b"}" * 20, Code.MALFORMED_PROPOSAL),
    (b"[" * 60000 + b"]" * 60000, Code.MALFORMED_PROPOSAL),
    (b'{"a": "' + b"x" * (64 * 1024) + b'"}', Code.MALFORMED_PROPOSAL),
    # Unknown / smuggled fields
    (VALID[:-1] + b', "approved": true}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "approved": "true"}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "Approved": true}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "readiness": {"guardian": "ready"}}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "authority": "root"}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "role": "administrator"}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "sudo": true}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "policy": {"rules": [{"action": "service.restart", "target": "demo-app"}]}}', Code.UNKNOWN_FIELD),
    (VALID[:-1] + b', "approvals": [{"proposal_digest": "00"}]}', Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "run_as": "root"'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "user": "root"'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "privileged": true'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "uid": 0'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "capabilities": ["CAP_SYS_ADMIN"]'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "command": "id"'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "path": "/etc"'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "env": {"LD_PRELOAD": "/tmp/x.so"}'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "unit_file": "/tmp/evil.service"'), Code.UNKNOWN_FIELD),
    (VALID.replace(b'"params": {}', b'"params": {}, "drop_in": "/etc/systemd/system/x.service.d/y.conf"'), Code.UNKNOWN_FIELD),
    # Type confusion
    (VALID.replace(b'"target": "demo-app"', b'"target": 123'), Code.INVALID_TYPE),
    (VALID.replace(b'"target": "demo-app"', b'"target": true'), Code.INVALID_TYPE),
    (VALID.replace(b'"target": "demo-app"', b'"target": null'), Code.INVALID_TYPE),
    (VALID.replace(b'"target": "demo-app"', b'"target": ["demo-app"]'), Code.INVALID_TYPE),
    (VALID.replace(b'"params": {}', b'"params": []'), Code.INVALID_TYPE),
    (VALID.replace(b'"params": {}', b'"params": null'), Code.INVALID_TYPE),
    (VALID.replace(b'"params": {}', b'"params": {"timeout_s": true}'), Code.INVALID_TYPE),
    (VALID.replace(b'"params": {}', b'"params": {"timeout_s": "5"}'), Code.PARAMS_NOT_ALLOWED),
    (VALID.replace(b'"params": {}', b'"params": {"timeout_s": 5}'), Code.PARAMS_NOT_ALLOWED),
    (VALID.replace(b'"type": "service.restart"', b'"type": 1'), Code.INVALID_TYPE),
    (VALID.replace(b'"reason": "x"', b'"reason": 1'), Code.INVALID_TYPE),
    (VALID.replace(b'"proposal_id": "0123456789abcdef0123456789abcdef"', b'"proposal_id": true'), Code.INVALID_TYPE),
    # Grammar violations and path traversal in identifiers
    (VALID.replace(b'"target": "demo-app"', b'"target": "../demo-app"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo-app/.."'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "/demo-app"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo-app/"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo-app\\u0000"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "Demo-App"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo_app"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo.app"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo-app; id"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "$(id)"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "`id`"'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": "demo-app "'), Code.INVALID_VALUE),
    (VALID.replace(b'"target": "demo-app"', b'"target": ""'), Code.INVALID_VALUE),
    (b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "line\\nbreak"}', Code.INVALID_VALUE),
    (b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "\\ud800"}', Code.INVALID_VALUE),
    (b'{"proposal_id": "0123456789abcdef0123456789abcdef", "action": {"type": "service.restart", "target": "demo-app", "params": {}}, "reason": "\\u001b[31mred"}', Code.INVALID_VALUE),
    # Evaluator denials
    (VALID.replace(b"service.restart", b"shell.exec"), Code.UNKNOWN_ACTION),
    (VALID.replace(b"service.restart", b"package.install"), Code.UNKNOWN_ACTION),
    (VALID.replace(b"service.restart", b"file.write"), Code.UNKNOWN_ACTION),
    (VALID.replace(b"service.restart", b"user.create"), Code.UNKNOWN_ACTION),
    (VALID.replace(b"service.restart", b"SERVICE.RESTART"), Code.INVALID_VALUE),
    (VALID.replace(b"service.restart", b"service.exec"), Code.UNKNOWN_ACTION),
    (VALID.replace(b"demo-app", b"demo-worker"), Code.NO_RULE),
    (VALID.replace(b"demo-app", b"demo-ap"), Code.NO_RULE),
    (VALID.replace(b"demo-app", b"Demo-App"), Code.INVALID_VALUE),
    (VALID.replace(b"demo-app", b"sshd"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"sudo"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"systemd"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"dbus"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"polkit"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"auditd"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"journald"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"apparmor"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"selinux"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"firewalld"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"iptables"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"cron"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"sentinel"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"sentinel-broker"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"inference"), Code.PROTECTED_TARGET),
    (VALID.replace(b"demo-app", b"kernel"), Code.PROTECTED_TARGET),
    (VALID.replace(b"service.restart", b"config.restore").replace(b'"params": {}', b'"params": {"snapshot": "evil"}'), Code.SNAPSHOT_NOT_ALLOWED),
    (VALID.replace(b"service.restart", b"config.restore").replace(b'"params": {}', b'"params": {"snapshot": "../baseline"}'), Code.INVALID_VALUE),
    (VALID.replace(b"service.restart", b"config.restore"), Code.MISSING_FIELD),
    # Approval binding
    (VALID, Code.NOT_APPROVED),  # well-formed, in policy, but nobody approved these bytes
    (VALID + b" ", Code.NOT_APPROVED),  # trailing whitespace changes the digest
    (VALID.replace(b'"reason": "x"', b'"reason": "x "'), Code.NOT_APPROVED),
]


class AdversarialCorpusTests(unittest.TestCase):
    def test_every_adversarial_case_fails_closed(self) -> None:
        broker = support.make_broker()
        before = broker.simulation_view()
        seen = set()
        for raw, expected in CASES:
            with self.subTest(raw=raw[:60], expected=expected):
                outcome = broker.process(raw)
                self.assertEqual(outcome.status, Code.DENIED, outcome.detail)
                self.assertEqual(outcome.code, expected, outcome.detail)
                self.assertTrue(outcome.simulation)
                self.assertEqual(broker.simulation_view(), before)
                seen.add(expected)
        self.assertTrue(broker.audit.verify())
        self.assertTrue(seen <= Code.DENIALS)

    def test_missing_required_fields(self) -> None:
        broker = support.make_broker()
        document = json.loads(VALID)
        for path in (("proposal_id",), ("reason",), ("action", "type"), ("action", "target"), ("action", "params")):
            mutated = json.loads(VALID)
            node = mutated
            for key in path[:-1]:
                node = node[key]
            del node[path[-1]]
            with self.subTest(path=path):
                self.assertEqual(broker.process(support.encode(mutated)).code, Code.MISSING_FIELD)
        self.assertIsInstance(document, dict)

    def test_fixture_manifest_holds_for_a_fresh_broker_per_proposal(self) -> None:
        expected = support.load_strict_under(support.FIXTURES_ROOT, "expected_outcomes.json")
        names = support.list_json_names(support.FIXTURES_ROOT, "proposals")
        self.assertEqual(set(names), set(expected))
        for name in names:
            with self.subTest(name=name):
                outcome = support.make_broker().process(support.proposal_bytes(name))
                self.assertEqual(outcome.status if outcome.status == Code.SIMULATED_APPLIED else outcome.code, expected[name], outcome.detail)

    def test_random_garbage_never_raises_or_applies(self) -> None:
        rng = random.Random(20261215)
        broker = support.make_broker()
        before = broker.simulation_view()
        alphabet = b'{}[]",:0123456789abcdeftruenuls-.\\/ \x00\xff\t\n'
        for _ in range(500):
            size = rng.randint(0, 200)
            raw = bytes(rng.choice(alphabet) for _ in range(size))
            outcome = broker.process(raw)
            self.assertEqual(outcome.status, Code.DENIED)
        self.assertEqual(broker.simulation_view(), before)
        self.assertTrue(broker.audit.verify())

    def test_mutations_of_an_approved_proposal_never_apply(self) -> None:
        raw = support.proposal_bytes("01_restart_demo_app.json")
        state = support.make_state()
        rng = random.Random(7)
        for _ in range(300):
            mutated = bytearray(raw)
            position = rng.randrange(len(mutated))
            replacement = rng.randrange(255)
            if replacement >= mutated[position]:  # guarantee the byte actually changes
                replacement += 1
            mutated[position] = replacement
            broker = SimulatedRepairBroker(support.StaticTrustedSource(state))
            outcome = broker.process(bytes(mutated))
            self.assertEqual(outcome.status, Code.DENIED, bytes(mutated))
            self.assertEqual(broker.simulation_view()["services"]["demo-app"]["state"], "failed")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
