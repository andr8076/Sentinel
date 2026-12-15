"""Administrator policy and the default-deny evaluator.

The policy is *trusted* input: in production it is owned by root, loaded only
by the privileged component, and immutable to the broker and to the AI.  Stage
1 models it as a strict JSON document that is validated eagerly; a policy that
is malformed, or that tries to allow anything protected or unsafe, fails to
load, which leaves the system with no policy and therefore no allowed actions.

The evaluator, :func:`decide`, is total: it never raises for hostile input and
returns a :class:`Decision` whose default is deny.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from .codes import Code
from .jsonutil import StrictJsonError, canonical_json, loads_strict
from .schema import (
    AUTO_APPROVABLE_ACTIONS,
    PROTECTED_TARGET_IDS,
    SNAPSHOT_ID,
    TARGET_ID,
    ActionType,
    is_action_type,
)

POLICY_VERSION = 1
APPROVAL_REQUIRED = "required"
APPROVAL_AUTO = "auto"
MAX_RULES = 256
MAX_SNAPSHOTS = 16
_POLICY_FIELDS = frozenset({"version", "policy_id", "default", "rules"})
_RULE_FIELDS = frozenset({"action", "target", "approval"})


class PolicyError(ValueError):
    """The administrator policy is invalid; the system must fail closed."""


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    action_type: str
    target: str
    approval: str
    snapshots: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Policy:
    policy_id: str
    digest: str
    rules: Mapping[tuple[str, str], Rule]

    def lookup(self, action_type: str, target: str) -> Rule | None:
        try:
            return self.rules.get((action_type, target))
        except TypeError:  # unhashable input
            return None


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    code: str
    rule_id: str | None = None


def _deny(code: str) -> Decision:
    return Decision(False, code)


def _allow(rule: Rule) -> Decision:
    return Decision(True, Code.ALLOWED, rule.rule_id)


def _fields(value: Any, expected: frozenset[str], where: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise PolicyError(f"{where} must be an object")
    unknown = sorted(set(value) - expected)
    missing = sorted(expected - set(value))
    if unknown or missing:
        raise PolicyError(f"{where} fields mismatch (unknown={unknown}, missing={missing})")
    return value


def _identifier(value: Any, where: str, pattern: re.Pattern[str] = TARGET_ID) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        raise PolicyError(f"{where} must match the identifier grammar")
    return value


def _rule_from_document(item: Any, index: int) -> Rule:
    where = f"rules[{index}]"
    if type(item) is not dict:
        raise PolicyError(f"{where} must be an object")
    action_type = item.get("action")
    if not is_action_type(action_type):
        raise PolicyError(f"{where} names an unknown action")
    expected = _RULE_FIELDS | {"snapshots"} if action_type == ActionType.CONFIG_RESTORE.value else _RULE_FIELDS
    rule = _fields(item, expected, where)
    target = _identifier(rule["target"], f"{where}.target")
    if target in PROTECTED_TARGET_IDS:
        raise PolicyError(f"{where} would allow an action on protected target {target!r}")
    approval = rule["approval"]
    if type(approval) is not str or approval not in (APPROVAL_REQUIRED, APPROVAL_AUTO):
        raise PolicyError(f"{where}.approval must be 'required' or 'auto'")
    if approval == APPROVAL_AUTO and action_type not in AUTO_APPROVABLE_ACTIONS:
        raise PolicyError(f"{where}: automatic approval is only permitted for read-only actions")
    snapshots: tuple[str, ...] = ()
    if action_type == ActionType.CONFIG_RESTORE.value:
        listed = rule["snapshots"]
        if type(listed) is not list or not listed or len(listed) > MAX_SNAPSHOTS:
            raise PolicyError(f"{where}.snapshots must be a non-empty list for config.restore")
        snapshots = tuple(_identifier(entry, f"{where}.snapshots", SNAPSHOT_ID) for entry in listed)
        if len(set(snapshots)) != len(snapshots):
            raise PolicyError(f"{where}.snapshots contains duplicates")
    return Rule(f"{action_type}:{target}", action_type, target, approval, snapshots)


def _normalised(policy_id: str, rules: Mapping[tuple[str, str], Rule]) -> dict[str, Any]:
    return {
        "version": POLICY_VERSION,
        "policy_id": policy_id,
        "default": "deny",
        "rules": [
            {"action": rule.action_type, "target": rule.target, "approval": rule.approval, "snapshots": list(rule.snapshots)}
            for rule in sorted(rules.values(), key=lambda r: (r.action_type, r.target))
        ],
    }


def _policy_from_document(document: Any) -> Policy:
    doc = _fields(document, _POLICY_FIELDS, "policy")
    if type(doc["version"]) is not int or doc["version"] != POLICY_VERSION:
        raise PolicyError("unsupported policy version")
    policy_id = _identifier(doc["policy_id"], "policy_id")
    if doc["default"] != "deny":
        raise PolicyError("policy default must be 'deny'")
    listed = doc["rules"]
    if type(listed) is not list or len(listed) > MAX_RULES:
        raise PolicyError("rules must be a list of at most 256 entries")
    rules: dict[tuple[str, str], Rule] = {}
    for index, item in enumerate(listed):
        rule = _rule_from_document(item, index)
        key = (rule.action_type, rule.target)
        if key in rules:
            raise PolicyError(f"duplicate rule for {rule.action_type} on {rule.target!r}")
        rules[key] = rule
    frozen = MappingProxyType(rules)
    digest = hashlib.sha256(canonical_json(_normalised(policy_id, frozen))).hexdigest()
    return Policy(policy_id, digest, frozen)


def policy_from_document(document: Any) -> Policy:
    """Validate a decoded policy document and compute its canonical digest.

    Raises :class:`PolicyError` for every problem, including wrong containers
    and unhashable values that would otherwise surface as another exception.
    """
    try:
        return _policy_from_document(document)
    except PolicyError:
        raise
    except Exception as exc:
        raise PolicyError(f"policy malformed ({type(exc).__name__})") from None


def policy_is_intact(policy: Any) -> bool:
    """True when ``policy`` is a :class:`Policy` whose rules still match its digest.

    Recomputes the digest from the policy's own (immutable) rules and re-checks
    the field types and grammar; used by the broker on every trusted snapshot.
    Any exception counts as "not intact".
    """
    try:
        if (
            not isinstance(policy, Policy)
            or type(policy.policy_id) is not str
            or not TARGET_ID.fullmatch(policy.policy_id)
            or type(policy.digest) is not str
            or not isinstance(policy.rules, Mapping)
            or len(policy.rules) > MAX_RULES
        ):
            return False
        for key, rule in policy.rules.items():
            if type(key) is not tuple or len(key) != 2:
                return False
            action_type, target = key
            if type(action_type) is not str or type(target) is not str:
                return False
            if not is_action_type(action_type):
                return False
            if target in PROTECTED_TARGET_IDS or not TARGET_ID.fullmatch(target):
                return False
            if not isinstance(rule, Rule):
                return False
            if rule.rule_id != f"{action_type}:{target}" or rule.action_type != action_type or rule.target != target:
                return False
            if type(rule.approval) is not str or rule.approval not in (APPROVAL_REQUIRED, APPROVAL_AUTO):
                return False
            if rule.approval == APPROVAL_AUTO and action_type not in AUTO_APPROVABLE_ACTIONS:
                return False
            if type(rule.snapshots) is not tuple:
                return False
            if action_type == ActionType.CONFIG_RESTORE.value:
                if not 1 <= len(rule.snapshots) <= MAX_SNAPSHOTS:
                    return False
                for snapshot in rule.snapshots:
                    if type(snapshot) is not str or not SNAPSHOT_ID.fullmatch(snapshot):
                        return False
                if len(set(rule.snapshots)) != len(rule.snapshots):
                    return False
            elif rule.snapshots != ():
                return False
        return hashlib.sha256(canonical_json(_normalised(policy.policy_id, policy.rules))).hexdigest() == policy.digest
    except Exception:
        return False


def load_policy(raw: bytes | bytearray) -> Policy:
    """Strictly decode and validate administrator policy bytes."""
    try:
        document = loads_strict(raw)
    except StrictJsonError as exc:
        raise PolicyError(f"policy is not strict JSON: {exc}") from None
    return policy_from_document(document)


def decide(policy: Any, action_type: Any, target: Any, params: Any) -> Decision:
    """Default-deny evaluation of raw, untrusted values against ``policy``."""
    try:
        if not isinstance(policy, Policy):
            return _deny(Code.EVALUATOR_ERROR)
        if type(action_type) is not str or type(target) is not str or not isinstance(params, Mapping):
            return _deny(Code.INVALID_INPUT)
        if not is_action_type(action_type):
            return _deny(Code.UNKNOWN_ACTION)
        if not TARGET_ID.fullmatch(target):
            return _deny(Code.INVALID_TARGET)
        if target in PROTECTED_TARGET_IDS:
            return _deny(Code.PROTECTED_TARGET)
        rule = policy.lookup(action_type, target)
        if rule is None:
            return _deny(Code.NO_RULE)
        if rule.action_type == ActionType.CONFIG_RESTORE.value:
            if set(params) != {"snapshot"}:
                return _deny(Code.PARAMS_NOT_ALLOWED)
            snapshot = params["snapshot"]
            if type(snapshot) is not str or snapshot not in rule.snapshots:
                return _deny(Code.SNAPSHOT_NOT_ALLOWED)
        elif params:
            return _deny(Code.PARAMS_NOT_ALLOWED)
        return _allow(rule)
    except Exception:  # never let hostile input break the deny-by-default contract
        return _deny(Code.EVALUATOR_ERROR)
