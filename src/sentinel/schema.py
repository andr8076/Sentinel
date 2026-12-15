"""Typed action model and strict proposal schema.

A proposal is untrusted input (it comes from the AI or whatever transports its
output).  Parsing is *total*: every rejection is a :class:`ProposalError` with a
stable code, never an exception that escapes.  Every field is allowlisted and
typed exactly; there is deliberately no field for paths, commands, users,
privileges, approvals or readiness claims.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping

from .codes import Code
from . import jsonutil
from .jsonutil import StrictJsonError, loads_strict

MAX_TEXT_CHARS = 512

#: Infrastructure that no policy rule may ever target.  Any action aimed at
#: these identifiers is denied even if an administrator mistakenly writes a
#: rule for it (the policy loader refuses such a rule outright).
PROTECTED_TARGET_IDS = frozenset(
    {
        "systemd", "pid1", "dbus", "polkit", "sudo", "su", "sshd", "auditd",
        "journald", "rsyslog", "apparmor", "selinux", "firewalld", "iptables",
        "nftables", "ufw", "cron", "crond", "atd", "networking", "resolved",
        "timesyncd", "chrony", "grub", "kernel", "kmod", "cryptsetup", "lvm",
        "mdadm", "fstab", "sentinel", "sentinel-broker", "sentinel-verifier",
        "sentinel-guardian", "sentinel-audit", "inference", "gpu-inference",
    }
)

TARGET_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SNAPSHOT_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
PROPOSAL_ID = re.compile(r"[a-f0-9]{32}")
PARAM_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}")
#: Control characters (C0/C1) and lone surrogates are never valid in any string field.
_FORBIDDEN_CHARS = re.compile(r"[\u0000-\u001f\u007f-\u009f\ud800-\udfff]")


class ActionType(str, Enum):
    """Closed set of operations. Values are the only action names ever accepted."""

    SERVICE_RESTART = "service.restart"
    SERVICE_RELOAD = "service.reload"
    CONFIG_RESTORE = "config.restore"
    DIAGNOSTICS_CAPTURE = "diagnostics.capture"


MUTATING_ACTIONS = frozenset(
    {ActionType.SERVICE_RESTART, ActionType.SERVICE_RELOAD, ActionType.CONFIG_RESTORE}
)
#: Read-only actions that an administrator *may* configure for automatic approval.
AUTO_APPROVABLE_ACTIONS = frozenset({ActionType.DIAGNOSTICS_CAPTURE})


def is_action_type(value: Any) -> bool:
    return type(value) is str and value in {member.value for member in ActionType}


class ProposalError(ValueError):
    """A proposal was rejected before any policy decision was attempted."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class Proposal:
    """Validated, untrusted proposal. ``digest`` is SHA-256 of the exact raw bytes."""

    proposal_id: str
    action_type: str
    target: str
    params: Mapping[str, Any]
    reason: str
    digest: str


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _fields(value: Any, expected: frozenset[str], where: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise ProposalError(Code.INVALID_TYPE, f"{where} must be an object")
    unknown = sorted(set(value) - expected)
    if unknown:
        # Field names are attacker-controlled too: only report their length.
        raise ProposalError(Code.UNKNOWN_FIELD, f"{where} has {len(unknown)} unknown field(s)")
    missing = sorted(expected - set(value))
    if missing:
        raise ProposalError(Code.MISSING_FIELD, f"{where} is missing {missing[0]}")
    return value


def _text(value: Any, field: str, pattern: re.Pattern[str], *, max_chars: int = MAX_TEXT_CHARS) -> str:
    if type(value) is not str:
        raise ProposalError(Code.INVALID_TYPE, f"{field} must be a string")
    if not value or len(value) > max_chars or _FORBIDDEN_CHARS.search(value):
        raise ProposalError(Code.INVALID_VALUE, f"{field} has invalid characters or length")
    if not pattern.fullmatch(value):
        raise ProposalError(Code.INVALID_VALUE, f"{field} does not match the allowed grammar")
    return value


def _params(value: Any, action_type: str) -> Mapping[str, Any]:
    if type(value) is not dict:
        raise ProposalError(Code.INVALID_TYPE, "params must be an object")
    if action_type == ActionType.CONFIG_RESTORE.value:
        _fields(value, frozenset({"snapshot"}), "params")
        return MappingProxyType({"snapshot": _text(value["snapshot"], "params.snapshot", SNAPSHOT_ID)})
    for key, item in value.items():
        if type(key) is not str or not PARAM_KEY.fullmatch(key):
            raise ProposalError(Code.INVALID_VALUE, "params has an invalid key")
        # bool is an int subclass in Python: `type() is int` keeps true/false out.
        if type(item) not in (str, int):
            raise ProposalError(Code.INVALID_TYPE, "params values must be strings or integers")
        if type(item) is str and _FORBIDDEN_CHARS.search(item):
            raise ProposalError(Code.INVALID_VALUE, "params value has invalid characters")
    return MappingProxyType(dict(value))


def proposal_from_document(document: Any, digest: str) -> Proposal:
    """Validate an already-decoded document (use :func:`parse_proposal` for bytes)."""
    doc = _fields(document, frozenset({"proposal_id", "action", "reason"}), "proposal")
    action = _fields(doc["action"], frozenset({"type", "target", "params"}), "action")
    action_type = _text(action["type"], "action.type", re.compile(r"[a-z]+(\.[a-z-]+)?"))
    if not is_action_type(action_type):
        raise ProposalError("UNKNOWN_ACTION", "action.type is not an allowlisted action")
    target = _text(action["target"], "action.target", TARGET_ID)
    return Proposal(
        proposal_id=_text(doc["proposal_id"], "proposal_id", PROPOSAL_ID),
        action_type=action_type,
        target=target,
        params=_params(action["params"], action_type),
        reason=_text(doc["reason"], "reason", re.compile(r".*", re.DOTALL)),
        digest=digest,
    )


def parse_proposal(raw: bytes | bytearray) -> Proposal:
    """Parse untrusted bytes into a :class:`Proposal` or raise :class:`ProposalError`.

    The size is bounded *before* anything is hashed, and a mutable buffer is
    copied once so that the digest and the parsed document always describe
    the same bytes.
    """
    if type(raw) not in (bytes, bytearray):
        raise ProposalError(Code.INVALID_INPUT, "proposal must be bytes")
    if len(raw) > jsonutil.MAX_DOCUMENT_BYTES:
        raise ProposalError(Code.MALFORMED_PROPOSAL, "document too large")
    frozen = bytes(raw)
    if len(frozen) > jsonutil.MAX_DOCUMENT_BYTES:  # authoritative check on the copy
        raise ProposalError(Code.MALFORMED_PROPOSAL, "document too large")
    digest = sha256_hex(frozen)
    try:
        document = loads_strict(frozen)
    except StrictJsonError as exc:
        # jsonutil messages never echo input, so ``str(exc)`` is safe to surface.
        raise ProposalError(Code.MALFORMED_PROPOSAL, str(exc)) from None
    return proposal_from_document(document, digest)
