"""Trusted state: administrator policy, readiness evidence, approvals, synthetic host.

Everything in this module is *trusted* input that in production would be owned
by root and immutable to the broker and to the AI.  Stage 1 only accepts state
that is explicitly labelled ``"simulation": true`` and whose evidence records
are labelled ``"simulated": true``: anything that claims real authority or real
verification is rejected, because stage 1 has no way to provide either.

Nothing here can be influenced by a proposal.  Approvals live in this module,
never in the proposal, and are bound to the SHA-256 digest of the exact
proposal bytes they authorise.

Validation is strict about types: every field is checked for its exact type
before it is compared or looked up, so a list or object where a string is
expected is a :class:`TrustError` and never an incidental ``TypeError``.  Any
unexpected exception during validation is also converted into a
:class:`TrustError`, because an unvalidated snapshot must never be usable.

``trusted_state_intact`` recomputes a snapshot's digest from its own fields.
The broker calls it every time it uses a snapshot, so a snapshot that was
altered after construction (for example through ``object.__setattr__``) is
detected and the broker fails closed.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from .fixtures import UnsafePathError, check_json_name, open_readonly_under
from .jsonutil import StrictJsonError, canonical_json, loads_strict
from .policy import Policy, load_policy, policy_is_intact
from .schema import PROTECTED_TARGET_IDS, TARGET_ID

SUBSYSTEMS = ("audit", "recovery", "verifier", "guardian")
READINESS_STATUSES = frozenset({"ready", "degraded"})
VERIFIER_VERDICTS = frozenset({"pass", "fail"})
SERVICE_STATES = frozenset({"running", "failed"})
MAX_APPROVALS = 64
MAX_EXPIRY_NS = 2**63 - 1
_HEX64 = re.compile(r"[a-f0-9]{64}")
_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_STATE_FIELDS = frozenset({"simulation", "label", "policy_file", "readiness", "approvals", "services"})
_EVIDENCE_FIELDS = frozenset({"status", "simulated", "evidence_id"})
_APPROVAL_FIELDS = frozenset({"proposal_digest", "approved_by", "verifier_verdict", "simulated", "expires_at_ns"})


class TrustError(ValueError):
    """Trusted state is invalid or not simulation-labelled; the broker must refuse to start."""


@dataclass(frozen=True, slots=True)
class ReadinessEvidence:
    subsystem: str
    status: str
    evidence_id: str


@dataclass(frozen=True, slots=True)
class Approval:
    proposal_digest: str
    approved_by: str
    verifier_verdict: str
    expires_at_ns: int  # compared against the broker's injected clock


@dataclass(frozen=True, slots=True)
class TrustedState:
    """Immutable snapshot. ``digest`` is computed from the snapshot's own validated fields."""

    label: str
    policy: Policy
    readiness: Mapping[str, ReadinessEvidence]
    approvals: Mapping[str, Approval]
    services: Mapping[str, Mapping[str, Any]]
    digest: str


class TrustedSource(Protocol):
    """Supplies the *current* trusted snapshot; the broker re-reads and re-validates it before every use."""

    def snapshot(self) -> TrustedState: ...


class StaticTrustedSource:
    """Trusted source for the demo/CLI: one immutable snapshot."""

    def __init__(self, state: TrustedState) -> None:
        self._state = state

    def snapshot(self) -> TrustedState:
        return self._state


class SwapTrustedSource:
    """Trusted source whose snapshot can be replaced; used to demonstrate TOCTOU handling."""

    def __init__(self, state: TrustedState) -> None:
        self._state = state

    def set(self, state: TrustedState) -> None:
        self._state = state

    def snapshot(self) -> TrustedState:
        return self._state


def _fields(value: Any, expected: frozenset[str], where: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise TrustError(f"{where} must be an object")
    unknown = sorted(set(value) - expected)
    missing = sorted(expected - set(value))
    if unknown or missing:
        raise TrustError(f"{where} fields mismatch (unknown={unknown}, missing={missing})")
    return value


def _text(value: Any, where: str) -> str:
    if type(value) is not str or not _TEXT.fullmatch(value):
        raise TrustError(f"{where} must match the identifier grammar")
    return value


def _enum(value: Any, allowed: frozenset[str], where: str) -> str:
    """Exact-type membership test: the type check comes first, so an unhashable value never reaches the set."""
    if type(value) is not str or value not in allowed:
        raise TrustError(f"{where} must be one of {sorted(allowed)}")
    return value


def _digest(value: Any, where: str) -> str:
    if type(value) is not str or not _HEX64.fullmatch(value):
        raise TrustError(f"{where} must be 64 lowercase hex characters")
    return value


def _int(value: Any, where: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:  # bool is excluded by the exact type check
        raise TrustError(f"{where} must be an integer in [0, {maximum}]")
    return value


def _normalised(
    label: str,
    policy: Policy,
    readiness: Mapping[str, ReadinessEvidence],
    approvals: Mapping[str, Approval],
    services: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    return {
        "label": label,
        "policy": policy.digest,
        "readiness": {name: {"status": evidence.status, "evidence_id": evidence.evidence_id} for name, evidence in readiness.items()},
        "approvals": sorted(
            (
                {"proposal_digest": approval.proposal_digest, "approved_by": approval.approved_by, "verifier_verdict": approval.verifier_verdict, "expires_at_ns": approval.expires_at_ns}
                for approval in approvals.values()
            ),
            key=lambda record: record["proposal_digest"],
        ),
        "services": {name: {"state": spec["state"]} for name, spec in services.items()},
    }


def _digest_of(label, policy, readiness, approvals, services) -> str:
    normalised = _normalised(label, policy, readiness, approvals, services)
    return hashlib.sha256(canonical_json(normalised)).hexdigest()


def _build_trusted_state(state_document: Any, policy_raw: bytes | bytearray) -> TrustedState:
    doc = _fields(state_document, _STATE_FIELDS, "trusted state")
    if doc["simulation"] is not True:
        raise TrustError("stage 1 only accepts simulation-labelled trusted state; real authority is not implemented")
    label = _text(doc["label"], "label")
    try:
        check_json_name(doc["policy_file"])
    except UnsafePathError as exc:
        raise TrustError(f"policy_file is not a valid fixture name: {exc}") from None
    try:
        policy = load_policy(policy_raw)
    except ValueError as exc:
        raise TrustError(f"policy rejected: {exc}") from None

    readiness_doc = doc["readiness"]
    if type(readiness_doc) is not dict or set(readiness_doc) != set(SUBSYSTEMS):
        raise TrustError(f"readiness must cover exactly {', '.join(SUBSYSTEMS)}")
    readiness: dict[str, ReadinessEvidence] = {}
    for name in SUBSYSTEMS:
        item = _fields(readiness_doc[name], _EVIDENCE_FIELDS, f"readiness.{name}")
        if item["simulated"] is not True:
            raise TrustError(f"readiness.{name} must be labelled simulated")
        status = _enum(item["status"], READINESS_STATUSES, f"readiness.{name}.status")
        readiness[name] = ReadinessEvidence(name, status, _text(item["evidence_id"], f"readiness.{name}.evidence_id"))

    approvals_doc = doc["approvals"]
    if type(approvals_doc) is not list or len(approvals_doc) > MAX_APPROVALS:
        raise TrustError("approvals must be a list of at most 64 records")
    approvals: dict[str, Approval] = {}
    for index, item in enumerate(approvals_doc):
        record = _fields(item, _APPROVAL_FIELDS, f"approvals[{index}]")
        if record["simulated"] is not True:
            raise TrustError(f"approvals[{index}] must be labelled simulated")
        proposal_digest = _digest(record["proposal_digest"], f"approvals[{index}].proposal_digest")
        verdict = _enum(record["verifier_verdict"], VERIFIER_VERDICTS, f"approvals[{index}].verifier_verdict")
        expires_at_ns = _int(record["expires_at_ns"], f"approvals[{index}].expires_at_ns", MAX_EXPIRY_NS)
        if proposal_digest in approvals:
            raise TrustError("duplicate approval digest")
        approvals[proposal_digest] = Approval(proposal_digest, _text(record["approved_by"], f"approvals[{index}].approved_by"), verdict, expires_at_ns)

    services_doc = doc["services"]
    if type(services_doc) is not dict:
        raise TrustError("services must be an object")
    services: dict[str, Mapping[str, Any]] = {}
    for name, item in services_doc.items():
        if type(name) is not str or not TARGET_ID.fullmatch(name) or name in PROTECTED_TARGET_IDS:
            raise TrustError("services contains an invalid or protected target identifier")
        entry = _fields(item, frozenset({"state"}), f"services.{name}")
        state = _enum(entry["state"], SERVICE_STATES, f"services.{name}.state")
        services[name] = MappingProxyType({"state": state})

    frozen_readiness = MappingProxyType(readiness)
    frozen_approvals = MappingProxyType(approvals)
    frozen_services = MappingProxyType(services)
    digest = _digest_of(label, policy, frozen_readiness, frozen_approvals, frozen_services)
    return TrustedState(label, policy, frozen_readiness, frozen_approvals, frozen_services, digest)


def build_trusted_state(state_document: Any, policy_raw: bytes | bytearray) -> TrustedState:
    """Validate a decoded state document plus raw policy bytes into an immutable snapshot.

    Raises :class:`TrustError` for every problem, including values of the wrong
    type (lists or objects where a string is expected) that would otherwise
    surface as ``TypeError`` from a membership test or a hash lookup.
    """
    try:
        return _build_trusted_state(state_document, policy_raw)
    except TrustError:
        raise
    except Exception as exc:  # wrong containers, unhashable values, oversized input, ...
        raise TrustError(f"trusted state malformed ({type(exc).__name__})") from None


def trusted_state_intact(state: Any) -> bool:
    """True when ``state`` is a :class:`TrustedState` whose fields still match its digest.

    The broker calls this on every snapshot it uses.  It catches snapshots of
    the wrong type and snapshots altered after construction; any exception
    counts as "not intact" (fail closed).
    """
    try:
        if (
            not isinstance(state, TrustedState)
            or type(state.digest) is not str
            or type(state.label) is not str
            or not _TEXT.fullmatch(state.label)
        ):
            return False
        if not policy_is_intact(state.policy):
            return False
        if not isinstance(state.readiness, Mapping) or set(state.readiness) != set(SUBSYSTEMS):
            return False
        for name, evidence in state.readiness.items():
            if type(name) is not str or name not in SUBSYSTEMS:
                return False
            if not isinstance(evidence, ReadinessEvidence) or evidence.subsystem != name:
                return False
            if type(evidence.status) is not str or evidence.status not in READINESS_STATUSES:
                return False
            if type(evidence.evidence_id) is not str or not _TEXT.fullmatch(evidence.evidence_id):
                return False
        if not isinstance(state.approvals, Mapping) or len(state.approvals) > MAX_APPROVALS:
            return False
        for proposal_digest, approval in state.approvals.items():
            if not isinstance(approval, Approval) or approval.proposal_digest != proposal_digest:
                return False
            _digest(proposal_digest, "proposal_digest")
            if type(approval.approved_by) is not str or not _TEXT.fullmatch(approval.approved_by):
                return False
            _enum(approval.verifier_verdict, VERIFIER_VERDICTS, "verifier_verdict")
            _int(approval.expires_at_ns, "expires_at_ns", MAX_EXPIRY_NS)
        if not isinstance(state.services, Mapping):
            return False
        for name, spec in state.services.items():
            if type(name) is not str or not TARGET_ID.fullmatch(name) or name in PROTECTED_TARGET_IDS:
                return False
            if not isinstance(spec, Mapping) or set(spec) != {"state"}:
                return False
            _enum(spec["state"], SERVICE_STATES, "state")
        return _digest_of(state.label, state.policy, state.readiness, state.approvals, state.services) == state.digest
    except Exception:
        return False


def load_trusted_state(root: Path | str) -> TrustedState:
    """Load ``state.json`` and the policy it references from the fixture ``root``."""
    try:
        state_document = loads_strict(open_readonly_under(root, "state.json"))
    except (UnsafePathError, StrictJsonError) as exc:
        raise TrustError(f"cannot load trusted state: {exc}") from None
    policy_name = state_document.get("policy_file") if type(state_document) is dict else None
    try:
        check_json_name(policy_name)
        policy_raw = open_readonly_under(root, policy_name)
    except UnsafePathError as exc:
        raise TrustError(f"cannot load policy: {exc}") from None
    return build_trusted_state(state_document, policy_raw)


__all__ = [
    "Approval",
    "ReadinessEvidence",
    "StaticTrustedSource",
    "SUBSYSTEMS",
    "SwapTrustedSource",
    "TrustedSource",
    "TrustedState",
    "TrustError",
    "build_trusted_state",
    "load_trusted_state",
    "trusted_state_intact",
]
