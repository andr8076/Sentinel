"""Simulated repair broker: gates, two-phase commit, in-memory effects only.

The broker is the only component that turns a proposal into an "effect", and
in stage 1 the only effect it can produce is a change to an in-memory
:class:`SimulationState`.  There is no executor for the real host.

Flow for every proposal (all gates are fail closed and default deny):

0. intake     – one immutable copy of the caller's buffer; the size is bounded
                before anything is hashed.
1. time       – a reading from the injected clock.  Requests never advance the
                clock, so a flood of denials can neither refill the rate-limit
                budget nor expire an approval.
2. trust      – the trusted snapshot is re-read and re-validated (digest and
                structure) before it is used.
3. parse      – strict, typed proposal or a rejection code.
4. policy     – default deny against the administrator policy.
5. readiness  – audit / recovery / verifier / guardian from trusted state.
6. approval   – a trusted record bound to the SHA-256 of the exact bytes,
                single use, verifier verdict ``pass``, unexpired.  Never a
                field of the proposal.
7. replay     – digests and proposal ids of applied actions are remembered.
8. commit     – rate limit and target availability, then the effect is
                journalled: an audit ``BEGIN`` record is written first, the
                in-memory effect is applied, and a ``COMMIT`` record follows.
                If the audit log cannot take a record the effect is not
                applied (or is rolled back) and the broker stays closed until
                an administrator intervenes.

Steps 0–8 run under one lock, so within a process check, commit, effect,
replay bookkeeping, clock reading and audit are a single transaction: two
identical requests arriving at once result in exactly one effect.  Locking
across *processes* is not implemented and is a production blocker
(``docs/durability.md``).

Every audit record carries broker-generated codes and digests only, and every
denial reported to a caller is bounded in length and free of control
characters.
"""
from __future__ import annotations

import copy
import hashlib
import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from .audit import DEFAULT_MAX_BYTES as DEFAULT_AUDIT_MAX_BYTES
from .audit import DEFAULT_MAX_RECORDS as DEFAULT_AUDIT_MAX_RECORDS
from .audit import AuditLog
from .clock import NS_PER_SECOND, Clock, ManualClock
from .codes import Code
from .jsonutil import MAX_DOCUMENT_BYTES
from .policy import APPROVAL_REQUIRED, decide
from .readiness import check_readiness
from .schema import ActionType, Proposal, ProposalError, parse_proposal
from .trust import TrustError, TrustedSource, TrustedState, trusted_state_intact

VERIFIER_PASS = "pass"
MAX_DENIAL_DETAIL_CHARS = 160
DEFAULT_WINDOW_NS = 10 * NS_PER_SECOND
# Conservative bounds on the in-memory replay bookkeeping and simulated
# diagnostics.  They are not durable; on saturation the broker fails closed
# rather than evicting an entry and reopening a replay window.
DEFAULT_MAX_CONSUMED_ENTRIES = 4096
DEFAULT_MAX_DIAGNOSTICS = 1024
_MAX_CONFIGURED_CONSUMED_ENTRIES = 1_000_000
_MAX_CONFIGURED_DIAGNOSTICS = 100_000
_CONTROL_CHARS = re.compile(r"[\u0000-\u001f\u007f-\u009f\ud800-\udfff]")


@dataclass(frozen=True, slots=True)
class Denial:
    digest: str
    proposal_id: str | None
    code: str
    detail: str
    action_type: str | None = None
    target: str | None = None


@dataclass(frozen=True, slots=True)
class Authorization:
    """Result of a successful gate run. Carries no authority of its own: ``commit`` re-checks everything."""

    proposal_digest: str
    trusted_digest: str
    rule_id: str
    proposal: Proposal


@dataclass(frozen=True, slots=True)
class Outcome:
    """What the broker reports. ``simulation`` is always True in stage 1.

    ``audited`` is False when the denial could not be written to the audit log;
    such an outcome is still a denial, and the broker refuses effects until the
    audit log is healthy again.
    """

    status: str
    code: str
    detail: str
    simulation: bool
    proposal_digest: str
    proposal_id: str | None
    action_type: str | None
    target: str | None
    clock_ns: int
    audit_hash: str
    audited: bool


class SimulationState:
    """In-memory stand-in for the host. Nothing here touches the real system."""

    def __init__(self, services: Mapping[str, Mapping[str, Any]], *, max_diagnostics: int = DEFAULT_MAX_DIAGNOSTICS) -> None:
        if type(max_diagnostics) is not int or not (1 <= max_diagnostics <= _MAX_CONFIGURED_DIAGNOSTICS):
            raise ValueError("max_diagnostics must be a positive bounded integer")
        self._services: dict[str, dict[str, Any]] = {
            name: {"state": spec["state"], "incarnation": 0, "reloads": 0} for name, spec in services.items()
        }
        self._config: dict[str, str] = {name: "baseline" for name in services}
        self._diagnostics: list[dict[str, Any]] = []
        self._max_diagnostics = max_diagnostics

    def has(self, target: str) -> bool:
        return target in self._services

    def restart(self, target: str) -> str:
        entry = self._services[target]
        entry["state"] = "running"
        entry["incarnation"] += 1
        return f"simulated restart of {target} (incarnation {entry['incarnation']})"

    def reload(self, target: str) -> str:
        entry = self._services[target]
        entry["reloads"] += 1
        return f"simulated reload of {target} (reload {entry['reloads']})"

    def restore_config(self, target: str, snapshot: str) -> str:
        self._config[target] = snapshot
        return f"simulated restore of {target} config from snapshot {snapshot}"

    def capture_diagnostics(self, target: str) -> str:
        if len(self._diagnostics) >= self._max_diagnostics:
            raise RuntimeError("diagnostic capacity exhausted")
        self._diagnostics.append({"target": target, "seq": len(self._diagnostics)})
        return f"simulated diagnostics capture for {target} (seq {len(self._diagnostics)})"

    def view(self) -> dict[str, Any]:
        """Deep copy of the simulated host state (for display, rollback and tests)."""
        return copy.deepcopy({"services": self._services, "config": self._config, "diagnostics": self._diagnostics})

    def restore(self, view: Mapping[str, Any]) -> None:
        """Put back a previous :meth:`view` (used to undo an effect whose audit record was rejected)."""
        restored = copy.deepcopy(dict(view))
        self._services = restored["services"]
        self._config = restored["config"]
        self._diagnostics = restored["diagnostics"]


def _restart(sim: SimulationState, proposal: Proposal) -> str:
    return sim.restart(proposal.target)


def _reload(sim: SimulationState, proposal: Proposal) -> str:
    return sim.reload(proposal.target)


def _restore_config(sim: SimulationState, proposal: Proposal) -> str:
    return sim.restore_config(proposal.target, str(proposal.params["snapshot"]))


def _capture_diagnostics(sim: SimulationState, proposal: Proposal) -> str:
    return sim.capture_diagnostics(proposal.target)


#: Exhaustive dispatch: every member of :class:`ActionType` has exactly one
#: entry and anything else is refused.  ``tests`` asserts the key set equals the
#: action type set, so adding an action without an effect fails the suite.
EFFECTS: Mapping[str, Callable[[SimulationState, Proposal], str]] = MappingProxyType(
    {
        ActionType.SERVICE_RESTART.value: _restart,
        ActionType.SERVICE_RELOAD.value: _reload,
        ActionType.CONFIG_RESTORE.value: _restore_config,
        ActionType.DIAGNOSTICS_CAPTURE.value: _capture_diagnostics,
    }
)


def _bounded(text: Any, limit: int = MAX_DENIAL_DETAIL_CHARS) -> str:
    """Denial text for callers: no control characters, no lone surrogates, bounded length."""
    if type(text) is str:
        raw = text
    else:
        try:
            raw = str(text)
        except Exception:
            raw = "denial"
    cleaned = _CONTROL_CHARS.sub("", raw)
    if len(cleaned) > limit:
        cleaned = cleaned[: max(0, limit - 3)] + "..."
    return cleaned


def _intake(raw: Any) -> bytes | Denial:
    """Validate and freeze the caller's buffer: one immutable copy, size bounded before any copy or hash."""
    if type(raw) not in (bytes, bytearray):
        return Denial("", None, Code.INVALID_INPUT, "proposal must be bytes or bytearray")
    if len(raw) > MAX_DOCUMENT_BYTES:
        return Denial("", None, Code.MALFORMED_PROPOSAL, "document too large")
    try:
        frozen = bytes(raw)
    except Exception:
        return Denial("", None, Code.INVALID_INPUT, "proposal buffer could not be read")
    if len(frozen) > MAX_DOCUMENT_BYTES:  # authoritative: a buffer subclass may misreport its length
        return Denial("", None, Code.MALFORMED_PROPOSAL, "document too large")
    return frozen


class SimulatedRepairBroker:
    """Evaluates untrusted proposals against trusted state and simulates approved effects.

    ``clock`` is the trusted time source.  It defaults to a :class:`ManualClock`
    that never moves unless the harness advances it: with no trusted time the
    conservative behaviour is that approvals never expire and an exhausted
    rate-limit budget is never refilled.
    """

    def __init__(
        self,
        trusted_source: TrustedSource,
        *,
        clock: Clock | None = None,
        audit: AuditLog | None = None,
        max_executions_per_window: int = 4,
        window_ns: int = DEFAULT_WINDOW_NS,
        max_consumed_entries: int = DEFAULT_MAX_CONSUMED_ENTRIES,
        max_diagnostics: int = DEFAULT_MAX_DIAGNOSTICS,
        max_audit_records: int = DEFAULT_AUDIT_MAX_RECORDS,
        max_audit_bytes: int = DEFAULT_AUDIT_MAX_BYTES,
    ) -> None:
        if type(max_executions_per_window) is not int or max_executions_per_window < 1:
            raise ValueError("max_executions_per_window must be a positive integer")
        if type(window_ns) is not int or window_ns < 1:
            raise ValueError("window_ns must be a positive integer")
        if type(max_consumed_entries) is not int or not (1 <= max_consumed_entries <= _MAX_CONFIGURED_CONSUMED_ENTRIES):
            raise ValueError("max_consumed_entries must be a positive bounded integer")
        if type(max_diagnostics) is not int or not (1 <= max_diagnostics <= _MAX_CONFIGURED_DIAGNOSTICS):
            raise ValueError("max_diagnostics must be a positive bounded integer")
        if clock is None:
            clock = ManualClock()
        self._lock = threading.Lock()
        self._clock = clock
        self._source = trusted_source
        self._audit = audit if audit is not None else AuditLog(max_records=max_audit_records, max_bytes=max_audit_bytes)
        self._max_executions = max_executions_per_window
        self._window_ns = window_ns
        self._max_consumed_entries = max_consumed_entries
        self._consumed_digests: set[str] = set()
        self._consumed_ids: set[str] = set()
        self._execution_times_ns: list[int] = []
        self._last_now_ns: int | None = None
        self._audit_failed = False
        initial = self._trusted()
        if isinstance(initial, Denial):
            raise TrustError(f"trusted source did not provide a usable snapshot: {initial.code}")
        self._simulation = SimulationState(initial.services, max_diagnostics=max_diagnostics)
        self._audit.append("BROKER_START", simulation=True, trusted_digest=initial.digest)

    # ----------------------------------------------------------------- views
    @property
    def audit(self) -> AuditLog:
        return self._audit

    @property
    def clock(self) -> Clock:
        """The injected clock (read-only use; the harness holds the advancing handle)."""
        return self._clock

    @property
    def last_clock_ns(self) -> int | None:
        return self._last_now_ns

    def simulation_view(self) -> dict[str, Any]:
        with self._lock:
            return self._simulation.view()

    # ------------------------------------------------------------- entry points
    def process(self, raw: bytes | bytearray) -> Outcome:
        """Evaluate and immediately commit. This is the single-call entry point."""
        with self._lock:
            frozen = _intake(raw)
            if isinstance(frozen, Denial):
                return self._denied_outcome(frozen)
            digest = hashlib.sha256(frozen).hexdigest()
            now = self._now()
            if isinstance(now, Denial):
                return self._denied_outcome(now)
            state = self._trusted()
            if isinstance(state, Denial):
                return self._denied_outcome(state)
            result = self._check(frozen, digest, state, now)
            if isinstance(result, Denial):
                return self._denied_outcome(result)
            return self._apply_authorized(result, now)

    def evaluate(self, raw: bytes | bytearray) -> Authorization | Denial:
        """Run all gates without applying anything. Read-only apart from the audit log."""
        with self._lock:
            frozen = _intake(raw)
            if isinstance(frozen, Denial):
                return self._record(frozen)
            digest = hashlib.sha256(frozen).hexdigest()
            now = self._now()
            if isinstance(now, Denial):
                return self._record(now)
            state = self._trusted()
            if isinstance(state, Denial):
                return self._record(state)
            result = self._check(frozen, digest, state, now)
            if isinstance(result, Denial):
                return self._record(result)
            if not self._try_audit("AUTHORIZED", proposal_digest=digest, rule_id=result.rule_id, clock_ns=now):
                return self._record(Denial(digest, result.proposal.proposal_id, Code.AUDIT_UNAVAILABLE, "audit log unavailable"))
            return result

    def commit(self, authorization: Authorization, raw: bytes | bytearray) -> Outcome:
        """Apply a previously evaluated authorization, re-validating everything first."""
        with self._lock:
            intake = _intake(raw)
            if isinstance(intake, Denial):
                return self._denied_outcome(intake)
            now = self._now()
            if isinstance(now, Denial):
                return self._denied_outcome(now)
            state = self._trusted()
            if isinstance(state, Denial):
                return self._denied_outcome(state)
            digest = hashlib.sha256(intake).hexdigest()
            denial: Denial | None = None
            to_apply: Authorization | None = None
            if not isinstance(authorization, Authorization):
                denial = Denial(digest, None, Code.INVALID_INPUT, "an authorization object and proposal bytes are required")
            elif digest != authorization.proposal_digest:
                denial = Denial(digest, None, Code.PROPOSAL_CHANGED, "proposal bytes differ from the evaluated proposal")
            elif state.digest != authorization.trusted_digest:
                denial = Denial(digest, authorization.proposal.proposal_id, Code.STATE_CHANGED, "trusted state changed since evaluation")
            else:
                recheck = self._check(intake, digest, state, now)
                if isinstance(recheck, Denial):
                    denial = recheck
                else:
                    to_apply = recheck  # apply the re-checked view, never the stale one
            if to_apply is None:
                assert denial is not None
                return self._denied_outcome(denial)
            return self._apply_authorized(to_apply, now)

    # ------------------------------------------------------------- internals
    def _now(self) -> int | Denial:
        try:
            now = self._clock.now_ns()
        except Exception:
            return Denial("", None, Code.CLOCK_INVALID, "clock unavailable")
        if type(now) is not int or now < 0:
            return Denial("", None, Code.CLOCK_INVALID, "clock returned an invalid reading")
        if self._last_now_ns is not None and now < self._last_now_ns:
            return Denial("", None, Code.CLOCK_INVALID, "clock moved backwards")
        self._last_now_ns = now
        return now

    def _trusted(self) -> TrustedState | Denial:
        try:
            state = self._source.snapshot()
        except Exception:
            return Denial("", None, Code.TRUSTED_STATE_UNAVAILABLE, "trusted source did not return a snapshot")
        if not trusted_state_intact(state):
            return Denial("", None, Code.TRUSTED_STATE_INVALID, "trusted snapshot failed integrity validation")
        return state

    def _check(self, frozen: bytes, digest: str, state: TrustedState, now: int) -> Authorization | Denial:
        try:
            proposal = parse_proposal(frozen)
        except ProposalError as exc:
            return Denial(digest, None, exc.code, exc.detail)
        decision = decide(state.policy, proposal.action_type, proposal.target, proposal.params)
        if not decision.allowed:
            return Denial(digest, proposal.proposal_id, decision.code, decision.code, proposal.action_type, proposal.target)
        readiness = check_readiness(state)
        if not readiness.ready:
            return Denial(digest, proposal.proposal_id, Code.NOT_READY, "not ready: " + ", ".join(readiness.failed), proposal.action_type, proposal.target)
        rule = state.policy.lookup(proposal.action_type, proposal.target)
        if rule is None:  # defensive: the decision above guaranteed a rule
            return Denial(digest, proposal.proposal_id, Code.NO_RULE, Code.NO_RULE, proposal.action_type, proposal.target)
        if proposal.action_type not in EFFECTS:  # defensive: an allowed action must have an effect
            return Denial(digest, proposal.proposal_id, Code.UNKNOWN_ACTION, Code.UNKNOWN_ACTION, proposal.action_type, proposal.target)
        if rule.approval == APPROVAL_REQUIRED:
            approval = state.approvals.get(digest)
            if approval is None:
                return Denial(digest, proposal.proposal_id, Code.NOT_APPROVED, "no approval is bound to this exact proposal digest", proposal.action_type, proposal.target)
            if approval.verifier_verdict != VERIFIER_PASS:
                return Denial(digest, proposal.proposal_id, Code.NOT_APPROVED, "independent verifier did not pass", proposal.action_type, proposal.target)
            if digest in self._consumed_digests:
                return Denial(digest, proposal.proposal_id, Code.APPROVAL_REPLAY, "approval already consumed", proposal.action_type, proposal.target)
            if now >= approval.expires_at_ns:
                return Denial(digest, proposal.proposal_id, Code.APPROVAL_EXPIRED, "approval expired", proposal.action_type, proposal.target)
        if proposal.proposal_id in self._consumed_ids:
            return Denial(digest, proposal.proposal_id, Code.PROPOSAL_REPLAY, "proposal id already applied", proposal.action_type, proposal.target)
        return Authorization(digest, state.digest, rule.rule_id, proposal)

    def _apply_authorized(self, authorization: Authorization, now: int) -> Outcome:
        proposal = authorization.proposal
        digest = authorization.proposal_digest
        denial: Denial | None = None
        if self._rate_limited(now):
            denial = Denial(digest, proposal.proposal_id, Code.RATE_LIMITED, "execution rate limit reached", proposal.action_type, proposal.target)
        elif not self._simulation.has(proposal.target):
            denial = Denial(digest, proposal.proposal_id, Code.TARGET_UNAVAILABLE, "target is not present in the simulated host", proposal.action_type, proposal.target)
        elif self._audit_failed or not self._audit.healthy:
            denial = Denial(digest, proposal.proposal_id, Code.AUDIT_UNAVAILABLE, "audit log unavailable; effects are refused", proposal.action_type, proposal.target)
        elif (
            len(self._consumed_digests) >= self._max_consumed_entries
            or len(self._consumed_ids) >= self._max_consumed_entries
        ):
            denial = Denial(
                digest,
                proposal.proposal_id,
                Code.CAPACITY_EXHAUSTED,
                "in-memory replay bookkeeping is full; effects are refused",
                proposal.action_type,
                proposal.target,
            )
        if denial is not None:
            return self._denied_outcome(denial)

        effect = EFFECTS[proposal.action_type]
        rollback = self._simulation.view()
        # Write-ahead: no effect unless the intent could be journaled.
        if not self._try_audit(
            "BEGIN",
            simulation=True,
            action_type=proposal.action_type,
            target=proposal.target,
            proposal_digest=digest,
            rule_id=authorization.rule_id,
            clock_ns=now,
        ):
            return self._denied_outcome(Denial(digest, proposal.proposal_id, Code.AUDIT_UNAVAILABLE, "audit log unavailable; effect not applied", proposal.action_type, proposal.target))
        try:
            detail = effect(self._simulation, proposal)
        except Exception:
            self._try_audit("ABORTED", proposal_digest=digest, code=Code.EFFECT_FAILED, clock_ns=now)
            self._simulation.restore(rollback)
            return self._denied_outcome(Denial(digest, proposal.proposal_id, Code.EFFECT_FAILED, "simulated effect failed; nothing was changed", proposal.action_type, proposal.target))
        # The effect is only durable in the journal once COMMIT is accepted; otherwise it is undone.
        if not self._try_audit("COMMIT", simulation=True, proposal_digest=digest, clock_ns=now):
            self._simulation.restore(rollback)
            return self._denied_outcome(Denial(digest, proposal.proposal_id, Code.AUDIT_UNAVAILABLE, "audit log unavailable; effect rolled back", proposal.action_type, proposal.target))
        self._consumed_digests.add(digest)
        self._consumed_ids.add(proposal.proposal_id)
        self._execution_times_ns.append(now)
        return Outcome(
            status=Code.SIMULATED_APPLIED,
            code=Code.ALLOWED,
            detail=detail,
            simulation=True,
            proposal_digest=digest,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            target=proposal.target,
            clock_ns=now,
            audit_hash=self._audit.head,
            audited=True,
        )

    def _rate_limited(self, now: int) -> bool:
        window_start = now - self._window_ns
        self._execution_times_ns = [moment for moment in self._execution_times_ns if moment > window_start]
        return len(self._execution_times_ns) >= self._max_executions

    def _try_audit(self, event: str, **fields: Any) -> str:
        """Append a record and return its hash; on failure mark the audit as failed (sticky) and return ""."""
        if self._audit_failed:
            return ""
        try:
            return self._audit.append(event, **fields)
        except Exception:
            self._audit_failed = True
            return ""

    def _denial_fields(self, denial: Denial) -> dict[str, Any]:
        fields: dict[str, Any] = {"code": denial.code, "proposal_digest": denial.digest}
        if denial.action_type is not None and denial.target is not None:
            fields.update(action_type=denial.action_type, target=denial.target)
        return fields

    def _record(self, denial: Denial) -> Denial:
        self._try_audit("DENY", **self._denial_fields(denial))
        return Denial(
            denial.digest,
            denial.proposal_id,
            denial.code,
            _bounded(denial.detail),
            denial.action_type,
            denial.target,
        )

    def _denied_outcome(self, denial: Denial) -> Outcome:
        audit_hash = self._try_audit("DENY", **self._denial_fields(denial))
        if audit_hash:
            detail = _bounded(denial.detail)
        else:
            suffix = " [not audited: audit log unavailable]"
            detail = _bounded(denial.detail, MAX_DENIAL_DETAIL_CHARS - len(suffix)) + suffix
        return Outcome(
            status=Code.DENIED,
            code=denial.code,
            detail=detail,
            simulation=True,
            proposal_digest=denial.digest,
            proposal_id=denial.proposal_id,
            action_type=denial.action_type,
            target=denial.target,
            clock_ns=self._last_now_ns if self._last_now_ns is not None else 0,
            audit_hash=audit_hash,
            audited=bool(audit_hash),
        )


__all__ = ["Authorization", "Denial", "EFFECTS", "Outcome", "SimulatedRepairBroker", "SimulationState"]
