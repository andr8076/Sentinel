"""Stage 3 simulation. Replay a bounded journal for one synthetic config.

The caller supplies an independent anchor and verified observations. This
module cannot read the host, persist a record, or authorize an effect.
"""
from dataclasses import dataclass
from hashlib import sha256
import re

from .jsonutil import canonical_json

MAX_RECORDS = 4096
MAX_CONFIG_BYTES = 65536
MAX_APPROVAL_EVIDENCE = 1536
GENESIS = sha256(b"sentinel/config.restore/demo-app/v1").hexdigest()


class RecoveryDenied(ValueError):
    """No usable recovery state can be returned."""


@dataclass(frozen=True)
class Record:
    phase: str
    tx: str
    approval: str
    before: str
    after: str


@dataclass(frozen=True)
class AttributedBegin(Record):
    """BEGIN with the signed approval envelope as canonical ASCII JSON."""
    evidence: str


@dataclass(frozen=True)
class State:
    consumed: frozenset[str]
    pending: Record | None
    last_verified: str | None
    rollback_requested: bool = False
    record_count: int = 0


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def replay(records: tuple[Record, ...], anchor: tuple[int, str]) -> State:
    """Reject the entire history on a mismatch. BEGIN permanently spends approval."""
    if (type(records) is not tuple or len(records) > MAX_RECORDS
            or type(anchor) is not tuple or len(anchor) != 2
            or type(anchor[0]) is not int or anchor[0] != len(records)
            or not _digest(anchor[1])):
        raise RecoveryDenied("invalid journal or anchor")

    head = GENESIS
    seen = set()
    consumed = set()
    pending = None
    current = None
    rolling_back = False
    for row in records:
        if type(row) is AttributedBegin and (
            row.phase != "BEGIN" or type(row.evidence) is not str
            or not row.evidence.isascii() or not 1 <= len(row.evidence) <= MAX_APPROVAL_EVIDENCE
        ):
            raise RecoveryDenied("invalid approval evidence")
        if (type(row) not in (Record, AttributedBegin) or type(row.phase) is not str
                or row.phase not in ("BEGIN", "ROLLBACK", "COMMIT", "ABORT")
                or not all(map(_digest, (row.tx, row.approval, row.before, row.after)))
                or row.before == row.after):
            raise RecoveryDenied("invalid record")
        head = sha256(bytes.fromhex(head) + canonical_json(vars(row))).hexdigest()
        if row.phase == "BEGIN":
            if pending or row.tx in seen or row.approval in consumed:
                raise RecoveryDenied("overlap or replay")
            if current is not None and row.before != current:
                raise RecoveryDenied("snapshot discontinuity")
            seen.add(row.tx)
            consumed.add(row.approval)
            pending = row
        else:
            if pending is None or row != Record(
                row.phase, pending.tx, pending.approval, pending.before, pending.after
            ):
                raise RecoveryDenied("unmatched outcome")
            if row.phase == "ROLLBACK":
                if rolling_back:
                    raise RecoveryDenied("duplicate rollback intent")
                rolling_back = True
                continue
            if rolling_back and row.phase != "ABORT":
                raise RecoveryDenied("cannot commit after rollback intent")
            rolling_back = False
            current = row.after if row.phase == "COMMIT" else row.before
            pending = None

    if head != anchor[1]:
        raise RecoveryDenied("journal digest mismatch")
    return State(frozenset(consumed), pending, current, rolling_back, len(records))


def _config_digest(data: bytes) -> str:
    if type(data) is not bytes or len(data) > MAX_CONFIG_BYTES:
        raise RecoveryDenied("invalid configuration bytes")
    return sha256(data).hexdigest()


def reconcile(state: State, verified_config: bytes) -> Record:
    """Propose a terminal record only. Never retry an interrupted effect."""
    pending = state.pending
    if pending is None:
        raise RecoveryDenied("no open transaction")
    digest = _config_digest(verified_config)
    if digest == pending.after:
        if state.rollback_requested:
            raise RecoveryDenied("rollback has not completed")
        phase = "COMMIT"
    elif digest == pending.before:
        phase = "ABORT"
    else:
        raise RecoveryDenied("unknown state requires verified rollback")
    return Record(phase, pending.tx, pending.approval, pending.before, pending.after)


@dataclass(frozen=True, slots=True)
class RecoveryPoint:
    begin: Record
    original: bytes


def capture(tx: str, approval: str, original: bytes, desired: bytes) -> RecoveryPoint:
    """Capture immutable pre-change bytes and propose a matching BEGIN."""
    before = _config_digest(original)
    after = _config_digest(desired)
    if not _digest(tx) or not _digest(approval) or before == after:
        raise RecoveryDenied("invalid restore intent")
    return RecoveryPoint(Record("BEGIN", tx, approval, before, after), original)


def verify_point(state: State, point: RecoveryPoint) -> None:
    """Bind the untrusted snapshot to a BEGIN from independently anchored replay."""
    if (state.pending is None or type(point) is not RecoveryPoint
            or type(point.begin) not in (Record, AttributedBegin) or point.begin != state.pending
            or _config_digest(point.original) != state.pending.before):
        raise RecoveryDenied("missing, stale or corrupt recovery point")


def request_rollback(state: State, point: RecoveryPoint, observed: bytes) -> Record:
    """Propose intent before restoration. The caller must anchor it and replay."""
    verify_point(state, point)
    begin = state.pending
    if state.record_count + 2 > MAX_RECORDS:
        raise RecoveryDenied("no space for rollback and abort")
    if state.rollback_requested or _config_digest(observed) != begin.after:
        raise RecoveryDenied("rollback requires the expected changed configuration")
    return Record("ROLLBACK", begin.tx, begin.approval, begin.before, begin.after)


def simulate_rollback(state: State, point: RecoveryPoint, observed: bytes) -> bytes:
    """Return simulated bytes only. A separate verified readback must close BEGIN."""
    verify_point(state, point)
    if not state.rollback_requested:
        raise RecoveryDenied("missing rollback intent")
    digest = _config_digest(observed)
    if digest == state.pending.before:
        return observed
    if digest != state.pending.after:
        raise RecoveryDenied("unexpected configuration drift")
    return point.original
