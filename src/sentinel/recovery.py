"""Stage 3 simulation. Replay a bounded journal for one synthetic config.

The caller supplies an independent anchor and verified observations. This
module cannot read the host, persist a record, or authorize an effect.
"""
from dataclasses import dataclass
from hashlib import sha256
import re

from .jsonutil import canonical_json

MAX_RECORDS = 4096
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
class State:
    consumed: frozenset[str]
    pending: Record | None
    last_verified: str | None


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
    for row in records:
        if (type(row) is not Record or type(row.phase) is not str
                or row.phase not in ("BEGIN", "COMMIT", "ABORT")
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
            current = row.after if row.phase == "COMMIT" else row.before
            pending = None

    if head != anchor[1]:
        raise RecoveryDenied("journal digest mismatch")
    return State(frozenset(consumed), pending, current)


def reconcile(state: State, verified_config: bytes) -> Record:
    """Propose a terminal record only. Never retry an interrupted effect."""
    pending = state.pending
    if pending is None:
        raise RecoveryDenied("no open transaction")
    if type(verified_config) is not bytes or len(verified_config) > 65536:
        raise RecoveryDenied("invalid observation")
    digest = sha256(verified_config).hexdigest()
    if digest == pending.after:
        phase = "COMMIT"
    elif digest == pending.before:
        phase = "ABORT"
    else:
        raise RecoveryDenied("unknown state requires verified rollback")
    return Record(phase, pending.tx, pending.approval, pending.before, pending.after)
