"""Phase 4 fixture executor. No CLI, host services or request-selected paths."""
from dataclasses import dataclass
from hashlib import sha256

from pathlib import Path
import tempfile
import os

from recovery_engine import image, read_file
import recovery_store as store
from sentinel.recovery import AttributedBegin
from sentinel.broker import Authorization, Denial, SimulatedRepairBroker
from sentinel.policy import APPROVAL_REQUIRED
from sentinel.recovery import RecoveryDenied

# Immutable fixture registry. A proposal can name only this exact revision.
BASELINE = b'{"profile":"baseline","version":1}\n'


@dataclass(frozen=True)
class Receipt:
    transaction: str
    proposal_digest: str
    trusted_digest: str
    approved_by: str
    snapshot_digest: str
    anchor: tuple[int, str]


def authorize_operator(broker, raw):
    """Run the broker gates and require an explicit operator approval."""
    auth = broker.evaluate(raw)
    if not isinstance(auth, Authorization):
        raise RecoveryDenied(auth.code)
    proposal = auth.proposal
    state = broker._trusted()
    if isinstance(state, Denial):
        raise RecoveryDenied(state.code)
    rule = state.policy.lookup(proposal.action_type, proposal.target)
    approval = state.approvals.get(auth.proposal_digest)
    if (state.digest != auth.trusted_digest or approval is None
            or rule is None or rule.approval != APPROVAL_REQUIRED):
        raise RecoveryDenied("explicit approval required")
    return auth, approval.approved_by


def retain_original(directory, target, begin):
    original = image(target)
    if sha256(original).hexdigest() != begin.before:
        raise RecoveryDenied("preimage changed")
    path = directory / ("before-" + begin.before)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
        out.write(original.split(b"\n", 1)[1])
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def previous_config(root, anchor):
    root = Path(root)
    rows = store.history(root / "journal", anchor)
    if (len(rows) < 2 or rows[-1].phase != "COMMIT"
            or type(rows[-2]) is not AttributedBegin):
        raise RecoveryDenied("a signed committed restore must be the latest transaction")
    row = rows[-2]
    target = root / "target"
    if sha256(image(target)).hexdigest() != row.after:
        raise RecoveryDenied("post-restore state changed")
    data, _ = read_file(root / "journal" / ("before-" + row.before))
    if sha256(image(target, data)).hexdigest() != row.before:
        raise RecoveryDenied("invalid retained preimage")
    return data


class ControlledRestore:
    """Trusted harness supplies a private demo tree, witness and simulated authority."""

    def __init__(self, recovery, source, *, clock=None, audit=None):
        self._engine = recovery
        self._broker = SimulatedRepairBroker(source, clock=clock, audit=audit)

    def _authorize(self, raw):
        auth, actor = authorize_operator(self._broker, raw)
        proposal = auth.proposal
        if (proposal.action_type != "config.restore" or proposal.target != "demo-app"
                or dict(proposal.params) not in ({"snapshot": "baseline"}, {"snapshot": "last-known-good"})):
            raise RecoveryDenied("outside the fixture executor allowlist")
        return auth, actor

    def execute(self, raw):
        return self._execute(raw)

    def _execute(self, raw, verify_signed=None):
        if type(raw) is not bytes:
            raise RecoveryDenied("immutable proposal required")
        engine = self._engine
        with engine._session() as current:
            auth, actor = self._authorize(raw)
            tx = sha256(auth.proposal.proposal_id.encode("ascii")).hexdigest()
            desired = BASELINE
            if auth.proposal.params["snapshot"] == "last-known-good":
                if verify_signed is None:
                    raise RecoveryDenied("signed reversal required")
                desired = previous_config(engine.root, current.anchor)
            expected = image(engine.directory, desired)
            digest = sha256(desired).hexdigest()

            attested_begin = None

            def attest(begin):
                nonlocal attested_begin
                evidence = None
                if verify_signed is not None:
                    evidence = verify_signed(begin, auth, actor, self._broker.last_clock_ns)
                    retain_original(engine.journal, engine.directory, begin)
                attested_begin = begin
                self._broker.audit.append(
                    "RESTORE_INTENT", simulation=True, transaction=tx, approved_by=actor,
                    proposal_digest=auth.proposal_digest, trusted_digest=auth.trusted_digest,
                    snapshot_digest=digest,
                )
                return evidence

            def recheck():
                if self._authorize(raw) != (auth, actor):
                    raise RecoveryDenied("authority changed")
                if verify_signed is not None:
                    verify_signed(attested_begin, auth, actor, self._broker.last_clock_ns)

            opened = engine._begin_locked(current, tx, auth.proposal_digest, desired,
                                          guard=recheck,
                                          attest=attest)
            try:
                recheck()
                engine._check(expected)
                self._broker.audit.append("RESTORE_VERIFIED", simulation=True, transaction=tx)
            except Exception:
                # The intent is still open. An uncertain target or disabled
                # engine stays blocked until explicit recovery is possible.
                engine._restart_locked(opened)
                raise
            closed = engine._restart_locked(opened, tx)
            if closed.state.last_verified != sha256(expected).hexdigest():
                raise RecoveryDenied("unexpected terminal state")
            return Receipt(tx, auth.proposal_digest, auth.trusted_digest, actor,
                           digest, closed.anchor)
