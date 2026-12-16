"""Phase 4 fixture executor. No CLI, host services or request-selected paths."""
from dataclasses import dataclass
from hashlib import sha256

from recovery_engine import image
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


class ControlledRestore:
    """Trusted harness supplies a private demo tree, witness and simulated authority."""

    def __init__(self, recovery, source, *, clock=None, audit=None):
        self._engine = recovery
        self._broker = SimulatedRepairBroker(source, clock=clock, audit=audit)

    def _authorize(self, raw):
        auth, actor = authorize_operator(self._broker, raw)
        proposal = auth.proposal
        if (proposal.action_type != "config.restore" or proposal.target != "demo-app"
                or dict(proposal.params) != {"snapshot": "baseline"}):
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
            expected = image(engine.directory, BASELINE)
            digest = sha256(BASELINE).hexdigest()

            attested_begin = None

            def attest(begin):
                nonlocal attested_begin
                evidence = None
                if verify_signed is not None:
                    evidence = verify_signed(begin, auth, actor, self._broker.last_clock_ns)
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

            opened = engine._begin_locked(current, tx, auth.proposal_digest, BASELINE,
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
