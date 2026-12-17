"""Signed dispatch and startup reconciliation for the fixed service fixture."""
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
import sqlite3

from controlled_restore import authorize_operator
import service_gateway
from service_journal import MAX_ENTRIES, PENDING, transition
from service_witness import SocketWitness, projection
from sentinel.broker import SimulatedRepairBroker
from sentinel.recovery import RecoveryDenied
from signed_restore import ApprovalKeys

DOMAIN = b"sentinel.phase4.demo-app.service.v1\x00"
REVIEW_DOMAIN = b"sentinel.phase4.demo-app.review.v1\x00"
OPERATIONS = {
    "service.restart": service_gateway.Operation.RESTART,
    "service.reload": service_gateway.Operation.RELOAD,
}


def service_binding(auth, before):
    """Fields the operator signs in addition to the instance, identity and expiry."""
    return proposal_binding(auth.proposal, before)


def proposal_binding(proposal, before):
    return {
        "proposal_id": proposal.proposal_id,
        "proposal_digest": proposal.digest,
        "action": proposal.action_type,
        "unit": service_gateway.UNIT,
        "before": asdict(before),
    }


class ControlledService:
    def __init__(self, journal, source, *, keys, clock, witness=None):
        if type(keys) is not ApprovalKeys or clock is None:
            raise ValueError("trusted approval keys and clock required")
        self.journal = journal
        self.witness = SocketWitness() if witness is None else witness
        self.keys = keys
        self.broker = SimulatedRepairBroker(source, clock=clock)

    @contextmanager
    def _verified(self, *, recover=False):
        with self.journal.locked() as db:
            self.witness.exchange((b"!" if recover else b"?") + projection(db)[0])
            yield db

    @contextmanager
    def _change(self, db):
        db.execute("BEGIN IMMEDIATE")
        try:
            yield
            head, event = projection(db)
            self.witness.exchange(b"S" + event)
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        self.witness.exchange(b"!" + head)

    def _transition(self, db, *args):
        with self._change(db):
            transition(db, *args)

    def history(self):
        with self._verified() as db:
            return tuple(dict(row) for row in db.execute("SELECT * FROM operations ORDER BY rowid"))

    def _enabled(self):
        try:
            (self.journal.directory / "DISABLED").lstat()
        except FileNotFoundError:
            return
        raise RecoveryDenied("emergency stop")

    def _check(self, raw, envelope, before):
        auth, approved_by = authorize_operator(self.broker, raw)
        proposal = auth.proposal
        if proposal.target != "demo-app" or proposal.action_type not in OPERATIONS or proposal.params:
            raise RecoveryDenied("outside the service allowlist")
        signer, trusted, expires = self.keys.verify_bound(
            envelope, DOMAIN, service_binding(auth, before), now=self.broker.last_clock_ns)
        if signer != approved_by or trusted != auth.trusted_digest or self.broker.last_clock_ns >= expires:
            raise RecoveryDenied("signed approval is expired or differs from trusted state")
        return auth

    def execute(self, raw, envelope):
        if type(raw) is not bytes:
            raise RecoveryDenied("immutable proposal required")
        with self._verified() as db:
            self._enabled()
            if db.execute(f"SELECT 1 FROM operations WHERE {PENDING}").fetchone():
                raise RecoveryDenied("unresolved service operation")
            if db.execute("SELECT count(*) FROM operations").fetchone()[0] >= MAX_ENTRIES:
                raise RecoveryDenied("service journal is full")
            before = service_gateway.observe()
            auth = self._check(raw, envelope, before)
            proposal = auth.proposal
            proposal_id = proposal.proposal_id
            try:
                with self._change(db):
                    db.execute("""
                        INSERT INTO operations
                        (proposal_id, proposal_digest, action, approval, proposal,
                         before_invocation, before_reloads, state)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 'prepared')
                    """, (proposal_id, auth.proposal_digest, proposal.action_type, envelope, raw,
                          before.invocation_id, before.reload_count))
            except sqlite3.IntegrityError as exc:
                raise RecoveryDenied("proposal or approval already recorded") from exc
            try:
                self._enabled()
                if self._check(raw, envelope, before) != auth:
                    raise RecoveryDenied("authority changed before service dispatch")
            except RecoveryDenied:
                self._transition(db, proposal_id, "prepared", "cancelled")
                raise
            self._transition(db, proposal_id, "prepared", "dispatching")

            def authorize_connection():
                if self._check(raw, envelope, before) != auth:
                    raise RecoveryDenied("authority changed after witnessing")
                self._enabled()

            try:
                receipt = service_gateway.apply(OPERATIONS[proposal.action_type], expected=before,
                                                authorize=authorize_connection)
            except (RecoveryDenied, service_gateway.ServiceDenied):
                self._transition(db, proposal_id, "dispatching", "cancelled")
                raise
            try:
                self._transition(db, proposal_id, "dispatching", "confirmed", receipt.after)
            except (RecoveryDenied, sqlite3.Error, OSError) as exc:
                raise service_gateway.ServiceUncertain("confirmation could not be witnessed") from exc
            return receipt

    def reconcile(self):
        """Close a never-dispatched intent or hold an uncertain one for review."""
        with self._verified(recover=True) as db:
            intent = db.execute(f"SELECT * FROM operations WHERE {PENDING}").fetchone()
            if intent is None:
                return None
            proposal_id = intent["proposal_id"]
            state = intent["state"]
            if state == "prepared":
                self._transition(db, proposal_id, state, "cancelled")
                return "cancelled"
            if state == "dispatching":
                try:
                    observed = service_gateway.observe()
                except service_gateway.ServiceDenied:
                    observed = None
                self._transition(db, proposal_id, state, "needs_review", observed)
            return "needs_review"

    def _review(self, db):
        row = db.execute("SELECT * FROM operations WHERE state = 'needs_review'").fetchone()
        if row is None:
            raise RecoveryDenied("no service hold to review")
        service_gateway.require_drained()
        current = service_gateway.observe()
        before = service_gateway.Snapshot(row["before_invocation"], row["before_reloads"])
        auth, actor = authorize_operator(self.broker, row["proposal"])
        binding = service_binding(auth, before)
        original, trusted, _ = self.keys.verify_bound(row["approval"], DOMAIN, binding)
        if (actor != original or auth.trusted_digest != trusted
                or any(row[field] != binding[field] for field in ("proposal_id", "proposal_digest", "action"))):
            raise RecoveryDenied("service evidence or authority changed")
        return {
            **binding,
            "approval_digest": sha256(row["approval"]).hexdigest(),
            "at_recovery": {"invocation_id": row["after_invocation"], "reload_count": row["after_reloads"]},
            "current": asdict(current),
            "decision": "accept_current_state_outcome_unknown",
        }, actor, trusted

    def review_binding(self):
        """Return the exact incident and observation for a separate signature."""
        with self._verified() as db:
            return self._review(db)

    def resolve(self, envelope):
        """Release one hold without claiming success or repeating any action."""
        with self._verified() as db:
            binding, actor, trusted = self._review(db)
            signer, digest, expiry = self.keys.verify_bound(
                envelope, REVIEW_DOMAIN, binding, now=self.broker.last_clock_ns)
            if signer != actor or trusted != digest:
                raise RecoveryDenied("wrong service reviewer or trusted state")
            if self._review(db) != (binding, actor, trusted) or self.broker.last_clock_ns >= expiry:
                raise RecoveryDenied("service review changed or expired")
            with self._change(db):
                result = db.execute("""
                    UPDATE operations SET state = 'reviewed_unknown', resolution = ?
                    WHERE proposal_id = ? AND state = 'needs_review'
                """, (envelope, binding["proposal_id"]))
                if result.rowcount != 1:
                    raise RecoveryDenied("service hold changed")
            return "reviewed_unknown"
