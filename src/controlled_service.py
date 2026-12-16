"""Signed dispatch and startup reconciliation for the fixed service fixture."""
from dataclasses import asdict
import sqlite3

from controlled_restore import authorize_operator
import service_gateway
from service_journal import MAX_ENTRIES, PENDING, transition
from sentinel.broker import SimulatedRepairBroker
from sentinel.recovery import RecoveryDenied
from signed_restore import ApprovalKeys

DOMAIN = b"sentinel.phase4.demo-app.service.v1\x00"
OPERATIONS = {
    "service.restart": service_gateway.Operation.RESTART,
    "service.reload": service_gateway.Operation.RELOAD,
}


def service_binding(auth, before):
    """Fields the operator signs in addition to the instance, identity and expiry."""
    return {
        "proposal_id": auth.proposal.proposal_id,
        "proposal_digest": auth.proposal_digest,
        "action": auth.proposal.action_type,
        "unit": service_gateway.UNIT,
        "before": asdict(before),
    }


class ControlledService:
    def __init__(self, journal, source, *, keys, clock):
        if type(keys) is not ApprovalKeys or clock is None:
            raise ValueError("trusted approval keys and clock required")
        self.journal = journal
        self.keys = keys
        self.broker = SimulatedRepairBroker(source, clock=clock)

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
        signer, trusted, expires = self.keys.verify_bound(envelope, DOMAIN, service_binding(auth, before))
        if signer != approved_by or trusted != auth.trusted_digest or self.broker.last_clock_ns >= expires:
            raise RecoveryDenied("signed approval is expired or differs from trusted state")
        return auth

    def execute(self, raw, envelope):
        if type(raw) is not bytes:
            raise RecoveryDenied("immutable proposal required")
        with self.journal.locked() as db:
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
                transition(db, proposal_id, "prepared", "cancelled")
                raise
            transition(db, proposal_id, "prepared", "dispatching")
            try:
                receipt = service_gateway.apply(OPERATIONS[proposal.action_type], expected=before)
            except service_gateway.ServiceDenied:
                transition(db, proposal_id, "dispatching", "cancelled")
                raise
            transition(db, proposal_id, "dispatching", "confirmed", receipt.after)
            return receipt

    def reconcile(self):
        """Close a never-dispatched intent or hold an uncertain one for review."""
        with self.journal.locked() as db:
            intent = db.execute(f"SELECT * FROM operations WHERE {PENDING}").fetchone()
            if intent is None:
                return None
            proposal_id = intent["proposal_id"]
            state = intent["state"]
            if state == "prepared":
                transition(db, proposal_id, state, "cancelled")
                return "cancelled"
            if state == "dispatching":
                try:
                    observed = service_gateway.observe()
                except service_gateway.ServiceDenied:
                    observed = None
                transition(db, proposal_id, state, "needs_review", observed)
            return "needs_review"
