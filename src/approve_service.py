"""Review a fixture service action or acknowledge an interrupted request."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from controlled_service import DOMAIN, OPERATIONS, REVIEW_DOMAIN, proposal_binding
from operator_terminal import Review, approval_fields, read_bounded, run_cli
from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.recovery import MAX_APPROVAL_EVIDENCE, RecoveryDenied
from sentinel.schema import parse_proposal
import service_gateway as gateway
from signed_restore import ApprovalKeys


def snapshot(value, *, optional=False):
    if type(value) is not dict or set(value) != {"invocation_id", "reload_count"}:
        raise RecoveryDenied("invalid observation")
    invocation, count = value["invocation_id"], value["reload_count"]
    if optional and invocation is None and count is None:
        return None
    if (type(invocation) is not str or not gateway.INVOCATION.fullmatch(invocation)
            or invocation == "0" * 32 or type(count) is not int or not 0 <= count < 10**9):
        raise RecoveryDenied("invalid service state")
    return gateway.Snapshot(invocation, count)


def incident_binding(proposal, fields, args):
    raw = read_bounded(args.incident, 4096)
    incident = loads_strict(raw)
    before = snapshot(incident.get("before"))
    snapshot(incident.get("at_recovery"), optional=True)
    original = read_bounded(args.approval, MAX_APPROVAL_EVIDENCE)
    public = read_bounded(args.public_key, 32)
    keys = ApprovalKeys(fields["audience"], {fields["actor"]: public})
    binding = proposal_binding(proposal, before)
    actor, digest, _ = keys.verify_bound(original, DOMAIN, binding)
    if actor != fields["actor"] or digest != fields["trusted_digest"]:
        raise RecoveryDenied("original approval differs from trusted state")
    gateway.require_drained()
    expected = {
        **binding,
        "approval_digest": sha256(original).hexdigest(),
        "at_recovery": incident["at_recovery"],
        "current": asdict(gateway.observe()),
        "decision": "accept_current_state_outcome_unknown",
    }
    if canonical_json(expected) != raw:
        raise RecoveryDenied("incident changed or does not match the observed service")
    return expected, public


def prepare_review(raw, args):
    proposal = parse_proposal(raw)
    if proposal.target != "demo-app" or proposal.action_type not in OPERATIONS or proposal.params:
        raise RecoveryDenied("only fixture restart and reload are supported")
    fields = approval_fields(proposal, args.trusted_root, args.instance_id, args.expires_ns,
                             getattr(args, "issued_ns", None))
    evidence = (args.incident, args.approval, args.public_key)
    if args.mode == "acknowledge-unknown":
        if not all(evidence):
            raise RecoveryDenied("incident, original approval and trusted public key required")
        binding, public = incident_binding(proposal, fields, args)
        domain, purpose = REVIEW_DOMAIN, "acknowledgement"
        intent = "Release hold and accept current state. Outcome unknown. No action will run."
    else:
        if any(evidence):
            raise RecoveryDenied("incident evidence requires acknowledge-unknown")
        public = None
        binding = proposal_binding(proposal, gateway.observe())
        domain, purpose = DOMAIN, "service action"
        intent = "Authorize one " + proposal.action_type
    claims = canonical_json({**fields, **binding})
    details = (
        f"{intent}\n"
        f"Unit           {gateway.UNIT}\n"
        f"Request        {proposal.action_type} demo-app\n"
        f"Reason         {ascii(proposal.reason)}\n"
        f"Signed claims  {claims.decode('ascii')}\n"
    )
    return Review(claims, details, domain, purpose, public)


def main(argv=None):
    def configure(parser):
        parser.add_argument("mode", choices=("authorize", "acknowledge-unknown"))
        parser.add_argument("--incident", type=Path)
        parser.add_argument("--approval", type=Path)
        parser.add_argument("--public-key", type=Path, help="trusted raw Ed25519 public key")

    def prepare(raw, args):
        if args.issued_ns is None:
            raise RecoveryDenied("service approval requires --issued-ns in UTC nanoseconds")
        return prepare_review(raw, args)

    return run_cli(__doc__, configure, prepare, argv)


if __name__ == "__main__":
    raise SystemExit(main())
