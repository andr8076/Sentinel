"""Review and sign a demo-app restore from the operator's terminal."""
from hashlib import sha256
from pathlib import Path

from controlled_restore import BASELINE, previous_config
import recovery_store as store
from operator_terminal import Review, approval_fields, run_cli
from recovery_engine import image
from sentinel.jsonutil import canonical_json
from sentinel.recovery import MAX_CONFIG_BYTES, RecoveryDenied
from sentinel.schema import parse_proposal
from signed_restore import DOMAIN


def prepare_review(proposal_bytes, trusted_root, recovery_root, audience, expires_ns, issued_ns=None):
    """Compute claims from the exact proposal, trusted state and reviewed bytes."""
    proposal = parse_proposal(proposal_bytes)
    if (proposal.action_type != "config.restore" or proposal.target != "demo-app"
            or dict(proposal.params) not in ({"snapshot": "baseline"}, {"snapshot": "last-known-good"})):
        raise RecoveryDenied("unlisted fixture snapshot")

    fields = approval_fields(proposal, trusted_root, audience, expires_ns, issued_ns)
    # Read once so the operator sees the exact bytes that go into the signature.
    original = image(Path(recovery_root) / "target")
    metadata, _, configuration = original.partition(b"\n")
    snapshot = proposal.params["snapshot"]
    replacement = BASELINE
    if snapshot == "last-known-good":
        preview = store.recover(Path(recovery_root) / "journal")
        replacement = previous_config(recovery_root, preview.anchor)
    desired = metadata + b"\n" + replacement
    if max(len(original), len(desired)) > MAX_CONFIG_BYTES:
        raise RecoveryDenied("image exceeds journal capacity")
    if original == desired:
        raise RecoveryDenied("configuration already matches snapshot")

    claims = {
        **fields,
        "transaction": sha256(proposal.proposal_id.encode("ascii")).hexdigest(),
        "proposal_digest": proposal.digest,
        "before": sha256(original).hexdigest(),
        "after": sha256(desired).hexdigest(),
    }
    # Network and file text can contain terminal controls. Only print escaped values.
    details = (
        f"Action         config.restore demo-app {snapshot}\n"
        f"Reason         {ascii(proposal.reason)}\n"
        f"Current bytes  {configuration!r}\n"
        f"Desired bytes  {replacement!r}\n"
        f"Metadata and package inventory (hex)  {metadata.decode('ascii')}\n"
        f"Signed claims  {canonical_json(claims).decode('ascii')}\n"
    )
    return Review(canonical_json(claims), details, DOMAIN, "restore")


def main(argv=None):
    def configure(parser):
        parser.add_argument("--recovery-root", type=Path, required=True)

    def prepare(proposal, args):
        return prepare_review(proposal, args.trusted_root, args.recovery_root,
                              args.instance_id, args.expires_ns, args.issued_ns)

    return run_cli(__doc__, configure, prepare, argv)


if __name__ == "__main__":
    raise SystemExit(main())
