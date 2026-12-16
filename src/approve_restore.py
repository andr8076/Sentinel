"""Review and sign a demo-app restore from the operator's terminal."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import warnings

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from controlled_restore import BASELINE
from recovery_engine import image
from sentinel.broker import VERIFIER_PASS
from sentinel.jsonutil import MAX_DOCUMENT_BYTES, canonical_json, loads_strict
from sentinel.policy import APPROVAL_REQUIRED, decide
from sentinel.readiness import check_readiness
from sentinel.recovery import MAX_CONFIG_BYTES, RecoveryDenied
from sentinel.schema import parse_proposal
from sentinel.trust import load_trusted_state
from signed_restore import ACTOR, DIGEST, DOMAIN


@dataclass(frozen=True)
class Review:
    claims: bytes
    details: str

    @property
    def fingerprint(self):
        return sha256(DOMAIN + self.claims).hexdigest()


def prepare_review(proposal_bytes, trusted_root, recovery_root, audience, expires_ns):
    """Compute claims from the exact proposal, trusted state and reviewed bytes."""
    if type(audience) is not str or not DIGEST.fullmatch(audience):
        raise RecoveryDenied("invalid instance ID")
    proposal = parse_proposal(proposal_bytes)
    if (proposal.action_type != "config.restore" or proposal.target != "demo-app"
            or dict(proposal.params) != {"snapshot": "baseline"}):
        raise RecoveryDenied("only the demo-app baseline can be signed")

    state = load_trusted_state(trusted_root)
    rule = state.policy.lookup(proposal.action_type, proposal.target)
    approval = state.approvals.get(proposal.digest)
    if (rule is None or rule.approval != APPROVAL_REQUIRED
            or not decide(state.policy, proposal.action_type, proposal.target, proposal.params).allowed
            or not check_readiness(state).ready
            or approval is None or approval.verifier_verdict != VERIFIER_PASS
            or not ACTOR.fullmatch(approval.approved_by)):
        raise RecoveryDenied("restore has no matching trusted approval")
    if type(expires_ns) is not int or not 0 < expires_ns <= approval.expires_at_ns:
        raise RecoveryDenied("expiry must fit the trusted approval window")

    # Read once so the operator sees the exact bytes that go into the signature.
    original = image(Path(recovery_root) / "target")
    metadata, _, configuration = original.partition(b"\n")
    desired = metadata + b"\n" + BASELINE
    if max(len(original), len(desired)) > MAX_CONFIG_BYTES:
        raise RecoveryDenied("image exceeds journal capacity")
    if original == desired:
        raise RecoveryDenied("configuration already matches baseline")

    claims = {
        "audience": audience,
        "actor": approval.approved_by,
        "expires_ns": expires_ns,
        "trusted_digest": state.digest,
        "transaction": sha256(proposal.proposal_id.encode("ascii")).hexdigest(),
        "proposal_digest": proposal.digest,
        "before": sha256(original).hexdigest(),
        "after": sha256(desired).hexdigest(),
    }
    # Network and file text can contain terminal controls. Only print escaped values.
    details = (
        "Action         config.restore demo-app baseline\n"
        f"Reason         {ascii(proposal.reason)}\n"
        f"Current bytes  {configuration!r}\n"
        f"Desired bytes  {BASELINE!r}\n"
        f"Metadata and package inventory (hex)  {metadata.decode('ascii')}\n"
        f"Signed claims  {canonical_json(claims).decode('ascii')}\n"
    )
    return Review(canonical_json(claims), details)


def _read_bounded(path, limit, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise RecoveryDenied("expected a bounded regular file")
        if private and (info.st_uid != os.geteuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise RecoveryDenied("key must be a private single-link file owned by the operator")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise RecoveryDenied("input changed while reading")
        return data


def _confirm_and_unlock(review):
    # Signing requires an actual controlling terminal, including when stdout
    # is redirected to an envelope file. No password may fall back to stdin.
    with open("/dev/tty", encoding="utf-8") as terminal_in, \
            open("/dev/tty", "w", encoding="utf-8", buffering=1) as terminal_out:
        terminal_out.write(review.details)
        terminal_out.write(f"Type {review.fingerprint} to sign this restore: ")
        terminal_out.flush()
        if terminal_in.readline(66).rstrip("\n") != review.fingerprint:
            raise RecoveryDenied("restore approval cancelled")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Signing key passphrase: ", stream=terminal_out)
        if not password:
            raise RecoveryDenied("encrypted signing key required")
        return password.encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proposal", type=Path, required=True)
    parser.add_argument("--trusted-root", type=Path, required=True)
    parser.add_argument("--recovery-root", type=Path, required=True)
    parser.add_argument("--instance-id", required=True)
    parser.add_argument("--expires-ns", type=int, required=True)
    parser.add_argument("--key", type=Path, help="encrypted Ed25519 PEM key. Omit for review only")
    args = parser.parse_args(argv)
    try:
        proposal = _read_bounded(args.proposal, MAX_DOCUMENT_BYTES)
        review = prepare_review(proposal, args.trusted_root, args.recovery_root,
                                args.instance_id, args.expires_ns)
        if args.key is None:
            print(review.details + f"Review SHA-256  {review.fingerprint}")
            return 0
        encrypted = _read_bounded(args.key, 16 * 1024, private=True)
        password = _confirm_and_unlock(review)
        key = serialization.load_pem_private_key(encrypted, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise RecoveryDenied("Ed25519 signing key required")
        signature = key.sign(DOMAIN + review.claims)
        envelope = canonical_json({"claims": loads_strict(review.claims),
                                   "signature": signature.hex()})
        sys.stdout.buffer.write(envelope)
        sys.stdout.buffer.flush()
        return 0
    except (OSError, EOFError, ValueError, TypeError, UnsupportedAlgorithm, getpass.GetPassWarning) as exc:
        # Keep interpreter and cryptography errors out of the signed output.
        message = str(exc) if isinstance(exc, RecoveryDenied) else "review or signing failed"
        print(message, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("restore approval cancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
