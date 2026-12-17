"""Bounded input, policy checks and controlling-terminal signing for fixture operators."""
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

from sentinel.broker import VERIFIER_PASS
from sentinel.jsonutil import MAX_DOCUMENT_BYTES, canonical_json, loads_strict
from sentinel.policy import APPROVAL_REQUIRED, decide
from sentinel.readiness import check_readiness
from sentinel.recovery import RecoveryDenied
from sentinel.trust import load_trusted_state
from signed_restore import ACTOR, DIGEST


@dataclass(frozen=True)
class Review:
    claims: bytes
    details: str
    domain: bytes
    purpose: str
    expected_key: bytes | None = None

    @property
    def fingerprint(self):
        return sha256(self.domain + self.claims).hexdigest()


def approval_fields(proposal, trusted_root, audience, expires_ns, issued_ns=None):
    if type(audience) is not str or not DIGEST.fullmatch(audience):
        raise RecoveryDenied("invalid instance ID")
    state = load_trusted_state(trusted_root)
    rule = state.policy.lookup(proposal.action_type, proposal.target)
    approval = state.approvals.get(proposal.digest)
    if (rule is None or rule.approval != APPROVAL_REQUIRED
            or not decide(state.policy, proposal.action_type, proposal.target, proposal.params).allowed
            or not check_readiness(state).ready
            or approval is None or approval.verifier_verdict != VERIFIER_PASS
            or not ACTOR.fullmatch(approval.approved_by)):
        raise RecoveryDenied("proposal has no matching trusted approval")
    if type(expires_ns) is not int or not 0 < expires_ns <= approval.expires_at_ns:
        raise RecoveryDenied("expiry must fit the trusted approval window")

    if issued_ns is not None and (type(issued_ns) is not int or not 0 < issued_ns < expires_ns
                                  or expires_ns - issued_ns > 600_000_000_000):
        raise RecoveryDenied("invalid issue time or approval longer than ten minutes")
    return {
        **({"issued_ns": issued_ns} if issued_ns is not None else {}),
        "audience": audience,
        "actor": approval.approved_by,
        "expires_ns": expires_ns,
        "trusted_digest": state.digest,
    }


def read_bounded(path, limit, *, private=False):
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
        terminal_out.write(f"Type {review.fingerprint} to sign this {review.purpose}: ")
        terminal_out.flush()
        if terminal_in.readline(66).rstrip("\n") != review.fingerprint:
            raise RecoveryDenied("approval cancelled")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Signing key passphrase: ", stream=terminal_out)
        if not password:
            raise RecoveryDenied("encrypted signing key required")
        return password.encode("utf-8")


def run_cli(description, configure, prepare, argv):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--proposal", type=Path, required=True)
    parser.add_argument("--trusted-root", type=Path, required=True)
    configure(parser)
    parser.add_argument("--instance-id", required=True)
    parser.add_argument("--issued-ns", type=int, help="UTC issue time required by the service guard")
    parser.add_argument("--expires-ns", type=int, required=True)
    parser.add_argument("--key", type=Path, help="encrypted Ed25519 PEM key. Omit for review only")
    args = parser.parse_args(argv)
    try:
        proposal = read_bounded(args.proposal, MAX_DOCUMENT_BYTES)
        review = prepare(proposal, args)
        if args.key is None:
            print(review.details + f"Review SHA-256  {review.fingerprint}")
            return 0
        encrypted = read_bounded(args.key, 16 * 1024, private=True)
        password = _confirm_and_unlock(review)
        key = serialization.load_pem_private_key(encrypted, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise RecoveryDenied("Ed25519 signing key required")
        if review.expected_key is not None:
            public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            if public != review.expected_key:
                raise RecoveryDenied("signing key differs from the original approver")
        if read_bounded(args.proposal, MAX_DOCUMENT_BYTES) != proposal or prepare(proposal, args) != review:
            raise RecoveryDenied("review changed during confirmation")
        signature = key.sign(review.domain + review.claims)
        envelope = canonical_json({"claims": loads_strict(review.claims),
                                   "signature": signature.hex()})
        sys.stdout.buffer.write(envelope)
        sys.stdout.buffer.flush()
        return 0
    except (OSError, EOFError, ValueError, TypeError, UnsupportedAlgorithm, getpass.GetPassWarning) as exc:
        # Keep interpreter and cryptography errors out of the signed output.
        message = ascii(str(exc)) if isinstance(exc, RecoveryDenied) else "review or signing failed"
        print(message, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("approval cancelled", file=sys.stderr)
        return 130
