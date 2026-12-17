"""Ed25519 approval verification for the fixed demo restore."""
import re
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from controlled_restore import ControlledRestore
from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.recovery import AttributedBegin, MAX_APPROVAL_EVIDENCE, RecoveryDenied

DOMAIN = b"sentinel.phase4.demo-app.restore.v1\x00"
DIGEST = re.compile(r"[0-9a-f]{64}")
ACTOR = re.compile(r"[A-Za-z0-9_.-]{1,64}")
SIGNATURE = re.compile(r"[0-9a-f]{128}")


class ApprovalKeys:
    """Trusted configuration for one instance. This object holds public keys only."""

    def __init__(self, audience, keys, *, require_issue=False):
        self.require_issue = require_issue
        if type(audience) is not str or not DIGEST.fullmatch(audience):
            raise ValueError("invalid instance ID")
        parsed = {}
        for actor, key in keys.items():
            if (type(actor) is not str or not ACTOR.fullmatch(actor)
                    or type(key) is not bytes or len(key) != 32):
                raise ValueError("invalid approver key")
            parsed[actor] = Ed25519PublicKey.from_public_bytes(key)
        self._audience = audience
        self._keys = MappingProxyType(parsed)

    def verify_record(self, row):
        """Check attribution on a BEGIN read through anchored journal history."""
        if type(row) is not AttributedBegin:
            raise RecoveryDenied("signed BEGIN required")
        return self._verify(row.evidence.encode("ascii"), row)

    def _verify(self, envelope, row, now=None):
        return self.verify_bound(envelope, DOMAIN, {
            "transaction": row.tx,
            "proposal_digest": row.approval,
            "before": row.before,
            "after": row.after,
        }, now=now)

    def verify_bound(self, envelope, domain, expected, *, now=None):
        if type(envelope) is not bytes or not 1 <= len(envelope) <= MAX_APPROVAL_EVIDENCE:
            raise RecoveryDenied("bounded signed approval required")
        try:
            document = loads_strict(envelope)
            claims = document["claims"]
            signature = document["signature"]
            actor = claims["actor"]
            expires = claims["expires_ns"]
            trusted = claims["trusted_digest"]
            if (set(document) != {"claims", "signature"} or canonical_json(document) != envelope
                    or type(actor) is not str or not ACTOR.fullmatch(actor)
                    or type(trusted) is not str or not DIGEST.fullmatch(trusted)
                    or type(expires) is not int or not 0 < expires < 2**63
                    or type(signature) is not str or not SIGNATURE.fullmatch(signature)):
                raise RecoveryDenied("malformed signed approval")
            binding = {
                **expected,
                "audience": self._audience,
                "actor": actor,
                "expires_ns": expires,
                "trusted_digest": trusted,
            }
            if self.require_issue or "issued_ns" in claims:
                issued = claims["issued_ns"]
                if (type(issued) is not int or not 0 < issued < expires
                        or expires - issued > 600_000_000_000
                        or now is not None and not issued <= now < expires):
                    raise RecoveryDenied("approval outside its signed window")
                binding["issued_ns"] = issued
            if canonical_json(claims) != canonical_json(binding):
                raise RecoveryDenied("signed approval does not match the operation")
            self._keys[actor].verify(bytes.fromhex(signature), domain + canonical_json(binding))
        except (InvalidSignature, KeyError, TypeError, ValueError) as exc:
            raise RecoveryDenied("signed approval verification failed") from exc
        return actor, trusted, expires


class SignedControlledRestore(ControlledRestore):
    """The harness provisions trusted public keys, instance ID and clock."""

    def __init__(self, recovery, source, *, keys, clock, audit=None):
        if type(keys) is not ApprovalKeys or clock is None:
            raise ValueError("trusted audience, keys and clock required")
        super().__init__(recovery, source, clock=clock, audit=audit)
        self._keys = keys

    def execute(self, raw, envelope):
        def verify(begin, auth, actor, now):
            signer, trusted, expiry = self._keys._verify(envelope, begin, now)
            if signer != actor or trusted != auth.trusted_digest or now >= expiry:
                raise RecoveryDenied("signed approval is expired or differs from trusted state")
            return envelope.decode("ascii")

        return self._execute(raw, verify_signed=verify)
