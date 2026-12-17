"""Verify durable UTC floors and real Ed25519 signatures across guest boots."""
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import guard_authority as authority
from sentinel.jsonutil import canonical_json
from sentinel.recovery import RecoveryDenied
from signed_restore import ApprovalKeys

mode = sys.argv[1]
proof = authority.ROOT / "test-proof"
domain = b"sentinel.coldboot.probe\0"
fields = {"action": "test-key-continuity"}


def as_guard(check):
    account = pwd.getpwnam("sentinel-phase4-guard")
    subprocess.run([sys.executable, "-s", "-B", __file__, check], check=True,
                   user=account.pw_uid, group=account.pw_gid, extra_groups=[])


def enroll(action):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    issued = time.time_ns()
    audience = authority.provision(action, issued, public)
    claims = {**fields, "audience": audience, "actor": "synthetic-admin",
              "trusted_digest": "a"*64, "issued_ns": issued, "expires_ns": issued + 600_000_000_000}
    signature = private.sign(domain + canonical_json(claims))
    return canonical_json({"claims": claims, "signature": signature.hex()})


if mode == "stopped":
    proof.write_bytes(enroll("enroll"))
    as_guard("initialize")
    as_guard("accept")
elif mode in ("crashed", "recovered"):
    as_guard("untrusted")
    authority.provision("attest", time.time_ns())
    as_guard("accept")
    if mode == "recovered":
        new = enroll("rotate")
        as_guard("revoked")
        proof.write_bytes(new)
        as_guard("accept")
        print("KEY_ROTATION_OK", flush=True)
elif mode == "initialize":
    authority.initialize_clock()
else:
    record = authority.read_authority()
    clock = authority.AttestedClock(record)
    if mode == "untrusted":
        try:
            clock.now_ns()
        except RecoveryDenied:
            print("FRESH_ATTESTATION_REQUIRED", flush=True)
            raise SystemExit(0)
        raise AssertionError("previous boot accepted")
    now = clock.now_ns()
    keys = ApprovalKeys(record.audience, {"synthetic-admin": bytes.fromhex(record.operator)},
                        require_issue=True)
    try:
        keys.verify_bound(proof.read_bytes(), domain, fields, now=now)
    except RecoveryDenied:
        if mode != "revoked":
            raise
    else:
        assert mode == "accept"
        print("TIME_AND_SIGNATURE_OK", record.boot, record.generation, flush=True)
