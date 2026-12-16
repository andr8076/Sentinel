"""Test real systemd service dispatch and process-loss recovery as the executor."""
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import sys
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from controlled_restore import authorize_operator
from controlled_service import ControlledService, DOMAIN, REVIEW_DOMAIN, service_binding
from sentinel.clock import ManualClock
from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.recovery import RecoveryDenied
from sentinel.trust import StaticTrustedSource, build_trusted_state
from service_journal import ServiceJournal
import service_gateway
from signed_restore import ApprovalKeys

fixtures = Path(__file__).parent / "fixtures"
restart = (fixtures / "proposals/01_restart_demo_app.json").read_bytes()
reload = (fixtures / "proposals/02_reload_demo_app_unapproved.json").read_bytes()
state = loads_strict((fixtures / "state.json").read_bytes())
reload_approval = dict(state["approvals"][0], proposal_digest=sha256(reload).hexdigest())
state["approvals"].append(reload_approval)
source = StaticTrustedSource(build_trusted_state(state, (fixtures / "policy.json").read_bytes()))
signer = Ed25519PrivateKey.generate()
public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
audience = "a" * 64
keys = ApprovalKeys(audience, {"synthetic-admin": public})


def sign(executor, raw):
    auth, actor = authorize_operator(executor.broker, raw)
    claims = {
        **service_binding(auth, service_gateway.observe()), "actor": actor,
        "audience": audience, "trusted_digest": auth.trusted_digest, "expires_ns": 100,
    }
    signature = signer.sign(DOMAIN + canonical_json(claims)).hex()
    return canonical_json({"claims": claims, "signature": signature})


with tempfile.TemporaryDirectory() as directory:
    journal = ServiceJournal(directory)
    journal.initialize()
    executor = ControlledService(journal, source, keys=keys, clock=ManualClock())
    reload_envelope = sign(executor, reload)
    receipt = executor.execute(reload, reload_envelope)
    assert receipt.after.reload_count == receipt.before.reload_count + 1
    assert journal.history()[0]["approval"] == reload_envelope
    assert journal.history()[0]["state"] == "confirmed"

    restart_envelope = sign(executor, restart)
    dispatch = service_gateway.apply

    def exit_after_effect(*args, **kwargs):
        dispatch(*args, **kwargs)
        os._exit(37)

    pid = os.fork()
    if pid == 0:
        with patch.object(service_gateway, "apply", exit_after_effect):
            executor.execute(restart, restart_envelope)
        os._exit(38)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 37
    observed = service_gateway.observe()
    assert observed.invocation_id != receipt.after.invocation_id
    fresh = ControlledService(ServiceJournal(directory), source, keys=keys, clock=ManualClock())
    assert fresh.reconcile() == "needs_review"
    try:
        fresh.execute(restart, restart_envelope)
    except RecoveryDenied:
        pass
    else:
        raise RuntimeError("interrupted service request dispatched again")
    assert service_gateway.observe() == observed
    rows = journal.history()
    assert [row["state"] for row in rows] == ["confirmed", "needs_review"]
    assert rows[-1]["after_invocation"] == observed.invocation_id
    print("Signed reload committed. Interrupted restart was recorded and never reissued.")

    try:
        fresh.review_binding()
    except service_gateway.ServiceDenied:
        pass
    else:
        raise RuntimeError("review allowed with live sockets")

    Path(sys.argv[1]).touch()
    for _ in range(60):
        try:
            binding, actor, trusted = fresh.review_binding()
            break
        except service_gateway.ServiceDenied:
            time.sleep(0.25)
    else:
        raise RuntimeError("fixture did not drain")
    claims = {**binding, "actor": actor, "trusted_digest": trusted,
              "audience": audience, "expires_ns": 200}
    signature = signer.sign(REVIEW_DOMAIN + canonical_json(claims)).hex()
    review = canonical_json({"claims": claims, "signature": signature})
    assert fresh.resolve(review) == "reviewed_unknown"
    assert fresh.reconcile() is None
    assert journal.history()[-1]["resolution"] == review
    assert service_gateway.observe() == observed
    print("Signed review closed the hold with outcome unknown and preserved the service.")
