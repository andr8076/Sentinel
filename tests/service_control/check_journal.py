"""Test real systemd service dispatch and process-loss recovery as the executor."""
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import socket
import time
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from terminal_support import sign_on_terminal
from controlled_service import ControlledService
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
channel = socket.socket(fileno=int(sys.argv[3]))
channel.settimeout(40)
audience = "a" * 64


def sign(name, incident=None):
    mode = "authorize" if incident is None else "acknowledge-unknown"
    args = [sys.executable, "-s", "-B", str(fixtures.parent / "approve_service.py"),
            mode, "--proposal", str(fixtures / "proposals" / name),
            "--trusted-root", str(root), "--instance-id", audience, "--expires-ns", "100"]
    purpose = b"service action"
    if incident is not None:
        (root / "incident").write_bytes(canonical_json(incident))
        (root / "original").write_bytes(restart_envelope)
        (root / "public").write_bytes(public)
        args.extend(["--incident", str(root / "incident"), "--approval", str(root / "original"),
                     "--public-key", str(root / "public")])
        purpose = b"acknowledgement"
    preview = subprocess.check_output(args)
    challenge = preview.split()[-1]
    assert len(challenge) == 64
    code, envelope, transcript = sign_on_terminal(
        root / (mode + name), args + ["--key", str(root / "operator.pem")], dict(os.environ),
        b"to sign this " + purpose + b": ", challenge, password)
    assert code == 0 and password not in transcript
    assert (b"Outcome unknown" in transcript) == (incident is not None)
    print("Terminal signed", mode, name, flush=True)
    return envelope


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    if sys.argv[2] == "operator":
        signer = Ed25519PrivateKey.generate()
        public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        channel.sendall(public)
        assert not os.access("/run/sentinel-phase4/restart.sock", os.W_OK)
        assert not os.access("/run/sentinel-phase4/reload.sock", os.W_OK)
        assert not os.access("/run/sentinel-phase4/audit.sock", os.W_OK)
        (root / "state.json").write_bytes(canonical_json(state))
        (root / "policy.json").write_bytes((fixtures / "policy.json").read_bytes())
        password = b"disposable test key"
        with (root / "operator.pem").open("wb") as pem:
            os.fchmod(pem.fileno(), 0o600)
            pem.write(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(password)))
        channel.sendall(os.fsencode(root / "operator.pem"))
        channel.sendall(sign("02_reload_demo_app_unapproved.json"))
        assert channel.recv(8) == b"next"
        restart_envelope = sign("01_restart_demo_app.json")
        channel.sendall(restart_envelope)
        incident = loads_strict(channel.recv(4096))
        channel.sendall(sign("01_restart_demo_app.json", incident))
        raise SystemExit(0)

    assert sys.argv[2] == "exec"
    public = channel.recv(33)
    keys = ApprovalKeys(audience, {"synthetic-admin": public})
    try:
        Path(os.fsdecode(channel.recv(4096))).read_bytes()
    except PermissionError:
        print("Executor cannot read the operator signing key.")
    else:
        raise AssertionError("private operator key accessible")
    journal = ServiceJournal(directory)
    journal.initialize()
    executor = ControlledService(journal, source, keys=keys, clock=ManualClock())
    reload_envelope = channel.recv(4096)
    before = service_gateway.observe()
    stop = root / "DISABLED"
    stop.touch()
    try:
        executor.execute(reload, reload_envelope)
    except RecoveryDenied:
        pass
    else:
        raise AssertionError("emergency stop ignored")
    assert service_gateway.observe() == before and not executor.history()
    stop.unlink()
    reader, writer = os.pipe()
    workers = []
    for _ in range(2):
        child = os.fork()
        if child == 0:
            os.close(writer)
            os.read(reader, 1)
            try:
                executor.execute(reload, reload_envelope)
            except RecoveryDenied:
                os._exit(22)
            os._exit(0)
        workers.append(child)
    os.close(reader)
    os.write(writer, b"go")
    os.close(writer)
    assert sorted(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in workers) == [0, 22]
    after = service_gateway.observe()
    assert after.reload_count == before.reload_count + 1
    assert after.invocation_id == before.invocation_id
    print("Emergency stop worked and two competing executors produced one reload.")
    assert executor.history()[0]["approval"] == reload_envelope
    assert executor.history()[0]["state"] == "confirmed"

    channel.sendall(b"next")
    restart_envelope = channel.recv(4096)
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
    assert observed.invocation_id != after.invocation_id
    fresh = ControlledService(ServiceJournal(directory), source, keys=keys, clock=ManualClock())
    assert fresh.reconcile() == "needs_review"
    try:
        fresh.execute(restart, restart_envelope)
    except RecoveryDenied:
        pass
    else:
        raise RuntimeError("interrupted service request dispatched again")
    assert service_gateway.observe() == observed
    rows = executor.history()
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
    channel.sendall(canonical_json(binding))
    review = channel.recv(4096)
    assert fresh.resolve(review) == "reviewed_unknown"
    assert fresh.reconcile() is None
    assert executor.history()[-1]["resolution"] == review
    assert service_gateway.observe() == observed
    print("Signed review closed the hold with outcome unknown and preserved the service.")

    with journal.locked() as db:
        db.execute("DELETE FROM operations WHERE state = 'reviewed_unknown'")
    for check in (fresh.reconcile, fresh.history):
        try:
            check()
        except RecoveryDenied:
            continue
        raise AssertionError("witness accepted truncated journal")
    print("Independent witness rejected a truncated executor journal.")
