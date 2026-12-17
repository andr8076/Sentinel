"""Test real systemd service dispatch and process-loss recovery as the executor."""
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import socket
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from terminal_support import sign_on_terminal
from sentinel.jsonutil import canonical_json, loads_strict
from service_guard import ENDPOINT, STOP, execute_packet, request
from service_gateway import observe, ServiceUncertain

fixtures = Path(__file__).parent / "fixtures"
restart = (fixtures / "proposals/01_restart_demo_app.json").read_bytes()
reload = (fixtures / "proposals/02_reload_demo_app_unapproved.json").read_bytes()
channel = socket.socket(fileno=int(sys.argv[3]))
channel.settimeout(40)



def sign(name, incident=None):
    audience = loads_strict((fixtures / "authority.json").read_bytes())["audience"]
    issued = time.time_ns()
    mode = "authorize" if incident is None else "acknowledge-unknown"
    args = [sys.executable, "-s", "-B", str(fixtures.parent / "approve_service.py"),
            mode, "--proposal", str(fixtures / "proposals" / name),
            "--trusted-root", str(fixtures), "--instance-id", audience, "--issued-ns", str(issued),
            "--expires-ns", str(issued + 180_000_000_000)]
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


def wait_for(predicate):
    for _ in range(250):
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("test synchronization timed out")


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    if sys.argv[2] == "operator":
        signer = Ed25519PrivateKey.generate()
        public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        channel.sendall(public)
        assert channel.recv(8) == b"ready"
        assert not os.access("/run/sentinel-phase4/restart.sock", os.W_OK)
        assert not os.access("/run/sentinel-phase4/reload.sock", os.W_OK)
        assert not os.access("/run/sentinel-phase4/audit.sock", os.W_OK)
        assert not os.access(ENDPOINT, os.W_OK)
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
        assert channel.recv(8) == b"reverse"
        channel.sendall(sign("reverse.json"))
        raise SystemExit(0)

    assert sys.argv[2] == "exec"
    try:
        Path(os.fsdecode(channel.recv(4096))).read_bytes()
    except PermissionError:
        print("Executor cannot read the operator signing key.")
    else:
        raise AssertionError("private operator key accessible")
    ready = Path(sys.argv[1])
    reload_envelope = channel.recv(4096)
    packet = execute_packet(reload, reload_envelope)
    before = observe()
    assert STOP.exists()
    assert request(packet) == b"blocked"
    assert observe() == before
    ready.touch()
    wait_for(lambda: not STOP.exists())
    for invalid in (b"restart", execute_packet(reload, b"{}"), execute_packet(restart, reload_envelope),
                    execute_packet(reload + b" ", reload_envelope), b"R" + reload_envelope):
        assert request(invalid) == b"blocked"
    assert observe() == before
    print("Administrator stop, unsigned, altered and wrong-purpose requests blocked.", flush=True)

    reader, writer = os.pipe()
    workers = []
    for _ in range(2):
        child = os.fork()
        if child == 0:
            os.close(writer)
            os.read(reader, 1)
            result = request(packet)
            os._exit({b"confirmed": 0, b"blocked": 22}.get(result, 23))
        workers.append(child)
    os.close(reader)
    os.write(writer, b"go")
    os.close(writer)
    assert sorted(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in workers) == [0, 22]
    after = observe()
    assert after.reload_count == before.reload_count + 1 and after.invocation_id == before.invocation_id
    print("Two competing clients produced one signed reload.", flush=True)

    channel.sendall(b"next")
    restart_envelope = channel.recv(4096)
    restart_packet = execute_packet(restart, restart_envelope)
    # The administrator kills the guard after systemd changes the invocation.
    try:
        request(restart_packet)
    except ServiceUncertain:
        pass
    else:
        raise AssertionError("guard response survived interruption")
    wait_for(lambda: (STOP.parent / "drained").exists())
    observed = observe()
    assert observed.invocation_id != after.invocation_id and observed.reload_count == 0
    assert request(restart_packet) == b"blocked"
    binding = loads_strict(request(b"?"))
    assert binding["at_recovery"]["invocation_id"] == observed.invocation_id
    channel.sendall(canonical_json(binding))
    review = channel.recv(4096)
    assert request(b"R" + review) == b"reviewed_unknown"
    assert request(b"R" + review) == b"blocked"
    assert request(restart_packet) == b"blocked"
    assert observe() == observed
    print("Guard loss preserved the hold. Signed review closed it without a second restart.")

    # A separate approval restores the pre-restart service state. Never
    # treat the acknowledgement itself as permission to run another action.
    (ready.parent / "reviewed").touch()
    wait_for(lambda: (STOP.parent / "resumed").exists())
    assert request(packet) == b"blocked"
    channel.sendall(b"reverse")
    compensation = (fixtures / "proposals/reverse.json").read_bytes()
    signed = channel.recv(4096)
    assert request(execute_packet(compensation, signed)) == b"confirmed"
    restored = observe()
    assert restored.invocation_id == observed.invocation_id
    assert observed.reload_count == before.reload_count
    assert restored.reload_count == after.reload_count
    assert request(execute_packet(compensation, signed)) == b"blocked"
    assert observe() == restored
    print("Signed compensation restored the active fixture's pre-restart reload count.")
