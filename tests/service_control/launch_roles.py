"""Disposable CI only. Pass a private channel to two unprivileged test roles."""
from hashlib import sha256
import json
from pathlib import Path
import pwd
import time
import socket
import subprocess
import sys


def launch(role, channel):
    account = pwd.getpwnam("sentinel-phase4-" + role)
    assert account.pw_uid and account.pw_gid
    return subprocess.Popen(
        [sys.executable, "-s", "-B", "/opt/sentinel-phase4/check_journal.py",
         sys.argv[1], role, str(channel.fileno())],
        cwd="/opt/sentinel-phase4", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        pass_fds=(channel.fileno(),), user=account.pw_uid, group=account.pw_gid,
        extra_groups=[], umask=0o077, stdin=subprocess.DEVNULL)


# Provision a per-boot test policy from the root-owned checkout.
trust = Path("/opt/sentinel-phase4/fixtures")
state = json.loads((trust / "state.json").read_bytes())
reload_raw = (trust / "proposals/02_reload_demo_app_unapproved.json").read_bytes()
state["approvals"].append(dict(state["approvals"][0], proposal_digest=sha256(reload_raw).hexdigest()))
compensation = json.loads(reload_raw)
compensation["proposal_id"] = "ee4fc644cb934aa59f1ee61c4507b067"
compensation["reason"] = "restore the reviewed pre-restart fixture state"
encoded = json.dumps(compensation).encode()
(trust / "proposals/reverse.json").write_bytes(encoded)
state["approvals"].append(dict(state["approvals"][0], proposal_digest=sha256(encoded).hexdigest()))
for approval in state["approvals"]:
    approval["expires_at_ns"] = time.time_ns() + 600_000_000_000
(trust / "state.json").write_text(json.dumps(state))

left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
with left, right:
    operator = launch("operator", left)
    right.settimeout(10)
    public = right.recv(33)
    assert len(public) == 32
    (trust / "operator.pub").write_bytes(public)
    subprocess.run([sys.executable, "-s", "-B", str(trust.parent / "guard_authority.py"),
                    "enroll", "--utc-ns", str(time.time_ns()), "--public-key", str(trust / "operator.pub")],
                   check=True)
    right.sendall(b"ready")
    executor = launch("exec", right)
assert executor.wait(timeout=55) == 0
assert operator.wait(timeout=10) == 0
