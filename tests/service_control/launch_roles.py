"""Disposable CI only. Pass a private channel to two unprivileged test roles."""
from hashlib import sha256
import json
from pathlib import Path
import pwd
import secrets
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
for approval in state["approvals"]:
    approval["expires_at_ns"] = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 600_000_000_000
(trust / "state.json").write_text(json.dumps(state))
(trust / "boot").write_bytes(Path("/proc/sys/kernel/random/boot_id").read_bytes())
(trust / "audience").write_text(secrets.token_hex(32))

left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
with left, right:
    operator = launch("operator", left)
    right.settimeout(10)
    public = right.recv(33)
    assert len(public) == 32
    (trust / "operator.pub").write_bytes(public)
    executor = launch("exec", right)
assert executor.wait(timeout=55) == 0
assert operator.wait(timeout=10) == 0
