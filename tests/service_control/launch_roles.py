"""Disposable CI only. Pass a private channel to two unprivileged test roles."""
import pwd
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


left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
with left, right:
    operator = launch("operator", left)
    executor = launch("exec", right)
assert executor.wait(timeout=55) == 0
assert operator.wait(timeout=10) == 0
