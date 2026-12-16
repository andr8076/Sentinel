"""Client for the two fixed Phase 4 systemd fixture operations."""
from dataclasses import dataclass
from enum import Enum
import os
import pwd
import re
import socket
import struct
import subprocess

UNIT = "sentinel-phase4-fixture.service"
ACCOUNT = "sentinel-phase4-guard"
UNIT_PATH = "/etc/systemd/system/" + UNIT
SOCKET_DIRECTORY = "/run/sentinel-phase4"
ACKNOWLEDGEMENT = b"sentinel-ok\n"
SYSTEMCTL = "/usr/bin/systemctl"
PROPERTIES = ("Id", "FragmentPath", "LoadState", "ActiveState", "SubState",
              "CanReload", "NeedDaemonReload", "Transient", "InvocationID", "StatusText")
INVOCATION = re.compile(r"[0-9a-f]{32}")
STATUS = re.compile(r"phase4 reloads=([0-9]{1,9})")


class Operation(Enum):
    RESTART = "restart"
    RELOAD = "reload"


class ServiceDenied(ValueError):
    """The operation was rejected before connecting to the gateway."""


class ServiceUncertain(RuntimeError):
    """The gateway may have queued the operation. Inspect before proceeding."""


@dataclass(frozen=True)
class Snapshot:
    invocation_id: str
    reload_count: int


@dataclass(frozen=True)
class ServiceReceipt:
    operation: Operation
    before: Snapshot
    after: Snapshot


def _check_identity():
    try:
        account = pwd.getpwnam(ACCOUNT)
    except KeyError:
        raise ServiceDenied("fixture guard account is missing") from None
    if (account.pw_uid == 0 or os.getresuid() != (account.pw_uid,) * 3
            or os.getresgid() != (account.pw_gid,) * 3
            or set(os.getgroups()) - {account.pw_gid}):
        raise ServiceDenied("fixture guard identity required")


def observe():
    arguments = [SYSTEMCTL, "--system", "--no-ask-password", "--no-pager", "show",
                 *("--property=" + name for name in PROPERTIES), "--", UNIT]
    try:
        result = subprocess.run(arguments, check=True, timeout=5, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        properties = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ServiceDenied("fixture observation unavailable") from exc
    fixed = {
        "Id": UNIT, "FragmentPath": UNIT_PATH, "LoadState": "loaded",
        "ActiveState": "active", "SubState": "running", "CanReload": "yes",
        "NeedDaemonReload": "no", "Transient": "no",
    }
    invocation = properties.get("InvocationID", "")
    status = STATUS.fullmatch(properties.get("StatusText", ""))
    if (any(properties.get(key) != value for key, value in fixed.items())
            or not INVOCATION.fullmatch(invocation) or invocation == "0" * 32 or status is None):
        raise ServiceDenied("fixture is absent, inactive or changed")
    return Snapshot(invocation, int(status[1]))


def _request(operation):
    pathname = f"{SOCKET_DIRECTORY}/{operation.value}.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(12)
        # The path is fixed in a root-owned runtime directory. A successful
        # connect alone queues the corresponding fixed systemd handler.
        connection.connect(pathname)
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, _gid = struct.unpack("3i", credentials)
        if (pid, uid) != (1, 0):
            raise ServiceUncertain("gateway listener is not systemd")
        with connection.makefile("rb") as stream:
            if stream.read(len(ACKNOWLEDGEMENT)) != ACKNOWLEDGEMENT:
                raise ServiceUncertain("gateway acknowledgement missing")


def apply(operation, *, expected=None, authorize=None):
    """Dispatch once and verify the resulting state for the disposable fixture."""
    if type(operation) is not Operation:
        raise ServiceDenied("operation must be an allowlisted verb")
    _check_identity()
    before = observe()
    if expected is not None and before != expected:
        raise ServiceDenied("service state changed before dispatch")
    if authorize is not None:
        authorize()
    try:
        _request(operation)
        after = observe()
    except (OSError, ServiceDenied) as exc:
        raise ServiceUncertain("service result is uncertain") from exc
    if operation is Operation.RESTART:
        verified = before.invocation_id != after.invocation_id and after.reload_count == 0
    else:
        verified = (before.invocation_id == after.invocation_id
                    and after.reload_count == before.reload_count + 1)
    if not verified:
        raise ServiceUncertain("postcondition did not match the requested operation")
    return ServiceReceipt(operation, before, after)


def _manager_lines(*args):
    try:
        result = subprocess.run(
            [SYSTEMCTL, "--system", "--no-ask-password", "--no-pager", "--no-legend",
             "--plain", "--full", *args],
            check=True, timeout=5, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return result.stdout.decode("ascii").splitlines()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ServiceDenied("cannot establish gateway inactivity") from exc


def require_drained():
    """The administrator must keep both sockets stopped throughout review."""
    for verb in Operation:
        unit = f"sentinel-phase4-{verb.value}.socket"
        lines = _manager_lines("show", "-p", "Id,LoadState,ActiveState,SubState", "--", unit)
        if sorted(lines) != sorted([f"Id={unit}", "LoadState=loaded",
                                    "ActiveState=inactive", "SubState=dead"]):
            raise ServiceDenied("stop both fixture sockets before review")
    if _manager_lines("list-units", "--all", "--state=activating,active,reloading,deactivating",
                      "--", "sentinel-phase4-restart@*.service", "sentinel-phase4-reload@*.service"):
        raise ServiceDenied("fixture handler still running")
    if any("sentinel-phase4-" in line for line in _manager_lines("list-jobs")):
        raise ServiceDenied("fixture job still queued")
