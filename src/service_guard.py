"""One signed request per connection to the disposable systemd fixture guard."""
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import stat
import struct
import sys
import time

from controlled_service import ControlledService
from sentinel.jsonutil import canonical_json, MAX_DOCUMENT_BYTES
from sentinel.recovery import MAX_APPROVAL_EVIDENCE, RecoveryDenied
from sentinel.trust import load_trusted_state
from service_gateway import ACCOUNT, ServiceDenied, ServiceUncertain, require_drained
from service_journal import ServiceJournal
from service_witness import peer
from signed_restore import ApprovalKeys

TRUST = Path("/opt/sentinel-phase4/fixtures")
JOURNAL = Path("/var/lib/sentinel-phase4-guard")
ENDPOINT = "/run/sentinel-phase4/guard.sock"
STOP = Path("/run/sentinel-phase4/DISABLED")
BOOT = Path("/proc/sys/kernel/random/boot_id")
HEADER = struct.Struct("!cI")
LIMIT = HEADER.size + MAX_DOCUMENT_BYTES + MAX_APPROVAL_EVIDENCE


class BootClock:
    """The harness provisions approvals for exactly one Linux boot."""

    def __init__(self, boot):
        self.boot = boot

    def now_ns(self):
        if BOOT.read_bytes() != self.boot:
            raise RecoveryDenied("reprovision after reboot")
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Guard(ControlledService):
    def _enabled(self):
        super()._enabled()
        try:
            STOP.lstat()
        except FileNotFoundError:
            return
        raise RecoveryDenied("administrator emergency stop")


def provisioning():
    return ((TRUST / "audience").read_text("ascii").strip(),
            (TRUST / "operator.pub").read_bytes(), (TRUST / "boot").read_bytes())


class GuardSource:
    def __init__(self):
        self.identity = provisioning()

    def snapshot(self):
        state = load_trusted_state(TRUST)
        if provisioning() != self.identity:
            raise RecoveryDenied("guard provisioning changed")
        return state


def load_guard():
    source = GuardSource()
    audience, public, boot = source.identity
    keys = ApprovalKeys(audience, {"synthetic-admin": public})
    return Guard(ServiceJournal(JOURNAL), source, keys=keys, clock=BootClock(boot))


def execute_packet(raw, envelope):
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_DOCUMENT_BYTES
            or type(envelope) is not bytes or not 1 <= len(envelope) <= MAX_APPROVAL_EVIDENCE):
        raise RecoveryDenied("bounded proposal and signature required")
    return HEADER.pack(b"E", len(raw)) + raw + envelope


def request(packet):
    """Single exchange. There is no automatic replay on timeout or lost reply."""
    if type(packet) is not bytes or not 1 <= len(packet) <= LIMIT:
        raise RecoveryDenied("bounded guard request required")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(30)
            connection.connect(ENDPOINT)
            if peer(connection)[:2] != (1, 0):
                raise RecoveryDenied("expected systemd guard listener")
            connection.sendall(packet)
            response = connection.recv(4097)
    except OSError as exc:
        raise ServiceUncertain("guard response unavailable") from exc
    if not response or response == b"unknown" or len(response) > 4096:
        raise ServiceUncertain("guard outcome unavailable")
    return response


def handle(guard, packet):
    if packet == b"?":
        binding, _, _ = guard.review_binding()
        return canonical_json(binding)
    if packet[:1] == b"R" and 1 < len(packet) <= 1 + MAX_APPROVAL_EVIDENCE:
        guard.resolve(packet[1:])
        return b"reviewed_unknown"
    if not HEADER.size < len(packet) <= LIMIT:
        raise RecoveryDenied("invalid request size")
    verb, size = HEADER.unpack_from(packet)
    boundary = HEADER.size + size
    if (verb != b"E" or not 1 <= size <= MAX_DOCUMENT_BYTES
            or not 1 <= len(packet) - boundary <= MAX_APPROVAL_EVIDENCE):
        raise RecoveryDenied("invalid request framing")
    guard.execute(packet[HEADER.size:boundary], packet[boundary:])
    return b"confirmed"


def serve():
    client = pwd.getpwnam("sentinel-phase4-exec").pw_uid
    if client in (0, os.geteuid()):
        raise RecoveryDenied("distinct unprivileged client required")
    with socket.socket(fileno=3) as listener:
        while True:
            connection, _ = listener.accept()
            with connection:
                try:
                    connection.settimeout(3)
                    if peer(connection)[1] != client:
                        continue
                    packet = connection.recv(LIMIT + 1)
                    try:
                        guard = load_guard()
                        guard.reconcile()
                        response = handle(guard, packet)
                    except (ServiceUncertain, sqlite3.Error, OSError):
                        response = b"unknown"
                    except (RecoveryDenied, ServiceDenied, ValueError):
                        response = b"blocked"
                    connection.sendall(response)
                except OSError:
                    continue


def require_offline():
    try:
        marker = STOP.lstat()
    except FileNotFoundError:
        raise RecoveryDenied("administrator emergency stop required") from None
    if marker.st_uid != 0 or not stat.S_ISREG(marker.st_mode):
        raise RecoveryDenied("invalid administrator stop marker")
    try:
        Path(ENDPOINT).lstat()
    except FileNotFoundError:
        require_drained()
        return
    raise RecoveryDenied("stop the guard socket before restoring a checkpoint")


if __name__ == "__main__":
    if not os.geteuid() or os.geteuid() != pwd.getpwnam(ACCOUNT).pw_uid:
        raise SystemExit("fixture guard account required")
    if sys.argv[1:] == ["initialize"]:
        ServiceJournal(JOURNAL).initialize()
    elif sys.argv[1:] == ["checkpoint"]:
        from service_checkpoint import checkpoint
        print(checkpoint(load_guard()))
    elif sys.argv[1:] == ["restore-checkpoint"]:
        from service_checkpoint import restore_checkpoint
        print(restore_checkpoint(load_guard(), require_offline))
    elif not sys.argv[1:]:
        serve()
    else:
        raise SystemExit(2)
