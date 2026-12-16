"""Independent, append-only transition commitments for one fixture journal."""
from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import struct
import sys

from sentinel.jsonutil import canonical_json
from sentinel.recovery import RecoveryDenied
from service_journal import MAX_ENTRIES

ENDPOINT = "/run/sentinel-phase4/audit.sock"
STORE = Path("/var/lib/sentinel-phase4-audit/events.db")
EMPTY = bytes(32)
# Prior closed history, request ID, exact proposal, immutable fields, state,
# recovery/result observation and optional acknowledgement.
EVENT = struct.Struct("!32s32s32s32sB32s32s")
STATES = ("prepared", "dispatching", "cancelled", "confirmed", "needs_review", "reviewed_unknown")
NEXT = {0: (1, 2), 1: (2, 3, 4), 4: (5,)}


def digest(raw):
    return sha256(raw).digest()


def projection(db):
    head = EMPTY
    last = None
    for row in db.execute("SELECT * FROM operations ORDER BY rowid"):
        immutable = [row["action"], row["proposal_digest"], digest(row["approval"]).hex(),
                     row["before_invocation"], row["before_reloads"]]
        after = [row["after_invocation"], row["after_reloads"]]
        last = EVENT.pack(head, digest(row["proposal_id"].encode()), digest(row["proposal"]),
                          digest(canonical_json({"fields": immutable})), STATES.index(row["state"]),
                          digest(canonical_json({"after": after})),
                          EMPTY if row["resolution"] is None else digest(row["resolution"]))
        head = digest(last)
    return head, last


def provision(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=EXTRA;
            CREATE TABLE events(seq INTEGER PRIMARY KEY, entry BLOB NOT NULL,
                                request BLOB UNIQUE, proposal BLOB UNIQUE);
        """)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Ledger:
    """Only the witness account opens this database. Never bootstrap on lookup."""

    def __init__(self, path):
        self.path = path.absolute()

    def exchange(self, packet):
        try:
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                                         isolation_level=None)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA synchronous=EXTRA")
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT seq, entry FROM events ORDER BY seq DESC LIMIT 1").fetchone()
                head = digest(row[1]) if row else EMPTY
                if packet == b"?" + head:
                    return
                if len(packet) != 1 + EVENT.size or packet[:1] != b"+":
                    raise RecoveryDenied("service history mismatch")
                entry = packet[1:]
                new = EVENT.unpack(entry)
                old = EVENT.unpack(row[1]) if row else None
                if row and row[0] >= 4 * MAX_ENTRIES:
                    raise RecoveryDenied("audit capacity reached")
                if new[4] == 0:
                    if new[0] != head or (old and old[4] in NEXT):
                        raise RecoveryDenied("invalid service history prefix")
                    request, proposal = new[1:3]
                else:
                    if (not old or old[:4] != new[:4] or new[4] not in NEXT.get(old[4], ())
                            or (old[4] == 4 and old[5] != new[5])):
                        raise RecoveryDenied("unauthorized audit transition")
                    request = proposal = None
                if (new[4] == 5) != (new[6] != EMPTY):
                    raise RecoveryDenied("invalid resolution evidence")
                db.execute("INSERT INTO events(entry, request, proposal) VALUES (?, ?, ?)",
                           (entry, request, proposal))
                db.execute("COMMIT")
        except sqlite3.Error as exc:
            raise RecoveryDenied("service audit refused or unavailable") from exc


def peer(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


class SocketWitness:
    def exchange(self, packet):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
                connection.settimeout(4)
                connection.connect(ENDPOINT)
                if peer(connection)[:2] != (1, 0):
                    raise RecoveryDenied("audit listener must be systemd")
                connection.sendall(packet)
                if connection.recv(2) != b"Y":
                    raise RecoveryDenied("independent service audit rejected history")
        except OSError as exc:
            raise RecoveryDenied("independent service audit unavailable") from exc


def serve():
    uid = pwd.getpwnam("sentinel-phase4-exec").pw_uid
    if not uid or os.geteuid() != pwd.getpwnam("sentinel-phase4-audit").pw_uid:
        raise RecoveryDenied("unexpected witness identity")
    ledger = Ledger(STORE)
    with socket.socket(fileno=3) as listener:
        while True:
            connection, _ = listener.accept()
            with connection:
                try:
                    connection.settimeout(2)
                    if peer(connection)[1] != uid:
                        continue
                    ledger.exchange(connection.recv(EVENT.size + 2))
                    connection.sendall(b"Y")
                except (OSError, RecoveryDenied):
                    continue


if __name__ == "__main__":
    if sys.argv[1:] == ["initialize"]:
        provision(STORE)
    elif not sys.argv[1:]:
        serve()
    else:
        raise SystemExit(2)
