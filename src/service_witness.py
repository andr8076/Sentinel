"""Independent, append-only transition commitments for one fixture journal."""
from collections import namedtuple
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
PREPARED, DISPATCHING, CANCELLED, CONFIRMED, REVIEW, RESOLVED = range(len(STATES))
NEXT = {PREPARED: (DISPATCHING, CANCELLED), DISPATCHING: (CANCELLED, CONFIRMED, REVIEW),
        REVIEW: (RESOLVED,)}
Record = namedtuple("Record", "prefix request proposal immutable state observation resolution")
NO_OBSERVATION = sha256(canonical_json({"after": [None, None]})).digest()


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


STAGING = """
CREATE TABLE IF NOT EXISTS staged (
    slot INTEGER PRIMARY KEY CHECK (slot = 1),
    base BLOB NOT NULL,
    entry BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS abandoned (
    seq INTEGER PRIMARY KEY,
    base BLOB NOT NULL,
    entry BLOB NOT NULL
);
"""


def provision(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(f"""
            PRAGMA synchronous=EXTRA;
            BEGIN IMMEDIATE;
            CREATE TABLE events(seq INTEGER PRIMARY KEY, entry BLOB NOT NULL,
                                request BLOB UNIQUE, proposal BLOB UNIQUE);
            {STAGING}
            PRAGMA user_version=1;
            COMMIT;
        """)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def validate(previous, entry):
    if type(entry) is not bytes or len(entry) != EVENT.size:
        raise RecoveryDenied("malformed audit event")
    old = Record(*EVENT.unpack(previous)) if previous else None
    new = Record(*EVENT.unpack(entry))
    if (new.state == RESOLVED) != (new.resolution != EMPTY):
        raise RecoveryDenied("invalid resolution evidence")
    if new.state in (PREPARED, DISPATCHING, CANCELLED) and new.observation != NO_OBSERVATION:
        raise RecoveryDenied("unexpected service observation")
    if new.state == CONFIRMED and new.observation == NO_OBSERVATION:
        raise RecoveryDenied("missing service observation")
    if new.state == PREPARED:
        if new.prefix != (digest(previous) if previous else EMPTY) or (old and old.state in NEXT):
            raise RecoveryDenied("invalid service history prefix")
        return new.request, new.proposal
    if (not old or old[:4] != new[:4] or new.state not in NEXT.get(old.state, ())
            or (old.state == REVIEW and old.observation != new.observation)):
        raise RecoveryDenied("unauthorized audit transition")
    return None, None


def replay(db):
    previous = None
    count = 0
    for seq, entry, request, proposal in db.execute(
            "SELECT seq, entry, request, proposal FROM events ORDER BY seq"):
        count += 1
        if (seq != count or count > 4 * MAX_ENTRIES
                or validate(previous, entry) != (request, proposal)):
            raise RecoveryDenied("inconsistent audit history")
        previous = entry
    return count, previous


def prepare(db, head, previous, count, entry):
    if count >= 4 * MAX_ENTRIES:
        raise RecoveryDenied("audit capacity reached")
    request, proposal = validate(previous, entry)
    if request is not None and db.execute(
            "SELECT 1 FROM events WHERE request = ? OR proposal = ?", (request, proposal)).fetchone():
        raise RecoveryDenied("duplicate witnessed request")
    db.execute("INSERT INTO staged VALUES (1, ?, ?)", (head, entry))


def settle(db, head, previous, staged, local):
    base, entry = staged
    if base != head:
        raise RecoveryDenied("staged transition has the wrong predecessor")
    request, proposal = validate(previous, entry)
    if local == digest(entry):
        db.execute("INSERT INTO events(entry, request, proposal) VALUES (?, ?, ?)",
                   (entry, request, proposal))
    elif local == head:
        # SQLite rolled back before the local commit. Preserve the attempted
        # transition separately without changing the last committed event.
        if db.execute("SELECT count(*) FROM abandoned").fetchone()[0] >= MAX_ENTRIES:
            raise RecoveryDenied("abandoned transition capacity reached")
        db.execute("INSERT INTO abandoned(base, entry) VALUES (?, ?)", (base, entry))
    else:
        raise RecoveryDenied("journal matches neither side of the staged transition")
    db.execute("DELETE FROM staged WHERE slot = 1")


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
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    # Only extend an existing witness. Never create an events table here.
                    db.execute("SELECT seq, entry, request, proposal FROM events LIMIT 0")
                    db.executescript("BEGIN IMMEDIATE;" + STAGING + "PRAGMA user_version=1; COMMIT;")
                elif version != 1:
                    raise RecoveryDenied("unsupported witness version")
                db.execute("BEGIN IMMEDIATE")
                count, previous = replay(db)
                head = digest(previous) if previous else EMPTY
                staged = db.execute("SELECT base, entry FROM staged WHERE slot = 1").fetchone()
                if staged is None:
                    if packet in (b"?" + head, b"!" + head):
                        return
                    if len(packet) != 1 + EVENT.size or packet[:1] != b"S":
                        raise RecoveryDenied("service history mismatch")
                    prepare(db, head, previous, count, packet[1:])
                elif packet[:1] == b"!" and len(packet) == 33:
                    settle(db, head, previous, staged, packet[1:])
                else:
                    raise RecoveryDenied("pending transition requires reconciliation")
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
    uid = pwd.getpwnam("sentinel-phase4-guard").pw_uid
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
