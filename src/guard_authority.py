"""Administrator-provisioned fixture identity and bounded UTC attestation."""
import argparse
from contextlib import closing
from dataclasses import asdict, dataclass
import fcntl
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
import time

from sentinel.jsonutil import canonical_json, loads_strict
from sentinel.recovery import RecoveryDenied

ROOT = Path("/opt/sentinel-phase4/fixtures")
STATE = Path("/var/lib/sentinel-phase4-guard/clock.db")
BOOT = Path("/proc/sys/kernel/random/boot_id")
SECOND = 10**9
MAX_DRIFT = 5 * SECOND
LEASE = 3600 * SECOND


def elapsed():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


@dataclass(frozen=True)
class Authority:
    audience: str
    operator: str
    boot: str
    generation: int
    utc: int
    ticks: int


def read_authority(root=ROOT):
    path = root / "authority.json"
    for item, kind in ((root, stat.S_ISDIR), (path, stat.S_ISREG)):
        info = item.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or not kind(info.st_mode):
            raise RecoveryDenied("unsafe administrator provisioning")
    data = path.read_bytes()
    try:
        record = Authority(**loads_strict(data))
        if (canonical_json(asdict(record)) != data
                or not re.fullmatch("[a-f0-9]{64}", record.audience)
                or not re.fullmatch("[a-f0-9]{64}", record.operator)
                or not re.fullmatch("[a-f0-9-]{36}", record.boot)
                or any(type(n) is not int or not 0 < n < 2**63
                       for n in (record.generation, record.utc, record.ticks))):
            raise RecoveryDenied("invalid authority")
        return record
    except (ValueError, TypeError) as exc:
        raise RecoveryDenied("invalid provisioning") from exc


def provision(mode, utc, public=None):
    if os.geteuid() != 0:
        raise RecoveryDenied("administrator required")
    fd = os.open(ROOT, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RecoveryDenied("private administrator provisioning directory required")
        path = ROOT / "authority.json"
        previous = None if mode == "enroll" else read_authority()
        if mode == "enroll" and path.exists():
            raise RecoveryDenied("already enrolled")
        if mode == "attest":
            if public is not None:
                raise RecoveryDenied("attestation cannot replace keys")
            operator, audience = previous.operator, previous.audience
        elif mode in ("enroll", "rotate") and public and len(public) == 32 and any(public):
            operator, audience = public.hex(), secrets.token_hex(32)
            if previous and operator == previous.operator:
                raise RecoveryDenied("rotation requires a new key")
        else:
            raise RecoveryDenied("raw Ed25519 public key required")
        if (utc < 1700000000 * SECOND or abs(time.time_ns() - utc) > MAX_DRIFT
                or previous and utc <= previous.utc):
            raise RecoveryDenied("invalid administrator UTC reference")
        record = Authority(audience, operator, BOOT.read_text().strip(),
                           previous.generation + 1 if previous else 1, utc, elapsed())
        with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as out:
            out.write(canonical_json(asdict(record)))
            out.flush()
            os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
        os.replace(out.name, path)
        os.fsync(fd)
        return audience
    finally:
        os.close(fd)


def initialize_clock(path=STATE):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA synchronous=EXTRA;
            BEGIN IMMEDIATE;
            CREATE TABLE floor(id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER,
                boot TEXT, ticks INTEGER, wall INTEGER, sequence INTEGER, blocked INTEGER);
            INSERT INTO floor VALUES(1,0,'',0,0,0,0);
            COMMIT;
        """)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AttestedClock:
    def __init__(self, identity, path=STATE):
        self.identity = identity
        self.path = path

    def now_ns(self):
        auth = self.identity
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise RecoveryDenied("unsafe clock database")
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                                     isolation_level=None)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT generation, boot, ticks, wall, sequence, blocked FROM floor WHERE id=1"
            ).fetchone()
            if row is None or any(type(row[i]) is not int or row[i] < 0 for i in (0, 2, 3, 4, 5)):
                raise RecoveryDenied("invalid clock history")
            generation, boot, last, floor, sequence, blocked = row
            ticks = elapsed()
            wall = time.time_ns()
            current = BOOT.read_text().strip()
            estimate = auth.utc + ticks - auth.ticks
            if (read_authority() != auth or auth.generation < generation
                    or auth.generation <= blocked or auth.boot != current
                    or ticks < auth.ticks or ticks - auth.ticks > LEASE
                    or (boot == current and ticks < last)
                    or (boot != current and auth.generation <= generation)
                    or abs(estimate - wall) > MAX_DRIFT or wall < floor
                    or (auth.generation > generation and auth.utc < floor)):
                db.execute("UPDATE floor SET blocked=max(blocked,?)", (auth.generation,))
                db.execute("COMMIT")
                raise RecoveryDenied("time untrusted, fresh administrator attestation required")
            db.execute("UPDATE floor SET generation=?, boot=?, ticks=?, wall=?, sequence=?",
                       (auth.generation, current, ticks, wall, sequence + 1))
            db.execute("COMMIT")
            return wall


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["enroll", "attest", "rotate"])
    parser.add_argument("--utc-ns", type=int, required=True)
    parser.add_argument("--public-key", type=Path)
    args = parser.parse_args()
    public = None
    if args.public_key:
        with args.public_key.open("rb") as stream:
            public = stream.read(33)
    print(provision(args.mode, args.utc_ns, public))
