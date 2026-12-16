"""Linux simulation storage. Only use a dedicated, trusted private directory."""
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import json
import os
import secrets
import stat

from sentinel.jsonutil import canonical_json
from sentinel.recovery import (
    AttributedBegin, GENESIS, MAX_RECORDS, Record, RecoveryDenied, RecoveryPoint, State,
    replay, verify_point,
)

_NAME = "demo-recovery-v1.json"
_LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class Checkpoint:
    anchor: tuple[int, str]
    state: State
    point: RecoveryPoint | None


@contextmanager
def _locked(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RecoveryDenied("private directory required")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def _encode(rows, anchor, point):
    return canonical_json({
        "version": 1, "count": anchor[0], "head": anchor[1],
        "records": [vars(row) for row in rows],
        "original": None if point is None else point.original.hex(),
    })


def _publish(fd, data):
    if len(data) > _LIMIT:
        raise RecoveryDenied("checkpoint too large")
    temp = ".pending-" + secrets.token_hex(16)
    out = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, _NAME, src_dir_fd=fd, dst_dir_fd=fd)
    except BaseException:
        os.unlink(temp, dir_fd=fd)
        raise
    os.fsync(fd)


def _read(fd, expected):
    with os.fdopen(os.open(_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                           dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > _LIMIT):
            raise RecoveryDenied("invalid checkpoint file")
        data = stream.read(_LIMIT + 1)
    try:
        doc = json.loads(data.decode("utf-8"))
        if type(doc["records"]) is not list or len(doc["records"]) > MAX_RECORDS:
            raise RecoveryDenied("invalid record list")
        if any(type(item) is not dict for item in doc["records"]):
            raise RecoveryDenied("invalid record")
        rows = tuple((AttributedBegin if "evidence" in item else Record)(**item)
                     for item in doc["records"])
        anchor = (doc["count"], doc["head"])
        state = replay(rows, anchor)
        if expected is not None and (type(expected) is not tuple or len(expected) != 2
                                     or type(expected[0]) is not int or expected != anchor):
            raise RecoveryDenied("stale or unexpected journal")
        point = None
        if state.pending:
            point = RecoveryPoint(state.pending, bytes.fromhex(doc["original"]))
            verify_point(state, point)
        if data != _encode(rows, anchor, point):
            raise RecoveryDenied("noncanonical checkpoint")
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RecoveryDenied("invalid checkpoint") from exc
    return rows, Checkpoint(anchor, state, point)


def initialize(directory):
    """Explicit provisioning only. Never reset a missing file on restart."""
    with _locked(directory) as fd:
        try:
            os.stat(_NAME, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if os.listdir(fd):
                raise RecoveryDenied("expected empty directory")
            _publish(fd, _encode((), (0, GENESIS), None))
            return _read(fd, (0, GENESIS))[1]
        raise RecoveryDenied("already initialized")


def recover(directory, expected=None):
    """Omitting the external anchor checks local consistency only."""
    with _locked(directory) as fd:
        result = _read(fd, expected)[1]
        os.fsync(fd)
        return result


def history(directory, expected):
    """Read durable attribution against an independently supplied anchor."""
    if expected is None:
        raise RecoveryDenied("audit anchor required")
    with _locked(directory) as fd:
        return _read(fd, expected)[0]


def append(directory, expected, record, point=None):
    """Compare and append one transition. Reopen after any I/O failure."""
    if expected is None or type(record) not in (Record, AttributedBegin):
        raise RecoveryDenied("record and previous anchor required")
    with _locked(directory) as fd:
        rows, previous = _read(fd, expected)
        if record.phase in ("BEGIN", "ROLLBACK") and len(rows) + 2 > MAX_RECORDS:
            raise RecoveryDenied("reserve space for terminal record")
        if record.phase != "BEGIN" and point is not None:
            raise RecoveryDenied("unexpected snapshot")
        rows += (record,)
        head = sha256(bytes.fromhex(previous.anchor[1]) + canonical_json(vars(record)))
        anchor = (len(rows), head.hexdigest())
        state = replay(rows, anchor)
        if record.phase != "BEGIN":
            point = previous.point if state.pending else None
        if state.pending:
            verify_point(state, point)
        encoded = _encode(rows, anchor, point)
        # ROLLBACK and ABORT are fixed-size rows. Reserve space before BEGIN
        # can become durable, even when approval evidence fills the journal.
        reserve = {"BEGIN": 1024, "ROLLBACK": 512}.get(record.phase, 0)
        if len(encoded) + reserve > _LIMIT:
            raise RecoveryDenied("reserve space for terminal records")
        _publish(fd, encoded)
        return _read(fd, anchor)[1]
