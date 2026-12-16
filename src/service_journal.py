"""Durable journal for the disposable service gateway."""
from contextlib import closing, contextmanager
import fcntl
import os
from pathlib import Path
import sqlite3
import stat

from sentinel.recovery import RecoveryDenied

DATABASE = "service-execution.db"
APPLICATION_ID = 0x534E5434
MAX_ENTRIES = 4096
PENDING = "state IN ('prepared', 'dispatching', 'needs_review')"

SCHEMA = """
CREATE TABLE operations (
    proposal_id TEXT PRIMARY KEY NOT NULL,
    proposal_digest TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL CHECK (action IN ('service.reload', 'service.restart')),
    approval BLOB NOT NULL,
    proposal BLOB NOT NULL,
    before_invocation TEXT NOT NULL,
    before_reloads INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('prepared', 'dispatching', 'confirmed', 'cancelled', 'needs_review', 'reviewed_unknown')),
    after_invocation TEXT,
    after_reloads INTEGER,
    resolution BLOB,
    CHECK ((state = 'reviewed_unknown') = (resolution IS NOT NULL))
);
CREATE UNIQUE INDEX one_open_service_operation ON operations ((1))
WHERE state IN ('prepared', 'dispatching', 'needs_review');
"""


class ServiceJournal:
    """One database in a trusted, private directory on a local filesystem."""

    def __init__(self, directory):
        self.directory = Path(directory).absolute()
        self.path = self.directory / DATABASE

    @contextmanager
    def _lock(self):
        fd = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            attributes = os.fstat(fd)
            if attributes.st_uid != os.geteuid() or stat.S_IMODE(attributes.st_mode) != 0o700:
                raise RecoveryDenied("private service journal directory required")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    def _open(self):
        attributes = self.path.lstat()
        if (not stat.S_ISREG(attributes.st_mode) or attributes.st_nlink != 1
                or attributes.st_uid != os.geteuid() or stat.S_IMODE(attributes.st_mode) != 0o600):
            raise RecoveryDenied("unsafe service journal file")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema = OFF")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise RecoveryDenied("unexpected service journal mode")
            db.execute("PRAGMA synchronous = EXTRA")
        except BaseException:
            db.close()
            raise
        return db

    def initialize(self):
        with self._lock() as directory:
            fd = os.open(DATABASE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
            os.close(fd)
            with closing(self._open()) as db:
                db.executescript(f"""
                    BEGIN IMMEDIATE;
                    {SCHEMA}
                    PRAGMA application_id = {APPLICATION_ID};
                    PRAGMA user_version = 2;
                    COMMIT;
                """)
            os.fsync(directory)

    @contextmanager
    def locked(self):
        with self._lock(), closing(self._open()) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if (db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
                    or version not in (1, 2)):
                raise RecoveryDenied("uninitialized or incompatible service journal")
            if version == 1:
                db.executescript(f"""
                    BEGIN IMMEDIATE;
                    ALTER TABLE operations RENAME TO previous_operations;
                    DROP INDEX one_open_service_operation;
                    {SCHEMA}
                    INSERT INTO operations SELECT *, NULL FROM previous_operations ORDER BY rowid;
                    DROP TABLE previous_operations;
                    PRAGMA user_version = 2;
                    COMMIT;
                """)
            yield db

    def history(self):
        with self.locked() as db:
            return tuple(dict(record) for record in db.execute("SELECT * FROM operations ORDER BY rowid"))


def transition(db, proposal_id, previous, following, after=None):
    observed = (after.invocation_id, after.reload_count) if after is not None else (None, None)
    matched = db.execute("""
        UPDATE operations SET state = ?, after_invocation = ?, after_reloads = ?
        WHERE proposal_id = ? AND state = ?
    """, (following, *observed, proposal_id, previous))
    if matched.rowcount != 1:
        raise RecoveryDenied("service journal transition lost")
