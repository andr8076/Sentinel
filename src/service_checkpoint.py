"""Offline, witness-checked recovery of a readable fixture journal."""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile

from sentinel.recovery import RecoveryDenied
from service_journal import DATABASE, MAX_ENTRIES, ServiceJournal
from service_witness import EMPTY, projection

COLUMNS = ("proposal_id", "proposal_digest", "action", "approval", "proposal",
           "before_invocation", "before_reloads", "state", "after_invocation",
           "after_reloads", "resolution")


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_database(source, directory):
    path = directory / DATABASE
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as target:
        target.execute("PRAGMA synchronous=EXTRA")
        source.backup(target)
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
    sync_directory(directory)
    sync_directory(directory.parent)


def check_layout(db):
    columns = tuple(row[1] for row in db.execute("PRAGMA table_info(operations)"))
    if (columns != COLUMNS or db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type IN ('trigger', 'view')").fetchone()
            or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
            or db.execute("SELECT count(*) FROM operations").fetchone()[0] > MAX_ENTRIES):
        raise RecoveryDenied("unsupported or damaged service database")


def verified_head(controller, db):
    check_layout(db)
    head, _ = projection(db)
    if head == EMPTY:
        raise RecoveryDenied("empty checkpoint refused")
    controller.witness.exchange(b"?" + head)
    return head


def checkpoint(controller):
    """Create one private snapshot. Never replace existing evidence."""
    root = controller.journal.directory
    with controller.journal.locked() as db:
        head = verified_head(controller, db)
        directory = root / "checkpoint"
        directory.mkdir(mode=0o700)
        copy_database(db, directory)
        return head.hex()


def restore_checkpoint(controller, require_offline):
    """Restore only the exact independently committed history. No witness writes."""
    root = controller.journal.directory
    candidate = ServiceJournal(root / "checkpoint")
    with controller.journal.locked() as db, candidate.locked() as saved:
        require_offline()
        check_layout(db)
        saved.execute("BEGIN")
        expected = verified_head(controller, saved)
        if projection(db)[0] == expected:
            raise RecoveryDenied("journal already matches the checkpoint")
        # Save the conflicting database before changing a single row.
        archive = tempfile.mkdtemp(prefix="conflict-", dir=root)
        copy_database(db, Path(archive))
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM operations")
        db.executemany("INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       saved.execute("SELECT * FROM operations ORDER BY rowid"))
        if verified_head(controller, db) != expected:
            raise RecoveryDenied("restored journal differs from checkpoint")
        require_offline()
        db.execute("COMMIT")
        return archive
