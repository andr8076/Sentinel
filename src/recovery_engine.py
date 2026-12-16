"""Stage 3 independent recovery for one private demo-app fixture.

The caller supplies a trusted, pre-provisioned tree, an independent witness,
and a verified inventory. No path, command or service comes from a proposal.
"""
from contextlib import contextmanager
from dataclasses import replace
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import secrets
import stat
import subprocess

import recovery_store as store
from sentinel.jsonutil import canonical_json
from sentinel.recovery import (
    AttributedBegin, MAX_RECORDS, RecoveryDenied, capture, reconcile, request_rollback, simulate_rollback,
)

CONFIG = "demo.conf"
PACKAGES = "packages.json"
LIMIT = 32768


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & 0o7022 or info.st_size > LIMIT):
            raise RecoveryDenied("unsafe fixture")
        data = stream.read(LIMIT + 1)
        if len(data) != info.st_size:
            raise RecoveryDenied("unstable fixture")
        return data, (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def image(directory, replacement=None):
    """Bind the config, inventory and ownership/mode of both in one digest."""
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise RecoveryDenied("invalid target directory")
    config, metadata = read_file(directory / CONFIG)
    inventory, package_meta = read_file(directory / PACKAGES)
    if replacement is not None:
        if type(replacement) is not bytes or len(replacement) > LIMIT:
            raise RecoveryDenied("invalid demo configuration")
        config = replacement
    return canonical_json([metadata, package_meta, inventory.hex()]) + b"\n" + config


def _write(directory, data, check, checkpoint):
    path = directory / CONFIG
    _, (uid, gid, mode) = read_file(path)
    temp = directory / (".restore-" + secrets.token_hex(16))
    fd = os.open(temp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        check()
        os.replace(temp, path)
        checkpoint()
        parent = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        temp.unlink(missing_ok=True)


def btrfs_snapshot(root, tx):
    """Fixed demo target only. The caller must provision a trusted Btrfs tree."""
    if type(tx) is not str or len(tx) != 64 or set(tx) - set("0123456789abcdef"):
        raise RecoveryDenied("invalid snapshot identifier")
    root = Path(root).resolve(strict=True)
    target = root / "target"
    original = image(target)
    backup = root / ("backup-" + tx)
    command = "/bin/btrfs"
    options = dict(check=True, timeout=30, stdin=subprocess.DEVNULL,
                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if not os.path.lexists(backup):
        subprocess.run([command, "subvolume", "snapshot", "-r", target, backup], **options)
    if not stat.S_ISDIR(backup.lstat().st_mode):
        raise RecoveryDenied("invalid backup directory")
    prop = subprocess.run([command, "property", "get", "-ts", backup, "ro"],
                          stdout=subprocess.PIPE, **options)
    if prop.stdout.strip() != b"ro=true" or image(backup) != original:
        raise RecoveryDenied("invalid Btrfs snapshot")
    subprocess.run([command, "filesystem", "sync", root], **options)
    return backup


class Recovery:
    """Single writer. Witness methods must acknowledge only durable changes."""

    def __init__(self, root, witness, checkpoint=lambda name: None):
        self.root = Path(root)
        self.directory = self.root / "target"
        self.journal = self.root / "journal"
        self.witness = witness
        self.checkpoint = checkpoint

    def _enabled(self):
        try:
            (self.root / "DISABLED").lstat()
        except FileNotFoundError:
            return
        raise RecoveryDenied("emergency stop")

    def _check(self, expected):
        self._enabled()
        if image(self.directory) != expected:
            raise RecoveryDenied("unexpected configuration or inventory drift")

    @contextmanager
    def _session(self):
        fd = os.open(self.root, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._enabled()
            current = store.recover(self.journal)
            self.witness.confirm(current.anchor)
            yield current
        finally:
            os.close(fd)

    def _record(self, current, row, point=None):
        self._enabled()
        count, digest = current.anchor
        next_head = sha256(bytes.fromhex(digest) + canonical_json(vars(row))).hexdigest()
        expected = (count + 1, next_head)
        self.witness.prepare(current.anchor, expected)
        self.checkpoint(row.phase + "-prepared")
        result = store.append(self.journal, current.anchor, row, point)
        self.checkpoint(row.phase + "-stored")
        if result.anchor != expected:
            raise RecoveryDenied("unexpected journal generation")
        self.witness.confirm(expected)
        self.checkpoint(row.phase)
        return result

    def begin(self, tx, approval, desired, snapshot=None):
        """Return after the one simulated effect, before independent verification."""
        with self._session() as current:
            return self._begin_locked(current, tx, approval, desired, snapshot)

    def _begin_locked(self, current, tx, approval, desired, snapshot=None, guard=None, attest=None):
        if current.state.pending:
            raise RecoveryDenied("startup recovery required")
        if current.state.record_count + 3 > MAX_RECORDS:
            raise RecoveryDenied("reserve space for rollback and abort")
        if type(approval) is not str or approval in current.state.consumed:
            raise RecoveryDenied("invalid or consumed approval")
        old = image(self.directory)
        new = image(self.directory, desired)
        point = capture(tx, approval, old, new)
        if attest is not None:
            evidence = attest(point.begin)
            if evidence is not None:
                point = replace(point, begin=AttributedBegin(**vars(point.begin), evidence=evidence))
        if snapshot is not None and image(snapshot()) != old:
            raise RecoveryDenied("snapshot verification failed")
        self._check(old)
        opened = self._record(current, point.begin, point)
        self._check(old)
        self.checkpoint("effect-start")

        def before_replace():
            if guard is not None:
                guard()
            self._check(old)

        _write(self.directory, desired, before_replace,
               lambda: self.checkpoint("replaced"))
        self.checkpoint("effect")
        self._check(new)
        return opened

    def restart(self, *, approve_after=None):
        """Default to rollback. Commit only an explicitly verified pending tx."""
        with self._session() as current:
            return self._restart_locked(current, approve_after)

    def _restart_locked(self, current, approve_after=None):
        state = current.state
        observed = image(self.directory)
        digest = sha256(observed).hexdigest()
        if state.pending is None:
            if state.last_verified is not None and digest != state.last_verified:
                raise RecoveryDenied("closed target drifted")
            return current
        if (digest == state.pending.after and not state.rollback_requested
                and (type(approve_after) is not str or approve_after != state.pending.tx)):
            row = request_rollback(state, current.point, observed)
            current = self._record(current, row)
            state = current.state
        if state.rollback_requested:
            restored = simulate_rollback(state, current.point, observed)
            if restored != observed:
                self._check(observed)
                _write(self.directory, restored.split(b"\n", 1)[1],
                       lambda: self._check(observed),
                       lambda: self.checkpoint("rollback-replaced"))
                self.checkpoint("restored")
                self._check(restored)
                observed = restored
        row = reconcile(state, observed)
        self._check(observed)
        return self._record(current, row)
