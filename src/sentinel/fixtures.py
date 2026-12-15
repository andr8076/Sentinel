"""Read-only fixture access with anchored directory descriptors and symlink rejection.

This is the only module in the package that opens files.  It lets the CLI and
the tests load *trusted* fixtures from a root directory chosen by code.

Untrusted callers may only supply a relative name.  The name must match a
strict grammar (no ``..``, no absolute paths, at most one directory level) and
every component is opened relative to a directory descriptor with
``O_NOFOLLOW``.  The root itself is opened the same way, starting from ``/``
(or the working directory for a relative root): ``realpath`` is never used, so
a symlink anywhere in the root — including its last component — is rejected
instead of being followed.  Listing goes through the same descriptors.

Files are only ever opened read-only; this module cannot write anything.

What this trusts
----------------
* Every directory *above* the fixture root is assumed to be owned by the
  administrator and not writable by an attacker.  ``O_NOFOLLOW`` stops a
  symlink from redirecting a lookup; it cannot stop someone who can rename
  directories inside a trusted ancestor.
* Hard links are not detected: a hard link inside the root to a file outside
  it is the same inode and is read like any other fixture.  The fixture tree
  must be controlled by the administrator.
* This is defence in depth for a trusted tree, **not** a kernel sandbox.  The
  kernel-enforced confinement of Sentinel's own processes is Stage 2
  (Containment); see ``docs/roadmap.md``.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from .jsonutil import StrictJsonError, loads_strict

MAX_FIXTURE_BYTES = 256 * 1024

_NAME_PART = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_SUFFIX = ".json"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class UnsafePathError(ValueError):
    """A fixture reference is malformed or does not resolve, without symlinks, to a regular file inside the root."""


def check_json_name(name: Any) -> str:
    """Validate a single file name such as ``policy.json`` (no directories)."""
    if type(name) is not str or not name.endswith(_SUFFIX):
        raise UnsafePathError("fixture name must end with .json")
    if not _NAME_PART.fullmatch(name[: -len(_SUFFIX)]):
        raise UnsafePathError("fixture name contains unsupported characters")
    return name


def check_relative_path(path: Any) -> tuple[str, ...]:
    """Validate ``name.json`` or ``subdir/name.json`` and return its components."""
    if type(path) is not str or not path:
        raise UnsafePathError("fixture path must be a non-empty string")
    parts = path.split("/")
    if not 1 <= len(parts) <= 2:
        raise UnsafePathError("fixture path may have at most two components")
    for index, part in enumerate(parts):
        if index == len(parts) - 1:
            check_json_name(part)
        elif not _NAME_PART.fullmatch(part):
            raise UnsafePathError("fixture directory contains unsupported characters")
    return tuple(parts)


def _open_dir_below(dir_fd: int, part: str, what: str) -> int:
    try:
        return os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise UnsafePathError(f"cannot open {part!r}: {what} ({exc.strerror})") from None


def open_directory_anchor(root: Path | str) -> int:
    """Open ``root`` as a directory descriptor without following any symlink.

    Each component is opened relative to the previous one with
    ``O_NOFOLLOW|O_DIRECTORY``: a symlinked component (``ELOOP``), a regular
    file used as a directory (``ENOTDIR``) and a missing component
    (``ENOENT``) are all rejected.  Returns a descriptor the caller must close.
    """
    if isinstance(root, PurePosixPath):
        path = str(root)
    elif type(root) is str:
        path = root
    else:
        raise UnsafePathError("fixture root must be a path")
    if not path or "\x00" in path:
        raise UnsafePathError("fixture root is empty or contains NUL")
    pure = PurePosixPath(path)
    parts = pure.parts
    if ".." in parts:
        raise UnsafePathError("fixture root must not contain '..'")
    if pure.is_absolute():
        rest = parts[1:]
        try:
            dir_fd = os.open("/", _DIR_FLAGS)  # "/" itself can never be a symlink
        except OSError as exc:
            raise UnsafePathError(f"cannot open /: {exc.strerror}") from None
    else:
        rest = parts
        try:
            dir_fd = os.open(".", _DIR_FLAGS)  # the working directory is the anchor for relative roots
        except OSError as exc:
            raise UnsafePathError(f"cannot open the working directory: {exc.strerror}") from None
    try:
        for part in rest:
            next_fd = _open_dir_below(dir_fd, part, "fixture root component or symlink")
            os.close(dir_fd)
            dir_fd = next_fd
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd


def open_readonly_under(root: Path | str, relative: Any) -> bytes:
    """Return the bytes of ``root/relative`` or raise :class:`UnsafePathError`.

    The root is opened through :func:`open_directory_anchor`; every directory
    of ``relative`` and the final component are then opened relative to it
    with ``O_NOFOLLOW``.  The final component must be a regular file of at
    most :data:`MAX_FIXTURE_BYTES` bytes.
    """
    parts = check_relative_path(relative)
    dir_fd = open_directory_anchor(root)
    try:
        for part in parts[:-1]:
            next_fd = _open_dir_below(dir_fd, part, "symlink or not a directory")
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            file_fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=dir_fd)
        except OSError as exc:
            raise UnsafePathError(f"cannot open fixture: {exc.strerror}") from None
        try:
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode):
                raise UnsafePathError("fixture is not a regular file")
            if info.st_size > MAX_FIXTURE_BYTES:
                raise UnsafePathError("fixture is too large")
            with open(file_fd, "rb", closefd=False) as handle:
                data = handle.read(MAX_FIXTURE_BYTES + 1)
            if len(data) > MAX_FIXTURE_BYTES:
                raise UnsafePathError("fixture is too large")
            return data
        finally:
            os.close(file_fd)
    finally:
        os.close(dir_fd)


def load_strict_under(root: Path | str, relative: Any) -> dict[str, Any]:
    """Strictly decode a JSON fixture located under ``root``."""
    return loads_strict(open_readonly_under(root, relative))


def list_json_names(root: Path | str, subdir: str) -> list[str]:
    """Sorted names of regular ``.json`` entries directly inside ``root/subdir``.

    The directory is reached through anchored ``O_NOFOLLOW`` descriptors and
    listed through its descriptor.  Symlinks (to files or directories),
    subdirectories and names outside the grammar are skipped; each accepted
    name is still opened with :func:`open_readonly_under` before use.
    """
    parts = check_relative_path(f"{subdir}/placeholder.json")[:-1]
    dir_fd = open_directory_anchor(root)
    try:
        for part in parts:
            next_fd = _open_dir_below(dir_fd, part, "symlink or not a directory")
            os.close(dir_fd)
            dir_fd = next_fd
        names: list[str] = []
        for name in os.listdir(dir_fd):
            try:
                check_json_name(name)
            except UnsafePathError:
                continue
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                names.append(name)
        return sorted(names)
    finally:
        os.close(dir_fd)


__all__ = [
    "UnsafePathError",
    "check_json_name",
    "check_relative_path",
    "list_json_names",
    "load_strict_under",
    "open_directory_anchor",
    "open_readonly_under",
    "MAX_FIXTURE_BYTES",
    "StrictJsonError",
]
