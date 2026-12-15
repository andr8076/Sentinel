"""Closed role profiles for the Stage 2 containment prototype.

Nothing in a request may select or alter a profile: role names are selected by
the trusted launcher invocation, and every path, executable, environment
entry, limit and mount is a constant in this module.  The production account,
directory ownership and write paths are mirrored in
``deploy/install-manifest.json`` and checked by the static tests.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

SANDBOX_RUNTIME_DIR = "/sentinel/runtime"
SANDBOX_DATA_DIR = "/data"
SANDBOX_SCRATCH = "/scratch"
SANDBOX_PYTHON = "/usr/bin/python3"

# A request is untrusted data for the fixed probe worker only.  The launcher
# never parses it; these bounds keep both sides deterministic and small.
MAX_REQUEST_BYTES = 16 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
MAX_PROBE_COUNT = 64
MAX_PATH_CHARS = 256
MAX_CONTENT_CHARS = 4096

WALL_TIMEOUT_SECONDS = 2.5
CPU_LIMIT_SECONDS = 2
MEMORY_LIMIT_BYTES = 128 * 1024 * 1024
FILE_SIZE_LIMIT_BYTES = 256 * 1024
NOFILE_LIMIT = 32
NPROC_LIMIT = 1
STACK_LIMIT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class RoleProfile:
    role: str
    account: str
    group: str
    unit: str
    apparmor_profile: str
    # Read-only synthetic data paths granted by the in-sandbox Landlock rules.
    sandbox_read_paths: tuple[str, ...]
    # Production paths (not mounted by the unprivileged proof; used by the
    # systemd/AppArmor manifest and static checks).
    production_read_paths: tuple[str, ...]
    production_write_path: str
    production_umask: str
    sandbox_write_path: str = SANDBOX_SCRATCH
    wall_timeout_s: float = WALL_TIMEOUT_SECONDS
    cpu_limit_s: int = CPU_LIMIT_SECONDS
    memory_limit_bytes: int = MEMORY_LIMIT_BYTES
    file_size_limit_bytes: int = FILE_SIZE_LIMIT_BYTES
    nofile_limit: int = NOFILE_LIMIT
    nproc_limit: int = NPROC_LIMIT
    stack_limit_bytes: int = STACK_LIMIT_BYTES

    @property
    def max_input_bytes(self) -> int:
        return MAX_REQUEST_BYTES

    @property
    def max_output_bytes(self) -> int:
        return MAX_OUTPUT_BYTES

    @property
    def worker_apparmor_profile(self) -> str:
        """Untrusted-worker AppArmor label selected by the trusted launcher."""
        return self.apparmor_profile + "-worker"

    def environment(self) -> Mapping[str, str]:
        """Minimal, fixed environment.  Never derived from the caller's env."""
        return MappingProxyType(
            {
                "HOME": "/nonexistent",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "LD_LIBRARY_PATH": "/usr/lib",
                "PATH": "/usr/bin",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONHASHSEED": "0",
                "PYTHONNOUSERSITE": "1",
                "TMPDIR": SANDBOX_SCRATCH,
            }
        )


_ROLES: dict[str, RoleProfile] = {
    "inference": RoleProfile(
        role="inference",
        account="sentinel-inference",
        group="sentinel-inference",
        unit="sentinel@inference.service",
        apparmor_profile="sentinel-inference",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="",
        production_umask="0077",
    ),
    "intake": RoleProfile(
        role="intake",
        account="sentinel-intake",
        group="sentinel-intake",
        unit="sentinel@intake.service",
        apparmor_profile="sentinel-intake",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="/var/lib/sentinel/intake",
        production_umask="0077",
    ),
    "broker": RoleProfile(
        role="broker",
        account="sentinel-broker",
        group="sentinel-broker",
        unit="sentinel@broker.service",
        apparmor_profile="sentinel-broker",
        sandbox_read_paths=(
            "/data/admin/policy.json",
            "/data/admin/approvals.json",
            "/data/evidence",
        ),
        production_read_paths=(
            "/etc/sentinel/policy/policy.json",
            "/etc/sentinel/policy/approvals.json",
            "/etc/sentinel/evidence",
        ),
        production_write_path="/var/lib/sentinel/broker",
        production_umask="0077",
    ),
    "guardian": RoleProfile(
        role="guardian",
        account="sentinel-guardian",
        group="sentinel-guardian",
        unit="sentinel@guardian.service",
        apparmor_profile="sentinel-guardian",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="/var/lib/sentinel/guardian",
        production_umask="0077",
    ),
    "audit": RoleProfile(
        role="audit",
        account="sentinel-audit",
        group="sentinel-audit",
        unit="sentinel@audit.service",
        apparmor_profile="sentinel-audit",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="/var/lib/sentinel/audit",
        production_umask="0077",
    ),
    "verify": RoleProfile(
        role="verify",
        account="sentinel-verify",
        group="sentinel-verify",
        unit="sentinel@verify.service",
        apparmor_profile="sentinel-verify",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="/var/lib/sentinel/verify",
        production_umask="0077",
    ),
    "recovery": RoleProfile(
        role="recovery",
        account="sentinel-recovery",
        group="sentinel-recovery",
        unit="sentinel@recovery.service",
        apparmor_profile="sentinel-recovery",
        sandbox_read_paths=(),
        production_read_paths=(),
        production_write_path="/var/lib/sentinel/recovery",
        production_umask="0077",
    ),
}

# Immutable public view.  RoleProfile itself is frozen.
ROLES: Mapping[str, RoleProfile] = MappingProxyType(_ROLES)
ROLE_ORDER: tuple[str, ...] = tuple(_ROLES)
PYTHON_PROFILE_ENTRY = SANDBOX_RUNTIME_DIR + "/enter.py"
PYTHON_PROFILE_WORKER = SANDBOX_RUNTIME_DIR + "/worker.py"
PYTHON_PROFILE_CONFIG = SANDBOX_RUNTIME_DIR + "/profile.json"


def get_profile(role: str) -> RoleProfile:
    if type(role) is not str:
        raise ValueError("role must be a string")
    try:
        return ROLES[role]
    except KeyError as exc:
        raise ValueError("unknown containment role") from exc


def validate_profiles() -> tuple[str, ...]:
    """Return structural problems in the hard-coded profiles (empty is good)."""
    problems: list[str] = []
    seen_accounts: set[str] = set()
    seen_groups: set[str] = set()
    for role, profile in ROLES.items():
        if role != profile.role:
            problems.append(f"role key mismatch: {role}")
        if profile.account in seen_accounts:
            problems.append(f"duplicate account: {profile.account}")
        seen_accounts.add(profile.account)
        if profile.group in seen_groups:
            problems.append(f"duplicate group: {profile.group}")
        seen_groups.add(profile.group)
        if not profile.account.startswith("sentinel-") or not profile.group.startswith("sentinel-"):
            problems.append(f"invalid account/group naming: {role}")
        if profile.apparmor_profile != profile.account:
            problems.append(f"profile name mismatch: {role}")
        if profile.worker_apparmor_profile != profile.account + "-worker":
            problems.append(f"worker profile name mismatch: {role}")
        if profile.worker_apparmor_profile == profile.apparmor_profile:
            problems.append(f"worker profile must differ from launcher profile: {role}")
        if profile.unit != f"sentinel@{role}.service":
            problems.append(f"invalid unit name: {role}")
        if profile.sandbox_write_path != SANDBOX_SCRATCH:
            problems.append(f"unexpected sandbox scratch path: {role}")
        if role == "inference":
            if profile.production_write_path != "":
                problems.append("inference must not have a production write path")
        elif not profile.production_write_path.startswith("/var/lib/sentinel/"):
            problems.append(f"unsafe production write path: {role}")
        if profile.production_umask != "0077":
            problems.append(f"unsafe umask: {role}")
        for path in profile.sandbox_read_paths:
            if not path.startswith(SANDBOX_DATA_DIR + "/") or ".." in path.split("/"):
                problems.append(f"unsafe sandbox read path: {role}: {path}")
        for path in profile.production_read_paths:
            if not path.startswith("/etc/sentinel/") or ".." in path.split("/"):
                problems.append(f"unsafe production read path: {role}: {path}")
        if role == "broker":
            if profile.sandbox_read_paths != (
                "/data/admin/policy.json",
                "/data/admin/approvals.json",
                "/data/evidence",
            ):
                problems.append("broker sandbox read paths widened or changed")
            if profile.production_read_paths != (
                "/etc/sentinel/policy/policy.json",
                "/etc/sentinel/policy/approvals.json",
                "/etc/sentinel/evidence",
            ):
                problems.append("broker production read paths widened or changed")
        elif profile.sandbox_read_paths or profile.production_read_paths:
            problems.append(f"only the broker may read policy/evidence: {role}")
        if profile.wall_timeout_s <= 0 or profile.wall_timeout_s > 10:
            problems.append(f"timeout out of bounds: {role}")
        if profile.cpu_limit_s <= 0 or profile.cpu_limit_s > 10:
            problems.append(f"cpu limit out of bounds: {role}")
        if profile.memory_limit_bytes <= 32 * 1024 * 1024 or profile.memory_limit_bytes > 512 * 1024 * 1024:
            problems.append(f"memory limit out of bounds: {role}")
        if profile.nproc_limit != 1:
            problems.append(f"process limit must stay 1 in Stage 2: {role}")
        if profile.nofile_limit < 8 or profile.nofile_limit > 64:
            problems.append(f"nofile limit out of bounds: {role}")
    if set(ROLES) != {"inference", "intake", "broker", "guardian", "audit", "verify", "recovery"}:
        problems.append("role set does not match the Stage 2 access matrix")
    if len(seen_accounts) != len(ROLES) or len(seen_groups) != len(ROLES):
        problems.append("role accounts/groups are not distinct")
    return tuple(problems)


def sandbox_profile_document(profile: RoleProfile, no_exec_bpf_hex: str) -> dict:
    """Trusted read-only JSON consumed by the in-sandbox entry script."""
    doc = {
        "role": profile.role,
        "read_paths": list(profile.sandbox_read_paths),
        "write_path": profile.sandbox_write_path,
        "rlimits": {
            "cpu_seconds": profile.cpu_limit_s,
            "memory_bytes": profile.memory_limit_bytes,
            "file_size_bytes": profile.file_size_limit_bytes,
            "nofile": profile.nofile_limit,
            "nproc": profile.nproc_limit,
            "stack_bytes": profile.stack_limit_bytes,
        },
        "no_exec_bpf_hex": no_exec_bpf_hex,
    }
    if profile.role == "broker":
        # Kept in the profile document only to make the role's read-only view
        # explicit to the worker's self-report; the worker never trusts it for
        # authorization.
        doc["data_read_only"] = True
    return doc


def is_safe_regular_file(path: str, *, uid: int | None = 0) -> bool:
    """True when *path* is a root-owned, non-group/other-writable regular file."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    if info.st_uid != (uid if uid is not None else os.geteuid()):
        return False
    if info.st_mode & 0o022:
        return False
    return True
