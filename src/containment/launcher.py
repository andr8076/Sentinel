"""Fail-closed launcher and preflight for the Stage 2 unprivileged proof.

Only this trusted harness code runs outside the kernel sandbox.  It selects a
hard-coded role profile, checks that mandatory kernel facilities are actually
available, builds the fixed bubblewrap command and passes bounded request
bytes to the fixed in-sandbox worker.  A request is never parsed by the
launcher and can never choose a profile, executable, mount, descriptor,
environment variable or policy.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import time
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Iterable, Mapping

from .bpf import (
    ALLOWED_SYSCALLS,
    STACKED_DENY_SYSCALLS,
    build_allowlist_bpf,
    build_denylist_bpf,
)
from .profiles import (
    MAX_OUTPUT_BYTES,
    MAX_REQUEST_BYTES,
    ROLES,
    ROLE_ORDER,
    RoleProfile,
    get_profile,
    is_safe_regular_file,
    sandbox_profile_document,
    validate_profiles,
)

BWRAP_PATH = "/usr/bin/bwrap"
MINIMUM_BWRAP_VERSION = (0, 13, 0)
REQUIRED_BWRAP_OPTIONS = (
    "--unshare-all",
    "--unshare-user",
    "--unshare-net",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--unshare-cgroup",
    "--cap-drop",
    "--disable-userns",
    "--assert-userns-disabled",
    "--die-with-parent",
    "--new-session",
    "--clearenv",
    "--setenv",
    "--ro-bind",
    "--ro-bind-data",
    "--dir",
    "--symlink",
    "--as-pid-1",
    "--dev",
    "--tmpfs",
    "--size",
    "--perms",
    "--seccomp",
)
REQUIRED_LANDLOCK_ABI = 3
DEFAULT_DATA_ROOT = Path(__file__).resolve().parents[2] / "deploy" / "stage2-fixtures"
PRODUCTION_LIBEXEC = Path("/opt/sentinel/libexec/containment")
PRODUCTION_DATA_ROOT = Path("/opt/sentinel/stage2-fixtures")
EXIT_OK = 0
EXIT_DENIED = 2
EXIT_ERROR = 3
EXIT_LIMIT = 4

USAGE = """usage:
  python3 -m containment.launcher preflight --mode MODE --role ROLE
  python3 -m containment.launcher run --mode MODE --role ROLE [--data-root DIR] < request.json
MODE is production or unprivileged-poc. The unprivileged proof is not a live deployment."""


class ContainmentError(Exception):
    pass


class PreflightError(ContainmentError):
    def __init__(self, report: dict):
        self.report = report
        super().__init__("containment preflight failed")


class InputTooLarge(ContainmentError):
    pass


@dataclass(frozen=True)
class PlatformInfo:
    arch: str = "unknown"
    kernel_release: str = ""
    seccomp_available: bool = False
    seccomp_actions: tuple[str, ...] = ()
    landlock_abi: int = 0
    bwrap_path: str = ""
    bwrap_version: tuple[int, ...] = ()
    bwrap_options: frozenset[str] = field(default_factory=frozenset)
    userns_available: bool = False
    active_mac: str | None = None
    apparmor_enabled: bool = False
    selinux_enforcing: bool = False
    apparmor_profiles: tuple[str, ...] = ()
    apparmor_enforcing_profiles: tuple[str, ...] = ()
    euid: int = -1
    no_new_privs: bool = False
    caps_zero: bool = False
    real_uid: int = -1
    effective_uid: int = -1
    saved_uid: int = -1
    real_gid: int = -1
    effective_gid: int = -1
    saved_gid: int = -1
    groups: tuple[int, ...] = ()
    apparmor_current_label: str = ""
    apparmor_current_mode: str = ""
    identity_issues: tuple[str, ...] = ()
    python_bin: str = ""
    python_libdir: str = ""
    system_libs: tuple[str, ...] = ()
    runtime_issues: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "arch": self.arch,
            "kernel_release": self.kernel_release,
            "seccomp_available": self.seccomp_available,
            "seccomp_actions": list(self.seccomp_actions),
            "landlock_abi": self.landlock_abi,
            "bwrap_path": self.bwrap_path,
            "bwrap_version": list(self.bwrap_version),
            "userns_available": self.userns_available,
            "active_mac": self.active_mac,
            "apparmor_enabled": self.apparmor_enabled,
            "selinux_enforcing": self.selinux_enforcing,
            "apparmor_profiles": list(self.apparmor_profiles),
            "apparmor_enforcing_profiles": list(self.apparmor_enforcing_profiles),
            "euid": self.euid,
            "no_new_privs": self.no_new_privs,
            "caps_zero": self.caps_zero,
            "real_uid": self.real_uid,
            "effective_uid": self.effective_uid,
            "saved_uid": self.saved_uid,
            "real_gid": self.real_gid,
            "effective_gid": self.effective_gid,
            "saved_gid": self.saved_gid,
            "groups": list(self.groups),
            "apparmor_current_label": self.apparmor_current_label,
            "apparmor_current_mode": self.apparmor_current_mode,
            "identity_issues": list(self.identity_issues),
            "runtime_issues": list(self.runtime_issues),
        }


def _read_text(path: str, limit: int = 1024 * 1024) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(8192, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return None
        return b"".join(chunks).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _landlock_abi() -> int:
    if platform.machine() != "x86_64":
        return 0
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    result = libc.syscall(
        ctypes.c_long(444),
        ctypes.c_void_p(0),
        ctypes.c_long(0),
        ctypes.c_long(1),  # LANDLOCK_CREATE_RULESET_VERSION
    )
    if result < 0:
        return 0
    return int(result)


def _seccomp_available() -> tuple[bool, tuple[str, ...]]:
    text = _read_text("/proc/sys/kernel/seccomp/actions_avail")
    if text is None:
        return False, ()
    actions = tuple(part for part in text.split() if part)
    status = _read_text("/proc/self/status")
    if status is None or "Seccomp:" not in status:
        return False, actions
    return ("allow" in actions and "errno" in actions), actions


def _userns_available() -> bool:
    clone_setting = _read_text("/proc/sys/kernel/unprivileged_userns_clone")
    if clone_setting is not None and clone_setting.strip() != "1":
        return False
    max_namespaces = _read_text("/proc/sys/user/max_user_namespaces")
    if max_namespaces is None:
        return False
    try:
        return int(max_namespaces.strip()) > 0
    except ValueError:
        return False


def _active_mac() -> tuple[str | None, bool, bool, tuple[str, ...], tuple[str, ...]]:
    lsm_text = _read_text("/sys/kernel/security/lsm") or ""
    lsms = {part.strip() for part in lsm_text.split(",") if part.strip()}
    enabled_text = _read_text("/sys/module/apparmor/parameters/enabled")
    apparmor_enabled = enabled_text is not None and enabled_text.strip() == "Y" and "apparmor" in lsms
    profiles_text = _read_text("/sys/kernel/security/apparmor/profiles") or ""
    profiles: set[str] = set()
    enforcing: set[str] = set()
    for line in profiles_text.splitlines():
        parts = line.split()
        if not parts:
            continue
        profiles.add(parts[0])
        # A profile line is "name (enforce)" or "name (complain)".  A complain
        # profile does not enforce the design and must not satisfy preflight.
        if "(enforce)" in line:
            enforcing.add(parts[0])
    selinux_text = _read_text("/sys/fs/selinux/enforce")
    selinux_enforcing = selinux_text is not None and selinux_text.strip() == "1"
    if apparmor_enabled:
        return "apparmor", apparmor_enabled, selinux_enforcing, tuple(sorted(profiles)), tuple(sorted(enforcing))
    if selinux_enforcing:
        return "selinux", apparmor_enabled, selinux_enforcing, tuple(sorted(profiles)), tuple(sorted(enforcing))
    return None, apparmor_enabled, selinux_enforcing, tuple(sorted(profiles)), tuple(sorted(enforcing))


def _self_security_state() -> tuple[bool, bool]:
    """Return (NoNewPrivs=1, all capability sets zero) for this launcher."""
    text = _read_text("/proc/self/status")
    if text is None:
        return False, False
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    no_new_privs = fields.get("NoNewPrivs") == "1"
    caps_zero = True
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        try:
            if int(fields.get(key, "1"), 16) != 0:
                caps_zero = False
        except ValueError:
            caps_zero = False
    return no_new_privs, caps_zero


def _parse_id_triplet(fields: Mapping[str, str], key: str, issues: list[str]) -> tuple[int, int, int]:
    value = fields.get(key)
    if value is None:
        issues.append(f"missing /proc/self/status field {key}")
        return (-1, -1, -1)
    parts = value.split()
    if len(parts) != 4:
        issues.append(f"invalid /proc/self/status field {key}")
        return (-1, -1, -1)
    try:
        numbers = tuple(int(part) for part in parts)
    except ValueError:
        issues.append(f"invalid /proc/self/status field {key}")
        return (-1, -1, -1)
    if any(number < 0 for number in numbers):
        issues.append(f"negative /proc/self/status field {key}")
        return (-1, -1, -1)
    return (numbers[0], numbers[1], numbers[2])


def _proc_identity() -> tuple[int, int, int, int, int, int, tuple[int, ...], tuple[str, ...]]:
    """Kernel-reported real/effective/saved UID/GID and supplementary groups."""
    issues: list[str] = []
    text = _read_text("/proc/self/status")
    if text is None:
        return (-1, -1, -1, -1, -1, -1, (), ("cannot read /proc/self/status",))
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    real_uid, effective_uid, saved_uid = _parse_id_triplet(fields, "Uid", issues)
    real_gid, effective_gid, saved_gid = _parse_id_triplet(fields, "Gid", issues)
    groups_text = fields.get("Groups")
    groups: tuple[int, ...] = ()
    if groups_text is None:
        issues.append("missing /proc/self/status field Groups")
    else:
        try:
            groups = tuple(int(part) for part in groups_text.split())
        except ValueError:
            issues.append("invalid /proc/self/status field Groups")
            groups = ()
        if any(group < 0 for group in groups):
            issues.append("negative /proc/self/status group")
            groups = ()
    # Cross-check the kernel file against the libc accessors where available.
    # A disagreement is a fail-closed identity condition, not something to
    # reconcile in the caller's favour.
    if hasattr(os, "getresuid"):
        try:
            if tuple(os.getresuid()) != (real_uid, effective_uid, saved_uid):
                issues.append("getresuid disagrees with /proc/self/status")
        except OSError:
            issues.append("getresuid unavailable")
    if hasattr(os, "getresgid"):
        try:
            if tuple(os.getresgid()) != (real_gid, effective_gid, saved_gid):
                issues.append("getresgid disagrees with /proc/self/status")
        except OSError:
            issues.append("getresgid unavailable")
    if hasattr(os, "getgroups"):
        try:
            if tuple(sorted(os.getgroups())) != tuple(sorted(set(groups))):
                # getgroups() may omit the primary gid on some libc versions;
                # accept that exact documented difference but nothing else.
                if tuple(sorted(os.getgroups())) != tuple(sorted(set(groups) - {effective_gid})):
                    issues.append("getgroups disagrees with /proc/self/status")
        except OSError:
            issues.append("getgroups unavailable")
    return (
        real_uid,
        effective_uid,
        saved_uid,
        real_gid,
        effective_gid,
        saved_gid,
        groups,
        tuple(issues),
    )


def _apparmor_current() -> tuple[str, str, tuple[str, ...]]:
    """Read the *attached* AppArmor label, not the global loaded-profile list."""
    text = _read_text("/proc/self/attr/current")
    if text is None:
        return "", "", ("current AppArmor label is unreadable",)
    label_text = text.strip()
    if not label_text:
        return "", "", ("current AppArmor label is empty",)
    if label_text == "unconfined" or label_text.endswith(" (unconfined)"):
        return label_text.split(" ", 1)[0], "unconfined", ()
    if label_text.endswith(")"):
        head, _, tail = label_text.rpartition(" (")
        if tail in {"enforce)", "complain)", "unconfined)"}:
            return head, tail[:-1], ()
    # Some LSM stacks report only a label without an explicit mode.  It is
    # retained for diagnostics but cannot satisfy an enforce-mode check.
    return label_text, "", ()


def identity_issues_for(
    profile: RoleProfile,
    info: PlatformInfo,
    *,
    expected_uid: int | None = None,
    expected_gid: int | None = None,
) -> tuple[str, ...]:
    """Fail-closed production identity check.

    The designated role account/group must match the kernel-reported real,
    effective and saved IDs and the supplementary-group set exactly.  The
    *currently attached* AppArmor label must match and be enforcing.  A global
    list of loaded profiles is never treated as proof of attachment.
    """
    issues: list[str] = list(info.identity_issues)
    if expected_uid is None or expected_gid is None:
        try:
            import grp
            import pwd
        except ImportError:  # pragma: no cover - stdlib on every supported host
            return tuple(issues + ["cannot resolve role account/group on this platform"])
        try:
            entry = pwd.getpwnam(profile.account)
        except KeyError:
            return tuple(issues + [f"designated role account is missing: {profile.account}"])
        try:
            group_entry = grp.getgrnam(profile.group)
        except KeyError:
            return tuple(issues + [f"designated role group is missing: {profile.group}"])
        expected_uid = entry.pw_uid
        expected_gid = group_entry.gr_gid
        if entry.pw_gid != expected_gid:
            issues.append("role account primary gid does not match the designated role group")
        if entry.pw_dir != "/nonexistent":
            issues.append("role account home is not /nonexistent")
        if entry.pw_shell not in {"/usr/sbin/nologin", "/sbin/nologin"}:
            issues.append("role account has a login shell")
        members = tuple(name for name in group_entry.gr_mem if name)
        if members:
            issues.append("designated role group has supplementary members")
    if expected_uid <= 0 or expected_gid <= 0:
        issues.append("designated role account/group must not be root")
    for label, actual in (
        ("real uid", info.real_uid),
        ("effective uid", info.effective_uid),
        ("saved uid", info.saved_uid),
    ):
        if actual != expected_uid:
            issues.append(f"{label} does not match the designated role account")
    for label, actual in (
        ("real gid", info.real_gid),
        ("effective gid", info.effective_gid),
        ("saved gid", info.saved_gid),
    ):
        if actual != expected_gid:
            issues.append(f"{label} does not match the designated role group")
    if set(info.groups) != {expected_gid}:
        issues.append("supplementary groups are not exactly the designated role group")
    if info.euid != info.effective_uid:
        issues.append("legacy euid disagrees with kernel-reported effective uid")
    if info.apparmor_current_label != profile.apparmor_profile:
        issues.append(
            f"attached AppArmor profile {info.apparmor_current_label or '<none>'} "
            f"does not match {profile.apparmor_profile}"
        )
    if info.apparmor_current_mode != "enforce":
        issues.append(
            f"attached AppArmor profile is not in enforce mode "
            f"({info.apparmor_current_mode or '<unknown>'})"
        )
    return tuple(dict.fromkeys(issues))


def _bwrap_probe() -> tuple[str, tuple[int, ...], frozenset[str], tuple[str, ...]]:
    issues: list[str] = []
    path = BWRAP_PATH
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return "", (), frozenset(), ("bwrap missing",)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022) != 0 or not os.access(path, os.X_OK):
        issues.append("bwrap is not a root-owned, non-writable executable")
        return path, (), frozenset(), tuple(issues)
    try:
        version_proc = subprocess.run(
            [path, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3,
            env={"PATH": "/usr/bin", "LANG": "C.UTF-8"},
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return path, (), frozenset(), (f"bwrap --version failed: {type(exc).__name__}",)
    version: tuple[int, ...] = ()
    if version_proc.returncode == 0:
        words = version_proc.stdout.strip().split()
        if words:
            try:
                version = tuple(int(part) for part in words[-1].split(".")[:3])
            except ValueError:
                version = ()
    if not version:
        issues.append("cannot parse bwrap version")
    try:
        help_proc = subprocess.run(
            [path, "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3,
            env={"PATH": "/usr/bin", "LANG": "C.UTF-8"},
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return path, version, frozenset(), tuple(issues + [f"bwrap --help failed: {type(exc).__name__}"])
    options = set()
    if help_proc.returncode == 0:
        for token in help_proc.stdout.replace("=", " ").split():
            if token.startswith("--"):
                options.add(token.strip(","))
    else:
        issues.append(f"bwrap --help failed ({help_proc.returncode}): {help_proc.stderr[:240]}")
    return path, version, frozenset(options), tuple(issues)


def _runtime_paths() -> tuple[str, str, tuple[str, ...], tuple[str, ...]]:
    issues: list[str] = []
    python_bin = os.path.realpath("/usr/bin/python3")
    if not python_bin.startswith("/usr/bin/python3."):
        issues.append("unexpected python executable path")
    if not is_safe_regular_file(python_bin, uid=0):
        issues.append("python executable is not root-owned/non-writable/regular")
    if not os.access(python_bin, os.X_OK):
        issues.append("python executable is not executable")
    libdir = os.path.realpath(sysconfig.get_path("stdlib") or "")
    if not libdir.startswith("/usr/lib/python"):
        issues.append("unexpected python stdlib path")
    try:
        info = os.stat(libdir, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022) != 0:
            issues.append("python stdlib is not root-owned/non-writable directory")
    except OSError:
        issues.append("python stdlib directory missing")
    major, minor = sys.version_info.major, sys.version_info.minor
    candidates = [
        f"/usr/lib/libpython{major}.{minor}.so.1.0",
        "/usr/lib/libc.so.6",
        "/usr/lib/libm.so.6",
        "/usr/lib/libffi.so.8",
        "/usr/lib64/ld-linux-x86-64.so.2",
    ]
    # Ubuntu installs the same fixed SONAMEs in its multiarch directory.
    multiarch = "/usr/lib/x86_64-linux-gnu"
    if os.path.isfile(multiarch + "/libc.so.6"):
        candidates = [multiarch + "/" + os.path.basename(path)
                      if path.startswith("/usr/lib/") else path for path in candidates]
        candidates.extend([multiarch + "/libz.so.1", multiarch + "/libexpat.so.1"])
    libs: list[str] = []
    for candidate in candidates:
        resolved = os.path.realpath(candidate)
        if not is_safe_regular_file(resolved, uid=0):
            issues.append(f"required system library unavailable or unsafe: {candidate}")
        else:
            # Keep the SONAME path for the bind target (libffi.so.8 is a
            # host symlink), while having checked the resolved root-owned file.
            libs.append(candidate)
    return python_bin, libdir, tuple(libs), tuple(issues)


def probe_platform() -> PlatformInfo:
    bwrap_path, bwrap_version, bwrap_options, bwrap_issues = _bwrap_probe()
    seccomp_ok, seccomp_actions = _seccomp_available()
    active_mac, apparmor_enabled, selinux_enforcing, apparmor_profiles, apparmor_enforcing_profiles = _active_mac()
    python_bin, python_libdir, system_libs, runtime_issues = _runtime_paths()
    no_new_privs, caps_zero = _self_security_state()
    (
        real_uid,
        effective_uid,
        saved_uid,
        real_gid,
        effective_gid,
        saved_gid,
        groups,
        identity_issues,
    ) = _proc_identity()
    apparmor_current_label, apparmor_current_mode, apparmor_issues = _apparmor_current()
    return PlatformInfo(
        arch=platform.machine(),
        kernel_release=platform.release(),
        seccomp_available=seccomp_ok,
        seccomp_actions=seccomp_actions,
        landlock_abi=_landlock_abi(),
        bwrap_path=bwrap_path,
        bwrap_version=bwrap_version,
        bwrap_options=bwrap_options,
        userns_available=_userns_available(),
        active_mac=active_mac,
        apparmor_enabled=apparmor_enabled,
        selinux_enforcing=selinux_enforcing,
        apparmor_profiles=apparmor_profiles,
        apparmor_enforcing_profiles=apparmor_enforcing_profiles,
        euid=os.geteuid(),
        no_new_privs=no_new_privs,
        caps_zero=caps_zero,
        real_uid=real_uid,
        effective_uid=effective_uid,
        saved_uid=saved_uid,
        real_gid=real_gid,
        effective_gid=effective_gid,
        saved_gid=saved_gid,
        groups=groups,
        apparmor_current_label=apparmor_current_label,
        apparmor_current_mode=apparmor_current_mode,
        identity_issues=tuple(identity_issues + apparmor_issues),
        python_bin=python_bin,
        python_libdir=python_libdir,
        system_libs=system_libs,
        runtime_issues=tuple(bwrap_issues + runtime_issues),
    )


def production_layout_issues(role: str) -> tuple[str, ...]:
    profile = get_profile(role)
    issues: list[str] = []
    for name in (
        "__init__.py",
        "bpf.py",
        "entry.py",
        "launcher.py",
        "profiles.py",
        "worker.py",
    ):
        if not is_safe_regular_file(str(PRODUCTION_LIBEXEC / name), uid=0):
            issues.append(f"production libexec file missing or unsafe: {name}")
    for directory in (PRODUCTION_LIBEXEC, PRODUCTION_LIBEXEC.parent):
        try:
            info = os.lstat(directory)
        except OSError:
            issues.append(f"production libexec directory missing: {directory}")
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022) != 0:
            issues.append(f"production libexec directory not root-owned/non-writable: {directory}")
    # Only the broker is allowed to read policy/evidence.  Other roles must
    # not be required to stat these paths (their AppArmor profiles deny them).
    if profile.production_read_paths:
        policy_paths = (
            "/etc/sentinel",
            "/etc/sentinel/policy",
            "/etc/sentinel/policy/policy.json",
            "/etc/sentinel/policy/approvals.json",
            "/etc/sentinel/evidence",
        )
    else:
        policy_paths = ()
    for path in policy_paths:
        try:
            info = os.lstat(path)
        except OSError:
            issues.append(f"production path missing: {path}")
            continue
        if info.st_uid != 0 or (info.st_mode & 0o022) != 0:
            issues.append(f"production path not root-owned/non-writable: {path}")
        if stat.S_ISLNK(info.st_mode):
            issues.append(f"production path must not be a symlink: {path}")
    try:
        info = os.lstat(PRODUCTION_DATA_ROOT)
    except OSError:
        issues.append(f"production synthetic data root missing: {PRODUCTION_DATA_ROOT}")
    else:
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or (info.st_mode & 0o022) != 0:
            issues.append("production synthetic data root not root-owned/non-writable directory")
        else:
            for current, dirs, files in os.walk(PRODUCTION_DATA_ROOT, followlinks=False):
                root_path = Path(current)
                for name in list(dirs) + list(files):
                    child = root_path / name
                    try:
                        child_info = os.lstat(child)
                    except OSError:
                        issues.append(f"production data path unreadable: {child}")
                        continue
                    if stat.S_ISLNK(child_info.st_mode):
                        issues.append(f"production data path must not be a symlink: {child}")
                        if name in dirs:
                            dirs.remove(name)
                        continue
                    if child_info.st_uid != 0 or (child_info.st_mode & 0o022) != 0:
                        issues.append(f"production data path not root-owned/non-writable: {child}")
    for path in (
        f"/etc/apparmor.d/{profile.apparmor_profile}",
        f"/etc/apparmor.d/{profile.worker_apparmor_profile}",
        "/etc/systemd/system/sentinel@.service",
    ):
        if not is_safe_regular_file(path, uid=0):
            issues.append(f"production artifact missing or unsafe: {path}")
    if profile.production_write_path:
        try:
            write_info = os.lstat(profile.production_write_path)
        except OSError:
            issues.append(f"production write path missing: {profile.production_write_path}")
        else:
            if not stat.S_ISDIR(write_info.st_mode) or stat.S_ISLNK(write_info.st_mode):
                issues.append(f"production write path unsafe: {profile.production_write_path}")
            else:
                try:
                    import pwd

                    expected_uid = pwd.getpwnam(profile.account).pw_uid
                except (ImportError, KeyError):
                    expected_uid = None
                    issues.append(f"production role account missing: {profile.account}")
                if write_info.st_uid == 0 or (expected_uid is not None and write_info.st_uid != expected_uid):
                    issues.append(f"production write path not owned by role account: {profile.production_write_path}")
                if (write_info.st_mode & 0o022) != 0:
                    issues.append(f"production write path group/other writable: {profile.production_write_path}")
    return tuple(issues)


def _production_layout_issues(role: str) -> tuple[str, ...]:
    return production_layout_issues(role)


def evaluate_preflight(
    role: str,
    mode: str,
    info: PlatformInfo,
    *,
    layout_issues: Iterable[str] | None = None,
    identity_issues: Iterable[str] | None = None,
) -> dict:
    try:
        profile = get_profile(role)
    except ValueError as exc:
        return {
            "ok": False,
            "role": role,
            "mode": mode,
            "failures": [str(exc)],
            "limitations": [],
            "kernel": info.as_dict(),
            "preflight_ok": False,
            "runtime_enforcement": "unverified",
            "vm_validated": False,
            "deployment_ready": False,
            "production_ready": False,
        }
    failures: list[str] = []
    limitations: list[str] = []
    if validate_profiles():
        failures.append("hard-coded role profiles failed validation")
    if mode not in {"production", "unprivileged-poc"}:
        failures.append("mode must be production or unprivileged-poc")
    if info.arch != "x86_64":
        failures.append("unsupported architecture (x86_64 syscall table only)")
    if not info.seccomp_available:
        failures.append("seccomp filter support is unavailable")
    else:
        if "allow" not in info.seccomp_actions or "errno" not in info.seccomp_actions:
            failures.append("seccomp actions allow/errno not verified")
    if info.landlock_abi < REQUIRED_LANDLOCK_ABI:
        failures.append(f"Landlock ABI {info.landlock_abi} below required {REQUIRED_LANDLOCK_ABI}")
    if not info.userns_available:
        failures.append("unprivileged user namespaces unavailable")
    if info.runtime_issues:
        failures.extend(info.runtime_issues)
    if not info.bwrap_path or info.bwrap_path != BWRAP_PATH:
        failures.append("bwrap path is not the fixed allowlisted path")
    if not info.bwrap_version or tuple(info.bwrap_version) < MINIMUM_BWRAP_VERSION:
        failures.append("bwrap version is missing or below minimum")
    missing_options = [opt for opt in REQUIRED_BWRAP_OPTIONS if opt not in info.bwrap_options]
    if missing_options:
        failures.append("bwrap missing required options: " + ",".join(missing_options))
    if not info.python_bin or not info.python_libdir or not info.system_libs:
        failures.append("fixed minimal Python runtime paths are incomplete")

    if mode == "production":
        if info.euid == 0:
            failures.append("production mode must run as a dedicated non-root account")
        if not info.no_new_privs:
            failures.append("production launcher is not running with NoNewPrivs=1")
        if not info.caps_zero:
            failures.append("production launcher capability sets are not all empty")
        if info.active_mac != "apparmor":
            failures.append("production mode requires active AppArmor enforcement (SELinux policy is not provided)")
        elif not info.apparmor_enabled:
            failures.append("AppArmor is not enabled in the kernel")
        identity_problems = (
            list(identity_issues)
            if identity_issues is not None
            else list(identity_issues_for(profile, info))
        )
        if identity_problems:
            failures.extend("identity: " + issue for issue in identity_problems)
        issues = list(layout_issues) if layout_issues is not None else list(_production_layout_issues(role))
        if issues:
            failures.extend("layout: " + issue for issue in issues)
        limitations.append("Stage 2 production runtime still requires the disposable-VM systemd/account gate")
        limitations.append("production deployment is disabled by design until an independently trusted, version/artifact-bound VM validation record exists")
        # Preflight can pass, but production readiness is deliberately never
        # granted by this process.  A worker response, a global loaded-profile
        # list or a caller-supplied value cannot change this.
        production_ready = False
    else:
        # The unprivileged proof deliberately uses bubblewrap's user namespace
        # and Landlock; it must never be reported as production enforcement.
        if info.euid == 0:
            failures.append("unprivileged-poc mode must run as a non-root account")
        production_ready = False
        if info.active_mac != "apparmor" or not info.apparmor_enabled:
            limitations.append("production AppArmor/SELinux enforcement and per-account profile not active")
        else:
            limitations.append("production AppArmor profile for this role is not validated by unprivileged-poc mode")
        limitations.extend(
            (
                "dedicated Unix accounts and UID separation are not validated by the single-user bubblewrap proof",
                "attached-profile, group and AppArmor identity checks are production-only and were not applied",
                "systemd sandbox/resource units and root-owned immutable layout are not validated here",
                "unprivileged bubblewrap shares the host kernel; not a disposable VM proof",
                "inference GPU access and Stage 7 isolation are out of scope",
            )
        )

    preflight_ok = not failures
    return {
        "ok": preflight_ok,
        "mode": mode,
        "role": role,
        "account": profile.account,
        "unit": profile.unit,
        "enforcement": "production" if mode == "production" else "unprivileged-poc",
        "production_ready": False,
        "preflight_ok": preflight_ok,
        "runtime_enforcement": "unverified",
        "vm_validated": False,
        "deployment_ready": False,
        "validation": {
            "preflight_ok": preflight_ok,
            "runtime_enforcement": "unverified",
            "vm_validated": False,
            "deployment_ready": False,
            "production_ready": False,
            "trusted_validation_record": "absent",
        },
        "failures": failures,
        "limitations": limitations,
        "verified_or_requested_controls": [
            "x86_64 seccomp BPF allowlist plus stacked no-exec filter",
            "Landlock filesystem LSM ABI >= 3",
            "unprivileged user/mount/PID/net/IPC/UTS/cgroup namespaces via fixed bwrap",
            "capability bounding/effective/inheritable/ambient sets zero",
            "NoNewPrivs=1 required and checked in sandbox",
            "minimal fixed environment, read-only runtime/data, private tmpfs scratch",
            "RLIMIT CPU/AS/FSIZE/NOFILE/NPROC/STACK/CORE and bounded I/O/time",
            "no inherited descriptors beyond intentional stdin/stdout/stderr",
        ],
        "kernel": info.as_dict(),
    }


def _validate_data_root(data_root: str | Path) -> str:
    if not isinstance(data_root, (str, Path)):
        raise ContainmentError("data root must be a path")
    text = os.fspath(data_root)
    if not isinstance(text, str) or "\x00" in text or len(text) > 4096:
        raise ContainmentError("invalid data root")
    absolute = os.path.abspath(text)
    if absolute == "/" or any(absolute == prefix or absolute.startswith(prefix + "/") for prefix in ("/proc", "/sys", "/dev")):
        raise ContainmentError("unsafe data root for synthetic read-only subtree")
    # Anchor every path component from / with lstat; no symlink ancestor or
    # final component is accepted for the read-only synthetic data tree.
    current = "/"
    for component in [part for part in absolute.split("/") if part]:
        current = os.path.join(current, component)
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise ContainmentError("data root missing") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ContainmentError("data root component is a symlink")
        if component != absolute.rsplit("/", 1)[-1] and not stat.S_ISDIR(info.st_mode):
            raise ContainmentError("data root ancestor is not a directory")
        if component == absolute.rsplit("/", 1)[-1] and not stat.S_ISDIR(info.st_mode):
            raise ContainmentError("data root must be a real directory")
    final = os.lstat(absolute)
    if final.st_uid != os.geteuid() and final.st_uid != 0:
        raise ContainmentError("data root is not owned by the launcher user or root")
    if (final.st_mode & 0o022) != 0:
        raise ContainmentError("data root must not be group/other writable")
    return absolute


def _make_memfd(name: str, payload: bytes, mode: int = 0o400) -> int:
    if not hasattr(os, "memfd_create"):
        raise ContainmentError("memfd_create unavailable")
    fd = os.memfd_create(name, 0)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fchmod(fd, mode)
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except Exception:
        os.close(fd)
        raise


def build_bwrap_argv(
    profile: RoleProfile,
    info: PlatformInfo,
    data_root: str,
    fd_map: Mapping[str, int],
    *,
    worker_label: str | None = None,
) -> list[str]:
    for key in ("seccomp", "entry", "worker", "profile"):
        if type(fd_map.get(key)) is not int or fd_map[key] < 0:
            raise ContainmentError(f"missing launcher fd: {key}")
    data_root = _validate_data_root(data_root)
    # AppArmor selects the worker profile by the private executable path.
    if worker_label is not None and worker_label != profile.worker_apparmor_profile:
        raise ContainmentError("invalid worker identity")
    executable = "/usr/bin/sentinel-worker" if worker_label else "/usr/bin/python3"
    scratch_bytes = 4 * 1024 * 1024
    argv = [
        info.bwrap_path,
        "--unshare-all",
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--cap-drop",
        "ALL",
        *(() if worker_label else ("--disable-userns", "--assert-userns-disabled")),
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]
    # Minimal, fixed environment.  Values come only from the hard-coded profile.
    for key in sorted(profile.environment()):
        argv.extend(("--setenv", key, profile.environment()[key]))
    argv.extend(
        (
            "--dir",
            "/usr",
            "--dir",
            "/usr/bin",
            "--dir",
            "/usr/lib",
            "--dir",
            "/usr/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--ro-bind",
            info.python_bin,
            executable,
            "--ro-bind",
            info.python_libdir,
            "/usr/lib/" + os.path.basename(info.python_libdir),
        )
    )
    for library in info.system_libs:
        if not library.startswith(("/usr/lib/", "/usr/lib64/")):
            # Keep fixed absolute targets only; runtime path validation has
            # already restricted sources to /usr.
            raise ContainmentError("system library outside /usr")
        argv.extend(("--ro-bind", library, library))
    # Bubblewrap resolves /proc/self after clone. Keep that task through
    # exec so each read-only file describes the worker itself.
    if worker_label:
        argv.append("--as-pid-1")
        for leaf in ("status", "attr/current", "mountinfo", "cgroup"):
            source = "/proc/self/" + leaf
            argv.extend(("--bind" if leaf == "attr/current" else "--ro-bind", source, source))
    else:
        argv.extend(("--proc", "/proc"))
    argv.extend(
        (
            "--dev",
            "/dev",
            "--size",
            str(scratch_bytes),
            "--tmpfs",
            "/scratch",
            "--ro-bind",
            data_root,
            "/data",
            "--dir",
            "/sentinel",
            "--dir",
            "/sentinel/runtime",
            "--perms",
            "0444",
            "--ro-bind-data",
            str(fd_map["entry"]),
            "/sentinel/runtime/enter.py",
            "--perms",
            "0444",
            "--ro-bind-data",
            str(fd_map["worker"]),
            "/sentinel/runtime/worker.py",
            "--perms",
            "0444",
            "--ro-bind-data",
            str(fd_map["profile"]),
            "/sentinel/runtime/profile.json",
            "--seccomp",
            str(fd_map["seccomp"]),
        )
    )
    argv.extend(
        (
            "--chdir",
            "/scratch",
            "--",
            executable,
            "-I",
            "-B",
            "-S",
            "/sentinel/runtime/enter.py",
            profile.role,
        )
    )
    return argv


def _kill_process_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def _bounded_start(
    argv: list[str],
    request: bytes,
    *,
    max_output: int,
    timeout_s: float,
    pass_fds: tuple[int, ...],
) -> dict:
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            pass_fds=pass_fds,
            start_new_session=True,
        )
    except OSError as exc:
        raise ContainmentError(f"failed to start sandbox launcher: {type(exc).__name__}") from exc
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    stdin_fd = proc.stdin.fileno()
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    for fd in (stdin_fd, stdout_fd, stderr_fd):
        os.set_blocking(fd, False)
    selector = selectors.DefaultSelector()
    stdout_chunks = bytearray()
    stderr_chunks = bytearray()
    input_view = memoryview(request)
    input_offset = 0
    output_exceeded = False
    timed_out = False
    deadline = time.monotonic() + timeout_s
    try:
        selector.register(stdout_fd, selectors.EVENT_READ, "stdout")
        selector.register(stderr_fd, selectors.EVENT_READ, "stderr")
        if request:
            selector.register(stdin_fd, selectors.EVENT_WRITE, "stdin")
        else:
            proc.stdin.close()
        while selector.get_map():
            now = time.monotonic()
            if now >= deadline:
                if proc.poll() is None:
                    timed_out = True
                else:
                    # Give a just-exited child one short drain, then kill any
                    # escaped descendant that still holds a pipe open.
                    timed_out = True
                _kill_process_group(proc)
                break
            events = selector.select(timeout=max(0.0, min(0.05, deadline - now)))
            for key, _mask in events:
                fd = key.fd
                if key.data == "stdin":
                    try:
                        if input_offset < len(input_view):
                            written = os.write(fd, input_view[input_offset : input_offset + 8192])
                            input_offset += written
                        if input_offset >= len(input_view):
                            selector.unregister(fd)
                            try:
                                proc.stdin.close()
                            except OSError:
                                pass
                    except BlockingIOError:
                        pass
                    except (BrokenPipeError, OSError):
                        try:
                            selector.unregister(fd)
                        except (KeyError, ValueError):
                            pass
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                else:
                    target = stdout_chunks if key.data == "stdout" else stderr_chunks
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        try:
                            selector.unregister(fd)
                        except (KeyError, ValueError):
                            pass
                        continue
                    total_output = len(stdout_chunks) + len(stderr_chunks)
                    if total_output + len(chunk) > max_output:
                        remaining = max(0, max_output - total_output)
                        target.extend(chunk[:remaining])
                        output_exceeded = True
                        _kill_process_group(proc)
                        break
                    target.extend(chunk)
            if output_exceeded:
                break
            if proc.poll() is not None and not selector.get_map():
                break
    finally:
        try:
            selector.close()
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
    if proc.poll() is None:
        if not output_exceeded and not timed_out:
            # Reap a process that has exited just after the loop.
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc)
    try:
        returncode = proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        try:
            returncode = proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            returncode = -signal.SIGKILL
    return {
        "returncode": int(returncode),
        "stdout": bytes(stdout_chunks),
        "stderr": bytes(stderr_chunks),
        "timed_out": bool(timed_out),
        "output_exceeded": bool(output_exceeded),
    }


def run_contained(
    role: str,
    request: bytes,
    *,
    mode: str = "unprivileged-poc",
    data_root: str | Path | None = None,
    info: PlatformInfo | None = None,
    layout_issues: Iterable[str] | None = None,
) -> dict:
    profile = get_profile(role)
    if type(request) is not bytes:
        raise InputTooLarge("request must be bytes")
    if len(request) > profile.max_input_bytes:
        raise InputTooLarge("request exceeds bounded input limit")
    platform_info = info if info is not None else probe_platform()
    report = evaluate_preflight(role, mode, platform_info, layout_issues=layout_issues)
    if not report["ok"]:
        raise PreflightError(report)
    if mode == "production":
        chosen_data_root = Path(data_root) if data_root is not None else PRODUCTION_DATA_ROOT
    else:
        chosen_data_root = Path(data_root) if data_root is not None else DEFAULT_DATA_ROOT
    data_root_text = _validate_data_root(chosen_data_root)
    # Keep the synthetic proof on synthetic data.  The unprivileged proof may
    # use the repository fixture tree or a test sandbox under /tmp/opencode;
    # production may use only the installed root-owned fixture tree.  A
    # launcher option must never turn this into a read-only mount of host /etc.
    if mode == "production":
        if Path(data_root_text) != PRODUCTION_DATA_ROOT:
            raise ContainmentError("production data root must be the installed synthetic fixture tree")
    else:
        allowed_roots = (DEFAULT_DATA_ROOT, Path("/tmp/opencode"))
        if not any(
            data_root_text == str(root) or data_root_text.startswith(str(root) + os.sep)
            for root in allowed_roots
        ):
            raise ContainmentError("unprivileged-poc data root must be synthetic (repository fixtures or /tmp/opencode)")

    allowlist_bpf = build_allowlist_bpf(ALLOWED_SYSCALLS)
    denylist_bpf = build_denylist_bpf(STACKED_DENY_SYSCALLS)
    profile_doc = sandbox_profile_document(profile, denylist_bpf.hex())
    profile_doc["production"] = mode == "production"
    profile_bytes = json.dumps(profile_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        entry_bytes = Path(__file__).with_name("entry.py").read_bytes()
        worker_bytes = Path(__file__).with_name("worker.py").read_bytes()
    except OSError as exc:
        raise ContainmentError("trusted containment sources unavailable") from exc

    fds: list[int] = []
    try:
        fd_map = {
            "seccomp": _make_memfd("sentinel-seccomp", allowlist_bpf),
            "entry": _make_memfd("sentinel-entry", entry_bytes),
            "worker": _make_memfd("sentinel-worker", worker_bytes),
            "profile": _make_memfd("sentinel-profile", profile_bytes),
        }
        fds.extend(fd_map.values())
        worker_label = (
            profile.worker_apparmor_profile
            if mode == "production" and platform_info.active_mac == "apparmor"
            else None
        )
        argv = build_bwrap_argv(profile, platform_info, data_root_text, fd_map, worker_label=worker_label)
        bounded = _bounded_start(
            argv,
            request,
            max_output=profile.max_output_bytes,
            timeout_s=profile.wall_timeout_s,
            pass_fds=tuple(fd_map.values()),
        )
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass

    stdout = bounded["stdout"]
    stderr = bounded["stderr"]
    worker_response = None
    worker_parse_error = None
    if stdout:
        try:
            parsed = json.loads(stdout.decode("utf-8"))
            if type(parsed) is dict:
                worker_response = parsed
            else:
                worker_parse_error = "worker output was not a JSON object"
        except (UnicodeDecodeError, ValueError, RecursionError):
            worker_parse_error = "worker output was not valid bounded JSON"
    runtime_ok = (
        not bounded["timed_out"]
        and not bounded["output_exceeded"]
        and bounded["returncode"] == 0
        and worker_parse_error is None
        and worker_response is not None
        and worker_response.get("role") == role
    )
    if runtime_ok and mode == "production":
        status = worker_response.get("status")
        runtime_ok = (
            worker_response.get("ok") is True
            and isinstance(status, dict)
            and status.get("apparmor_label") == f"{profile.apparmor_profile}//&{profile.worker_apparmor_profile}"
            and status.get("apparmor_mode") == "enforce"
        )
    if runtime_ok:
        runtime_enforcement = "unprivileged-poc" if mode != "production" else "production-candidate"
    else:
        runtime_enforcement = "failed"
    result = {
        "ok": runtime_ok,
        "mode": mode,
        "role": role,
        "account": profile.account,
        "enforcement": "production" if mode == "production" else "unprivileged-poc",
        # A successful contained run is not production readiness.  Only an
        # independently trusted, version/artifact-bound VM validation record
        # could ever change deployment_ready, and this stage does not create one.
        "production_ready": False,
        "preflight_ok": report["preflight_ok"],
        "runtime_enforcement": runtime_enforcement,
        "vm_validated": False,
        "deployment_ready": False,
        "validation": {
            "preflight_ok": report["preflight_ok"],
            "runtime_enforcement": runtime_enforcement,
            "vm_validated": False,
            "deployment_ready": False,
            "production_ready": False,
            "trusted_validation_record": "absent",
        },
        "preflight": {
            "ok": report["ok"],
            "failures": report["failures"],
            "limitations": report["limitations"],
            "kernel": report["kernel"],
        },
        "returncode": bounded["returncode"],
        "timed_out": bounded["timed_out"],
        "output_exceeded": bounded["output_exceeded"],
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stderr": stderr[:1024].decode("utf-8", "replace"),
        "worker_parse_error": worker_parse_error,
        "response": worker_response,
    }
    return result


def _read_stdin_bounded(limit: int) -> bytes:
    stream = sys.stdin.buffer
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise InputTooLarge("request exceeds bounded input limit")
    return data


def _parse_cli(argv: list[str]) -> dict:
    if not argv or argv[0] not in {"preflight", "run"}:
        raise ContainmentError("unknown command")
    command = argv[0]
    options: dict[str, str] = {}
    index = 1
    while index < len(argv):
        key = argv[index]
        if key not in {"--mode", "--role", "--data-root"} or index + 1 >= len(argv):
            raise ContainmentError("invalid arguments")
        if key in options:
            raise ContainmentError("duplicate option")
        if command == "preflight" and key == "--data-root":
            raise ContainmentError("invalid arguments")
        options[key] = argv[index + 1]
        index += 2
    if "--mode" not in options or "--role" not in options:
        raise ContainmentError("missing required option")
    if options["--mode"] not in {"production", "unprivileged-poc"}:
        raise ContainmentError("invalid mode")
    if options["--role"] not in ROLES:
        raise ContainmentError("role is not allowlisted")
    return {"command": command, "mode": options["--mode"], "role": options["--role"], "data_root": options.get("--data-root")}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        parsed = _parse_cli(args)
    except ContainmentError as exc:
        print(USAGE, file=sys.stderr)
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    role = parsed["role"]
    mode = parsed["mode"]
    if parsed["command"] == "preflight":
        report = evaluate_preflight(role, mode, probe_platform())
        print(json.dumps(report, indent=2, sort_keys=True))
        return EXIT_OK if report["ok"] else EXIT_DENIED
    profile = get_profile(role)
    try:
        request = _read_stdin_bounded(profile.max_input_bytes)
    except InputTooLarge as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_LIMIT
    try:
        result = run_contained(role, request, mode=mode, data_root=parsed["data_root"])
    except PreflightError as exc:
        print(json.dumps(exc.report, indent=2, sort_keys=True), file=sys.stderr)
        return EXIT_DENIED
    except InputTooLarge as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_LIMIT
    except ContainmentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["timed_out"] or result["output_exceeded"]:
        return EXIT_LIMIT
    return EXIT_OK if result["ok"] else EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
