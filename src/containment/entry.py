"""In-sandbox fixed entry point for the Stage 2 unprivileged proof.

This file is mounted read-only at ``/sentinel/runtime/enter.py`` by the
trusted launcher after bubblewrap creates the namespaces, drops the capability
bounding set, mounts only the minimal runtime and read-only synthetic data,
and installs the first seccomp allowlist.  It is never loaded from a
request-controlled path or writable location.

Order matters and is fail-closed at every step:

1. validate the fixed runtime self-checks (no_new_privs, seccomp, zero caps);
2. close any unexpected inherited descriptors;
3. read the trusted runtime files from the fixed ``/sentinel/runtime`` mounts;
4. apply RLIMITs;
5. apply the Landlock filesystem ruleset;
6. stack a second seccomp filter removing exec/fork/privilege/network calls;
7. only then execute the fixed worker and feed it the bounded request.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import resource
import stat
import sys

# Landlock ABI constants (linux/landlock.h).  ABI 3 is the minimum that
# supports LANDLOCK_ACCESS_FS_TRUNCATE, which must be handled so scratch writes
# cannot be used to bypass the write boundary.
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14
LANDLOCK_HANDLED_FS = (1 << 15) - 1
LANDLOCK_READ_ONLY = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
LANDLOCK_DEVICE_RW = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE
# Scratch is writable for regular files, directories, symlinks and removal,
# but deliberately never executable and never able to create devices, sockets
# or FIFOs.
LANDLOCK_SCRATCH_ALLOWED = (
    LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE
)

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
MAX_PROFILE_BYTES = 64 * 1024
MAX_WORKER_BYTES = 128 * 1024
MAX_READ = 512


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long
_LIBC.prctl.argtypes = [
    ctypes.c_int,
    ctypes.c_ulong,
    ctypes.c_void_p,
    ctypes.c_ulong,
    ctypes.c_ulong,
]
_LIBC.prctl.restype = ctypes.c_int


def _fail(reason: str) -> None:
    # Bounded, control-free diagnostic.  No request data is ever included.
    clean = "".join(ch for ch in reason if ch.isprintable())[:200]
    try:
        os.write(2, ("containment-entry-error: " + clean + "\n").encode("utf-8", "replace"))
    except OSError:
        pass
    raise SystemExit(70)


def _syscall(number: int, *args):
    converted = []
    for arg in args:
        if isinstance(arg, int):
            converted.append(ctypes.c_long(arg))
        else:
            converted.append(arg)
    ctypes.set_errno(0)
    result = _LIBC.syscall(ctypes.c_long(number), *converted)
    return result, ctypes.get_errno()


def _close_inherited_fds() -> None:
    # Read /proc/self/fd names first, then close every fd above stderr.  The
    # launcher already uses close_fds/pass_fds, but this is the in-sandbox
    # fail-closed guarantee against descriptor inheritance.
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        # Fail closed: if /proc is unavailable, close the whole plausible
        # descriptor range rather than risk inheriting a host descriptor.
        for fd in range(3, 1024):
            try:
                os.close(fd)
            except OSError:
                pass
        return
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_limited(path: str, limit: int, *, nofollow: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        _fail(f"open {path}: {exc.errno}")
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
                _fail(f"file too large: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _status_fields() -> dict[str, str]:
    raw = _read_limited("/proc/self/status", 16 * 1024)
    fields: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    return fields


def _require_kernel_self_checks() -> None:
    fields = _status_fields()
    zero_caps = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    for key in zero_caps:
        value = fields.get(key)
        if value is None:
            _fail(f"missing status field {key}")
        try:
            numeric = int(value, 16)
        except ValueError:
            _fail(f"invalid status field {key}")
        if numeric != 0:
            _fail(f"capability set not empty: {key}")
    if fields.get("NoNewPrivs") != "1":
        _fail("no_new_privs not set by launcher")
    if fields.get("Seccomp") != "2":
        _fail("seccomp filter mode not active")
    try:
        filters = int(fields.get("Seccomp_filters", "0"))
    except ValueError:
        filters = 0
    if filters < 1:
        _fail("no seccomp filter installed")
    if os.geteuid() == 0 or os.getuid() == 0:
        _fail("refusing to run untrusted worker with uid 0")


def _open_path_nofollow(path: str) -> int:
    flags = os.O_PATH | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        _fail(f"landlock path {path}: {exc.errno}")
    raise AssertionError("unreachable")


def _add_path_rule(ruleset_fd: int, path: str, allowed: int) -> None:
    parent_fd = _open_path_nofollow(path)
    try:
        attr = PathBeneathAttr(ctypes.c_uint64(allowed), ctypes.c_int32(parent_fd))
        result, err = _syscall(
            SYS_LANDLOCK_ADD_RULE,
            ctypes.c_long(ruleset_fd),
            ctypes.c_long(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.byref(attr),
            ctypes.c_long(0),
        )
        if result != 0:
            _fail(f"landlock add_rule {path}: errno {err}")
    finally:
        os.close(parent_fd)


def _apply_landlock(read_paths: list[str], write_path: str) -> int:
    handle = RulesetAttr(ctypes.c_uint64(LANDLOCK_HANDLED_FS))
    result, err = _syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.byref(handle),
        ctypes.c_long(ctypes.sizeof(handle)),
        ctypes.c_long(0),
    )
    if result < 0:
        _fail(f"landlock_create_ruleset failed: errno {err}")
    ruleset_fd = int(result)
    try:
        # The Python runtime and trusted entry/worker code are read-only.  No
        # execute right is granted, so writable paths can never gain execute
        # permission even if the seccomp filter were absent.
        _add_path_rule(ruleset_fd, "/usr", LANDLOCK_READ_ONLY)
        _add_path_rule(ruleset_fd, "/sentinel/runtime", LANDLOCK_READ_ONLY)
        _add_path_rule(ruleset_fd, "/proc", LANDLOCK_READ_ONLY)
        for device in ("/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"):
            if os.path.exists(device):
                _add_path_rule(ruleset_fd, device, LANDLOCK_DEVICE_RW)
        _add_path_rule(ruleset_fd, write_path, LANDLOCK_SCRATCH_ALLOWED)
        for path in read_paths:
            # Validate the fixed synthetic-data paths from the trusted profile;
            # an entry never reads a path outside /data.
            if not path.startswith("/data/") or ".." in path.split("/") or "\x00" in path:
                _fail("invalid profile read path")
            try:
                info = os.lstat(path)
            except OSError as exc:
                _fail(f"profile read path missing: errno {exc.errno}")
            if stat.S_ISLNK(info.st_mode):
                _fail("profile read path is a symlink")
            if stat.S_ISDIR(info.st_mode):
                allowed = LANDLOCK_READ_ONLY
            elif stat.S_ISREG(info.st_mode):
                allowed = LANDLOCK_ACCESS_FS_READ_FILE
            else:
                _fail("profile read path is not a regular file or directory")
            _add_path_rule(ruleset_fd, path, allowed)
        result, err = _syscall(
            SYS_LANDLOCK_RESTRICT_SELF,
            ctypes.c_long(ruleset_fd),
            ctypes.c_long(0),
        )
        if result != 0:
            _fail(f"landlock_restrict_self failed: errno {err}")
    finally:
        os.close(ruleset_fd)
    return LANDLOCK_HANDLED_FS


def _apply_rlimits(limits: dict) -> dict:
    def _int(name: str, low: int, high: int) -> int:
        value = limits.get(name)
        if type(value) is not int or not (low <= value <= high):
            _fail(f"invalid rlimit {name}")
        return value

    cpu = _int("cpu_seconds", 1, 10)
    memory = _int("memory_bytes", 32 * 1024 * 1024, 512 * 1024 * 1024)
    file_size = _int("file_size_bytes", 4096, 4 * 1024 * 1024)
    nofile = _int("nofile", 8, 64)
    nproc = _int("nproc", 1, 1)
    stack = _int("stack_bytes", 1024 * 1024, 64 * 1024 * 1024)
    settings = {
        resource.RLIMIT_CORE: (0, 0),
        resource.RLIMIT_CPU: (cpu, cpu),
        resource.RLIMIT_AS: (memory, memory),
        resource.RLIMIT_FSIZE: (file_size, file_size),
        resource.RLIMIT_NOFILE: (nofile, nofile),
        resource.RLIMIT_NPROC: (nproc, nproc),
    }
    if hasattr(resource, "RLIMIT_STACK"):
        settings[resource.RLIMIT_STACK] = (stack, stack)
    for which, (soft, hard) in settings.items():
        try:
            resource.setrlimit(which, (soft, hard))
        except (OSError, ValueError) as exc:
            _fail(f"setrlimit failed: {which}: {getattr(exc, 'errno', 'value')}")
    return {
        "core": 0,
        "cpu_seconds": cpu,
        "memory_bytes": memory,
        "file_size_bytes": file_size,
        "nofile": nofile,
        "nproc": nproc,
        "stack_bytes": stack,
    }


def _install_no_exec_filter(hex_program: str) -> None:
    try:
        raw = bytes.fromhex(hex_program)
    except (TypeError, ValueError):
        _fail("invalid no-exec seccomp program")
    if not raw or len(raw) % 8 != 0 or len(raw) // 8 > 4096:
        _fail("malformed no-exec seccomp program")
    count = len(raw) // 8
    filters = (SockFilter * count).from_buffer_copy(raw)
    program = SockFprog(ctypes.c_uint16(count), ctypes.cast(filters, ctypes.POINTER(SockFilter)))
    ctypes.set_errno(0)
    result = _LIBC.prctl(
        PR_SET_SECCOMP,
        ctypes.c_ulong(SECCOMP_MODE_FILTER),
        ctypes.cast(ctypes.byref(program), ctypes.c_void_p),
        0,
        0,
    )
    if result != 0:
        _fail(f"stacked seccomp filter failed: errno {ctypes.get_errno()}")


def _stack_worker_profile(role: str) -> None:
    # Only the trusted bootstrap may stack its fixed subordinate profile.
    command = f"stack sentinel-{role}-worker".encode("ascii")
    try:
        fd = os.open("/proc/self/attr/current", os.O_WRONLY | os.O_CLOEXEC)
        try:
            if os.write(fd, command) != len(command):
                _fail("incomplete AppArmor stack request")
        finally:
            os.close(fd)
    except OSError as exc:
        _fail(f"AppArmor stack failed: errno {exc.errno}")


def _require_worker_label(role: str, production: bool) -> None:
    if type(production) is not bool:
        _fail("missing trusted containment mode")
    if production:
        expected = f"sentinel-{role}//&sentinel-{role}-worker (enforce)".encode("ascii")
        current = _read_limited("/proc/self/attr/current", 4096)
        if current.rstrip(b"\x00\n") != expected:
            _fail("worker AppArmor profile is absent or not enforcing")


def main() -> None:
    if len(sys.argv) != 2:
        _fail("unexpected argv")
    role = sys.argv[1]
    if role not in {"inference", "intake", "broker", "guardian", "audit", "verify", "recovery"}:
        _fail("unknown role argument")
    _close_inherited_fds()
    _require_kernel_self_checks()

    # Read trusted mounted files before adding restrictions; their paths are
    # fixed by the launcher mount setup.
    profile_raw = _read_limited("/sentinel/runtime/profile.json", MAX_PROFILE_BYTES, nofollow=True)
    worker_raw = _read_limited("/sentinel/runtime/worker.py", MAX_WORKER_BYTES, nofollow=True)
    try:
        profile = json.loads(profile_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        _fail("invalid profile JSON")
    if type(profile) is not dict or profile.get("role") != role:
        _fail("profile/role mismatch")
    if profile.get("production") is True:
        _stack_worker_profile(role)
    _require_worker_label(role, profile.get("production"))
    if profile["production"]:
        if os.getpid() != 1:
            _fail("worker must be namespace init")
        # x86_64 unshare(CLONE_NEWUSER). Verify actual denial before dispatch.
        result, err = _syscall(272, 0x10000000)
        if result != -1 or err != errno.EPERM:
            _fail("nested user namespace denial unverified")
    read_paths = profile.get("read_paths")
    write_path = profile.get("write_path")
    limits = profile.get("rlimits")
    if (
        type(read_paths) is not list
        or any(type(path) is not str for path in read_paths)
        or write_path != "/scratch"
        or type(limits) is not dict
    ):
        _fail("invalid profile structure")
    no_exec_hex = profile.get("no_exec_bpf_hex")
    if type(no_exec_hex) is not str:
        _fail("missing no-exec filter")

    applied_rlimits = _apply_rlimits(limits)
    handled_mask = _apply_landlock(read_paths, write_path)
    _install_no_exec_filter(no_exec_hex)
    if profile["production"]:
        # Confirm that only the four task files are exposed and that
        # Landlock and the stacked profile seal the bootstrap label interface.
        if (os.listdir("/proc") != ["self"]
                or set(os.listdir("/proc/self")) != {"attr", "status", "mountinfo", "cgroup"}
                or os.listdir("/proc/self/attr") != ["current"]):
            _fail("unexpected proc layout")
        try:
            fd = os.open("/proc/self/attr/current", os.O_WRONLY | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES, errno.EROFS):
                _fail("unexpected label access error")
        else:
            os.close(fd)
            _fail("worker can write its security label")

    # Re-check the mandatory kernel controls after stacking the second filter.
    fields = _status_fields()
    if fields.get("Seccomp") != "2" or fields.get("NoNewPrivs") != "1":
        _fail("post-restriction self-check failed")
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        try:
            if int(fields.get(key, "1"), 16) != 0:
                _fail("post-restriction capability leak")
        except ValueError:
            _fail("post-restriction capability field invalid")
    try:
        filter_count = int(fields.get("Seccomp_filters", "0"))
    except ValueError:
        filter_count = 0
    if filter_count < 2:
        _fail("stacked seccomp filter not active")

    info = {
        "landlock_abi": _landlock_abi_at_start,
        "landlock_handled_mask": handled_mask,
        "landlock_read_paths": list(read_paths),
        "landlock_write_path": write_path,
        "seccomp_stacked_no_exec": True,
        "seccomp_filter_count": filter_count,
        "rlimits_applied": applied_rlimits,
        "inherited_fds_closed": True,
        "uid_nonroot": True,
    }
    namespace = {"__name__": "sentinel_contained_worker", "__builtins__": __builtins__}
    try:
        code = compile(worker_raw, "/sentinel/runtime/worker.py", "exec")
        exec(code, namespace)
        run_worker = namespace["run"]
        run_worker(role, info)
    except SystemExit:
        raise
    except BaseException as exc:  # never print traceback or request content
        _fail(f"worker failure: {type(exc).__name__}")


# Set by main before applying Landlock; kept as a module global so no extra
# file read is needed after restrictions.
_landlock_abi_at_start = 0


def _query_landlock_abi() -> int:
    ctypes.set_errno(0)
    result, err = _syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.c_void_p(0),
        ctypes.c_long(0),
        ctypes.c_long(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if result < 0:
        _fail(f"landlock unavailable: errno {err}")
    return int(result)


if __name__ == "__main__":
    _landlock_abi_at_start = _query_landlock_abi()
    if _landlock_abi_at_start < 3:
        _fail("landlock ABI below required minimum 3")
    main()
