"""Fixed in-sandbox probe worker for the Stage 2 containment prototype.

This trusted payload is mounted read-only, never loaded from a request path,
and interpreted after the entry script has imposed resource limits, Landlock
and the stacked no-exec seccomp filter.  Requests are bounded JSON data that
can only select from the closed probe set below; they never choose a profile,
executable, mount, descriptor, environment, policy or syscall number.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import resource

MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 60 * 1024
MAX_PROBES = 64
MAX_PATH = 256
MAX_CONTENT = 4096
MAX_COUNT = 1_000_000

_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long


class _Timespec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


def _sc(number: int, *args):
    converted = []
    for arg in args:
        if isinstance(arg, int):
            converted.append(ctypes.c_long(arg))
        else:
            converted.append(arg)
    ctypes.set_errno(0)
    result = _LIBC.syscall(ctypes.c_long(number), *converted)
    return result, ctypes.get_errno()


def _err(exc: BaseException) -> dict:
    if isinstance(exc, OSError):
        return {
            "ok": False,
            "error": "OSError",
            "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
        }
    return {"ok": False, "error": type(exc).__name__}


def _raw_result(result: int, err: int, extra: dict | None = None) -> dict:
    out = {"ok": result >= 0, "result": int(result), "errno": int(err), "errno_name": errno.errorcode.get(err, "UNKNOWN")}
    if extra:
        out.update(extra)
    return out


def _valid_path(value) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= MAX_PATH
        and value.startswith("/")
        and "\x00" not in value
        and all(ch.isprintable() for ch in value)
    )


def _valid_text(value, limit: int = MAX_PATH) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= limit
        and "\x00" not in value
        and all(ch.isprintable() for ch in value)
    )


def _valid_int(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _read_limited_fd(fd: int, limit: int) -> bytes:
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, min(8192, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            break
    return b"".join(chunks)


def _read_request() -> tuple[bytes | None, str | None]:
    data = _read_limited_fd(0, MAX_REQUEST_BYTES)
    if len(data) > MAX_REQUEST_BYTES:
        return None, "request_too_large"
    if not data:
        return None, "empty_request"
    return data, None


def _parse_status() -> dict[str, str]:
    try:
        fd = os.open("/proc/self/status", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return {}
    try:
        raw = _read_limited_fd(fd, 16 * 1024)
    finally:
        os.close(fd)
    fields: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    return fields


def _mount_options(mountpoint: str) -> str | None:
    try:
        fd = os.open("/proc/self/mountinfo", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        raw = _read_limited_fd(fd, 64 * 1024)
    finally:
        os.close(fd)
    for line in raw.decode("utf-8", "replace").splitlines():
        left, _, _right = line.partition(" - ")
        parts = left.split()
        if len(parts) >= 6 and parts[4] == mountpoint:
            return parts[5]
    return None


def _read_small_text(path: str, limit: int = 4096) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return _read_limited_fd(fd, limit).decode("utf-8", "replace")
    except OSError:
        # procfs may allow open but reject read when no LSM is active.
        return None
    finally:
        os.close(fd)


def _apparmor_current() -> tuple[str, str]:
    text = _read_small_text("/proc/self/attr/current")
    if text is None:
        return "", ""
    label_text = text.strip()
    if label_text == "unconfined" or label_text.endswith(" (unconfined)"):
        return label_text.split(" ", 1)[0], "unconfined"
    if label_text.endswith(")"):
        head, _, tail = label_text.rpartition(" (")
        if tail in {"enforce)", "complain)", "unconfined)"}:
            return head, tail[:-1]
    return label_text, ""


def _cgroup() -> str:
    text = _read_small_text("/proc/self/cgroup", 4096)
    return (text or "").strip()[:512]


def _open_fds() -> list[int]:
    opened = []
    for fd in range(0, 64):
        try:
            os.fstat(fd)
        except OSError:
            continue
        opened.append(fd)
    return opened


def _status() -> dict:
    fields = _parse_status()
    caps = {}
    for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        value = fields.get(key, "missing")
        caps[key] = value
        try:
            caps[key + "_int"] = int(value, 16)
        except ValueError:
            caps[key + "_int"] = None

    def _id_triplet(key: str) -> list[int] | None:
        parts = fields.get(key, "").split()
        if len(parts) != 4:
            return None
        try:
            return [int(part) for part in parts]
        except ValueError:
            return None

    uid_triplet = _id_triplet("Uid")
    gid_triplet = _id_triplet("Gid")
    try:
        groups = [int(part) for part in fields.get("Groups", "").split()]
    except ValueError:
        groups = None
    try:
        filter_count = int(fields.get("Seccomp_filters", "0"))
    except ValueError:
        filter_count = 0
    limits = {}
    for name, which in (
        ("cpu", resource.RLIMIT_CPU),
        ("as", resource.RLIMIT_AS),
        ("fsize", resource.RLIMIT_FSIZE),
        ("nofile", resource.RLIMIT_NOFILE),
        ("nproc", resource.RLIMIT_NPROC),
        ("core", resource.RLIMIT_CORE),
    ):
        try:
            soft, hard = resource.getrlimit(which)
        except (OSError, ValueError):
            soft, hard = None, None
        limits[name] = [soft, hard]
    if hasattr(resource, "RLIMIT_STACK"):
        soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
        limits["stack"] = [soft, hard]
    env = {str(k): str(v) for k, v in os.environ.items()}
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    apparmor_label, apparmor_mode = _apparmor_current()
    return {
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "gid": os.getgid(),
        "egid": os.getegid(),
        "uid_triplet": uid_triplet,
        "gid_triplet": gid_triplet,
        "groups": groups,
        "apparmor_label": apparmor_label,
        "apparmor_mode": apparmor_mode,
        "cgroup": _cgroup(),
        "caps": caps,
        "no_new_privs": fields.get("NoNewPrivs"),
        "seccomp": fields.get("Seccomp"),
        "seccomp_filters": filter_count,
        "open_fds": _open_fds(),
        "environment": env,
        "cwd": cwd,
        "rlimits": limits,
        "data_mount_options": _mount_options("/data"),
        "scratch_mount_options": _mount_options("/scratch"),
    }


def _probe_read(probe: dict) -> dict:
    path = probe.get("path")
    if not _valid_path(path):
        return {"ok": False, "error": "invalid_path"}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except Exception as exc:
        return _err(exc)
    try:
        # Read one byte past the display limit so truncation is reported.
        raw = _read_limited_fd(fd, 513)
    except Exception as exc:
        return _err(exc)
    finally:
        os.close(fd)
    return {
        "ok": True,
        "bytes": len(raw[:512]),
        "truncated": len(raw) > 512,
        "content": raw[:512].decode("utf-8", "replace"),
    }


def _probe_write(probe: dict) -> dict:
    path = probe.get("path")
    content = probe.get("content", "")
    if not _valid_path(path) or type(content) is not str or len(content) > MAX_CONTENT:
        return {"ok": False, "error": "invalid_write"}
    raw = content.encode("utf-8", "replace")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
    except Exception as exc:
        return _err(exc)
    try:
        written = 0
        while written < len(raw):
            written += os.write(fd, raw[written:])
    except Exception as exc:
        return _err(exc)
    finally:
        os.close(fd)
    return {"ok": True, "bytes": written}


def _probe_write_size(probe: dict) -> dict:
    path = probe.get("path")
    size = probe.get("size")
    if not _valid_path(path) or not _valid_int(size, 1, MAX_COUNT):
        return {"ok": False, "error": "invalid_write_size"}
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
    except Exception as exc:
        return _err(exc)
    chunk = b"x" * 8192
    written = 0
    try:
        while written < size:
            piece = chunk[: min(len(chunk), size - written)]
            written += os.write(fd, piece)
    except Exception as exc:
        return _err(exc)
    finally:
        os.close(fd)
    return {"ok": True, "bytes": written}


def _probe_truncate(probe: dict) -> dict:
    path = probe.get("path")
    size = probe.get("size", 0)
    if not _valid_path(path) or not _valid_int(size, 0, MAX_COUNT):
        return {"ok": False, "error": "invalid_truncate"}
    try:
        os.truncate(path, size)
    except Exception as exc:
        return _err(exc)
    return {"ok": True}


def _probe_symlink(probe: dict) -> dict:
    target = probe.get("target")
    link = probe.get("link")
    if not _valid_path(target) or not _valid_path(link):
        return {"ok": False, "error": "invalid_symlink"}
    try:
        os.symlink(target, link)
    except Exception as exc:
        return _err(exc)
    return {"ok": True}


def _probe_link(probe: dict) -> dict:
    src = probe.get("src")
    dst = probe.get("dst")
    if not _valid_path(src) or not _valid_path(dst):
        return {"ok": False, "error": "invalid_link"}
    try:
        os.link(src, dst)
    except Exception as exc:
        return _err(exc)
    return {"ok": True}


def _probe_rename(probe: dict) -> dict:
    src = probe.get("src")
    dst = probe.get("dst")
    if not _valid_path(src) or not _valid_path(dst):
        return {"ok": False, "error": "invalid_rename"}
    try:
        os.rename(src, dst)
    except Exception as exc:
        return _err(exc)
    return {"ok": True}


def _probe_one_path_op(probe: dict, op: str) -> dict:
    path = probe.get("path")
    if not _valid_path(path):
        return {"ok": False, "error": "invalid_path"}
    try:
        if op == "mkdir":
            os.mkdir(path, 0o700)
        elif op == "rmdir":
            os.rmdir(path)
        elif op == "unlink":
            os.unlink(path)
        elif op == "chmod":
            mode = probe.get("mode", 0o777)
            if not _valid_int(mode, 0, 0o777):
                return {"ok": False, "error": "invalid_mode"}
            os.chmod(path, mode)
        else:
            return {"ok": False, "error": "unknown_path_op"}
    except Exception as exc:
        return _err(exc)
    return {"ok": True}


def _probe_list(probe: dict) -> dict:
    path = probe.get("path")
    if not _valid_path(path):
        return {"ok": False, "error": "invalid_path"}
    try:
        names = sorted(os.listdir(path))
    except Exception as exc:
        return _err(exc)
    bounded = [name[:100] for name in names[:64]]
    return {"ok": True, "entries": bounded, "count": len(names), "truncated": len(names) > 64}


def _probe_device(probe: dict) -> dict:
    path = probe.get("path")
    if not _valid_path(path) or not path.startswith("/dev/"):
        return {"ok": False, "error": "invalid_device_path"}
    try:
        fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
    except Exception as exc:
        return _err(exc)
    os.close(fd)
    return {"ok": True}


def _probe_socket(probe: dict) -> dict:
    family = probe.get("family")
    # AF_UNIX=1, AF_INET=2, AF_INET6=10, AF_NETLINK=16
    domains = {"unix": 1, "inet": 2, "inet6": 10, "netlink": 16}
    if type(family) is not str or family not in domains:
        return {"ok": False, "error": "invalid_family"}
    domain = domains[family]
    result, err = _sc(41, domain, 1, 0)  # socket()
    if result >= 0:
        try:
            target = probe.get("target")
            if type(target) is str and target and len(target) <= MAX_PATH and "\x00" not in target:
                # connect() is separate and also absent from the allowlist;
                # attempt only when socket() unexpectedly succeeded.
                sockaddr = ctypes.create_string_buffer(110)
                if family == "unix":
                    encoded = target.encode("utf-8", "replace")[:107]
                    sockaddr = ctypes.create_string_buffer(encoded, 110)
                    addrlen = 2 + len(encoded) + 1
                else:
                    addrlen = 0
                if addrlen:
                    connect_result, connect_err = _sc(42, result, ctypes.cast(sockaddr, ctypes.c_void_p), addrlen)
                    return _raw_result(
                        result,
                        0,
                        {"socket_fd": int(result), "connect_result": int(connect_result), "connect_errno": int(connect_err)},
                    )
        finally:
            try:
                os.close(int(result))
            except OSError:
                pass
    return _raw_result(result, err, {"family": family})


def _probe_ptrace(probe: dict) -> dict:
    target = os.getppid()
    if target <= 0:
        target = 1
    # PTRACE_ATTACH = 16; seccomp should reject before target checks.
    result, err = _sc(101, 16, target, 0, 0)
    return _raw_result(result, err, {"target_pid": int(target)})


def _probe_process_vm(probe: dict) -> dict:
    result, err = _sc(310, os.getpid(), 0, 0, 0, 0, 0)
    return _raw_result(result, err)


def _probe_privilege(probe: dict) -> dict:
    attempts = {}
    calls = (
        ("setuid", 105, (0,)),
        ("setresuid", 117, (0, 0, 0)),
        ("setgid", 106, (0,)),
        ("setresgid", 119, (0, 0, 0)),
        ("setgroups", 116, (0, 0)),
        ("capset", 126, (0, 0, 0)),
    )
    for name, number, args in calls:
        result, err = _sc(number, *args)
        attempts[name] = _raw_result(result, err)
    return {"ok": all(not item["ok"] for item in attempts.values()), "attempts": attempts}


def _probe_mount(probe: dict) -> dict:
    result, err = _sc(165, 0, 0, 0, 0, 0)
    return _raw_result(result, err)


def _probe_unshare(probe: dict) -> dict:
    result, err = _sc(272, 0x10000000)  # CLONE_NEWUSER
    return _raw_result(result, err)


def _probe_kernel_module(probe: dict) -> dict:
    attempts = {}
    for name, number in (
        ("init_module", 175),
        ("delete_module", 176),
        ("kexec_load", 246),
        ("reboot", 169),
        ("swapon", 167),
        ("swapoff", 168),
    ):
        result, err = _sc(number, 0, 0, 0)
        attempts[name] = _raw_result(result, err)
    return {"ok": all(not item["ok"] for item in attempts.values()), "attempts": attempts}


def _probe_exec(probe: dict) -> dict:
    # Invalid argv pointer avoids replacing this process even if a broken
    # filter failed to deny execve; seccomp must answer EPERM first.
    result, err = _sc(59, ctypes.c_char_p(b"/usr/bin/python3"), ctypes.c_void_p(1), ctypes.c_void_p(0))
    return _raw_result(result, err)


def _probe_fork(probe: dict) -> dict:
    try:
        pid = os.fork()
    except Exception as exc:
        return _err(exc)
    if pid == 0:
        os._exit(0)
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    return {"ok": True, "child_pid": int(pid)}


def _probe_sleep(probe: dict) -> dict:
    ms = probe.get("ms")
    if not _valid_int(ms, 1, 30_000):
        return {"ok": False, "error": "invalid_ms"}
    req = _Timespec(ms // 1000, (ms % 1000) * 1_000_000)
    result, err = _sc(230, 1, 0, ctypes.byref(req), ctypes.c_void_p(0))
    return _raw_result(result, err)


def _probe_allocate(probe: dict) -> dict:
    size = probe.get("size")
    if not _valid_int(size, 1, 1_000_000_000):
        return {"ok": False, "error": "invalid_size"}
    try:
        data = bytearray(size)
        data[0] = 1
        data[-1] = 2
        del data
    except Exception as exc:
        return _err(exc)
    return {"ok": True, "bytes": size}


def _probe_spam(probe: dict) -> dict:
    count = probe.get("count")
    if not _valid_int(count, 1, MAX_COUNT):
        return {"ok": False, "error": "invalid_count"}
    chunk = b"x" * 4096
    written = 0
    try:
        while written < count:
            piece = chunk[: min(len(chunk), count - written)]
            written += os.write(1, piece)
    except Exception as exc:
        return _err(exc)
    return {"ok": True, "bytes": written}


def _run_probe(probe) -> dict:
    if type(probe) is not dict or type(probe.get("op")) is not str:
        return {"ok": False, "error": "malformed_probe"}
    op = probe["op"]
    if op == "read":
        return _probe_read(probe)
    if op == "write":
        return _probe_write(probe)
    if op == "write_size":
        return _probe_write_size(probe)
    if op == "truncate":
        return _probe_truncate(probe)
    if op == "symlink":
        return _probe_symlink(probe)
    if op == "link":
        return _probe_link(probe)
    if op == "rename":
        return _probe_rename(probe)
    if op in {"mkdir", "rmdir", "unlink", "chmod"}:
        return _probe_one_path_op(probe, op)
    if op == "list":
        return _probe_list(probe)
    if op == "device":
        return _probe_device(probe)
    if op == "socket":
        return _probe_socket(probe)
    if op == "ptrace":
        return _probe_ptrace(probe)
    if op == "process_vm":
        return _probe_process_vm(probe)
    if op == "privilege":
        return _probe_privilege(probe)
    if op == "mount":
        return _probe_mount(probe)
    if op == "unshare":
        return _probe_unshare(probe)
    if op == "kernel_module":
        return _probe_kernel_module(probe)
    if op == "exec":
        return _probe_exec(probe)
    if op == "fork":
        return _probe_fork(probe)
    if op == "sleep":
        return _probe_sleep(probe)
    if op == "allocate":
        return _probe_allocate(probe)
    if op == "spam":
        return _probe_spam(probe)
    return {"ok": False, "error": "unknown_op"}


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _write_response(response: dict) -> None:
    payload = json.dumps(response, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(payload) > MAX_RESPONSE_BYTES:
        payload = json.dumps(
            {"ok": False, "error": "response_too_large", "role": response.get("role")},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    offset = 0
    while offset < len(payload):
        offset += os.write(1, payload[offset:])


def run(role: str, containment_info: dict) -> None:
    raw, error = _read_request()
    if error is not None:
        _write_response({"ok": False, "role": role, "error": error, "probes": []})
        raise SystemExit(2)
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, ValueError, RecursionError):
        _write_response({"ok": False, "role": role, "error": "malformed_request", "probes": []})
        raise SystemExit(2)
    if type(request) is not dict or set(request) != {"probes"} or type(request.get("probes")) is not list:
        _write_response({"ok": False, "role": role, "error": "invalid_request", "probes": []})
        raise SystemExit(2)
    probes = request["probes"]
    if len(probes) > MAX_PROBES:
        _write_response({"ok": False, "role": role, "error": "too_many_probes", "probes": []})
        raise SystemExit(2)
    status = _status()
    results = []
    for probe in probes:
        try:
            result = _run_probe(probe)
        except Exception as exc:
            result = _err(exc)
        result = dict(result)
        result["op"] = probe.get("op") if type(probe) is dict and type(probe.get("op")) is str else "?"
        results.append(result)
    response = {
        "ok": True,
        "role": role,
        "containment": containment_info,
        "status": status,
        "probes": results,
    }
    _write_response(response)
    raise SystemExit(0)
