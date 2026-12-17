"""Stage 5 lab worker. One bounded observation on an inherited socket, no input."""
import ctypes
import errno
import hashlib
import json
import os
import socket
import stat
import time

ROOT = "/run/sentinel-lab/"
UNIT = "/sys/fs/cgroup/system.slice/sentinel-lab.service/"
SOURCES = {
    "boot": ("/proc/sys/kernel/random/boot_id", 64),
    "memory": ("/proc/meminfo", 65536),
    "usage": (UNIT + "memory.current", 64),
    "packages": ("/var/lib/dpkg/status", 32 << 20),
    "config": (ROOT + "config", 4096),
    "events": (ROOT + "events.log", 8192),
}


def open_source(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("not a regular file")
    return fd


def bounded(fd, limit):
    before = os.fstat(fd)
    if before.st_size > limit:
        raise OverflowError
    data = bytearray()
    while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
        data.extend(chunk)
        if len(data) > limit:
            raise OverflowError
    after = os.fstat(fd)
    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
        raise ValueError("source changed")
    return bytes(data)


def lockdown():
    if os.uname().machine != "x86_64" or os.getuid() == 0:
        raise RuntimeError
    with open("/proc/self/status", "rb") as status:
        fields = dict(line.split(b":", 1) for line in status if b":" in line)
    if any(int(fields[k], 16) for k in (b"CapEff", b"CapBnd", b"CapPrm")):
        raise RuntimeError
    if int(fields[b"NoNewPrivs"]) != 1 or int(fields[b"Seccomp"]) != 2:
        raise RuntimeError
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    # Landlock ABI 3 covers all filesystem operations through TRUNCATE.
    if syscall(444, 0, 0, 1) < 3:
        raise RuntimeError
    mask = ctypes.c_uint64((1 << 15) - 1)
    rules = syscall(444, ctypes.byref(mask), 8, 0)
    if rules < 0 or syscall(446, rules, 0):
        raise RuntimeError
    os.close(rules)
    for path, mode in (("/etc/passwd", os.O_RDONLY), (ROOT + "canary", os.O_WRONLY)):
        try:
            fd = os.open(path, mode | os.O_NOFOLLOW)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EROFS):
                raise
        else:
            os.close(fd)
            raise RuntimeError
    try:
        socket.socket().close()
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EAFNOSUPPORT, errno.EACCES):
            raise
    else:
        raise RuntimeError


def extract(key, data):
    if key == "events":
        lines = data.split(b"\n")
        if lines.pop():
            raise ValueError("partial event")
        ready = lines.count(b"READY")
        offline = lines.count(b"LOOPBACK_UNREACHABLE")
        return {"ready": ready, "unreachable": offline, "other": len(lines) - ready - offline}
    if key in ("config", "packages"):
        return hashlib.sha256(data).hexdigest()
    if key == "boot":
        return data.strip().decode("ascii")
    if key == "memory":
        for line in data.splitlines():
            if line.startswith(b"MemAvailable:"):
                _, value, unit = line.split()
                if unit == b"kB" and value.isdigit():
                    return int(value) * 1024
    if key == "usage" and data.strip().isdigit():
        return int(data)
    raise ValueError


def observe():
    snapshot = {"start_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}
    descriptors = {}
    for name, (path, _) in SOURCES.items():
        try:
            descriptors[name] = open_source(path)
        except (OSError, ValueError):
            snapshot[name] = None
    try:
        if os.stat(ROOT).st_dev == os.stat(ROOT + "disk", follow_symlinks=False).st_dev:
            raise OSError("missing fixture filesystem")
        disk = os.statvfs(ROOT + "disk")
        snapshot["free"] = disk.f_bavail * disk.f_frsize
    except OSError:
        snapshot["free"] = None
    lockdown()
    for name, fd in descriptors.items():
        try:
            snapshot[name] = extract(name, bounded(fd, SOURCES[name][1]))
        except OverflowError:
            snapshot[name] = "oversized"
        except (OSError, ValueError):
            snapshot[name] = None
        finally:
            os.close(fd)
    snapshot["end_ns"] = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return snapshot


if __name__ == "__main__":
    packet = json.dumps(observe(), separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(packet) > 2048 or os.write(1, packet) != len(packet):
        raise SystemExit(1)
