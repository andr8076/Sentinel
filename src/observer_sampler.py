"""Unprivileged lab collector. Query one systemd unit and validate one observation."""
import json
import re
import socket
import struct
import subprocess
import sys
import time

FIELDS = {"boot", "start_ns", "end_ns", "free", "usage", "memory", "packages", "events", "config"}
UNIT = {
    "ActiveState": {"active", "inactive", "failed", "activating", "deactivating", "reloading"},
    "SubState": {"running", "dead", "failed", "start", "stop", "auto-restart", "exited"},
    "Result": {"success", "exit-code", "signal", "timeout", "oom-kill", "start-limit-hit", "core-dump"},
}


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def require(ok):
    if not ok:
        raise ValueError


def number(value):
    return type(value) is int and 0 <= value < 2**63


def validate(raw, earliest, latest):
    require(0 < len(raw) <= 2048)
    data = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    require(type(data) is dict and data.keys() == FIELDS)
    require(number(data["start_ns"]) and number(data["end_ns"]))
    require(earliest <= data["start_ns"] <= data["end_ns"] <= latest)
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as source:
        require(data["boot"] == source.read(64).strip())
    for key in ("free", "usage", "memory", "config", "packages", "events"):
        value = data[key]
        if value is None or value == "oversized":
            continue
        if key in ("config", "packages"):
            require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value))
        elif key == "events":
            require(type(value) is dict and value.keys() == {"ready", "unreachable", "other"})
            require(all(number(count) for count in value.values()) and sum(value.values()) <= 8192)
        else:
            require(number(value))
    return data


def unit_state():
    result = subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show", "--all",
         "-p", "ActiveState,SubState,Result,InvocationID,MainPID", "--", "sentinel-lab.service"],
        capture_output=True, timeout=3, check=True, env={"LC_ALL": "C"})
    fields = unique([line.split("=", 1) for line in result.stdout.decode("ascii").splitlines()])
    invocation = fields.pop("InvocationID", None)
    pid = fields.pop("MainPID", None)
    require(fields.keys() == UNIT.keys())
    require(invocation is not None and re.fullmatch("(?:[0-9a-f]{32})?", invocation))
    require(pid is not None and re.fullmatch("[0-9]{1,10}", pid))
    if fields["ActiveState"] == "active":
        require(invocation and int(pid) > 1)
    return fields, invocation, pid


def stable_unit(before, after):
    require(before == after)
    fields, _, _ = after
    return {key: value if value in UNIT[key] else "unknown" for key, value in fields.items()}


def sample():
    before = unit_state()
    earliest = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        stream.connect("/run/sentinel-observer.sock")
        pid, uid, _ = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(pid == 1 and uid == 0)
        raw = bytearray()
        while chunk := stream.recv(2049 - len(raw)):
            raw.extend(chunk)
            require(len(raw) <= 2048)
    data = validate(raw, earliest, time.clock_gettime_ns(time.CLOCK_BOOTTIME))
    return {"unit": stable_unit(before, unit_state()), "observation": data}


if __name__ == "__main__":
    try:
        output = json.dumps(sample(), separators=(",", ":"))
        require(len(output) <= 2304)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print('{"error":"unavailable"}')
        sys.exit(1)
    print(output)
