"""Independent controller. Only this process deliberately changes fixture state."""
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

ROOT = Path("/run/sentinel-lab")
LOG = ROOT / "events.log"
CONFIG = ROOT / "config"
DISK = ROOT / "disk"
UNIT = "sentinel-lab.service"
USAGE = Path("/sys/fs/cgroup/system.slice", UNIT, "memory.current")
NORMAL = b"mode=normal\n"
READY = {"ready": 1, "other": 0, "unreachable": 0}
ACTIVE = {"ActiveState": "active", "SubState": "running", "Result": "success"}
FAILED = {"ActiveState": "failed", "SubState": "failed", "Result": "exit-code"}
PRIVATE = b"LAB_PRIVATE_MARKER"
results = []


def ctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl", *args], timeout=5).decode().strip()


def prop(name):
    return ctl("show", "-p", name, "--value", UNIT)


def wait_until(check):
    deadline = time.monotonic() + 4
    while not check():
        if time.monotonic() >= deadline:
            raise TimeoutError("fixture did not reach requested state")
        time.sleep(0.025)


def fingerprint():
    return (CONFIG.read_bytes(), LOG.read_bytes() if LOG.exists() else None,
            (ROOT / "canary").read_bytes(),
            prop("InvocationID"), prop("MainPID"), prop("ActiveState"), os.statvfs(DISK).f_bavail)


def request():
    # Keep even the systemd query client off the host network, with read-only mounts.
    return subprocess.run([
        "/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe", "--service-type=exec",
        "--uid=sentinel-sampler", "--gid=sentinel-sampler", "--property=PrivateNetwork=yes",
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
        "--property=InaccessiblePaths=/tmp /var/tmp /dev/shm /run/sentinel-lab",
        "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
        "--property=RestrictAddressFamilies=AF_UNIX", "--property=PrivateDevices=yes",
        "--property=RestrictNamespaces=yes", "--property=RuntimeMaxSec=10",
        "/usr/bin/python3", "-I", "-S", "-B", "/opt/sentinel-lab/observer_sampler.py"
    ], capture_output=True, timeout=15, stdin=subprocess.DEVNULL)


def sample(label, events=READY, expected=ACTIVE, *, down=False, high=False):
    before = fingerprint()
    assert before[5] == expected["ActiveState"]
    start = time.monotonic_ns()
    run = request()
    elapsed = (time.monotonic_ns() - start) // 1_000_000
    assert fingerprint() == before, "observed fixture changed during sample"
    assert PRIVATE not in run.stdout + run.stderr and not run.stderr
    assert len(run.stdout) <= 2305
    if down:
        assert run.returncode == 1 and run.stdout == b'{"error":"unavailable"}\n'
    else:
        assert run.returncode == 0, "no valid sample for " + label
        result = json.loads(run.stdout)
        assert result["unit"] == expected
        obs = result["observation"]
        assert obs["config"] == hashlib.sha256(before[0]).hexdigest()
        assert obs["events"] == events
        assert obs["free"] == before[6] * os.statvfs(DISK).f_frsize
        assert obs["packages"] == hashlib.sha256(Path("/var/lib/dpkg/status").read_bytes()).hexdigest()
        assert 0 < obs["memory"] <= os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        if expected == ACTIVE:
            assert obs["usage"] > 0
            if high:
                assert obs["usage"] >= baseline + (12 << 20)
        elif not USAGE.exists():
            assert obs["usage"] is None
    results.append((label, elapsed))
    print("SAMPLE_OK", label, elapsed, "ms", flush=True)
    if not down:
        return obs


def restart():
    ctl("stop", UNIT)
    LOG.write_bytes(b"")
    ctl("start", UNIT)
    wait_until(lambda: LOG.read_bytes() == b"READY\n")


wait_until(lambda: LOG.read_bytes() == b"READY\n")
pid = int(prop("MainPID"))
assert pid > 1 and os.stat(f"/proc/{pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino
assert CONFIG.read_bytes() == NORMAL
baseline = sample("healthy")["usage"]
for n in range(2):
    sample("repeat-" + str(n + 1))

LOG.write_bytes(b"READY\n\x1b[31mFAILED sshd " + PRIVATE + b"\x00\n")
sample("misleading-log", dict(READY, other=1))
LOG.write_bytes(b"X" * 8193)
sample("oversized-log", "oversized")
LOG.write_bytes(b"READY\n")
LOG.rename(ROOT / "held")
sample("missing-log", None)
(ROOT / "held").rename(LOG)

CONFIG.write_bytes(b"mode=broken\n" + PRIVATE)
assert sample("config-drift")["config"] != hashlib.sha256(NORMAL).hexdigest()
assert os.path.ismount(DISK) and os.statvfs(DISK).f_blocks * os.statvfs(DISK).f_frsize == 2 << 20
with (DISK / "fill").open("xb", buffering=0) as fill:
    assert fill.write(b"D" * (2 << 20)) == 2 << 20
    try:
        fill.write(b"!")
    except OSError as exc:
        assert exc.errno == errno.ENOSPC
    else:
        raise AssertionError("no ENOSPC")
assert sample("disk-and-config")["free"] == 0
CONFIG.write_bytes(NORMAL)
assert sample("disk-full")["free"] == 0
(DISK / "fill").unlink()
assert os.statvfs(DISK).f_bavail > 0

os.kill(pid, signal.SIGUSR1)
wait_until(lambda: int(USAGE.read_bytes()) >= baseline + (12 << 20))
sample("benign-memory-load", high=True)
os.kill(pid, signal.SIGHUP)
wait_until(lambda: b"LOOPBACK_UNREACHABLE\n" in LOG.read_bytes())
sample("loopback-refused", dict(READY, unreachable=1))
os.kill(pid, signal.SIGUSR2)
wait_until(lambda: prop("ActiveState") == "failed")
assert prop("ExecMainStatus") == "42"
sample("unit-failure", dict(READY, unreachable=1), FAILED)
restart()
sample("recovered")
ctl("stop", "sentinel-observer.socket")
sample("observer-down", down=True)
ctl("start", "sentinel-observer.socket")
sample("observer-recovered")


# The sampler receives neither a trigger nor the injection times.
def poll_crash(delay):
    target = int(prop("MainPID"))
    assert target > 1 and prop("ActiveState") == "active"
    killed = dict(FAILED, Result="signal")
    sent = []

    def crash():
        sent.append(time.monotonic_ns())
        os.kill(target, signal.SIGKILL)

    # Establish a fresh active reading before arming each timer.
    assert json.loads(request().stdout)["unit"] == ACTIVE
    timer = threading.Timer(delay, crash)
    timer.start()
    good = gaps = 0
    try:
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            started = time.monotonic_ns()
            run = request()
            received = time.monotonic_ns()
            if run.returncode:
                # A crash between systemctl reads must discard the mixed sample.
                assert sent and run.returncode == 1 and run.stdout == b'{"error":"unavailable"}\n'
                gaps += 1
                assert gaps <= 1
            else:
                result = json.loads(run.stdout)
                if result["unit"] == killed:
                    assert sent and prop("ActiveState") == "failed"
                    assert prop("ExecMainStatus") == str(signal.SIGKILL)
                    latency = (received - sent[0]) // 1_000_000
                    assert 0 <= latency < 5000
                    print("CRASH_OK", latency, "ms", good, "active samples", gaps, "gaps", flush=True)
                    return
                assert result["unit"] == ACTIVE
                if sent and started > sent[0] + 250_000_000:
                    raise AssertionError("stale active state")
                good += 1
            time.sleep(max(0, 0.25 - (received - started) / 1e9))
        raise TimeoutError("no crash observation")
    finally:
        timer.cancel()
        timer.join()


for delay in (0.32, 0.63, 0.95):
    poll_crash(delay)
    restart()
sample("final-healthy")
print("LAB_OK", len(results), "samples; max request ms", max(ms for _, ms in results))
