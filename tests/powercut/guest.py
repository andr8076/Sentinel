"""Guest-only power-loss fixture on a blank virtual disk."""
import json
import os
from pathlib import Path
import subprocess
import sys

import recovery_store as store
from recovery_engine import CONFIG, PACKAGES, Recovery, image, read_file
from sentinel.recovery import RecoveryDenied

root = Path("/work")
target = root / "target"
snap = root / "backup"
stage = Path("/proc/cmdline").read_text().split("stage=")[1].split()[0]
tx = "1" * 64
approval = "2" * 64


def send(message):
    print(message, flush=True)
    if sys.stdin.readline().strip() != "ACK":
        raise RuntimeError("no witness acknowledgement")


class Remote:
    def confirm(self, value):
        send("CONFIRM " + json.dumps(value))

    def prepare(self, old, new):
        send("PREPARE " + json.dumps([old, new]))


def checkpoint(name):
    if name == "effect-start":
        send("EFFECT")
    if name == stage:
        send("CUT " + stage)


def snapshot():
    subprocess.run(["/bin/btrfs", "subvolume", "snapshot", "-r", target, snap], check=True)
    os.sync()
    return snap


engine = Recovery(root, Remote(), checkpoint)
if stage == "restart":
    result = engine.restart()
    assert result.state.pending is None
    assert read_file(target / CONFIG)[1] == (1234, 1235, 0o640)
    assert read_file(target / PACKAGES) == (b'{"demo":"1.0"}', (0, 0, 0o600))
    assert read_file(snap / CONFIG)[0] == b"original"
    assert (os.statvfs(snap).f_flag & os.ST_RDONLY) or subprocess.check_output(
        ["/bin/btrfs", "property", "get", "-ts", snap, "ro"]).strip() == b"ro=true"
    if result.state.record_count:
        assert approval in result.state.consumed
        try:
            engine.begin("3" * 64, approval, b"duplicate")
        except RecoveryDenied:
            pass
        else:
            raise RuntimeError("replayed approval")
    print("RESULT", read_file(target / CONFIG)[0].decode(), result.state.record_count)
    send("PASS restart")
else:
    subprocess.run(["/bin/btrfs", "subvolume", "create", target], check=True)
    (target / CONFIG).write_bytes(b"original")
    os.chown(target / CONFIG, 1234, 1235)
    (target / CONFIG).chmod(0o640)
    (target / PACKAGES).write_bytes(b'{"demo":"1.0"}')
    (target / PACKAGES).chmod(0o600)
    (root / "journal").mkdir(mode=0o700)
    store.initialize(root / "journal")
    os.sync()
    engine.begin(tx, approval, b"changed", snapshot)
    engine.restart(approve_after=tx if stage.startswith("COMMIT") else None)
    raise RuntimeError("missed cut")
