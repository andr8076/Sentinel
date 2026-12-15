"""Cut guest power from outside the VM. Never mount guest data on the host."""
import os
import time
import json
from hashlib import sha256
import shutil
import subprocess
import sys
from pathlib import Path

os.chdir(sys.argv[1])
accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
print("Accelerator", accel, flush=True)


def boot(stage, witness):
    result = None
    with subprocess.Popen([
        "timeout", "-s", "KILL", "65", "qemu-system-x86_64", "-accel", accel,
        "-m", "768", "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-no-reboot", "-nic", "none", "-kernel", "kernel", "-initrd", "initrd",
        "-append", "console=ttyS0 quiet panic=1 random.trust_cpu=on stage=" + stage,
        "-drive", "file=disk,format=raw,if=virtio,cache=none",
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True) as vm:
        try:
            for raw in vm.stdout:
                line = raw.decode(errors="replace").strip()
                print(stage, line[:300], flush=True)
                if line == "CUT " + stage and stage != "restart":
                    return
                if line == "PASS restart" and stage == "restart" and result:
                    return result
                if line.startswith("RESULT "):
                    result = line
                    continue
                if line.startswith("PREPARE "):
                    previous, following = json.loads(line[8:])
                    assert witness["heads"] == [previous]
                    assert following[0] == previous[0] + 1
                    witness["heads"].append(following)
                elif line.startswith("CONFIRM "):
                    head = json.loads(line[8:])
                    assert head in witness["heads"], "anchor mismatch"
                    witness["heads"] = [head]
                elif line == "EFFECT":
                    assert stage != "restart" and witness["effects"] == 0
                    witness["effects"] += 1
                else:
                    continue
                # Acknowledge only after the external copy is durable.
                with open("next", "w") as f:
                    json.dump(witness, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace("next", "witness")
                fd = os.open(".", os.O_DIRECTORY)
                os.fsync(fd)
                os.close(fd)
                vm.stdin.write(b"ACK\n")
                vm.stdin.flush()
            raise RuntimeError("guest ended before checkpoint")
        finally:
            if vm.poll() is None:
                os.killpg(vm.pid, 9)
                vm.stdout.read()
                time.sleep(0.35)


genesis = sha256(b"sentinel/config.restore/demo-app/v1").hexdigest()
cases = ["BEGIN-prepared", "BEGIN-stored", "BEGIN", "effect-start", "replaced",
         "effect", "ROLLBACK-prepared", "ROLLBACK-stored", "ROLLBACK",
         "rollback-replaced", "restored", "ABORT-prepared", "ABORT-stored",
         "ABORT", "COMMIT-prepared", "COMMIT-stored", "COMMIT"]
for case in cases:
    shutil.copyfile("blank", "disk")
    boot(case, {"heads": [[0, genesis]], "effects": 0})
    first = boot("restart", json.loads(Path("witness").read_text()))
    second = boot("restart", json.loads(Path("witness").read_text()))
    expected = "changed" if case in ("COMMIT-stored", "COMMIT") else "original"
    assert first == second and first.split()[1] == expected, (case, first, second)
    print("VERIFIED", case, first, flush=True)
print("PASS", len(cases), "power cuts with two recovery boots each")
