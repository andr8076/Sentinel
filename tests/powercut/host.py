"""Cut guest power from outside the VM. Never mount guest data on the host."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

os.chdir(sys.argv[1])
accel = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
print("Accelerator", accel, flush=True)


def boot(stage, witness):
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
                if line == "CUT " + stage or line == "PASS " + stage:
                    return line.split()[0]
            raise RuntimeError("guest ended before checkpoint")
        finally:
            if vm.poll() is None:
                os.killpg(vm.pid, 9)


shutil.copyfile("blank", "disk")
assert boot("smoke", {}) == "PASS"
