import subprocess
import sys
from pathlib import Path

import recovery_store

root = Path("/work")
subprocess.run(["/bin/btrfs", "subvolume", "create", root / "target"], check=True)
print("PASS smoke")
sys.stdin.readline()
