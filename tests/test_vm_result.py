"""Exercise the host verdict checker without booting a VM or needing root."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).resolve().parents[1] / "deploy/vm/check-result.py"
PASS = b"STAGE2-GATE-PASS\n"


class GuestVerdictTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "result.txt"

    def check(self, code, expected):
        result = subprocess.run(
            [sys.executable, "-I", "-S", str(CHECK), str(self.path.parent), str(code)],
            capture_output=True, timeout=3, check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(result.stdout + result.stderr, b"")

    def test_exact_pass_requires_clean_exit(self):
        self.path.write_bytes(PASS)
        self.check(0, 0)
        for code in (1, 124, 137):
            self.check(code, 1)

    def test_missing_and_malformed(self):
        self.check(0, 1)
        for data in (b"", PASS.rstrip(), PASS + b"FAIL", PASS * 2, PASS + bytes(65536)):
            self.path.write_bytes(data)
            self.check(0, 1)

    def test_rejects_link_fifo_and_directory(self):
        target = self.path.with_name("target")
        target.write_bytes(PASS)
        self.path.symlink_to(target)
        self.check(0, 1)
        self.path.unlink()
        os.mkfifo(self.path)
        self.check(0, 1)
        self.path.unlink()
        self.path.mkdir()
        self.check(0, 1)
