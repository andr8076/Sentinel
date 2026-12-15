"""Production entry must check the actual label before dispatch."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from containment import entry


class WorkerBoundaryTests(unittest.TestCase):
    def test_exact_label(self):
        with patch.object(entry, "_read_limited", return_value=b"sentinel-audit//&sentinel-audit-worker (enforce)\n"):
            entry._require_worker_label("audit", True)

    def test_wrong_profile_mode_or_missing_control(self):
        with patch.object(entry.os, "write"):
            for label in (b"sentinel-audit-worker (enforce)", b"", b"unconfined", b"sentinel-audit (enforce)",
                          b"sentinel-audit-worker (complain)", b"sentinel-intake-worker (enforce)"):
                with patch.object(entry, "_read_limited", return_value=label):
                    self.assertRaises(SystemExit, entry._require_worker_label, "audit", True)
            for mode in (None, 0, "false"):
                self.assertRaises(SystemExit, entry._require_worker_label, "audit", mode)

    def test_check_precedes_worker_and_gate_keeps_output_private(self):
        source = (ROOT / "src/containment/entry.py").read_text()
        self.assertLess(source.index('_require_worker_label(role, profile.get'), source.index("compile(worker_raw"))
        gate = (ROOT / "deploy/vm/in-vm-gate.sh").read_text()
        self.assertIn('install -d -o root -g root -m 0700 "$gate_dir"', gate)
        self.assertNotIn("ReadWritePaths=$gate_dir", gate)
        self.assertNotIn('rm -rf "$dropin"', gate)
