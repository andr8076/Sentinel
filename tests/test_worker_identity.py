"""Exercise the guest identity checks with synthetic worker reports."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/vm"))
from worker_identity import validate_identity


class WorkerIdentityTests(unittest.TestCase):
    def setUp(self):
        self.status = dict(uid=101, euid=101, gid=201, egid=201,
                           uid_triplet=[101]*4, gid_triplet=[201]*4, groups=[201])

    def test_role_or_cleared_groups(self):
        validate_identity(self.status, 101, 201)
        validate_identity(dict(self.status, groups=[]), 101, 201)

    def test_missing_or_wrong_role(self):
        for key in self.status:
            report = self.status.copy()
            del report[key]
            self.assertRaises(ValueError, validate_identity, report, 101, 201)
        for key in ("uid", "euid", "gid", "egid"):
            for bad in (0, 102, True, "101"):
                report = {**self.status, key: bad}
                self.assertRaises(ValueError, validate_identity, report, 101, 201)

    def test_saved_filesystem_and_supplementary_ids(self):
        for key in ("uid_triplet", "gid_triplet"):
            for index in range(4):
                ids = self.status[key].copy()
                ids[index] = 0
                self.assertRaises(ValueError, validate_identity, {**self.status, key: ids}, 101, 201)
        for groups in ([201, 202], [0], None, [True]):
            self.assertRaises(ValueError, validate_identity, dict(self.status, groups=groups), 101, 201)
