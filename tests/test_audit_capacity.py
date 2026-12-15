"""Audit saturation must preserve the entire previously accepted chain."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel.audit import AuditLog, AuditUnavailable
from sentinel.jsonutil import canonical_json


class AuditCapacityTests(unittest.TestCase):
    def test_exact_byte_budget_and_rejected_record(self):
        sample = AuditLog()
        sample.append("TEST", value="æøå")
        size = len(canonical_json(dict(sample.records[0])))
        exact = AuditLog(max_bytes=size)
        exact.append("TEST", value="æøå")
        self.assertEqual(exact.used_bytes, size)
        self.assertTrue(exact.verify())
        short = AuditLog(max_bytes=size - 1)
        with self.assertRaises(AuditUnavailable):
            short.append("TEST", value="æøå")
        self.assertEqual(short.used_bytes, 0)
        self.assertEqual(short.records, ())
        self.assertFalse(short.healthy)

    def test_saturation_never_evicts_or_calls_sink_again(self):
        delivered = []
        log = AuditLog(max_records=1, sink=delivered.append)
        log.append("FIRST")
        before = log.anchor, log.records, log.used_bytes
        for event in ("SECOND", "RETRY"):
            with self.assertRaises(AuditUnavailable):
                log.append(event)
            self.assertFalse(log.healthy)
            self.assertEqual((log.anchor, log.records, log.used_bytes), before)
            self.assertEqual(tuple(delivered), log.records)
