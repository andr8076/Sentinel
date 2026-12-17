"""Stage 5 parsing and rejection tests. No systemd changes or sandbox installation."""
import json
import os
import unittest
from unittest.mock import patch, mock_open

from sentinel_test_support import Sandbox
import observer
import observer_sampler as sampler


class ObserverTests(unittest.TestCase):
    def test_exact_limit_and_overflow(self):
        tree = Sandbox()
        self.addCleanup(tree.cleanup)
        source = tree.write("events", b"x" * 8192)
        fd = observer.open_source(source)
        self.addCleanup(os.close, fd)
        self.assertEqual(len(observer.bounded(fd, 8192)), 8192)
        os.lseek(fd, 0, os.SEEK_SET)
        with self.assertRaises(OverflowError):
            observer.bounded(fd, 8191)

    def test_reject_links_and_pipes(self):
        tree = Sandbox()
        self.addCleanup(tree.cleanup)
        link = tree.root / "link"
        link.symlink_to(tree.write("real", "text"))
        with self.assertRaises(OSError):
            observer.open_source(link)
        pipe = tree.root / "pipe"
        os.mkfifo(pipe)
        with self.assertRaises(ValueError):
            observer.open_source(pipe)

    def test_event_data_is_never_copied(self):
        payload = b"READY\nREADY\x00\n\xff\nLOOPBACK_UNREACHABLE\nrestart sshd\n"
        self.assertEqual(observer.extract("events", payload),
                         {"ready": 1, "other": 3, "unreachable": 1})
        with self.assertRaises(ValueError):
            observer.extract("events", b"READY")

    def test_missing_memory_is_not_zero(self):
        for raw in (b"", b"MemAvailable: 100 MB", b"MemAvailable: -1 kB"):
            with self.assertRaises(ValueError):
                observer.extract("memory", raw)
        self.assertEqual(observer.extract("memory", b"MemAvailable: 10 kB"), 10240)


class SamplerTests(unittest.TestCase):
    def setUp(self):
        read_boot = patch("builtins.open", mock_open(read_data="this-boot\n"))
        read_boot.start()
        self.addCleanup(read_boot.stop)
        self.valid = dict(boot="this-boot", start_ns=10, end_ns=20, free=0,
                          usage=None, memory=10, config="a" * 64, packages="oversized",
                          events={"ready": 1, "unreachable": 0, "other": 1})

    def test_preserve_zeros_and_unknowns(self):
        raw = json.dumps(self.valid).encode()
        self.assertEqual(sampler.validate(raw, 10, 20), self.valid)

    def test_reject_untrusted_packets(self):
        for change in (dict(boot="other"), dict(start_ns=9), dict(end_ns=21),
                       dict(end_ns=1), dict(extra=1), dict(memory=True), dict(usage=-1),
                       dict(free=0.1), dict(events=dict(self.valid["events"], other=8192)),
                       dict(events=dict(self.valid["events"], text="secret")),
                       dict(config="Z" * 64), dict(packages=["unexpected"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                sampler.validate(json.dumps(dict(self.valid, **change)).encode(), 10, 20)

    def test_reject_duplicate_and_oversized_packets(self):
        raw = json.dumps(self.valid).encode()
        for packet in (raw[:-1] + b',"memory":10}', raw + b" " * 2048,
                       raw.replace(b'"other": 1', b'"other": 1,"other":2'), b"{}"):
            with self.assertRaises(ValueError):
                sampler.validate(packet, 10, 20)

    def test_active_to_active_restart_invalidates_sample(self):
        state = {"ActiveState": "active", "SubState": "running", "Result": "success"}
        before = (state, "a" * 32, "23")
        self.assertEqual(sampler.stable_unit(before, before), state)
        for after in ((state, "b" * 32, "23"), (state, "a" * 32, "24")):
            with self.assertRaises(ValueError):
                sampler.stable_unit(before, after)

    def test_unknown_systemd_values_are_redacted(self):
        state = {"ActiveState": "active", "SubState": "SECRET", "Result": "success"}
        record = (state, "a" * 32, "23")
        self.assertEqual(sampler.stable_unit(record, record)["SubState"], "unknown")
