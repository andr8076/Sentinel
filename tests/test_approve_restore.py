"""Run signing with a real controlling terminal and verify the resulting envelope."""
import errno
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

import sentinel_test_support as support
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from approve_restore import prepare_review
from controlled_restore import BASELINE
from recovery_engine import CONFIG, PACKAGES, Recovery, RecoveryDenied
import recovery_store as store
from sentinel.clock import ManualClock
from sentinel.trust import StaticTrustedSource, load_trusted_state
from signed_restore import ApprovalKeys, SignedControlledRestore
from test_recovery_engine import Witness

AUDIENCE = "d" * 64
PASSWORD = b"fixture passphrase"
PROPOSAL = support.FIXTURES_ROOT / "proposals/07_restore_config_baseline.json"


class OperatorApprovalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        target = self.root / "target"
        target.mkdir()
        self.config = target / CONFIG
        self.config.write_bytes(b"old\x1b[31m")
        (target / PACKAGES).write_bytes(b"{}")
        self.raw = PROPOSAL.read_bytes()
        self.args = [
            "--proposal", str(PROPOSAL),
            "--trusted-root", str(support.FIXTURES_ROOT),
            "--recovery-root", str(self.root),
            "--instance-id", AUDIENCE,
            "--expires-ns", "100",
        ]
        self.env = {**os.environ, "PYTHONPATH": str(support.ROOT / "src")}
        self.key = Ed25519PrivateKey.generate()
        self.key_file = self.root / "operator.pem"
        self.key_file.write_bytes(self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(PASSWORD)))
        self.key_file.chmod(0o600)
        self.review = prepare_review(self.raw, support.FIXTURES_ROOT, self.root, AUDIENCE, 100)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "approve_restore", *self.args, *args],
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL, start_new_session=True,
                              timeout=10, check=False)

    def sign_on_terminal(self, challenge):
        output = self.root / "envelope.json"
        pid, terminal = pty.fork()
        if pid == 0:
            try:
                fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.dup2(fd, 1)
                os.close(fd)
                args = [sys.executable, "-m", "approve_restore", *self.args,
                        "--key", str(self.key_file)]
                os.execve(sys.executable, args, self.env)
            finally:
                os._exit(127)
        deadline = time.monotonic() + 10
        text = bytearray()

        def read_until(marker):
            while marker not in text:
                wait = deadline - time.monotonic()
                if wait <= 0 or not select.select([terminal], [], [], wait)[0]:
                    self.fail("signing command timed out")
                try:
                    chunk = os.read(terminal, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    self.fail(f"terminal closed before {marker!r}, output {text!r}")
                text.extend(chunk)

        exited = False
        try:
            read_until(b"to sign this restore: ")
            os.write(terminal, challenge + b"\n")
            if challenge == self.review.fingerprint.encode("ascii"):
                read_until(b"Signing key passphrase: ")
                os.write(terminal, PASSWORD + b"\n")
            # Drain until the child closes its controlling terminal.
            while True:
                wait = deadline - time.monotonic()
                if wait <= 0 or not select.select([terminal], [], [], wait)[0]:
                    self.fail("signing command did not exit")
                try:
                    chunk = os.read(terminal, 4096)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                text.extend(chunk)
            _, status = os.waitpid(pid, 0)
            exited = True
            return os.waitstatus_to_exitcode(status), output.read_bytes(), bytes(text)
        finally:
            os.close(terminal)
            if not exited:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_review_escapes_control_characters_and_makes_no_changes(self):
        review = self.cli()
        self.assertEqual(review.returncode, 0, review.stderr)
        self.assertIn(b"old\\x1b[31m", review.stdout)
        self.assertNotIn(b"\x1b", review.stdout)
        self.assertIn(self.review.fingerprint.encode("ascii"), review.stdout)
        self.assertEqual(self.config.read_bytes(), b"old\x1b[31m")
        self.assertFalse((self.root / "journal").exists())

    def test_signing_requires_private_key_permissions_and_terminal(self):
        self.key_file.chmod(0o644)
        result = self.cli("--key", str(self.key_file))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"private single-link file", result.stderr)
        self.key_file.chmod(0o600)
        result = self.cli("--key", str(self.key_file))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_wrong_challenge_produces_no_envelope(self):
        code, envelope, transcript = self.sign_on_terminal(b"cancel")
        self.assertEqual(code, 2, transcript)
        self.assertEqual(envelope, b"")
        self.assertNotIn(b"passphrase", transcript)

    def test_operator_envelope_executes_and_is_durable(self):
        code, envelope, transcript = self.sign_on_terminal(self.review.fingerprint.encode("ascii"))
        self.assertEqual(code, 0, transcript)
        self.assertNotIn(PASSWORD, transcript)
        self.assertFalse(envelope.endswith(b"\n"))
        journal = self.root / "journal"
        journal.mkdir(mode=0o700)
        initial = store.initialize(journal)
        source = StaticTrustedSource(load_trusted_state(support.FIXTURES_ROOT))
        recovery = Recovery(self.root, Witness(initial.anchor))
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        keys = ApprovalKeys(AUDIENCE, {"synthetic-admin": public})
        executor = SignedControlledRestore(recovery, source, keys=keys, clock=ManualClock())
        receipt = executor.execute(self.raw, envelope)
        begin, terminal = store.history(journal, receipt.anchor)
        self.assertEqual(keys.verify_record(begin)[0], "synthetic-admin")
        self.assertEqual(terminal.phase, "COMMIT")
        self.assertEqual(self.config.read_bytes(), BASELINE)

    def test_expiry_and_exact_proposal_binding(self):
        for proposal, expiry in [(self.raw, 4_000_000_000_000), (self.raw+b" ", 100)]:
            with self.assertRaises(RecoveryDenied):
                prepare_review(proposal, support.FIXTURES_ROOT, self.root, AUDIENCE, expiry)
