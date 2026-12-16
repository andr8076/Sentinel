"""Drive a real controlling terminal with disposable test credentials."""
import errno
import os
import pty
import select
import signal
import sys
import time


def sign_on_terminal(output, args, env, prompt, challenge, password):
    pid, terminal = pty.fork()
    if pid == 0:
        try:
            fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.dup2(fd, 1)
            os.close(fd)
            os.execve(sys.executable, args, env)
        finally:
            os._exit(127)
    deadline = time.monotonic() + 10
    text = bytearray()

    def read_until(marker):
        while marker not in text:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([terminal], [], [], wait)[0]:
                raise AssertionError("signing command timed out")
            try:
                chunk = os.read(terminal, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            if not chunk:
                raise AssertionError(f"terminal closed before {marker!r}, output {text!r}")
            text.extend(chunk)

    exited = False
    try:
        read_until(prompt)
        os.write(terminal, challenge + b"\n")
        if password is not None:
            read_until(b"Signing key passphrase: ")
            os.write(terminal, password + b"\n")
        # Drain until the child closes its controlling terminal.
        while True:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([terminal], [], [], wait)[0]:
                raise AssertionError("signing command did not exit")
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
