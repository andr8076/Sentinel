"""Disposable notify-reload service used by the GitHub privilege test."""
import os
import signal
import socket
import time

address = os.environ["NOTIFY_SOCKET"]
if address.startswith("@"):
    address = "\0" + address[1:]


def notify(message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
        sender.sendto(message.encode("ascii"), address)


reloads = 0


def reload_service(_signal, _frame):
    global reloads
    notify(f"RELOADING=1\nMONOTONIC_USEC={time.monotonic_ns() // 1000}")
    reloads += 1
    notify(f"READY=1\nSTATUS=phase4 reloads={reloads}")


signal.signal(signal.SIGHUP, reload_service)
notify("READY=1\nSTATUS=phase4 reloads=0")
while True:
    signal.pause()
