"""Only the test controller sends signals to this service."""
import os
import signal
import socket

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen()
endpoint = listener.getsockname()
with socket.create_connection(endpoint, timeout=1):
    listener.accept()[0].close()
load = []


def disconnect(*_):
    listener.close()
    try:
        socket.create_connection(endpoint, timeout=1).close()
    except ConnectionRefusedError:
        print("LOOPBACK_UNREACHABLE", flush=True)


signal.signal(signal.SIGHUP, disconnect)
signal.signal(signal.SIGUSR1, lambda *_: load.append(bytearray(16 << 20)))
signal.signal(signal.SIGUSR2, lambda *_: os._exit(42))
print("READY", flush=True)
while True:
    signal.pause()
