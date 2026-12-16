"""An executor may submit signed packets but cannot contact the raw endpoints."""
import os
import socket

from service_gateway import Operation, ServiceDenied, apply, observe

initial = observe()
for endpoint in ("restart", "reload", "audit"):
    kind = socket.SOCK_SEQPACKET if endpoint == "audit" else socket.SOCK_STREAM
    with socket.socket(socket.AF_UNIX, kind) as connection:
        try:
            connection.connect(f"/run/sentinel-phase4/{endpoint}.sock")
        except PermissionError:
            continue
        raise AssertionError("executor gained direct socket access")
for verb in Operation:
    try:
        apply(verb)
    except ServiceDenied:
        continue
    raise AssertionError("guard identity not enforced")
assert not os.access("/var/lib/sentinel-phase4-guard", os.X_OK)
assert not os.access("/opt/sentinel-phase4/fixtures", os.W_OK)
assert observe() == initial
print("Executor denied direct access to both action sockets, journal and witness.")
