"""Exercise the actual system sockets as their dedicated non-root client."""
import sys

from service_gateway import Operation, ServiceDenied, apply, observe

if __name__ == "__main__":
    initial = observe()
    reload = apply(Operation.RELOAD)
    assert reload.before == initial
    assert reload.after.invocation_id == initial.invocation_id
    assert reload.after.reload_count == initial.reload_count + 1

    restart = apply(Operation.RESTART)
    assert restart.before == reload.after
    assert restart.after.invocation_id != restart.before.invocation_id
    assert restart.after.reload_count == 0

    try:
        apply("restart")
    except ServiceDenied:
        pass
    else:
        sys.exit("accepted an untyped operation")
    assert observe() == restart.after
    print("Both systemd operations completed and their postconditions were verified")
