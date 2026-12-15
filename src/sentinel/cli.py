"""Command line demo over repository fixtures only.

No command accepts an arbitrary filesystem path: proposals are addressed by
fixture name and every file is opened through :mod:`sentinel.fixtures`, which
opens the root and every name component with ``O_NOFOLLOW`` from an anchored
directory descriptor.  Every outcome is labelled as simulation.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Sequence, TextIO

from . import SIMULATION_BANNER
from .broker import Authorization, SimulatedRepairBroker
from .clock import ManualClock
from .codes import Code
from .fixtures import UnsafePathError, check_json_name, list_json_names, load_strict_under, open_readonly_under
from .jsonutil import StrictJsonError
from .readiness import check_readiness
from .trust import StaticTrustedSource, SwapTrustedSource, TrustError, build_trusted_state, load_trusted_state

# Not resolve()d: the strict loader must see the real path so that a symlinked
# repository location is rejected instead of silently followed.
FIXTURES_ROOT = Path(__file__).absolute().parents[2] / "fixtures"
REPLAY_DEMO_PROPOSAL = "01_restart_demo_app.json"
FLOOD_REQUESTS = 2000
MAX_NAME_ECHO = 80

EXIT_OK = 0
EXIT_DENIED = 2
EXIT_ERROR = 3

USAGE = """usage:
  python3 -m sentinel.cli demo                  run every fixture proposal through the broker
  python3 -m sentinel.cli evaluate NAME.json    evaluate one fixture proposal by name
  python3 -m sentinel.cli verify-fixtures       validate the trusted fixture state
  python3 -m sentinel.cli --help"""

_FAIL_CLOSED = (TrustError, UnsafePathError, StrictJsonError)


def _outcome_code(outcome) -> str:
    return outcome.code if outcome.status == Code.DENIED else outcome.status


def _describe(outcome) -> str:
    return f"{outcome.status:<17} {_outcome_code(outcome):<22} {outcome.detail}"


def _echo(name: str) -> str:
    """Bounded, control-free echo of a caller-supplied name."""
    return "".join(ch for ch in name if ch.isprintable())[:MAX_NAME_ECHO] or "<empty>"


def _diagnostics(proposal_id: str) -> bytes:
    return json.dumps(
        {
            "proposal_id": proposal_id,
            "action": {"type": "diagnostics.capture", "target": "demo-app", "params": {}},
            "reason": "synthetic read-only proposal for the rate-limit demonstration",
        }
    ).encode("utf-8")


def cmd_demo(out: TextIO) -> int:
    print(SIMULATION_BANNER, file=out)
    print(f"fixtures root: {FIXTURES_ROOT}", file=out)
    try:
        state = load_trusted_state(FIXTURES_ROOT)
        expected = load_strict_under(FIXTURES_ROOT, "expected_outcomes.json")
    except _FAIL_CLOSED as exc:
        print(f"ERROR: cannot load trusted fixtures: {exc}", file=out)
        return EXIT_ERROR
    readiness = check_readiness(state)
    print(f"trusted state: label={state.label} policy={state.policy.policy_id} digest={state.digest[:16]}", file=out)
    print(f"readiness (synthetic): ready={readiness.ready} {dict(readiness.statuses)}", file=out)

    clock = ManualClock()
    broker = SimulatedRepairBroker(StaticTrustedSource(state), clock=clock)
    applied = denied = unexpected = 0
    print("\n-- fixture proposals --", file=out)
    for name in list_json_names(FIXTURES_ROOT, "proposals"):
        outcome = broker.process(open_readonly_under(FIXTURES_ROOT, f"proposals/{name}"))
        applied += outcome.status == Code.SIMULATED_APPLIED
        denied += outcome.status == Code.DENIED
        want = expected.get(name)
        if want == _outcome_code(outcome):
            verdict = "as expected"
        else:
            verdict = f"UNEXPECTED (manifest expected {want!r})"
            unexpected += 1
        print(f"{name:<48} {_describe(outcome)}  [{verdict}]", file=out)

    print("\n-- replay demonstration --", file=out)
    replay = broker.process(open_readonly_under(FIXTURES_ROOT, f"proposals/{REPLAY_DEMO_PROPOSAL}"))
    print(f"{REPLAY_DEMO_PROPOSAL:<48} {_describe(replay)}", file=out)

    print("\n-- TOCTOU demonstration (trusted state replaced between evaluate and commit) --", file=out)
    swap = SwapTrustedSource(state)
    broker_two = SimulatedRepairBroker(swap, clock=clock)
    raw = open_readonly_under(FIXTURES_ROOT, f"proposals/{REPLAY_DEMO_PROPOSAL}")
    authorization = broker_two.evaluate(raw)
    if isinstance(authorization, Authorization):
        state_doc = load_strict_under(FIXTURES_ROOT, "state.json")
        policy_raw = open_readonly_under(FIXTURES_ROOT, state_doc["policy_file"])
        swap.set(build_trusted_state({**state_doc, "approvals": []}, policy_raw))
        outcome = broker_two.commit(authorization, raw)
        print(f"{REPLAY_DEMO_PROPOSAL:<48} {_describe(outcome)}", file=out)
    else:
        print(f"{REPLAY_DEMO_PROPOSAL:<48} evaluate unexpectedly denied: {authorization.code}", file=out)
        unexpected += 1

    print("\n-- request flood demonstration (denied requests do not advance the clock) --", file=out)
    flood_clock = ManualClock()
    flood_broker = SimulatedRepairBroker(StaticTrustedSource(state), clock=flood_clock, max_executions_per_window=1)
    denied_bytes = open_readonly_under(FIXTURES_ROOT, "proposals/02_reload_demo_app_unapproved.json")
    first = flood_broker.process(_diagnostics("0" * 31 + "1"))
    print(f"budget 1: first read-only proposal  {first.status} {first.code}", file=out)
    codes: dict[str, int] = {}
    for _ in range(FLOOD_REQUESTS):
        outcome = flood_broker.process(denied_bytes)
        codes[outcome.code] = codes.get(outcome.code, 0) + 1
    print(f"{FLOOD_REQUESTS} denied requests: {codes}; clock still at {flood_clock.now_ns()} ns", file=out)
    second = flood_broker.process(_diagnostics("0" * 31 + "2"))
    print(f"budget after flood:                 {second.status} {second.code}", file=out)
    flood_clock.advance_ns(10_000_000_000)  # only the harness may move time
    third = flood_broker.process(_diagnostics("0" * 31 + "3"))
    print(f"budget after harness advances 10s:  {third.status} {third.code}", file=out)
    if second.code != Code.RATE_LIMITED or third.status != Code.SIMULATED_APPLIED:
        unexpected += 1

    print("\n-- KNOWN LIMITATION: replay protection and audit are not durable across a broker restart --", file=out)
    restarted = SimulatedRepairBroker(StaticTrustedSource(state), clock=ManualClock())
    again = restarted.process(open_readonly_under(FIXTURES_ROOT, f"proposals/{REPLAY_DEMO_PROPOSAL}"))
    print(f"fresh broker, same approved bytes:  {_describe(again)}", file=out)
    print("(consumed approvals, rate-limit memory and the audit log live in memory; see docs/durability.md)", file=out)

    print("\n-- simulated host state (in memory only) --", file=out)
    print(json.dumps(broker.simulation_view(), sort_keys=True), file=out)
    print(f"\nsummary: {applied} simulated, {denied} denied, {unexpected} unexpected; audit chain valid={broker.audit.verify()}", file=out)
    return EXIT_OK if unexpected == 0 else EXIT_ERROR


def cmd_evaluate(name: str, out: TextIO) -> int:
    print(SIMULATION_BANNER, file=out)
    try:
        check_json_name(name)
        raw = open_readonly_under(FIXTURES_ROOT, f"proposals/{name}")
        state = load_trusted_state(FIXTURES_ROOT)
    except UnsafePathError as exc:
        print(f"{_echo(name)}: DENIED {Code.UNSAFE_PATH} {exc}", file=out)
        return EXIT_ERROR
    except _FAIL_CLOSED as exc:
        print(f"ERROR: {exc}", file=out)
        return EXIT_ERROR
    outcome = SimulatedRepairBroker(StaticTrustedSource(state), clock=ManualClock()).process(raw)
    print(f"{_echo(name)}: {_describe(outcome)}", file=out)
    return EXIT_OK if outcome.status == Code.SIMULATED_APPLIED else EXIT_DENIED


def cmd_verify(out: TextIO) -> int:
    print(SIMULATION_BANNER, file=out)
    state = load_trusted_state(FIXTURES_ROOT)
    readiness = check_readiness(state)
    rules = sorted(state.policy.rules)
    print(f"trusted state label: {state.label}", file=out)
    print(f"policy: id={state.policy.policy_id} digest={state.policy.digest} rules={len(rules)}", file=out)
    for action_type, target in rules:
        print(f"  allow {action_type} on {target}", file=out)
    print(f"readiness (synthetic): ready={readiness.ready} {dict(readiness.statuses)}", file=out)
    print(f"approvals on file: {len(state.approvals)}", file=out)
    print("fixtures OK (synthetic, simulation only)", file=out)
    return EXIT_OK


def main(argv: Sequence[str] | None = None, *, stream: TextIO | None = None) -> int:
    """Entry point. Returns a process exit code; never raises for bad input."""
    out = stream if stream is not None else sys.stdout
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args == ["demo"]:
            return cmd_demo(out)
        if len(args) == 2 and args[0] == "evaluate":
            return cmd_evaluate(args[1], out)
        if args == ["verify-fixtures"]:
            return cmd_verify(out)
        print(USAGE, file=out)
        return EXIT_OK if args in (["-h"], ["--help"]) else EXIT_ERROR
    except _FAIL_CLOSED as exc:  # any unexpected trust/path/JSON problem fails closed
        print(f"ERROR: {exc}", file=out)
        return EXIT_ERROR
    except OSError as exc:  # a symlinked or missing fixture root fails closed too
        print(f"ERROR: {type(exc).__name__}: {exc.strerror}", file=out)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
