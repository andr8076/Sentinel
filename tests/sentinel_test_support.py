"""Shared helpers for the Sentinel test-suite.

Put ``tests/`` and ``src/`` on ``sys.path``, load repository fixtures through
the sandboxed loader, and provide throw-away sandboxes for path/symlink tests.
Sandboxes are created under ``/tmp/opencode`` only; tests never touch host
protected paths.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _entry in (ROOT / "src", ROOT / "tests"):
    if str(_entry) not in sys.path:
        sys.path.insert(0, str(_entry))

from sentinel.audit import AuditLog  # noqa: E402
from sentinel.broker import SimulatedRepairBroker  # noqa: E402
from sentinel.clock import NS_PER_HOUR, NS_PER_MINUTE, NS_PER_SECOND, ManualClock  # noqa: E402
from sentinel.fixtures import list_json_names, load_strict_under, open_readonly_under  # noqa: E402
from sentinel.trust import (  # noqa: E402
    StaticTrustedSource,
    TrustedState,
    SwapTrustedSource,
    build_trusted_state,
    load_trusted_state,
)

FIXTURES_ROOT = ROOT / "fixtures"
# The strict fixture loader refuses symlinked roots, so the harness resolves its own sandbox parent once.
SANDBOX_PARENT = Path(os.path.realpath("/tmp/opencode"))


def state_document() -> dict:
    """Decoded copy of the synthetic trusted state fixture."""
    return load_strict_under(FIXTURES_ROOT, "state.json")


def policy_bytes() -> bytes:
    return open_readonly_under(FIXTURES_ROOT, "policy.json")


def proposal_bytes(name: str) -> bytes:
    return open_readonly_under(FIXTURES_ROOT, f"proposals/{name}")


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def make_state(**overrides) -> TrustedState:
    """Trusted snapshot built from the fixture state with top-level overrides."""
    document = {**state_document(), **overrides}
    return build_trusted_state(document, policy_bytes())


def make_broker(
    state: TrustedState | None = None,
    *,
    clock: ManualClock | None = None,
    audit: AuditLog | None = None,
    **broker_options,
) -> SimulatedRepairBroker:
    """Broker over the fixture (or an overridden) trusted state with an injected clock and audit log."""
    options = dict(broker_options)
    if clock is not None:
        options["clock"] = clock
    if audit is not None:
        options["audit"] = audit
    return SimulatedRepairBroker(StaticTrustedSource(state if state is not None else make_state()), **options)


def approval_for(raw: bytes, **overrides) -> dict:
    """Synthetic administrator approval record bound to the exact bytes of ``raw``."""
    record = {
        "proposal_digest": sha256_hex(raw),
        "approved_by": "synthetic-admin",
        "verifier_verdict": "pass",
        "simulated": True,
        "expires_at_ns": 3_600_000_000_000,  # one hour on the injected clock
    }
    record.update(overrides)
    return record


def proposal_document(action: str, target: str, params: dict | None = None, **overrides) -> dict:
    document = {
        "proposal_id": "0123456789abcdef0123456789abcdef",
        "action": {"type": action, "target": target, "params": params or {}},
        "reason": "synthetic test proposal",
    }
    document.update(overrides)
    return document


def encode(document: dict) -> bytes:
    return json.dumps(document, indent=1).encode("utf-8")


class Sandbox:
    """Temporary directory tree under ``/tmp/opencode`` mimicking a fixture root."""

    def __init__(self) -> None:
        SANDBOX_PARENT.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="sentinel-tests-", dir=SANDBOX_PARENT)
        self.path = Path(self._tmp.name)
        self.root = self.path / "fixtures"
        self.outside = self.path / "outside"
        (self.root / "proposals").mkdir(parents=True)
        self.outside.mkdir()

    def write(self, relative: str, data: bytes | str) -> Path:
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            target.write_text(data, encoding="utf-8")
        else:
            target.write_bytes(data)
        return target

    def cleanup(self) -> None:
        self._tmp.cleanup()


def audit_text(broker: SimulatedRepairBroker) -> str:
    """Serialised audit records of ``broker`` (for log-injection assertions)."""
    return json.dumps([dict(record) for record in broker.audit.records])


__all__ = [
    "AuditLog",
    "FIXTURES_ROOT",
    "NS_PER_HOUR",
    "NS_PER_MINUTE",
    "NS_PER_SECOND",
    "ManualClock",
    "SANDBOX_PARENT",
    "Sandbox",
    "StaticTrustedSource",
    "SwapTrustedSource",
    "TrustedState",
    "approval_for",
    "audit_text",
    "build_trusted_state",
    "copy",
    "encode",
    "list_json_names",
    "load_strict_under",
    "load_trusted_state",
    "make_broker",
    "make_state",
    "os",
    "policy_bytes",
    "proposal_bytes",
    "proposal_document",
    "sha256_hex",
    "state_document",
]
