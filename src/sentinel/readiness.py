"""Readiness gate: audit, recovery, verifier and guardian must all be ready.

Readiness is derived *only* from the trusted snapshot.  There is no proposal
field, CLI flag or caller-supplied boolean that can satisfy it, and any error
while computing the report is reported as "not ready" (fail closed).
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from .trust import SUBSYSTEMS, TrustedState


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    ready: bool
    failed: tuple[str, ...]
    statuses: Mapping[str, str]
    simulated: bool  # always True in stage 1: the evidence itself is synthetic


def check_readiness(state: TrustedState) -> ReadinessReport:
    """Return a fail-closed readiness report for ``state``."""
    try:
        statuses = {name: state.readiness[name].status for name in SUBSYSTEMS}
    except Exception:
        return ReadinessReport(False, SUBSYSTEMS, MappingProxyType({}), True)
    failed = tuple(name for name, status in statuses.items() if status != "ready")
    return ReadinessReport(not failed, failed, MappingProxyType(statuses), True)
