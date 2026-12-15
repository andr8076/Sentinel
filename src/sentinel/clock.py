"""Trusted time for the broker.

Time is an input to security decisions (approval expiry and the execution
rate limit), so it must never be derived from the requests themselves.  If
every request moved the clock, an attacker could wait out an approval's
validity or refill the rate-limit budget simply by sending denials.

In Stage 1 the only clock is :class:`ManualClock`, which advances exclusively
when the trusted harness that drives the broker (a test or the demo) calls
``advance_ns``.  The broker has no API that changes time.  A deployment needs
a time source that is monotonic within one boot and trustworthy across reboots;
that design is described in ``docs/durability.md`` and is a production blocker.
"""
from __future__ import annotations

from typing import Protocol

NS_PER_SECOND = 1_000_000_000
NS_PER_MINUTE = 60 * NS_PER_SECOND
NS_PER_HOUR = 60 * NS_PER_MINUTE


class Clock(Protocol):
    """Read-only monotonic clock. ``now_ns`` returns nanoseconds and never goes backwards."""

    def now_ns(self) -> int: ...


class ManualClock:
    """Deterministic clock that moves only when the harness calls :meth:`advance_ns`."""

    def __init__(self, start_ns: int = 0) -> None:
        if type(start_ns) is not int or start_ns < 0:
            raise ValueError("start_ns must be a non-negative integer")
        self._now_ns = start_ns

    def now_ns(self) -> int:
        return self._now_ns

    def advance_ns(self, nanoseconds: int) -> None:
        """Harness only: move the clock forward. Requests have no access to this method."""
        if type(nanoseconds) is not int or nanoseconds <= 0:
            raise ValueError("nanoseconds must be a positive integer")
        self._now_ns += nanoseconds


__all__ = ["Clock", "ManualClock", "NS_PER_HOUR", "NS_PER_MINUTE", "NS_PER_SECOND"]
