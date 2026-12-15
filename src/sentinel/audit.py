"""In-memory, hash-chained audit log with a pluggable sink.

What the chain proves — and what it does not
--------------------------------------------
* A party that holds an **independent** anchor (head hash and record count)
  can detect records that were modified, removed or appended by someone else.
* The chain gives no protection against the *owner* of the log: whoever can
  rewrite the records can recompute every hash and produce a consistent log.
  In Stage 1 the anchor lives in the same process as the log, so ``verify()``
  is a self-consistency check and a demonstration of the mechanism, not a
  security property.  Durable, independently anchored audit is a production
  blocker (see ``docs/durability.md``).
* The log lives in memory.  It disappears when the process exits.

Records contain only broker-generated event names, outcome codes and digests
— never attacker-controlled text (logs are data).
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from .jsonutil import canonical_json

GENESIS_HASH = hashlib.sha256(b"sentinel-stage1-audit-genesis").hexdigest()
_ALLOWED_FIELD_TYPES = (str, int, bool, type(None))
# Conservative in-memory bounds.  The log is not durable in Stage 2, so an
# attacker-controlled flood must not be able to grow it without limit.  On
# saturation the log becomes permanently unavailable: records are never
# silently evicted, because eviction would make replay detection unreliable.
DEFAULT_MAX_RECORDS = 4096
DEFAULT_MAX_BYTES = 1024 * 1024
_MAX_CONFIGURED_RECORDS = 1_000_000
_MAX_CONFIGURED_BYTES = 64 * 1024 * 1024


class AuditUnavailable(RuntimeError):
    """The log cannot accept a record; the broker must fail closed (no effect without audit)."""


def _record_hash(previous: str, record: Mapping[str, Any]) -> str:
    return hashlib.sha256(previous.encode("ascii") + canonical_json(dict(record))).hexdigest()


class AuditLog:
    """Append-only log. ``records`` exposes immutable views only.

    ``sink`` is an optional callback that receives every sealed record before
    it is accepted.  A sink that stands for durable storage may reject a
    record (disk full, permission lost, remote log unreachable); the log then
    becomes permanently unavailable and every further :meth:`append` raises
    :class:`AuditUnavailable`.  Recovery is an administrative action, not an
    automatic retry: a broker whose audit is unreliable must stay closed.
    """

    def __init__(
        self,
        sink: Callable[[Mapping[str, Any]], None] | None = None,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        if type(max_records) is not int or not (1 <= max_records <= _MAX_CONFIGURED_RECORDS):
            raise ValueError("max_records must be a positive bounded integer")
        if type(max_bytes) is not int or not (1 <= max_bytes <= _MAX_CONFIGURED_BYTES):
            raise ValueError("max_bytes must be a positive bounded integer")
        self._sink = sink
        self._healthy = True
        self._records: list[Mapping[str, Any]] = []
        self._chain: list[str] = [GENESIS_HASH]
        self._max_records = max_records
        self._max_bytes = max_bytes
        self._used_bytes = 0

    @property
    def healthy(self) -> bool:
        return self._healthy

    @property
    def max_records(self) -> int:
        return self._max_records

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def used_bytes(self) -> int:
        return self._used_bytes

    @property
    def head(self) -> str:
        return self._chain[-1]

    @property
    def anchor(self) -> tuple[str, int]:
        """``(head_hash, record_count)`` — meaningful only when held by an independent party."""
        return (self._chain[-1], len(self._records))

    @property
    def records(self) -> tuple[Mapping[str, Any], ...]:
        return tuple(self._records)

    def append(self, event: str, **fields: Any) -> str:
        """Append a record and return its hash. Field values must be JSON primitives.

        Raises :class:`AuditUnavailable` once the log (or its sink) has failed;
        the failed record is never added to the log.
        """
        if type(event) is not str or not event:
            raise TypeError("event must be a non-empty string")
        for key, value in fields.items():
            if type(key) is not str or type(value) not in _ALLOWED_FIELD_TYPES:
                raise TypeError("audit fields must be str-keyed JSON primitives")
        if not self._healthy:
            raise AuditUnavailable("audit log is unavailable")
        record = {"seq": len(self._records), "event": event, **fields}
        digest = _record_hash(self._chain[-1], record)
        sealed = MappingProxyType({**record, "hash": digest})
        encoded_size = len(canonical_json(dict(sealed)).encode("utf-8"))
        if len(self._records) >= self._max_records or self._used_bytes + encoded_size > self._max_bytes:
            # Saturation is permanent and fail closed: no eviction, because
            # dropping old records would silently weaken replay detection.
            self._healthy = False
            raise AuditUnavailable("audit log capacity exhausted")
        if self._sink is not None:
            try:
                self._sink(sealed)
            except Exception:
                self._healthy = False
                raise AuditUnavailable("audit sink rejected the record") from None
        self._records.append(sealed)
        self._chain.append(digest)
        self._used_bytes += encoded_size
        return digest

    def verify(self) -> bool:
        """Self-consistency of the live log (records, internal chain and count agree).

        This is not tamper proof against the log's owner; see the module docstring.
        """
        head, count = self.anchor
        return len(self._chain) == count + 1 and self.verify_records(self._records, anchor=(head, count))

    @staticmethod
    def verify_records(records: tuple[Mapping[str, Any], ...], anchor: tuple[str, int] | None = None) -> bool:
        """Recompute the chain over ``records``; with an ``anchor`` also check head and count."""
        previous = GENESIS_HASH
        for index, record in enumerate(records):
            if not isinstance(record, Mapping):
                return False
            if record.get("seq") != index:
                return False
            stored = record.get("hash")
            body = {key: value for key, value in record.items() if key != "hash"}
            try:
                expected = _record_hash(previous, body)
            except Exception:
                return False
            if stored != expected:
                return False
            previous = expected
        if anchor is not None:
            expected_head, expected_count = anchor
            if expected_count != len(records) or expected_head != previous:
                return False
        return True


__all__ = [
    "AuditLog",
    "AuditUnavailable",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_RECORDS",
    "GENESIS_HASH",
]
