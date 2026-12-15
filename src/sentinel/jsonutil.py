"""Strict JSON decoding for untrusted input.

Only the stdlib ``json`` module is used, configured so that ambiguous or
oversized documents are rejected instead of being interpreted leniently:

* duplicate object keys            -> error (last-key-wins ambiguity removed)
* ``NaN`` / ``Infinity``           -> error
* floating point numbers           -> error (no action needs them)
* too large / too deep / empty     -> error
* invalid UTF-8 or a BOM           -> error
* anything but an object at the top level -> error
"""
from __future__ import annotations

import json
from typing import Any

MAX_DOCUMENT_BYTES = 64 * 1024
MAX_DEPTH = 8


class StrictJsonError(ValueError):
    """Input is not a small, unambiguous JSON object."""


def _reject_constant(name: str) -> Any:
    raise StrictJsonError(f"non-finite number not allowed: {name}")


def _reject_float(_literal: str) -> Any:
    raise StrictJsonError("floating point numbers are not allowed")


def _object_from_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            # Never echo the key: error text may end up in logs.
            raise StrictJsonError("duplicate object key")
        obj[key] = value
    return obj


def canonical_json(value: Any) -> bytes:
    """Deterministic serialisation used for digests of *trusted, validated* data."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def check_depth(value: Any) -> None:
    """Iterative depth check (no recursion on attacker-controlled structure)."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise StrictJsonError(f"nesting deeper than {MAX_DEPTH} levels")
        node_type = type(node)
        if node_type is dict:
            stack.extend((child, depth + 1) for child in node.values())
        elif node_type is list:
            stack.extend((child, depth + 1) for child in node)


def loads_strict(raw: bytes | bytearray) -> dict[str, Any]:
    """Decode ``raw`` as a strict JSON object. Raises :class:`StrictJsonError`."""
    if type(raw) not in (bytes, bytearray):
        raise StrictJsonError("input must be bytes")
    if not raw:
        raise StrictJsonError("empty document")
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise StrictJsonError("document too large")
    try:
        text = bytes(raw).decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise StrictJsonError("invalid UTF-8") from None
    if text.startswith("\ufeff"):
        raise StrictJsonError("byte order mark not allowed")
    try:
        document = json.loads(
            text,
            object_pairs_hook=_object_from_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except StrictJsonError:
        raise
    except RecursionError:
        raise StrictJsonError("nesting too deep") from None
    except ValueError as exc:  # JSONDecodeError and oversized integer literals
        raise StrictJsonError(f"invalid JSON: {exc}") from None
    check_depth(document)
    if type(document) is not dict:
        raise StrictJsonError("top-level value must be an object")
    return document
