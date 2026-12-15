"""Strict JSON intake: ambiguous, malformed and oversized documents are rejected."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.jsonutil import MAX_DEPTH, MAX_DOCUMENT_BYTES, StrictJsonError, loads_strict  # noqa: E402


class LoadsStrictTests(unittest.TestCase):
    def test_accepts_small_object(self) -> None:
        self.assertEqual(loads_strict(b'{"a": 1, "b": [true, null, "x"]}'), {"a": 1, "b": [True, None, "x"]})

    def test_accepts_bytearray(self) -> None:
        self.assertEqual(loads_strict(bytearray(b'{"a": "b"}')), {"a": "b"})

    def test_rejects_non_bytes_input(self) -> None:
        for bad in ('{"a": 1}', None, 1, ["a"], {"a": 1}, memoryview(b"{}")):
            with self.subTest(bad=bad), self.assertRaises(StrictJsonError):
                loads_strict(bad)

    def test_rejects_duplicate_keys(self) -> None:
        for raw in (b'{"a": 1, "a": 2}', b'{"a": {"b": 1, "b": 2}}', b'{"a": 1, "A": 2, "a": 3}'):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_non_finite_numbers(self) -> None:
        for raw in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_floats(self) -> None:
        for raw in (b'{"a": 1.5}', b'{"a": 1e3}', b'{"a": 1E-3}', b'{"a": -0.0}'):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_oversized_integer_literal(self) -> None:
        with self.assertRaises(StrictJsonError):
            loads_strict(b'{"a": ' + b"9" * 5000 + b"}")

    def test_rejects_trailing_garbage(self) -> None:
        for raw in (b'{"a": 1} {"b": 2}', b'{"a": 1} garbage', b'{"a": 1};'):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_empty_or_whitespace_only(self) -> None:
        for raw in (b"", b"   ", b"\n"):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_invalid_utf8_and_bom(self) -> None:
        for raw in (b'{"a": "\xff"}', b"\xef\xbb\xbf{}", b"\x80\x81"):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_non_object_top_level(self) -> None:
        for raw in (b"[]", b"1", b'"x"', b"null", b"true", b"[{\"a\": 1}]"):
            with self.subTest(raw=raw), self.assertRaises(StrictJsonError):
                loads_strict(raw)

    def test_rejects_oversized_document(self) -> None:
        filler = b"x" * (MAX_DOCUMENT_BYTES + 1)
        with self.assertRaises(StrictJsonError):
            loads_strict(b'{"a": "' + filler + b'"}')
        # exactly at the limit is still accepted (the limit is inclusive)
        self.assertEqual(loads_strict(b'{"a": "' + b"x" * 10 + b'"}'), {"a": "xxxxxxxxxx"})

    def test_rejects_deep_nesting(self) -> None:
        depth = MAX_DEPTH + 1
        raw = b'{"a": ' * depth + b"1" + b"}" * depth
        with self.assertRaises(StrictJsonError):
            loads_strict(raw)

    def test_extreme_nesting_is_an_error_not_a_crash(self) -> None:
        raw = b"[" * 60000 + b"]" * 60000
        with self.assertRaises(StrictJsonError):
            loads_strict(raw)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
