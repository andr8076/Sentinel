"""Sandboxed fixture access: path traversal, symlinks and special files are rejected.

All files are created inside a throw-away directory under /tmp/opencode; no host
protected path is ever referenced or opened.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel.fixtures import (  # noqa: E402
    MAX_FIXTURE_BYTES,
    UnsafePathError,
    check_json_name,
    check_relative_path,
    list_json_names,
    load_strict_under,
    open_readonly_under,
)
from sentinel import fixtures as fixtures_module  # noqa: E402
from sentinel.jsonutil import StrictJsonError  # noqa: E402
from sentinel.trust import TrustError, load_trusted_state  # noqa: E402


class FixtureAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sandbox = support.Sandbox()
        self.root = self.sandbox.root
        self.sandbox.write("proposals/ok.json", b'{"ok": true}')
        self.sandbox.write("sub/inner.json", b'{"inner": true}')
        self.secret = self.sandbox.path / "outside" / "secret.json"
        self.secret.write_bytes(b'{"secret": true}')

    def tearDown(self) -> None:
        self.sandbox.cleanup()

    def test_reads_regular_files_inside_the_root(self) -> None:
        self.assertEqual(open_readonly_under(self.root, "proposals/ok.json"), b'{"ok": true}')
        self.assertEqual(open_readonly_under(self.root, "sub/inner.json"), b'{"inner": true}')
        self.assertEqual(load_strict_under(self.root, "proposals/ok.json"), {"ok": True})

    def test_rejects_parent_traversal_without_touching_the_target(self) -> None:
        for name in ("../outside/secret.json", "proposals/../../outside/secret.json", "..", "proposals/..", "sub/../../outside/secret.json", "sub/../sub/inner.json"):
            with self.subTest(name=name), self.assertRaises(UnsafePathError):
                open_readonly_under(self.root, name)

    def test_rejects_absolute_paths(self) -> None:
        for name in (str(self.secret), "/", "/tmp", "//tmp"):
            with self.subTest(name=name), self.assertRaises(UnsafePathError):
                open_readonly_under(self.root, name)

    def test_rejects_names_outside_the_grammar(self) -> None:
        for name in ("proposals", "OK.json", "proposals/.json", "proposals/a.b.json", "proposals//x.json", "proposals\\x.json", "proposals/x.json/", "", None, 1, b"proposals/ok.json", "proposals/" + "a" * 200 + ".json", "proposals/-x.json", "proposals/sub/deep/x.json"):
            with self.subTest(name=name), self.assertRaises(UnsafePathError):
                open_readonly_under(self.root, name)

    def test_rejects_symlinked_file_pointing_outside_the_root(self) -> None:
        os.symlink(self.secret, self.root / "proposals" / "evil.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/evil.json")

    def test_rejects_symlinked_file_even_when_it_points_inside_the_root(self) -> None:
        os.symlink(self.root / "proposals" / "ok.json", self.root / "proposals" / "alias.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/alias.json")

    def test_rejects_symlinked_directory(self) -> None:
        os.symlink(self.sandbox.outside, self.root / "linked")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "linked/secret.json")
        os.symlink(self.root / "sub", self.root / "proposals" / "loop")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/loop/inner.json")

    def test_rejects_dangling_symlink(self) -> None:
        os.symlink(self.sandbox.path / "nowhere.json", self.root / "proposals" / "dangling.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/dangling.json")

    def test_rejects_non_regular_files(self) -> None:
        os.mkfifo(self.root / "proposals" / "pipe.json")  # would block forever without O_NONBLOCK
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/pipe.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals")  # a directory is not a fixture

    def test_rejects_oversized_files(self) -> None:
        self.sandbox.write("proposals/big.json", b"x" * (MAX_FIXTURE_BYTES + 1))
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/big.json")

    def test_rejects_missing_files_and_roots(self) -> None:
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root, "proposals/missing.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.sandbox.path / "no-such-root", "state.json")

    def test_strict_json_errors_propagate_from_load_strict_under(self) -> None:
        self.sandbox.write("proposals/dup.json", b'{"a": 1, "a": 2}')
        with self.assertRaises(StrictJsonError):
            load_strict_under(self.root, "proposals/dup.json")

    def test_listing_skips_symlinks_and_non_json_entries(self) -> None:
        self.sandbox.write("proposals/b.json", b"{}")
        self.sandbox.write("proposals/a.json", b"{}")
        self.sandbox.write("proposals/notes.txt", b"{}")
        os.symlink(self.secret, self.root / "proposals" / "z.json")
        self.assertEqual(list_json_names(self.root, "proposals"), ["a.json", "b.json", "ok.json"])
        with self.assertRaises(UnsafePathError):
            list_json_names(self.root, "../outside")
        with self.assertRaises(UnsafePathError):
            list_json_names(self.root, "missing")

    def test_helpers_validate_names(self) -> None:
        self.assertEqual(check_json_name("policy.json"), "policy.json")
        self.assertEqual(check_relative_path("sub/policy.json"), ("sub", "policy.json"))
        for bad in ("../x.json", "x", "x.json/", "a/b/c.json", None):
            with self.subTest(bad=bad), self.assertRaises(UnsafePathError):
                check_relative_path(bad)


class FixtureRootHardeningTests(unittest.TestCase):
    """Stage 1B finding 2: the root itself and every component of it is opened with O_NOFOLLOW."""

    def setUp(self) -> None:
        self.sandbox = support.Sandbox()
        self.root = self.sandbox.root
        self.sandbox.write("proposals/ok.json", b'{"ok": true}')
        self.sandbox.write("policy.json", b'{"version": 1, "policy_id": "x", "default": "deny", "rules": []}')
        self.sandbox.write("state.json", support.encode(support.state_document()))
        (self.sandbox.outside / "secret.json").write_bytes(b'{"secret": true}')

    def tearDown(self) -> None:
        self.sandbox.cleanup()

    def test_rejects_a_symlinked_root(self) -> None:
        link = self.sandbox.path / "root-link"
        os.symlink(self.root, link)
        with self.assertRaises(UnsafePathError):
            open_readonly_under(link, "proposals/ok.json")
        with self.assertRaises(UnsafePathError):
            list_json_names(link, "proposals")
        with self.assertRaises(TrustError):
            load_trusted_state(link)

    def test_rejects_a_symlinked_ancestor_of_the_root(self) -> None:
        loop = self.sandbox.path / "loop"
        os.symlink(self.sandbox.path, loop)  # loop/fixtures reaches the same directory through a symlink
        with self.assertRaises(UnsafePathError):
            open_readonly_under(loop / "fixtures", "proposals/ok.json")
        with self.assertRaises(UnsafePathError):
            list_json_names(loop / "fixtures", "proposals")

    def test_rejects_parent_components_and_files_as_root(self) -> None:
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root / "proposals" / "..", "proposals/ok.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(self.root / "proposals" / "ok.json", "ok.json")  # a file is not a directory
        with self.assertRaises(UnsafePathError):
            open_readonly_under("", "proposals/ok.json")
        with self.assertRaises(UnsafePathError):
            open_readonly_under(123, "proposals/ok.json")  # type: ignore[arg-type]

    def test_listing_refuses_a_symlinked_subdirectory(self) -> None:
        os.symlink(self.sandbox.outside, self.root / "linked")
        with self.assertRaises(UnsafePathError):
            list_json_names(self.root, "linked")
        self.assertNotIn("secret.json", list_json_names(self.root, "proposals"))

    def test_relative_roots_are_anchored_at_the_working_directory(self) -> None:
        previous = os.getcwd()
        try:
            os.chdir(self.sandbox.path)
            self.assertEqual(open_readonly_under("fixtures", "proposals/ok.json"), b'{"ok": true}')
            with self.assertRaises(UnsafePathError):
                open_readonly_under("loop/fixtures", "proposals/ok.json")  # no such link yet: simply missing
            os.symlink(self.sandbox.path, "loop")
            with self.assertRaises(UnsafePathError):
                open_readonly_under("loop/fixtures", "proposals/ok.json")
        finally:
            os.chdir(previous)

    def test_hard_links_are_not_detected_and_are_documented_as_trusted(self) -> None:
        # A hard link is the same inode: the loader cannot and does not tell it apart.
        os.link(self.sandbox.outside / "secret.json", self.root / "proposals" / "hard.json")
        self.assertEqual(open_readonly_under(self.root, "proposals/hard.json"), b'{"secret": true}')
        self.assertIn("Hard links", fixtures_module.__doc__)
        self.assertIn("not** a kernel sandbox", fixtures_module.__doc__)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
