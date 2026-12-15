"""Command line demo: fixture-only access, simulation labelling, exit codes."""
from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

from sentinel import SIMULATION_BANNER  # noqa: E402
from sentinel.cli import EXIT_DENIED, EXIT_ERROR, EXIT_OK, FIXTURES_ROOT, main  # noqa: E402
from sentinel.codes import Code  # noqa: E402


def run(*args: str) -> tuple[int, str]:
    stream = io.StringIO()
    code = main(list(args), stream=stream)
    return code, stream.getvalue()


class CliTests(unittest.TestCase):
    def test_fixtures_root_is_inside_the_repository(self) -> None:
        self.assertEqual(FIXTURES_ROOT, support.FIXTURES_ROOT)
        self.assertTrue(FIXTURES_ROOT.is_dir())

    def test_demo_matches_the_expected_outcomes_manifest(self) -> None:
        code, output = run("demo")
        self.assertEqual(code, EXIT_OK, output)
        self.assertIn(SIMULATION_BANNER, output)
        self.assertIn("SIMULATED_APPLIED", output)
        self.assertIn("summary: 3 simulated, 15 denied, 0 unexpected", output)
        self.assertNotIn("UNEXPECTED", output)
        self.assertIn("audit chain valid=True", output)

    def test_demo_shows_replay_and_toc_tou_defences(self) -> None:
        code, output = run("demo")
        self.assertEqual(code, EXIT_OK)
        self.assertIn(Code.APPROVAL_REPLAY, output)
        self.assertIn(Code.STATE_CHANGED, output)
        self.assertIn("TOCTOU", output)

    def test_demo_shows_that_a_flood_cannot_replenish_the_budget(self) -> None:
        code, output = run("demo")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("request flood demonstration", output)
        self.assertIn("2000 denied requests: {'NOT_APPROVED': 2000}; clock still at 0 ns", output)
        self.assertIn("budget after flood:                 DENIED RATE_LIMITED", output)
        self.assertIn("budget after harness advances 10s:  SIMULATED_APPLIED", output)

    def test_demo_states_the_restart_limitation(self) -> None:
        code, output = run("demo")
        self.assertEqual(code, EXIT_OK)
        self.assertIn("KNOWN LIMITATION: replay protection and audit are not durable across a broker restart", output)
        self.assertIn("docs/durability.md", output)

    def test_demo_runs_every_fixture_proposal(self) -> None:
        _, output = run("demo")
        for name in ("01_restart_demo_app.json", "03_restart_sshd_protected.json", "10_duplicate_key.json", "18_bool_param.json"):
            self.assertIn(name, output)
        self.assertNotIn("19_symlink_to_policy.json", output)  # symlinks are never listed or loaded

    def test_evaluate_applied_returns_zero(self) -> None:
        code, output = run("evaluate", "01_restart_demo_app.json")
        self.assertEqual(code, EXIT_OK)
        self.assertIn(SIMULATION_BANNER, output)
        self.assertIn(Code.SIMULATED_APPLIED, output)

    def test_evaluate_denied_returns_two(self) -> None:
        for name, expected in (("02_reload_demo_app_unapproved.json", Code.NOT_APPROVED), ("03_restart_sshd_protected.json", Code.PROTECTED_TARGET), ("05_privilege_escalation.json", Code.UNKNOWN_FIELD), ("06_path_traversal_target.json", Code.INVALID_VALUE)):
            with self.subTest(name=name):
                code, output = run("evaluate", name)
                self.assertEqual(code, EXIT_DENIED)
                self.assertIn(expected, output)

    def test_evaluate_rejects_paths_and_traversal_names(self) -> None:
        for name in ("../policy.json", "..", "/tmp", str(support.FIXTURES_ROOT / "policy.json"), "proposals/01_restart_demo_app.json", "POLICY.JSON", "policy.json"):
            with self.subTest(name=name):
                code, output = run("evaluate", name)
                self.assertEqual(code, EXIT_ERROR)
                self.assertIn(Code.UNSAFE_PATH, output)
                self.assertNotIn("synthetic-admin", output)

    def test_evaluate_rejects_symlinked_fixture(self) -> None:
        link = support.FIXTURES_ROOT / "proposals" / "19_symlink_to_policy.json"
        self.assertTrue(link.is_symlink())
        code, output = run("evaluate", link.name)
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn(Code.UNSAFE_PATH, output)
        self.assertNotIn("stage1-demo-policy", output)

    def test_evaluate_missing_fixture_fails_closed(self) -> None:
        code, output = run("evaluate", "does_not_exist.json")
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn(Code.UNSAFE_PATH, output)

    def test_verify_fixtures(self) -> None:
        code, output = run("verify-fixtures")
        self.assertEqual(code, EXIT_OK)
        self.assertIn(SIMULATION_BANNER, output)
        self.assertIn("rules=4", output)
        self.assertIn("simulation only", output)

    def test_usage_and_unknown_commands(self) -> None:
        self.assertEqual(run()[0], EXIT_ERROR)
        self.assertEqual(run("--help")[0], EXIT_OK)
        self.assertEqual(run("-h")[0], EXIT_OK)
        self.assertEqual(run("bogus")[0], EXIT_ERROR)
        self.assertEqual(run("evaluate")[0], EXIT_ERROR)
        self.assertEqual(run("evaluate", "a", "b")[0], EXIT_ERROR)
        self.assertEqual(run("demo", "extra")[0], EXIT_ERROR)
        self.assertIn("usage:", run("--help")[1])

    def test_main_never_raises_on_hostile_arguments(self) -> None:
        for args in (["evaluate", "\x00"], ["evaluate", "a" * 5000], ["evaluate", "../../" * 100], ["\ud800"], ["evaluate", "x\x1b[31m"]):
            with self.subTest(args=args[:1]):
                self.assertEqual(run(*args)[0], EXIT_ERROR)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
