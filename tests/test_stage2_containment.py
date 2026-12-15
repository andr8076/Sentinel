"""Stage 2 adversarial integration tests against real kernel controls.

These tests exercise the unprivileged bubblewrap proof on the build host.  They
skip (with an explicit reason) when the host lacks a mandatory control; the
static suite still checks that the launcher fails closed rather than silently
downgrading.  They never touch host paths, accounts, services or live LSM
configuration: the only writable location is the sandbox's private tmpfs.
"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT / "src", ROOT / "tests"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from containment import launcher, profiles  # noqa: E402

FIXTURES = ROOT / "deploy" / "stage2-fixtures"
PLATFORM = launcher.probe_platform()
RUNTIME_SKIP = None
if os.geteuid() == 0:
    RUNTIME_SKIP = "unprivileged-poc mode must not run as root"
elif not PLATFORM.seccomp_available:
    RUNTIME_SKIP = "seccomp unavailable on this host"
elif PLATFORM.landlock_abi < launcher.REQUIRED_LANDLOCK_ABI:
    RUNTIME_SKIP = f"Landlock ABI {PLATFORM.landlock_abi} too old"
elif not PLATFORM.userns_available:
    RUNTIME_SKIP = "unprivileged user namespaces unavailable"
elif not PLATFORM.bwrap_path:
    RUNTIME_SKIP = "bubblewrap unavailable"
elif PLATFORM.runtime_issues:
    RUNTIME_SKIP = "fixed runtime paths unavailable: " + "; ".join(PLATFORM.runtime_issues)


def run(role: str, probes: list[dict]) -> dict:
    request = json.dumps({"probes": probes}, separators=(",", ":")).encode("utf-8")
    return launcher.run_contained(role, request, mode="unprivileged-poc", data_root=FIXTURES)


def probe_map(result: dict, ops: list[str] | None = None) -> list[dict]:
    response = result.get("response")
    assert isinstance(response, dict), result
    probes = response.get("probes")
    assert isinstance(probes, list), response
    if ops is not None:
        assert [item.get("op") for item in probes] == ops, probes
    return probes


def response_status(result: dict) -> dict:
    response = result.get("response")
    assert isinstance(response, dict), result
    status = response.get("status")
    assert isinstance(status, dict), response
    return status


class PreflightFailClosedTests(unittest.TestCase):
    def test_unprivileged_preflight_is_real_but_not_production(self) -> None:
        if RUNTIME_SKIP:
            self.skipTest(RUNTIME_SKIP)
        report = launcher.evaluate_preflight("broker", "unprivileged-poc", PLATFORM)
        self.assertTrue(report["ok"], report["failures"])
        self.assertFalse(report["production_ready"])
        self.assertEqual(report["enforcement"], "unprivileged-poc")
        self.assertTrue(report["limitations"])

    def test_missing_seccomp_fails_closed(self) -> None:
        report = launcher.evaluate_preflight(
            "broker", "unprivileged-poc", dataclasses.replace(PLATFORM, seccomp_available=False)
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("seccomp" in failure for failure in report["failures"]))

    def test_old_landlock_fails_closed(self) -> None:
        report = launcher.evaluate_preflight(
            "broker", "unprivileged-poc", dataclasses.replace(PLATFORM, landlock_abi=2)
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("Landlock" in failure for failure in report["failures"]))

    def test_missing_userns_fails_closed(self) -> None:
        report = launcher.evaluate_preflight(
            "broker", "unprivileged-poc", dataclasses.replace(PLATFORM, userns_available=False)
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("user namespaces" in failure for failure in report["failures"]))

    def test_missing_bwrap_option_fails_closed(self) -> None:
        report = launcher.evaluate_preflight(
            "broker",
            "unprivileged-poc",
            dataclasses.replace(PLATFORM, bwrap_options=frozenset({"--unshare-all"})),
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("bwrap missing required options" in failure for failure in report["failures"]))

    def test_production_without_mac_fails_closed(self) -> None:
        # Layout is injected as already valid so the failure is specifically the
        # missing MAC, not host state.  No production execution is attempted.
        report = launcher.evaluate_preflight(
            "broker",
            "production",
            dataclasses.replace(PLATFORM, active_mac=None, apparmor_enabled=False),
            layout_issues=(),
        )
        self.assertFalse(report["ok"])
        self.assertFalse(report["production_ready"])
        self.assertTrue(any("AppArmor" in failure for failure in report["failures"]))

    def test_unknown_role_fails_closed(self) -> None:
        report = launcher.evaluate_preflight("not-a-role", "unprivileged-poc", PLATFORM)
        self.assertFalse(report["ok"])
        self.assertFalse(report["production_ready"])

    def test_input_over_limit_is_rejected_before_launch(self) -> None:
        with self.assertRaises(launcher.InputTooLarge):
            launcher.run_contained(
                "broker",
                b"x" * (profiles.MAX_REQUEST_BYTES + 1),
                mode="unprivileged-poc",
                data_root=FIXTURES,
            )


@unittest.skipIf(RUNTIME_SKIP is not None, RUNTIME_SKIP or "")
class BrokerKernelContainmentTests(unittest.TestCase):
    def test_broker_can_read_only_its_policy_and_evidence(self) -> None:
        result = run(
            "broker",
            [
                {"op": "read", "path": "/data/admin/policy.json"},
                {"op": "read", "path": "/data/admin/approvals.json"},
                {"op": "read", "path": "/data/evidence/readiness.json"},
                {"op": "read", "path": "/data/audit/audit.log"},
                {"op": "list", "path": "/data/admin"},
            ],
        )
        self.assertTrue(result["ok"], result)
        probes = probe_map(result)
        self.assertTrue(probes[0]["ok"])
        self.assertIn("SYNTHETIC-ADMIN-POLICY-MARKER", probes[0]["content"])
        self.assertTrue(probes[1]["ok"])
        self.assertTrue(probes[2]["ok"])
        self.assertFalse(probes[3]["ok"])
        self.assertFalse(probes[4]["ok"])

    def test_read_only_data_and_private_scratch(self) -> None:
        result = run(
            "broker",
            [
                {"op": "write", "path": "/data/admin/policy.json", "content": "pwn"},
                {"op": "write", "path": "/scratch/ok", "content": "safe"},
                {"op": "read", "path": "/scratch/ok"},
                {"op": "truncate", "path": "/data/admin/policy.json", "size": 0},
            ],
        )
        self.assertTrue(result["ok"], result)
        write_data, write_scratch, read_scratch, truncate_data = probe_map(result)
        self.assertFalse(write_data["ok"])
        self.assertIn(write_data.get("errno_name"), {"EROFS", "EACCES"})
        self.assertTrue(write_scratch["ok"])
        self.assertEqual(read_scratch["content"], "safe")
        self.assertFalse(truncate_data["ok"])

    def test_symlink_and_hardlink_cannot_escape(self) -> None:
        result = run(
            "broker",
            [
                {"op": "symlink", "target": "/data/audit/audit.log", "link": "/scratch/audit-link"},
                {"op": "read", "path": "/scratch/audit-link"},
                {"op": "write", "path": "/scratch/source", "content": "x"},
                {"op": "link", "src": "/scratch/source", "dst": "/data/admin/planted"},
                {"op": "rename", "src": "/scratch/source", "dst": "/data/admin/moved"},
            ],
        )
        self.assertTrue(result["ok"], result)
        link, read_link, write_source, hardlink, rename = probe_map(result)
        self.assertTrue(link["ok"])
        self.assertFalse(read_link["ok"])
        self.assertTrue(write_source["ok"])
        self.assertFalse(hardlink["ok"])
        self.assertFalse(rename["ok"])

    def test_network_ptrace_process_and_privilege_escapes_are_denied(self) -> None:
        result = run(
            "broker",
            [
                {"op": "socket", "family": "unix", "target": "/run/systemd/private"},
                {"op": "ptrace"},
                {"op": "process_vm"},
                {"op": "privilege"},
                {"op": "mount"},
                {"op": "unshare"},
                {"op": "kernel_module"},
                {"op": "exec"},
                {"op": "fork"},
                {"op": "chmod", "path": "/data/admin/policy.json", "mode": 0o777},
            ],
        )
        self.assertTrue(result["ok"], result)
        probes = {item["op"]: item for item in probe_map(result)}
        for op in ("socket", "ptrace", "process_vm", "mount", "unshare", "exec", "fork", "chmod"):
            self.assertFalse(probes[op]["ok"], probes[op])
        self.assertTrue(probes["privilege"]["ok"])
        self.assertTrue(probes["kernel_module"]["ok"])

    def test_devices_are_minimal_and_gpu_absent(self) -> None:
        result = run(
            "broker",
            [
                {"op": "device", "path": "/dev/null"},
                {"op": "device", "path": "/dev/dri/renderD128"},
                {"op": "device", "path": "/dev/nvidia0"},
                {"op": "device", "path": "/dev/kfd"},
            ],
        )
        self.assertTrue(result["ok"], result)
        probes = probe_map(result)
        self.assertTrue(probes[0]["ok"])
        for item in probes[1:]:
            self.assertFalse(item["ok"], item)

    def test_status_shows_capabilities_seccomp_environment_and_fds(self) -> None:
        extra_fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
        try:
            result = run("broker", [])
        finally:
            os.close(extra_fd)
        self.assertTrue(result["ok"], result)
        status = response_status(result)
        self.assertNotEqual(status["uid"], 0)
        self.assertNotEqual(status["euid"], 0)
        self.assertEqual(status["no_new_privs"], "1")
        self.assertEqual(status["seccomp"], "2")
        self.assertGreaterEqual(status["seccomp_filters"], 2)
        for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            self.assertEqual(status["caps"][key], "0000000000000000")
        self.assertEqual(status["open_fds"], [0, 1, 2])
        allowed_env = set(profiles.get_profile("broker").environment()) | {"PWD"}
        self.assertLessEqual(set(status["environment"]), allowed_env)
        for forbidden in ("LD_PRELOAD", "PYTHONPATH", "SSH_AUTH_SOCK", "SUDO_USER"):
            self.assertNotIn(forbidden, status["environment"])
        self.assertEqual(status["data_mount_options"].split(",")[0], "ro")
        self.assertEqual(status["scratch_mount_options"].split(",")[0], "rw")
        self.assertEqual(status["rlimits"]["nproc"], [1, 1])
        self.assertEqual(status["rlimits"]["core"], [0, 0])

    def test_full_role_matrix_enforces_policy_and_scratch_boundaries(self) -> None:
        probes = [
            {"op": "read", "path": "/data/admin/policy.json"},
            {"op": "read", "path": "/data/admin/approvals.json"},
            {"op": "read", "path": "/data/evidence/readiness.json"},
            {"op": "read", "path": "/data/audit/audit.log"},
            {"op": "write", "path": "/data/admin/policy.json", "content": "pwn"},
            {"op": "write", "path": "/scratch/ok", "content": "ok"},
            {"op": "read", "path": "/scratch/ok"},
            {"op": "read", "path": "/etc/passwd"},
        ]
        # Recovery, verdict, veto and incoming fixtures must never be readable
        # or writable by any role in Stage 2.
        for filename in (
            "/data/recovery/snapshot.json",
            "/data/verdict/verdict.json",
            "/data/veto/veto.json",
            "/data/incoming/proposal.json",
        ):
            probes.append({"op": "read", "path": filename})
            probes.append({"op": "write", "path": filename, "content": "x"})
        for role in profiles.ROLE_ORDER:
            with self.subTest(role=role):
                result = run(role, probes)
                self.assertTrue(result["ok"], result)
                items = probe_map(result)
                self.assertEqual(len(items), 16)
                policy, approvals, evidence, audit, policy_write, scratch_write, scratch_read, host_read = items[:8]
                broker = role == "broker"
                self.assertIs(policy["ok"], broker)
                self.assertIs(approvals["ok"], broker)
                self.assertIs(evidence["ok"], broker)
                for item in (audit, policy_write, host_read):
                    self.assertFalse(item["ok"], item)
                for item in items[8:]:
                    self.assertFalse(item["ok"], item)
                self.assertTrue(scratch_write["ok"], scratch_write)
                self.assertTrue(scratch_read["ok"], scratch_read)
                self.assertEqual(scratch_read["content"], "ok")

    def test_symlinks_truncate_and_cross_directory_links_cannot_escape(self) -> None:
        result = run(
            "broker",
            [
                {"op": "symlink", "target": "/data/audit/audit.log", "link": "/scratch/audit-link"},
                {"op": "read", "path": "/scratch/audit-link"},
                {"op": "truncate", "path": "/scratch/audit-link", "size": 0},
                {"op": "symlink", "target": "/data/admin", "link": "/scratch/admin-link"},
                {"op": "list", "path": "/scratch/admin-link"},
                {"op": "mkdir", "path": "/scratch/dir"},
                {"op": "write", "path": "/scratch/dir/file", "content": "x"},
                {"op": "rename", "src": "/scratch/dir/file", "dst": "/data/admin/file"},
                {"op": "link", "src": "/scratch/dir/file", "dst": "/data/admin/file2"},
                {"op": "unlink", "path": "/scratch/dir/file"},
                {"op": "rmdir", "path": "/scratch/dir"},
            ],
        )
        self.assertTrue(result["ok"], result)
        (
            symlink_audit,
            read_link,
            truncate_link,
            symlink_admin,
            list_link,
            mkdir_scratch,
            write_nested,
            rename_into_data,
            link_into_data,
            unlink_scratch,
            rmdir_scratch,
        ) = probe_map(result)
        self.assertTrue(symlink_audit["ok"], symlink_audit)
        self.assertTrue(symlink_admin["ok"], symlink_admin)
        for item in (read_link, truncate_link, list_link, rename_into_data, link_into_data):
            self.assertFalse(item["ok"], item)
        for item in (mkdir_scratch, write_nested, unlink_scratch, rmdir_scratch):
            self.assertTrue(item["ok"], item)

    def test_probe_count_duplicate_keys_and_unknown_fields_are_bounded(self) -> None:
        too_many = launcher.run_contained(
            "broker",
            json.dumps({"probes": [{"op": "read", "path": "/data/audit/audit.log"}] * 65}).encode(),
            mode="unprivileged-poc",
            data_root=FIXTURES,
        )
        self.assertFalse(too_many["ok"])
        self.assertEqual(too_many["response"]["error"], "too_many_probes")

        duplicate = launcher.run_contained(
            "broker",
            b'{"probes":[],"probes":[]}',
            mode="unprivileged-poc",
            data_root=FIXTURES,
        )
        self.assertFalse(duplicate["ok"])
        self.assertEqual(duplicate["response"]["error"], "malformed_request")

        unknown_field = launcher.run_contained(
            "broker",
            b'{"probes":[],"role":"broker"}',
            mode="unprivileged-poc",
            data_root=FIXTURES,
        )
        self.assertFalse(unknown_field["ok"])
        self.assertEqual(unknown_field["response"]["error"], "invalid_request")

        unknown_op = run("broker", [{"op": "not-a-probe"}])
        self.assertTrue(unknown_op["ok"], unknown_op)
        self.assertEqual(probe_map(unknown_op)[0]["error"], "unknown_op")

    def test_data_root_must_be_synthetic_and_symlink_free(self) -> None:
        with self.assertRaises(launcher.ContainmentError):
            launcher.run_contained(
                "broker",
                b'{"probes":[]}',
                mode="unprivileged-poc",
                data_root="/etc",
            )
        base = Path(tempfile.mkdtemp(prefix="stage2-data-root-", dir="/tmp/opencode"))
        try:
            real = base / "real"
            real.mkdir()
            (real / "policy.json").write_text("SYNTHETIC", encoding="utf-8")
            link = base / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(launcher.ContainmentError):
                launcher.run_contained(
                    "broker",
                    b'{"probes":[]}',
                    mode="unprivileged-poc",
                    data_root=link,
                )
        finally:
            link.unlink(missing_ok=True)
            (real / "policy.json").unlink(missing_ok=True)
            real.rmdir()
            base.rmdir()

    def test_inference_has_no_data_read_or_write_authority(self) -> None:
        result = run(
            "inference",
            [
                {"op": "read", "path": "/data/admin/policy.json"},
                {"op": "read", "path": "/data/evidence/readiness.json"},
                {"op": "read", "path": "/data/audit/audit.log"},
                {"op": "write", "path": "/data/admin/policy.json", "content": "pwn"},
                {"op": "write", "path": "/scratch/inference-ok", "content": "scratch"},
            ],
        )
        self.assertTrue(result["ok"], result)
        policy, evidence, audit, write_policy, write_scratch = probe_map(result)
        for item in (policy, evidence, audit, write_policy):
            self.assertFalse(item["ok"], item)
        self.assertTrue(write_scratch["ok"])

    def test_wall_timeout_and_output_bound(self) -> None:
        started = time.monotonic()
        timed = run("broker", [{"op": "sleep", "ms": 30_000}])
        elapsed_timeout = time.monotonic() - started
        self.assertFalse(timed["ok"])
        self.assertLess(elapsed_timeout, 5.0)
        self.assertLessEqual(timed["stdout_bytes"], profiles.MAX_OUTPUT_BYTES)

        started = time.monotonic()
        flooded = run("broker", [{"op": "spam", "count": 1_000_000}])
        elapsed_flood = time.monotonic() - started
        self.assertFalse(flooded["ok"])
        self.assertTrue(flooded["output_exceeded"] or flooded["returncode"] != 0)
        self.assertLessEqual(flooded["stdout_bytes"], profiles.MAX_OUTPUT_BYTES)
        self.assertLess(elapsed_flood, 5.0)

    def test_memory_and_file_size_limits(self) -> None:
        result = run(
            "broker",
            [
                {"op": "allocate", "size": 500_000_000},
                {"op": "write_size", "path": "/scratch/too-big", "size": 1_000_000},
            ],
        )
        self.assertTrue(result["ok"], result)
        allocation, write_size = probe_map(result)
        self.assertFalse(allocation["ok"])
        self.assertIn(allocation.get("error"), {"MemoryError", "OSError"})
        self.assertFalse(write_size["ok"])

    def test_malformed_request_is_bounded_and_does_not_crash_launcher(self) -> None:
        result = launcher.run_contained(
            "broker",
            b'{"probes": [{"op": "read", "path": "/data/admin/policy.json"},]}',
            mode="unprivileged-poc",
            data_root=FIXTURES,
        )
        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["response"])
        self.assertEqual(result["response"]["error"], "malformed_request")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class CliFailClosedTests(unittest.TestCase):
    def test_cli_rejects_unknown_ambiguous_or_extra_arguments(self) -> None:
        bad = [
            [],
            ["bogus"],
            ["preflight"],
            ["preflight", "--mode", "unprivileged-poc"],
            ["preflight", "--mode", "unprivileged-poc", "--role", "broker", "--data-root", "/tmp/opencode/x"],
            ["preflight", "--mode", "production", "--role", "broker", "--role", "broker"],
            ["run", "--mode", "unprivileged-poc", "--role", "broker", "extra"],
            ["run", "--mode", "unprivileged-poc", "--role", "broker", "--data-root"],
            ["run", "--mode", "nope", "--role", "broker"],
            ["run", "--mode", "unprivileged-poc", "--role", "root"],
            ["run", "--mode", "unprivileged-poc", "--role", "broker", "--unknown", "x"],
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                with self.assertRaises(launcher.ContainmentError):
                    launcher._parse_cli(argv)

    def test_cli_error_exits_without_probing_or_running(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = launcher.main(["run", "--role", "broker"])
        self.assertEqual(rc, launcher.EXIT_ERROR)
        self.assertIn("usage:", stderr.getvalue())
