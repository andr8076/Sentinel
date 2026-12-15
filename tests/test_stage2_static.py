"""Deterministic Stage 2 static, deployment-artifact and fail-closed checks.

No host mutation and no kernel execution is required here: these tests inspect
the closed profiles, syscall tables, systemd/AppArmor templates and install
plan.  Runtime kernel evidence lives in test_stage2_containment.py.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT / "src", ROOT / "tests"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from containment import bpf, launcher, profiles  # noqa: E402

DEPLOY = ROOT / "deploy"
MANIFEST = json.loads((DEPLOY / "install-manifest.json").read_text(encoding="utf-8"))
UNIT = DEPLOY / "systemd" / "sentinel@.service"
INSTALL = DEPLOY / "install-stage2.sh"
REMOVE = DEPLOY / "remove-stage2.sh"
SECCOMP_HEADER = Path("/usr/include/asm/unistd_64.h")
if not SECCOMP_HEADER.exists():
    SECCOMP_HEADER = Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h")


class ProfileAndManifestTests(unittest.TestCase):
    def test_profiles_are_closed_and_valid(self) -> None:
        self.assertEqual(profiles.validate_profiles(), ())
        self.assertEqual(
            set(profiles.ROLES),
            {"inference", "intake", "broker", "guardian", "audit", "verify", "recovery"},
        )

    def test_manifest_matches_profiles(self) -> None:
        self.assertFalse(MANIFEST["autostart"])
        self.assertFalse(MANIFEST["live_deployed"])
        self.assertFalse(MANIFEST["production_validated"])
        self.assertEqual(set(MANIFEST["roles"]), set(profiles.ROLES))
        for role, profile in profiles.ROLES.items():
            with self.subTest(role=role):
                entry = MANIFEST["roles"][role]
                self.assertEqual(entry["account"], profile.account)
                self.assertEqual(entry["group"], profile.group)
                self.assertEqual(entry["unit"], profile.unit)
                self.assertEqual(entry["apparmor_profile"], profile.apparmor_profile)
                self.assertEqual(entry["sandbox_read_paths"], list(profile.sandbox_read_paths))
                self.assertEqual(entry["production_read_paths"], list(profile.production_read_paths))
                self.assertEqual(entry["sandbox_write_path"], profile.sandbox_write_path)
                self.assertEqual(entry["production_write_path"], profile.production_write_path)
                self.assertEqual(entry["umask"], profile.production_umask)
                self.assertFalse(entry["network"])
                self.assertFalse(entry["gpu"])
                self.assertFalse(entry["host_shell"])

    def test_accounts_groups_and_profiles_are_distinct(self) -> None:
        accounts = [profile.account for profile in profiles.ROLES.values()]
        groups = [profile.group for profile in profiles.ROLES.values()]
        apparmor = [profile.apparmor_profile for profile in profiles.ROLES.values()]
        self.assertEqual(len(set(accounts)), len(accounts))
        self.assertEqual(len(set(groups)), len(groups))
        self.assertEqual(len(set(apparmor)), len(apparmor))
        for account in accounts:
            self.assertRegex(account, r"^sentinel-[a-z]+$")

    def test_broker_is_the_only_policy_or_evidence_reader(self) -> None:
        for role, profile in profiles.ROLES.items():
            if role == "broker":
                self.assertTrue(profile.sandbox_read_paths)
                self.assertTrue(profile.production_read_paths)
            else:
                self.assertEqual(profile.sandbox_read_paths, (), role)
                self.assertEqual(profile.production_read_paths, (), role)

    def test_inference_has_no_production_or_network_or_gpu_authority(self) -> None:
        profile = profiles.ROLES["inference"]
        self.assertEqual(profile.production_read_paths, ())
        self.assertEqual(profile.production_write_path, "")
        self.assertEqual(profile.sandbox_read_paths, ())
        self.assertEqual(profile.sandbox_write_path, "/scratch")

    def test_no_production_write_path_outside_role_state(self) -> None:
        for role, profile in profiles.ROLES.items():
            if role == "inference":
                continue
            self.assertTrue(profile.production_write_path.startswith("/var/lib/sentinel/"), role)
            self.assertFalse(profile.production_write_path.startswith("/etc/"), role)

    def test_limits_are_bounded(self) -> None:
        for role, profile in profiles.ROLES.items():
            with self.subTest(role=role):
                self.assertLessEqual(profile.max_input_bytes, 16 * 1024)
                self.assertLessEqual(profile.max_output_bytes, 64 * 1024)
                self.assertLessEqual(profile.wall_timeout_s, 3.0)
                self.assertLessEqual(profile.cpu_limit_s, 2)
                self.assertLessEqual(profile.memory_limit_bytes, 128 * 1024 * 1024)
                self.assertLessEqual(profile.file_size_limit_bytes, 256 * 1024)
                self.assertLessEqual(profile.nofile_limit, 32)
                self.assertEqual(profile.nproc_limit, 1)
                self.assertLessEqual(profile.stack_limit_bytes, 16 * 1024 * 1024)


class DeploymentArtifactTests(unittest.TestCase):
    def test_unit_is_no_autostart_and_sandboxed(self) -> None:
        text = UNIT.read_text(encoding="utf-8")
        self.assertNotIn("[Install]", text)
        self.assertNotIn("WantedBy", text)
        self.assertNotIn("Alias", text)
        for directive in (
            "User=sentinel-%i",
            "Group=sentinel-%i",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "PrivateDevices=yes",
            "PrivateTmp=yes",
            "PrivateNetwork=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "RestrictSUIDSGID=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "MemoryDenyWriteExecute=yes",
            "SystemCallArchitectures=native",
            "SystemCallFilter=@system-service @mount",
            "SystemCallErrorNumber=EPERM",
            "RestrictAddressFamilies=AF_UNIX",
            "AppArmorProfile=sentinel-%i",
            "UMask=0077",
            "Restart=no",
            "WorkingDirectory=/opt/sentinel/libexec",
            "PrivateIPC=yes",
            "DeviceAllow=/dev/null rw",
            "SystemCallFilter=@system-service @mount landlock_create_ruleset landlock_add_rule landlock_restrict_self seccomp",
        ):
            self.assertIn(directive, text, directive)
        self.assertNotRegex(text, r"(?m)^\s*CapabilityBoundingSet=\S")
        self.assertNotRegex(text, r"(?m)^\s*AmbientCapabilities=\S")
        self.assertIn("ReadWritePaths=-/var/lib/sentinel/%i", text)
        self.assertIn("MemoryMax=256M", text)
        self.assertIn("TasksMax=16", text)
        self.assertIn("CPUQuota=50%", text)

    def test_install_and_remove_scripts_are_parseable_and_do_not_autostart(self) -> None:
        for script in (INSTALL, REMOVE):
            completed = subprocess.run(
                ["bash", "-n", str(script)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
        install_text = INSTALL.read_text(encoding="utf-8")
        self.assertNotRegex(install_text, r"systemctl\s+(enable|start|restart|reload-or-restart)")
        self.assertIn("systemctl daemon-reload", install_text)
        self.assertIn("chattr +i", install_text)
        self.assertIn("apparmor_parser -r", install_text)
        self.assertIn("useradd --system", install_text)
        self.assertIn("--no-create-home", install_text)
        self.assertIn("--shell /usr/sbin/nologin", install_text)
        self.assertIn("install -o root -g root -m 0444", install_text)
        self.assertIn("find /opt/sentinel/stage2-fixtures -type l", install_text)
        remove_text = REMOVE.read_text(encoding="utf-8")
        self.assertNotRegex(remove_text, r"systemctl\s+(enable|start)")
        self.assertIn("chattr -i", remove_text)
        self.assertIn("--purge-accounts", remove_text)

    def test_manifest_layout_is_root_owned_and_immutable(self) -> None:
        policy = MANIFEST["policy"]
        evidence = MANIFEST["evidence"]
        self.assertEqual(policy["owner"], "root:root")
        self.assertEqual(policy["mode"], "0444")
        self.assertTrue(policy["immutable"])
        self.assertEqual(evidence["owner"], "root:root")
        self.assertEqual(evidence["mode"], "0444")
        self.assertTrue(evidence["immutable"])
        self.assertEqual(evidence["readable_by_roles"], ["broker"])
        for item in MANIFEST["layout"]:
            if item["owner"] == "root:root":
                self.assertFalse(item["mode"].endswith("7"), item)
                self.assertFalse(item["mode"].endswith("6"), item)
        libexec = next(item for item in MANIFEST["layout"] if item["path"].endswith("/containment"))
        self.assertEqual(libexec["files_mode"], "0444")

    def test_synthetic_fixtures_contain_no_live_paths_or_symlinks(self) -> None:
        fixture_root = DEPLOY / "stage2-fixtures"
        for path in fixture_root.rglob("*"):
            self.assertFalse(path.is_symlink(), path)
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                self.assertIn("SYNTHETIC", text)
                self.assertNotIn("/etc/sudoers", text)
                self.assertNotIn("/etc/shadow", text)
        for role, entry in MANIFEST["roles"].items():
            for path in entry["sandbox_read_paths"]:
                self.assertTrue((fixture_root / path.removeprefix("/data/")).exists(), (role, path))

    def test_apparmor_profiles_are_explicit_per_role(self) -> None:
        profile_dir = DEPLOY / "apparmor"
        for role, profile in profiles.ROLES.items():
            with self.subTest(role=role):
                text = (profile_dir / profile.apparmor_profile).read_text(encoding="utf-8")
                worker = (profile_dir / profile.worker_apparmor_profile).read_text()
                self.assertIn(f"profile {profile.apparmor_profile} flags=", text)
                self.assertIn(f"change_profile -> &{profile.worker_apparmor_profile},", text)
                self.assertIn(f"profile {profile.worker_apparmor_profile} flags=", worker)
                self.assertNotIn("complain", worker)
                self.assertNotRegex(worker, r"(?m)^\s*(network|userns|change_profile|mount|capability)\b")
                self.assertNotIn("complain", text)
                self.assertNotRegex(text, r"(?m)\b(ux|Ux|px|Px)\s*,")
                self.assertNotRegex(text, r"(?m)^\s*network\s+inet")
                self.assertIn("deny /dev/dri/**", text)
                self.assertIn("deny /dev/nvidia", text)
                self.assertIn("userns,", text)
                self.assertIn("network unix,", text)
                self.assertIn("/usr/bin/python3* rix,", text)
                if role == "broker":
                    self.assertIn("/etc/sentinel/policy/policy.json r,", text)
                    self.assertIn("/data/evidence/** r,", worker)
                else:
                    self.assertIn("deny /data/** rwklx,", worker)
                    self.assertIn("deny /etc/sentinel/policy/** rwklx,", text)
                if role == "inference":
                    self.assertNotRegex(text, r"(?m)^\s*/var/lib/sentinel/[^ ]+\s+rwk,")
                    self.assertNotIn("/var/lib/sentinel/inference/", worker)

    def test_vm_gate_is_a_real_disposable_vm_harness(self) -> None:
        host_script = DEPLOY / "vm" / "stage2-vm-gate.sh"
        guest_script = DEPLOY / "vm" / "in-vm-gate.sh"
        for script in (host_script, guest_script):
            self.assertTrue(script.is_file(), script)
            self.assertTrue(os.access(script, os.X_OK), script)
            completed = subprocess.run(
                ["bash", "-n", str(script)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
        host_text = host_script.read_text(encoding="utf-8")
        self.assertIn("systemd-vmspawn", host_text)
        self.assertIn("--ephemeral", host_text)
        self.assertIn("--apply", host_text)
        self.assertIn("qemu", host_text)
        self.assertNotRegex(host_text, r"(?m)^\s*systemd-nspawn\b")
        guest_text = guest_script.read_text(encoding="utf-8")
        self.assertIn("systemd-detect-virt --vm", guest_text)
        self.assertIn("systemd-detect-virt --container", guest_text)
        self.assertIn("sentinel@$role.service", guest_text)
        self.assertIn("systemctl start --wait", guest_text)
        self.assertIn("systemd-analyze verify", guest_text)
        self.assertIn("STAGE2-GATE-PASS", guest_text)

    def test_installation_manifest_sources_exist(self) -> None:
        for source in MANIFEST["sources"].values():
            if isinstance(source, str) and not source.startswith("/"):
                self.assertTrue((ROOT / source).exists(), source)
        self.assertTrue((DEPLOY / "stage2-fixtures").is_dir())
        for name in ("__init__.py", "bpf.py", "entry.py", "launcher.py", "profiles.py", "worker.py"):
            self.assertTrue((ROOT / "src" / "containment" / name).is_file(), name)


class SyscallPolicyTests(unittest.TestCase):
    def test_table_matches_authoritative_x86_64_header(self) -> None:
        if not SECCOMP_HEADER.exists():
            self.skipTest("x86_64 syscall header unavailable")
        text = SECCOMP_HEADER.read_text(encoding="utf-8")
        authoritative = {
            match.group(1): int(match.group(2))
            for match in re.finditer(r"#define __NR_(\w+)\s+(\d+)", text)
        }
        for name, number in bpf.SYSCALLS_X86_64.items():
            self.assertEqual(number, authoritative.get(name), name)
        self.assertEqual(len(set(bpf.SYSCALLS_X86_64.values())), len(bpf.SYSCALLS_X86_64))

    def test_dangerous_syscalls_are_absent_or_stacked_denied(self) -> None:
        allowed = set(bpf.ALLOWED_SYSCALLS)
        denied = set(bpf.STACKED_DENY_SYSCALLS)
        for name in bpf.DANGEROUS_SYSCALLS:
            self.assertFalse(name in allowed, f"dangerous syscall allowed in first filter: {name}")
            self.assertIn(name, denied, f"dangerous syscall not stacked-denied: {name}")
        self.assertNotIn("execveat", allowed)
        self.assertIn("execve", allowed)  # bwrap needs it before entry stacks the denylist
        self.assertIn("execve", denied)
        for name in ("socket", "connect", "ptrace", "mount", "unshare", "clone", "fork", "setuid", "capset"):
            self.assertNotIn(name, allowed)
            self.assertIn(name, denied)
        for name in ("landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self", "prctl"):
            self.assertIn(name, allowed)

    def test_bpf_program_layout_and_errors(self) -> None:
        with self.assertRaises(ValueError):
            bpf.build_allowlist_bpf(())
        with self.assertRaises(ValueError):
            bpf.build_allowlist_bpf(("openat", "openat"))
        with self.assertRaises(ValueError):
            bpf.build_denylist_bpf(())
        with self.assertRaises(ValueError):
            bpf.build_allowlist_bpf(("openat",), deny_errno=-1)
        program = bpf.build_allowlist_bpf(("read", "write", "close"))
        self.assertEqual(len(program), (2 * 3 + 5) * 8)
        denied = bpf.build_denylist_bpf(("execve", "socket"))
        self.assertEqual(len(denied), (1 + 2 * 2 + 1) * 8)

    def test_preflight_rechecks_all_mandatory_controls(self) -> None:
        info = launcher.probe_platform()
        cases = {
            "seccomp": dataclasses.replace(info, seccomp_available=False),
            "landlock": dataclasses.replace(info, landlock_abi=0),
            "userns": dataclasses.replace(info, userns_available=False),
            "bwrap": dataclasses.replace(info, bwrap_path="", bwrap_version=(), bwrap_options=frozenset()),
            "runtime": dataclasses.replace(info, runtime_issues=("missing runtime",)),
        }
        for label, changed in cases.items():
            with self.subTest(label=label):
                report = launcher.evaluate_preflight("broker", "unprivileged-poc", changed)
                self.assertFalse(report["ok"], label)
                self.assertTrue(report["failures"], label)

    @patch("grp.getgrnam")
    @patch("pwd.getpwnam")
    def test_production_preflight_requires_nnp_caps_nonroot_and_enforce(self, user, group) -> None:
        user.return_value.pw_uid = user.return_value.pw_gid = 1000
        user.return_value.pw_dir = "/nonexistent"
        user.return_value.pw_shell = "/usr/sbin/nologin"
        group.return_value.gr_gid = 1000
        group.return_value.gr_mem = []
        base = launcher.probe_platform()
        complete = dataclasses.replace(
            base,
            euid=1000, real_uid=1000, effective_uid=1000, saved_uid=1000,
            real_gid=1000, effective_gid=1000, saved_gid=1000, groups=(1000,),
            identity_issues=(), apparmor_current_label="sentinel-broker",
            apparmor_current_mode="enforce",
            no_new_privs=True,
            caps_zero=True,
            active_mac="apparmor",
            apparmor_enabled=True,
            apparmor_profiles=("sentinel-broker",),
            apparmor_enforcing_profiles=("sentinel-broker",),
        )
        report = launcher.evaluate_preflight("broker", "production", complete, layout_issues=())
        self.assertTrue(report["ok"], report["failures"])
        self.assertTrue(report["preflight_ok"])
        self.assertIs(report["production_ready"], False)
        self.assertIs(report["deployment_ready"], False)
        self.assertIs(report["vm_validated"], False)
        for label, changed in (
            ("root", dataclasses.replace(complete, euid=0)),
            ("nnp", dataclasses.replace(complete, no_new_privs=False)),
            ("caps", dataclasses.replace(complete, caps_zero=False)),
            ("complain", dataclasses.replace(complete, apparmor_current_mode="complain")),
            ("wrong-role", dataclasses.replace(complete, apparmor_current_label="sentinel-audit")),
            ("extra-group", dataclasses.replace(complete, groups=(1000, 998))),
            ("saved-root", dataclasses.replace(complete, saved_uid=0)),
            ("layout", complete),
        ):
            with self.subTest(label=label):
                issues = ("injected layout failure",) if label == "layout" else ()
                result = launcher.evaluate_preflight("broker", "production", changed, layout_issues=issues)
                self.assertFalse(result["ok"], label)
                self.assertFalse(result["production_ready"], label)

    def test_production_preflight_reports_incomplete_on_this_host(self) -> None:
        report = launcher.evaluate_preflight("broker", "production", launcher.probe_platform())
        self.assertFalse(report["ok"])
        self.assertFalse(report["production_ready"])
        self.assertTrue(any("AppArmor" in failure for failure in report["failures"]))


class DocumentationAccuracyTests(unittest.TestCase):
    def test_containment_doc_states_hosted_validation_and_limitations(self) -> None:
        text = (ROOT / "docs" / "containment.md").read_text(encoding="utf-8").lower()
        for required in (
            "production gate passed on ubuntu 24.04",
            "unprivileged",
            "not production",
            "disposable vm",
            "landlock",
            "seccomp",
            "apparmor",
            "gpu",
            "kernel",
            "stage 3",
            "install",
            "remove",
        ):
            self.assertIn(required, text)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        readme_flat = re.sub(r"\s+", " ", readme)
        self.assertIn("docs/containment.md", readme)
        self.assertIn("production gate passed on ubuntu 24.04", readme_flat.lower())
        threat = re.sub(r"\s+", " ", (ROOT / "docs" / "threat_model.md").read_text(encoding="utf-8"))
        self.assertIn("Stage 2 containment", threat)
        self.assertIn("production gate passed on ubuntu 24.04", threat.lower())
        roadmap = re.sub(r"\s+", " ", (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8"))
        self.assertIn("production gate passed on ubuntu 24.04", roadmap.lower())
        self.assertNotIn("Tamper-evident audit", readme)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
