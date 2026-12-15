"""Static guard: the package has no surface capable of live host mutation or network access.

The source under ``src/sentinel`` is parsed (never imported) and checked for
process execution, network, credential, signal, file-mutation and dynamic-code
primitives.  This is a trip-wire, not a sandbox: the real enforcement for the
future host integration is documented in docs/threat_model.md.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unittest  # noqa: E402

import sentinel_test_support as support  # noqa: E402,F401

PACKAGE_DIR = support.ROOT / "src" / "sentinel"

FORBIDDEN_MODULES = {
    "subprocess", "ctypes", "socket", "shutil", "multiprocessing", "signal", "pwd", "grp", "pty",
    "resource", "http", "urllib", "xml", "pickle", "marshal", "asyncio", "select", "selectors",
    "ssl", "ftplib", "smtplib", "telnetlib", "socketserver", "curses", "sqlite3", "dbm",
}
WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_EXCL"}
OS_MUTATORS = {
    "system", "popen", "remove", "unlink", "rename", "renames", "rmdir", "mkdir", "makedirs", "removedirs",
    "chmod", "chown", "lchown", "kill", "killpg", "setuid", "setgid", "seteuid", "setegid", "setgroups",
    "symlink", "link", "truncate", "utime", "execv", "execve", "execvp", "execl", "execle", "execlp",
    "spawnv", "spawnve", "spawnl", "spawnle", "posix_spawn", "startfile", "putenv", "unsetenv",
    "chdir", "fchdir", "register_at_fork", "sched_setscheduler", "nice", "setpriority", "mount",
}
PATH_MUTATORS = {"write_text", "write_bytes", "mkdir", "unlink", "touch", "rename", "replace", "symlink_to", "chmod", "rmdir", "hardlink_to"}
DYNAMIC_CODE = {"eval", "exec", "compile", "__import__", "input", "breakpoint", "globals", "locals"}


def source_files() -> list[Path]:
    return sorted(PACKAGE_DIR.glob("*.py"))


class NoLiveExecutionSurfaceTests(unittest.TestCase):
    def test_package_sources_are_present(self) -> None:
        names = {path.name for path in source_files()}
        self.assertTrue({"broker.py", "cli.py", "policy.py", "schema.py", "trust.py"} <= names)

    def test_no_forbidden_module_is_imported(self) -> None:
        for path in source_files():
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_MODULES, f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], FORBIDDEN_MODULES, f"{path.name}: from {node.module}")

    def test_no_dynamic_code_or_interpreter_escapes(self) -> None:
        for path in source_files():
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, DYNAMIC_CODE, f"{path.name}: {node.func.id}()")

    def test_files_are_only_opened_read_only(self) -> None:
        opens = 0
        for path in source_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            constants = {
                target.id: node.value
                for node in tree.body
                if isinstance(node, ast.Assign)
                for target in node.targets
                if isinstance(target, ast.Name)
            }
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Name) and node.func.id == "open":
                    opens += 1
                    mode = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        mode = node.args[1].value
                    for keyword in node.keywords:
                        if keyword.arg == "mode":
                            mode = keyword.value.value if isinstance(keyword.value, ast.Constant) else None
                    self.assertIn(mode, ("r", "rb"), f"{path.name}: open() with mode {mode!r}")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "open" and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    opens += 1
                    flag_nodes = []
                    for argument in node.args:
                        while isinstance(argument, ast.Name) and argument.id in constants:
                            argument = constants[argument.id]
                        flag_nodes.append(argument)
                    flags = {
                        child.attr
                        for argument in flag_nodes
                        for child in ast.walk(argument)
                        if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name) and child.value.id == "os"
                    }
                    self.assertIn("O_RDONLY", flags, f"{path.name}: os.open without O_RDONLY")
                    self.assertFalse(flags & WRITE_FLAGS, f"{path.name}: os.open with write flags {flags & WRITE_FLAGS}")
                    self.assertIn("O_NOFOLLOW", flags, f"{path.name}: os.open without O_NOFOLLOW")
        self.assertGreaterEqual(opens, 1)

    def test_no_os_or_path_mutation_apis(self) -> None:
        for path in source_files():
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
                if isinstance(node, ast.Attribute):
                    if isinstance(node.value, ast.Name) and node.value.id == "os":
                        self.assertNotIn(node.attr, OS_MUTATORS, f"{path.name}: os.{node.attr}")
                        self.assertNotIn(node.attr, WRITE_FLAGS, f"{path.name}: os.{node.attr}")
                    self.assertNotIn(node.attr, PATH_MUTATORS, f"{path.name}: .{node.attr}()")

    def test_cli_has_no_path_arguments(self) -> None:
        # The CLI accepts fixture *names* only; there is no option that takes a filesystem path.
        tree = ast.parse((PACKAGE_DIR / "cli.py").read_text(encoding="utf-8"))
        usage = next(
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "USAGE" for t in node.targets)
        )
        self.assertIsInstance(usage, ast.Constant)
        self.assertNotIn("--path", usage.value)
        self.assertNotIn("--file", usage.value)
        self.assertIn("evaluate NAME.json", usage.value)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
