"""Classic BPF seccomp program builders for the Stage 2 prototype.

The launcher compiles an explicit x86_64 syscall allowlist for the first
filter installed by bubblewrap.  The in-sandbox entry script then stacks a
small deny filter that removes ``execve``/``execveat`` (which bubblewrap
itself needed to launch Python) and other escalation primitives.  There is no
libseccomp Python dependency; only the standard library is used.
"""
from __future__ import annotations

import errno
import struct

# x86_64 Linux syscall numbers (unistd_64.h).  Keep this table deliberately
# small: every name used by a filter or a static test must be explicit here.
SYSCALLS_X86_64: dict[str, int] = {
    "read": 0,
    "write": 1,
    "open": 2,
    "close": 3,
    "stat": 4,
    "fstat": 5,
    "lstat": 6,
    "poll": 7,
    "lseek": 8,
    "mmap": 9,
    "mprotect": 10,
    "munmap": 11,
    "brk": 12,
    "rt_sigaction": 13,
    "rt_sigprocmask": 14,
    "rt_sigreturn": 15,
    "ioctl": 16,
    "pread64": 17,
    "pwrite64": 18,
    "readv": 19,
    "writev": 20,
    "access": 21,
    "pipe": 22,
    "select": 23,
    "sched_yield": 24,
    "mremap": 25,
    "madvise": 28,
    "dup": 32,
    "dup2": 33,
    "nanosleep": 35,
    "getpid": 39,
    "socket": 41,
    "connect": 42,
    "accept": 43,
    "sendto": 44,
    "recvfrom": 45,
    "sendmsg": 46,
    "recvmsg": 47,
    "shutdown": 48,
    "bind": 49,
    "listen": 50,
    "getsockname": 51,
    "getpeername": 52,
    "socketpair": 53,
    "setsockopt": 54,
    "getsockopt": 55,
    "clone": 56,
    "fork": 57,
    "vfork": 58,
    "execve": 59,
    "exit": 60,
    "wait4": 61,
    "kill": 62,
    "uname": 63,
    "fcntl": 72,
    "flock": 73,
    "fsync": 74,
    "fdatasync": 75,
    "truncate": 76,
    "ftruncate": 77,
    "getdents": 78,
    "getcwd": 79,
    "chdir": 80,
    "fchdir": 81,
    "rename": 82,
    "mkdir": 83,
    "rmdir": 84,
    "link": 86,
    "unlink": 87,
    "symlink": 88,
    "readlink": 89,
    "chmod": 90,
    "fchmod": 91,
    "chown": 92,
    "fchown": 93,
    "lchown": 94,
    "umask": 95,
    "gettimeofday": 96,
    "getrlimit": 97,
    "getrusage": 98,
    "sysinfo": 99,
    "ptrace": 101,
    "getuid": 102,
    "syslog": 103,
    "getgid": 104,
    "setuid": 105,
    "setgid": 106,
    "geteuid": 107,
    "getegid": 108,
    "getppid": 110,
    "setreuid": 113,
    "setregid": 114,
    "getgroups": 115,
    "setgroups": 116,
    "setresuid": 117,
    "setresgid": 119,
    "capget": 125,
    "capset": 126,
    "sigaltstack": 131,
    "statfs": 137,
    "fstatfs": 138,
    "pivot_root": 155,
    "prctl": 157,
    "arch_prctl": 158,
    "chroot": 161,
    "sync": 162,
    "acct": 163,
    "mount": 165,
    "umount2": 166,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "init_module": 175,
    "delete_module": 176,
    "gettid": 186,
    "tkill": 200,
    "set_tid_address": 218,
    "futex": 202,
    "sched_getaffinity": 204,
    "getdents64": 217,
    "epoll_wait": 232,
    "epoll_ctl": 233,
    "tgkill": 234,
    "utimes": 235,
    "clock_gettime": 228,
    "clock_getres": 229,
    "clock_nanosleep": 230,
    "exit_group": 231,
    "kexec_load": 246,
    "add_key": 248,
    "request_key": 249,
    "keyctl": 250,
    "openat": 257,
    "mkdirat": 258,
    "fchownat": 260,
    "newfstatat": 262,
    "unlinkat": 263,
    "renameat": 264,
    "linkat": 265,
    "symlinkat": 266,
    "readlinkat": 267,
    "fchmodat": 268,
    "faccessat": 269,
    "pselect6": 270,
    "ppoll": 271,
    "unshare": 272,
    "get_robust_list": 274,
    "set_robust_list": 273,
    "utimensat": 280,
    "fallocate": 285,
    "accept4": 288,
    "eventfd2": 290,
    "epoll_create1": 291,
    "dup3": 292,
    "pipe2": 293,
    "perf_event_open": 298,
    "prlimit64": 302,
    "name_to_handle_at": 303,
    "open_by_handle_at": 304,
    "setns": 308,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "kcmp": 312,
    "finit_module": 313,
    "renameat2": 316,
    "seccomp": 317,
    "getrandom": 318,
    "memfd_create": 319,
    "bpf": 321,
    "execveat": 322,
    "copy_file_range": 326,
    "statx": 332,
    "rseq": 334,
    "io_uring_setup": 425,
    "pidfd_open": 434,
    "clone3": 435,
    "close_range": 436,
    "openat2": 437,
    "faccessat2": 439,
    "landlock_create_ruleset": 444,
    "landlock_add_rule": 445,
    "landlock_restrict_self": 446,
    "fchmodat2": 452,
}

# The dictionary above must not contain duplicate numeric syscalls.
assert len(set(SYSCALLS_X86_64.values())) == len(SYSCALLS_X86_64)

BPF_LD_W_ABS = 0x20
BPF_JMP_JEQ_K = 0x15
BPF_RET_K = 0x06
BPF_RET_ALLOW = 0x7FFF0000
BPF_RET_KILL_PROCESS = 0x80000000
BPF_RET_ERRNO = 0x00050000
AUDIT_ARCH_X86_64 = 0xC000003E
SECCOMP_DATA_NR_OFFSET = 0
SECCOMP_DATA_ARCH_OFFSET = 4


def _insn(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k & 0xFFFFFFFF)


def _nr(name: str) -> int:
    try:
        return SYSCALLS_X86_64[name]
    except KeyError as exc:
        raise ValueError(f"unknown syscall name: {name}") from exc


def build_allowlist_bpf(allowed_names: tuple[str, ...] | list[str], *, deny_errno: int = errno.EPERM) -> bytes:
    """Return raw sock_filter bytes: x86_64 allowlist, otherwise ERRNO."""
    if type(deny_errno) is not int or not (0 <= deny_errno <= 0xFFFF):
        raise ValueError("invalid errno")
    numbers = [_nr(name) for name in allowed_names]
    if len(numbers) != len(set(numbers)):
        raise ValueError("duplicate syscall in allowlist")
    if not numbers:
        raise ValueError("empty syscall allowlist")
    pairs = len(numbers)
    # Layout:
    #   0: LD arch
    #   1: JEQ arch jt=0 jf=(2*pairs+2) -> kill
    #   2: LD nr
    #   3..: pairs of JEQ nr / RET ALLOW
    #   end: RET ERRNO
    #   end+1: RET KILL_PROCESS (wrong architecture)
    jf_to_kill = 2 * pairs + 2
    out = bytearray()
    out += _insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH_OFFSET)
    out += _insn(BPF_JMP_JEQ_K, 0, jf_to_kill, AUDIT_ARCH_X86_64)
    out += _insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFFSET)
    for number in numbers:
        out += _insn(BPF_JMP_JEQ_K, 0, 1, number)
        out += _insn(BPF_RET_K, 0, 0, BPF_RET_ALLOW)
    out += _insn(BPF_RET_K, 0, 0, BPF_RET_ERRNO | deny_errno)
    out += _insn(BPF_RET_K, 0, 0, BPF_RET_KILL_PROCESS)
    return bytes(out)


def build_denylist_bpf(denied_names: tuple[str, ...] | list[str], *, deny_errno: int = errno.EPERM) -> bytes:
    """Return raw sock_filter bytes denying listed syscalls and allowing others."""
    if type(deny_errno) is not int or not (0 <= deny_errno <= 0xFFFF):
        raise ValueError("invalid errno")
    numbers = [_nr(name) for name in denied_names]
    if len(numbers) != len(set(numbers)):
        raise ValueError("duplicate syscall in denylist")
    if not numbers:
        raise ValueError("empty syscall denylist")
    out = bytearray()
    out += _insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR_OFFSET)
    for number in numbers:
        out += _insn(BPF_JMP_JEQ_K, 0, 1, number)
        out += _insn(BPF_RET_K, 0, 0, BPF_RET_ERRNO | deny_errno)
    out += _insn(BPF_RET_K, 0, 0, BPF_RET_ALLOW)
    return bytes(out)


# The first filter must allow execve because bubblewrap installs it before
# exec'ing the fixed Python entry point.  Everything not listed is denied
# with EPERM, including all sockets, ptrace, mount, namespace changes, module
# loading, privilege changes, fork/clone and file metadata mutation.
ALLOWED_SYSCALLS: tuple[str, ...] = (
    "read",
    "write",
    "close",
    "stat",
    "fstat",
    "lstat",
    "newfstatat",
    "statx",
    "lseek",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "mremap",
    "madvise",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "ioctl",
    "open",
    "openat",
    "openat2",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "fcntl",
    "flock",
    "fsync",
    "fdatasync",
    "getdents",
    "getdents64",
    "readlink",
    "readlinkat",
    "getcwd",
    "chdir",
    "fchdir",
    "umask",
    "rename",
    "renameat",
    "renameat2",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlink",
    "unlinkat",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "truncate",
    "ftruncate",
    "pipe",
    "pipe2",
    "dup",
    "dup2",
    "dup3",
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getgroups",
    "uname",
    "sysinfo",
    "arch_prctl",
    "set_tid_address",
    "set_robust_list",
    "get_robust_list",
    "rseq",
    "prlimit64",
    "getrlimit",
    "getrusage",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "getrandom",
    "futex",
    "sched_yield",
    "sched_getaffinity",
    "poll",
    "ppoll",
    "pselect6",
    "select",
    "prctl",
    "exit",
    "exit_group",
    "execve",
    "wait4",
    "landlock_create_ruleset",
    "landlock_add_rule",
    "landlock_restrict_self",
    # Probe-only read operations on files the LSM/mount namespace allows.
    "statfs",
    "fstatfs",
)

# Stacked by the entry script after bubblewrap has launched Python.  It is
# intentionally a denylist so future normal syscalls are not accidentally
# needed twice, while exec/fork/privilege/net syscalls are always closed.
STACKED_DENY_SYSCALLS: tuple[str, ...] = (
    "execve",
    "execveat",
    "fork",
    "vfork",
    "clone",
    "clone3",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "socket",
    "connect",
    "accept",
    "accept4",
    "bind",
    "listen",
    "socketpair",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "setsockopt",
    "getsockopt",
    "shutdown",
    "kill",
    "tkill",
    "tgkill",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "setgroups",
    "capset",
    "keyctl",
    "add_key",
    "request_key",
    "bpf",
    "perf_event_open",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "reboot",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "lchown",
    "fchownat",
    "memfd_create",
    "seccomp",
    "pidfd_open",
    "close_range",
    "swapon",
    "swapoff",
    "acct",
    "syslog",
    "open_by_handle_at",
    "name_to_handle_at",
    "io_uring_setup",
)

# Explicitly forbidden by tests and by the containment threat model.
DANGEROUS_SYSCALLS: tuple[str, ...] = (
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "socketpair",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "setsockopt",
    "getsockopt",
    "shutdown",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "clone",
    "clone3",
    "fork",
    "vfork",
    "execveat",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "setgroups",
    "capset",
    "keyctl",
    "add_key",
    "request_key",
    "bpf",
    "perf_event_open",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    "syslog",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "lchown",
    "fchownat",
    "memfd_create",
    "open_by_handle_at",
    "name_to_handle_at",
    "io_uring_setup",
)
