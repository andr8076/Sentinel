# Sentinel — Stage 2 Containment

Status: **production gate passed on Ubuntu 24.04** in [GitHub run 49638465760](https://github.com/andr8076/Sentinel/actions/runs/49638465760). All seven roles ran inside a disposable hosted VM. This validates the tested configuration only.

Production keeps ProtectKernelTunables and ProtectKernelLogs enabled. Bubblewrap
uses the worker as PID 1 and binds individual task files instead of mounting
procfs. The trusted entry stacks the role-specific AppArmor profile through
attr/current before Landlock seals write access. Both profiles must enforce.
Namespace creation is denied by the seccomp allowlist and worker AppArmor
profile. Entry requires unshare(CLONE_NEWUSER) to fail with EPERM.
The unprivileged proof retains Bubblewrap's native namespace switches.

Stage 1 remains simulation-only. Stage 2 does not add a repair
executor, host observation, network service, model integration or GPU access.

> The unprivileged bubblewrap proof demonstrates kernel controls on this host.
> It is **not** production account/role separation and must never be reported as
> such. The production gate requires the disposable-VM harness below.

## 1. Purpose and threat boundary

Stage 2 answers one question: *if untrusted bytes are interpreted by a fixed
test payload, what can that payload do to the machine?* The answer is limited
to a synthetic fixture tree and a private scratch tmpfs. The threat model
starts at the in-sandbox worker; the launcher is trusted code selected by the
operator, not by a request.

Trusted:

- the fixed launcher (`src/containment/launcher.py`) and the fixed in-sandbox
  entry/worker files, mounted read-only from the trusted installation;
- the hard-coded role profiles in `src/containment/profiles.py`;
- the root-owned installation, policy/evidence files and resource limits;
- the operator-supplied synthetic data root and the VM/rootfs itself.

Untrusted:

- every byte of a request (stdin), all probe output, the contents of synthetic
  fixture files, and anything inside the scratch directory;
- any future model output, observation or generated code.

The request cannot choose the role, executable, mounts, inherited descriptors,
environment, policy, limits or seccomp program. It can only select from the
closed probe vocabulary in `worker.py` after all restrictions are active.

## 2. Role and access matrix

Roles are separate names, accounts and AppArmor profiles. Stage 2 grants them
no host authority beyond their synthetic spool/scratch. Inference has no
authority, no host shell/IPC/network and **no GPU access** in Stage 2; GPU
isolation is Stage 7.

| Role | Account | Production read | Production write | Network | GPU | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| inference | `sentinel-inference` | none | none | no | no | proposal producer only; no host authority |
| intake | `sentinel-intake` | none | `/var/lib/sentinel/intake` | no | no | bounded untrusted intake |
| broker | `sentinel-broker` | `/etc/sentinel/policy/policy.json`, `/etc/sentinel/policy/approvals.json`, `/etc/sentinel/evidence` | `/var/lib/sentinel/broker` | no | no | only role that may read policy/evidence |
| guardian | `sentinel-guardian` | none | `/var/lib/sentinel/guardian` | no | no | veto channel; no policy read |
| audit | `sentinel-audit` | none | `/var/lib/sentinel/audit` | no | no | future durable audit owner (Stage 3/4) |
| verify | `sentinel-verify` | none | `/var/lib/sentinel/verify` | no | no | independent verifier placeholder |
| recovery | `sentinel-recovery` | none | `/var/lib/sentinel/recovery` | no | no | recovery placeholder (Stage 3) |

Inside the proof every role gets read-only `/usr`, read-only trusted runtime,
read-only `/data` and a private `tmpfs` `/scratch`; Landlock and the role
profile decide what in `/data` is readable. Only the broker profile grants the
synthetic policy and evidence paths.

## 3. Kernel controls in the unprivileged proof

The launcher preflight fails closed unless *all* of these are present:

- x86_64 and the fixed syscall table;
- seccomp filter mode with `allow`/`errno` actions;
- Landlock ABI >= 3 (ABI 11 was observed on the build host);
- unprivileged user namespaces and the fixed `/usr/bin/bwrap` (0.13.1 here,
  required options checked from `bwrap --help`);
- root-owned, non-writable Python and required system libraries;
- a non-root launcher for `unprivileged-poc` mode.

Production preflight additionally requires the production launcher itself to
have `NoNewPrivs=1`, every capability set empty, a non-root euid, and the
role's AppArmor profile loaded in **enforce** mode (a complain profile is not
accepted). The systemd template supplies these through
`NoNewPrivileges=yes`, `CapabilityBoundingSet=` and `AppArmorProfile=`.

The fixed bubblewrap invocation uses:

```
--unshare-all --unshare-user --unshare-net --unshare-pid --unshare-ipc
--unshare-uts --unshare-cgroup --cap-drop ALL --disable-userns
--assert-userns-disabled --die-with-parent --new-session --clearenv
```

It binds only the fixed Python runtime, required libraries, the trusted
runtime files, the read-only synthetic `/data` tree and a size-bounded
`tmpfs` `/scratch`; `/proc` is a private procfs and `/dev` a minimal bwrap
devfs. Environment variables are a fixed allowlist. Four memfds carry the
seccomp program, entry, worker and profile JSON, so no writable path supplies
executable code.

Inside the sandbox, in this order:

1. verify `NoNewPrivs=1`, `Seccomp=2`, at least one filter and all capability
   sets zero (and reject uid 0);
2. close every inherited descriptor above stderr;
3. read the fixed trusted runtime files with `O_NOFOLLOW`;
4. apply `RLIMIT_CORE=0`, `CPU=2s`, `AS=128 MiB`, `FSIZE=256 KiB`,
   `NOFILE=32`, `NPROC=1`, `STACK=16 MiB`;
5. apply a Landlock ruleset handling bits 0..14: read/execute denied by
   default; read-only `/usr`, `/sentinel/runtime`, `/proc`, selected
   `/dev/{null,zero,random,urandom}` and role-specific `/data` paths; write,
   create, remove, symlink, refer and truncate only under `/scratch`, with
   `EXECUTE` never granted and device/socket/FIFO creation never granted;
6. stack a second seccomp denylist removing `execve`/`execveat`, fork/clone,
   ptrace/process_vm/kcmp, socket/connect/send/recv, mount/umount/pivot/chroot,
   namespace changes, uid/gid/capset, module/kexec/reboot/swap, keyring/BPF/perf,
   chmod/chown/xattr and similar escalation primitives;
7. only then compile and run the fixed worker.

The first seccomp filter is an allowlist for the minimal Python runtime plus
the entry script's Landlock/prctl calls; it omits sockets, ptrace, process
creation, privilege changes, mount, namespace changes, modules and BPF. The
stacked filter makes exec/fork/network/etc. unavailable even to the worker.

The launcher bounds input at 16 KiB, output at 64 KiB and wall time at 2.5 s,
uses pipes with `close_fds`/`pass_fds`, and kills the whole process group on
timeout or output excess. The worker bounds request/response JSON, probe count
and path/content sizes. Audit/replay memory remains in-process and bounded by
the Stage 1 design; durable bounded audit and cross-process replay are Stage 3–4,
not Stage 2 deliverables.

## 4. Production artifacts (static plan only)

`deploy/` contains the installation plan, not a deployment:

- `deploy/install-manifest.json` — roles, accounts, paths, modes, ownership,
  immutable policy/evidence, unit directives, no autostart;
- `deploy/systemd/sentinel@.service` — one template, no `[Install]` section,
  `User=sentinel-%i`, `NoNewPrivileges`, empty capability sets, strict
  filesystem/device/network/namespace isolation, syscall restrictions, cgroup
  limits and `AppArmorProfile=sentinel-%i`;
- `deploy/apparmor/sentinel-*` — explicit per-role AppArmor design profiles;
  they are **not loaded or validated on the build host** (AppArmor disabled).
  They allow only the runtime, the role's read paths and a private scratch;
  `userns` and `network unix` are present solely for bubblewrap setup and the
  worker's stacked seccomp still removes all socket/namespace calls;
- `deploy/install-stage2.sh` / `deploy/remove-stage2.sh` — root-owned install
  and removal scripts. The install script requires active AppArmor and
  Landlock, creates system accounts with no login/home, installs `0444`
  immutable policy/evidence and all libexec files `0444` under root-owned
  `0555` directories, loads the profiles, and runs `systemctl daemon-reload`.
  It never enables or starts a service. Removal releases immutable bits first
  and only removes spools/accounts with explicit flags;
- `deploy/stage2-fixtures/` — synthetic, non-sensitive fixtures only. Nothing
  here is a real policy, approval, evidence or recovery point;
- `deploy/vm/stage2-vm-gate.sh` / `deploy/vm/in-vm-gate.sh` — host-side
  disposable-VM launcher and in-guest gate. The host wrapper requires
  `systemd-vmspawn` and qemu; the guest gate starts the real
  `sentinel@<role>.service` template rather than only checking its text.

The launcher cannot certify deployment readiness. The hosted check validates
the installed services on a disposable GitHub VM. It runs the guest gate
directly and does not exercise the optional local vmspawn wrapper.

The [combined run](https://github.com/andr8076/Sentinel/actions/runs/49639402909)
also ran all 270 regression tests. Only after the seven-role check passes,
the standalone tests temporarily load an Ubuntu user-namespace exception
for the root-owned pinned Bubblewrap binary on that disposable VM. This
profile is removed after testing and is never part of the installed policy.
The launcher needs namespace bootstrap permissions including netlink for
loopback setup. Its host capability sets remain empty. The worker has no
network permission and both syscall filters reject namespace creation.

## 5. Disposable-VM production gate

A full account/systemd/AppArmor separation cannot be validated on this host
without root, live account changes and enabling an LSM. Do **not** run these
commands on the host.

Prerequisites inside a disposable VM image: systemd, AppArmor enabled at boot,
Landlock, seccomp, util-linux, Python 3, bubblewrap, the AppArmor tools
(`apparmor_parser`) and `systemd-analyze`. The VM must be disposable; the harness boots it ephemerally
so guest writes are discarded. Only the small host result directory bound at
`/var/tmp` survives, so the in-guest verdict can be read.

```sh
# On the host, only after building a disposable VM root directory:
sudo deploy/vm/stage2-vm-gate.sh --rootfs /var/tmp/sentinel-stage2-vm --apply

# Or with a disposable disk image (and an explicit kernel/initrd if needed):
sudo deploy/vm/stage2-vm-gate.sh --image /var/tmp/sentinel-stage2.qcow2 --apply
```

The host wrapper boots the target **ephemerally** with
`systemd-vmspawn --ephemeral`, bind-mounts this repository read-only at `/mnt`,
and bind-mounts a small host result directory at `/var/tmp` so the in-guest
gate can return its verdict. It accepts either `--rootfs DIR` or `--image
FILE`; a directory rootfs may need `--linux`/`--initrd` supplied by the caller.
The in-guest gate refuses to run if `systemd-detect-virt` reports a container
rather than a VM. `deploy/vm/in-vm-gate.sh` then:

1. refuses if AppArmor, Landlock, seccomp, systemd or the AppArmor tools are
   missing, or if the host is a container;
2. runs `deploy/install-stage2.sh` and verifies accounts have `/usr/sbin/nologin`
   shells, profiles are loaded in **enforce** mode, units are **not enabled**,
   and policy/evidence are root-owned `0444` immutable;
3. runs `systemd-analyze verify` on the template;
4. starts the actual `sentinel@<role>.service` template for every role, with a
   temporary drop-in that supplies a fixed stdin request, so the real systemd
   sandbox, `AppArmorProfile=`, dedicated account and cgroup limits are
   exercised. Broker must read synthetic policy/evidence; every other role must
   be denied; all roles must be denied audit reads, policy writes, host paths,
   devices, sockets, ptrace, privilege/module/exec/fork attempts; scratch
   writes must work; capability sets must be empty, `NoNewPrivs=1`, two seccomp
   filters, only descriptors 0/1/2, the fixed environment and the expected
   rlimits must be visible;
5. exits nonzero on any failure, writes `STAGE2-GATE-PASS` only on success, and
   prints the versions needed for the report.

If this gate has not been run, the production part of Stage 2 is **incomplete**.
The unprivileged proof still provides real kernel evidence, but not production
enforcement.

## 6. Running the proof and tests

```sh
# preflight only (exit 0 = proof prerequisites present; production_ready=false)
PYTHONPATH=src python3 -m containment.launcher preflight \
  --mode unprivileged-poc --role broker

# fixed probe request over stdin; request bytes cannot select any launcher option
printf '%s' '{"probes":[{"op":"read","path":"/data/admin/policy.json"}]}' |
  PYTHONPATH=src python3 -m containment.launcher run \
    --mode unprivileged-poc --role broker

# full Stage 1 + Stage 2 static/adversarial suite
python3 -W error -m unittest discover -s tests -v
```

Production preflight is intentionally rejected on this host:

```sh
PYTHONPATH=src python3 -m containment.launcher preflight \
  --mode production --role broker   # exit 2, missing AppArmor/layout
```

## 7. Verified, skipped and limitations

Verified on the build host (unprivileged proof only):

- bubblewrap user/mount/PID/net/IPC/UTS/cgroup namespaces, NNP=1, all
  capability fields zero, no host shell/network/GPU devices;
- two stacked seccomp filters, with exec/fork/socket/ptrace/mount/unshare/
  module/privilege probes rejected with `EPERM`;
- Landlock read denial for audit and unrelated data, write denial on read-only
  `/data`, scratch write/read, symlink-to-denied-path denial at open time;
- rlimits and bounded input/output/time; no file descriptors above 2 inherited;
- fixed minimal environment and read-only runtime/data mounts.

Not verified / skipped:

- actual dedicated UID separation and systemd unit sandbox (host has no root,
  accounts were not created, nothing was installed or started); the VM gate
  starts `sentinel@<role>.service` for this, but it has not been run here;
- AppArmor profiles (kernel AppArmor module is present but disabled; profiles
  are design-only and syntax/behavior are validated only by the VM gate);
- SELinux policy (not provided; production preflight requires AppArmor and
  fails closed if only SELinux is active);
- full production role matrix and policy/evidence access under real accounts;
- any real host data, service, repair, audit persistence or recovery.

Limitations:

- The proof shares the host kernel. It says nothing about kernel/GPU driver
  bugs, hardware side channels or a compromised kernel; do not claim guarantees
  against kernel bugs.
- Bubblewrap and namespace availability are host configuration; a missing
  control fails the launcher closed rather than silently downgrading.
- The production AppArmor profiles contain broad `mount`/`sys_admin`, `userns`
  and `network unix` rules for bubblewrap setup. Their least-privilege
  refinement is design work for the VM gate and is not claimed as verified.
- Inference deliberately has **no GPU** in Stage 2. GPU device isolation,
  driver attack surface and on-demand access are Stage 7 work.
- Stage 2 effects are still simulations. There is no executor, no host
  observation and no live deployment.
- Bounded requests and audit/replay memory are documented; durable audit,
  cross-process replay protection and transactional recovery remain Stage 3–4
  blockers.

## 8. Installation and removal summary

`deploy/install-stage2.sh` is the authoritative plan. In short: verify active
AppArmor/Landlock/seccomp/bwrap; install root-owned `0444` libexec and
synthetic fixtures under `0555` directories; create `sentinel-*` system
accounts with no login shell/home; create `0700` role spools; install the unit
template and per-role AppArmor profiles; set policy/evidence immutable with
`chattr +i`; load the profiles; `systemctl daemon-reload`; **do not enable or
start**. `deploy/remove-stage2.sh` stops only manually started instances,
unloads/removes profiles, releases immutable attributes, removes installed
trees, and removes spools/accounts only with `--purge`/`--purge-accounts`.

The repository's own `README`, Stage 1 suite and simulation-only invariant are
preserved. No commit or push is part of this stage.

### Interpreting VM results

The launcher reports a successful production-mode probe as
`runtime_enforcement=production-candidate`. The guest checks the role and
the enforcing `sentinel-<role>-worker` label for each response. Missing
label data fails this check, even if the launcher passed preflight.
On a host without AppArmor the unprivileged probe can report an empty
label when procfs rejects a read. This provides no production evidence.

The launcher always reports `vm_validated`, `deployment_ready` and
`production_ready` as false. A VM pass is external evidence for the
tested build. No trusted deployment validation record is implemented yet.

### Host verdict handling

The host needs Python 3, GNU timeout and the VM tooling above. The wrapper
limits vmspawn to 15 minutes with a 30-second shutdown grace period.
A passing run requires both a zero exit status and a regular result.txt
containing exactly one STAGE2-GATE-PASS line with a final newline.
The private result directory is printed before boot. Treat its contents
as guest data. The wrapper never prints guest log files to the host terminal.
This check assumes a trusted test image and cannot authenticate guest claims.
