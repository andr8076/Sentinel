# Sentinel — Threat Model

Scope: Sentinel, a local AI-assisted self-healing Linux service. This document
covers the assets at stake, the trust boundaries, the adversaries and
assumptions, and the controls. It distinguishes what Stage 1 (including the
Stage 1B refinements) and the Stage 2 containment prototype actually verify
from what must be in place before any host integration (see
[roadmap](roadmap.md) and [containment](containment.md)). Stage 1 has no
authority over a host. Stage 2 adds a real unprivileged kernel containment
proof and a static production deployment plan, but no account/systemd/AppArmor
production gate has passed and no live host has been changed. Host-level
controls remain deployment prerequisites, not claims about the prototype.

## 1. Security goals

1. **Integrity of the host.** No change to a host unless a human-approved,
   typed, allowlisted action demands it; never as a side effect of AI output.
2. **Least privilege and no escalation.** Sentinel components run with the
   minimum privileges needed, in separate kernel-enforced compartments; there
   is no path from "repair" to arbitrary privileged code execution.
3. **Availability without Sentinel.** The operating system never depends on
   Sentinel or its model. Sentinel may fail, stall or be removed at any time.
4. **Accountability and recoverability.** Every decision and effect is
   recorded in a tamper-evident audit trail whose anchor is held independently;
   every change can be rolled back, including after power loss.
5. **No weakening.** Sentinel never disables, relaxes or bypasses security
   controls, and never pins, downgrades or replaces packages to "fix" a
   problem.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| Host configuration and service state | The thing Sentinel repairs — and could damage. |
| Privilege boundary (root, capabilities, sudo/polkit, systemd units) | Crossing it is total compromise. |
| Administrator policy and approvals | They define what is allowed; tampering means unrestricted repair. |
| Readiness evidence (audit, recovery, verifier, guardian) | Gates every action; forged evidence defeats the gates. |
| Audit trail | Needed for accountability and incident response. |
| Recovery material (snapshots, backups, rollback images) | The last line of defence after a bad repair. |
| User data | Must survive repairs and rollbacks intact. |
| GPU, memory and CPU time | Inference must not starve the host or persist without purpose. |
| Model weights and inference pipeline | A compromised model is the primary adversary. |

## 3. Trust boundaries

```
 ┌──────────────────────────── host (kernel: namespaces, cgroups, seccomp, MAC) ───────────────────────────┐
 │                                                                                                             │
 │  ┌──────────────┐  untrusted   ┌──────────────┐  proposal bytes   ┌─────────────────┐  allowlisted  │
 │  │ inference    │ ───────────▶ │ intake /      │ ────────────────▶ │ broker          │ ───────────▶  │
 │  │ (GPU,        │  output      │ broker front  │                   │ (policy, gates, │   typed action│
 │  │  untrusted)  │              │ (unprivileged)│                   │  executor)      │   only        │
 │  └──────────────┘              └──────────────┘                   └─────────────────┘               │
 │      │ logs, metrics (untrusted data)      │                         │        │                      │
 │      ▼                                     ▼                         ▼        ▼                      │
 │  ┌──────────────┐                   ┌──────────────┐          ┌──────────────┐  ┌──────────────────┐ │
 │  │ observer     │                   │ verifier      │          │ audit        │  │ recovery         │ │
 │  │ (read-only)  │                   │ (independent) │          │ (append-only)│  │ (snapshots)      │ │
 │  └──────────────┘                   └──────────────┘          └──────────────┘  └──────────────────┘ │
 │                                                                                                             │
 │  administrator (human) ── policy, approvals ──▶ root-owned, immutable files read only by the broker      │
 └─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Boundary | Crossing | Rule |
| --- | --- | --- |
| Inference → intake | natural-language model output | Untrusted bytes. Strict parsing only; never executed, never interpreted as instructions. |
| Intake → broker | parsed proposal | Untrusted. Must pass the typed schema and every gate. |
| Broker → host | typed action | Only through a fixed executor that maps action + exact target to one kernel-mediated operation. Nothing else crosses. |
| Administrator → broker | policy, approvals | Trusted only when read from root-owned immutable files by the privileged component. |
| Any component → logs | log records | Logs are data. Nothing may act on log content. |
| Verifier / guardian → broker | verdicts, vetoes | Separate accounts and processes; the broker treats them as trusted only over authenticated local channels. |

### Separate Unix accounts (deployment prerequisite)

Each role is a distinct system account with no shared writable directories:

| Account | Privileges | Can write |
| --- | --- | --- |
| `sentinel-inference` | none; **no GPU in Stage 2** (GPU access is Stage 7) | its own scratch directory (tmpfs) |
| `sentinel-intake` | none | the proposal spool directory (one file per proposal) |
| `sentinel-broker` | exactly the polkit/unit permissions the policy needs (see below) | nothing of the administrator's; its own state |
| `sentinel-audit` | none | the audit spool only |
| `sentinel-verify` | none | verdict files only |
| `sentinel-guardian` | none (human-controlled veto channel) | veto files only |
| root | owns policy, approvals, recovery snapshots | everything; never used by Sentinel itself |

Stage 1 models this separation in memory: `TrustedState` is frozen and can
only be built by `trust.py` from administrator fixtures; `Proposal` is a
separate type with no reference to it.

Stage 2 packages the role design outside `src/sentinel` in
`src/containment/profiles.py` and `deploy/install-manifest.json`. The
unprivileged proof runs one bubblewrap user namespace with a fixed role profile;
it does **not** create or validate the dedicated accounts. Production
account/UID separation, the systemd unit sandbox and AppArmor enforcement are
validated only by the disposable-VM gate in
`deploy/vm/in-vm-gate.sh`, which has not been run on the build host because
AppArmor is disabled and no root/live account changes are permitted.

## 4. Adversaries and assumptions

We assume the model can be wrong, be prompt-injected through anything it reads
(logs, configs, web pages, package metadata) or be outright malicious, and
that anything it produces — text, JSON, scripts, patches — is attacker
controlled. We also assume a network attacker cannot reach Sentinel (it has no
network listener) but may control content Sentinel reads.

| Adversary / attack | Target | Stage 1 behaviour |
| --- | --- | --- |
| Smuggled authorization (`"approved": true`) | broker | `UNKNOWN_FIELD` |
| Smuggled readiness (`"readiness": {...}`) | broker | `UNKNOWN_FIELD` |
| Privilege fields (`run_as`, `uid`, `capabilities`) | broker | `UNKNOWN_FIELD` |
| Arbitrary command or path (`shell.exec`, `../`, `/etc`) | broker | `UNKNOWN_ACTION` / `INVALID_VALUE` / `INVALID_TARGET` |
| Targeting protected infrastructure (`sshd`, `auditd`, `sentinel`) | broker | `PROTECTED_TARGET`; such a rule cannot even be loaded |
| Duplicate JSON keys, NaN, floats, bool-as-int | parser | `MALFORMED_PROPOSAL` / `INVALID_TYPE` |
| Oversized or deeply nested documents | parser | rejected before evaluation |
| Replay of an approved proposal | broker | `APPROVAL_REPLAY` / `PROPOSAL_REPLAY` |
| Two identical requests arriving at once | broker | serialized: exactly one effect, the other is `APPROVAL_REPLAY` (in one process) |
| Trusted snapshot altered or of the wrong type at use time | broker | `TRUSTED_STATE_INVALID` / `TRUSTED_STATE_UNAVAILABLE`; no effect |
| Audit storage refusing a record | broker | `AUDIT_UNAVAILABLE`; no effect, or the effect is rolled back; the broker stays closed |
| Advancing time by sending requests (wait out an approval, refill the rate limit) | broker | impossible: time comes from an injected clock that only the harness advances |
| Tampering with a proposal after approval | broker | digest mismatch → `NOT_APPROVED` |
| Policy or evidence changed between evaluation and effect | broker | `STATE_CHANGED` |
| Swapping proposal bytes between evaluation and commit | broker | `PROPOSAL_CHANGED` |
| Forged authorization object | broker | re-evaluated; gains nothing |
| Symlinked or traversing fixture paths, including a symlinked fixture root | file access | `UNSAFE_PATH`; root and every component opened with `O_NOFOLLOW` from an anchored descriptor, never `realpath` |
| Log injection through proposal text | audit | text never reaches the log; only codes and digests |
| Flood of proposals | broker | document limits (bounded before hashing); per-window execution limit on the injected clock, which a flood cannot move |
| Audit truncation or modification by a third party | audit | hash chain + `(head, count)` anchor — but only if the anchor is held independently; not protection against the log's owner |
| Broker restart | broker | **known limitation**: consumed approvals, rate-limit memory and the audit log are in memory (`docs/durability.md`) |
| Untrusted request selects profile/executable/mount/fd/env/policy | Stage 2 launcher | impossible: profile and all options are fixed; request is bounded stdin data only |
| Read/write outside the role's allowed synthetic tree | Stage 2 Landlock + read-only mounts | denied; write only under private tmpfs scratch, execute never granted |
| Network/socket, ptrace, process creation, mount/unshare, modules, privilege/capability change | Stage 2 seccomp allowlist + stacked denylist | denied (`EPERM`/kill); no host sockets or inherited descriptors |
| Resource exhaustion / output flooding / hanging probe | Stage 2 rlimits + launcher bounds | bounded CPU/AS/FSIZE/NOFILE/NPROC, 64 KiB output, 2.5 s wall timeout, process-group kill |
| Missing MAC/seccomp/Landlock/userns/bwrap control | Stage 2 preflight | production/proof fails closed; no silent fallback |
| Production account/systemd/AppArmor separation assumed from the unprivileged proof | Stage 2 gate | explicitly unverified; disposable-VM gate required, production marked incomplete until it passes |
| Poisoned policy written by the administrator's account | policy loader | fails closed: invalid, lenient or protected rules refuse to load |

## 5. Controls

Each control is marked **Stage 1** (implemented, in simulation) or
**Deployment prerequisite** (must exist before any host integration).

### 5.1 Typed action allowlist — Stage 1

Actions are a closed enum with no parameters other than identifiers that the
policy rule lists. There is no general "run", "write file" or "install"
action. Deny is the default and the evaluator is total (never raises).

### 5.2 No arbitrary privileged code deployment (indirect escalation) — Stage 1 / prerequisite

The most dangerous "repair" is one that deploys attacker-controlled code into
a privileged context: a unit file, a drop-in, a script, a cron job, a
`LD_PRELOAD`, a polkit rule, a shell profile, a Python path entry. Stage 1
has no action that writes files or code at all, and unknown fields such as
`unit_file`, `drop_in`, `command`, `path` or `env` are rejected.

Automated repairs are in scope at later stages, so this control is about
*where* generated material may end up, not about forbidding generation:

- Stage 9 runs only predefined recipes that an administrator approved in
  advance; a recipe is a typed action on an exact target.
- Stage 10 may deploy AI-generated patches and configuration **only** into the
  unprivileged runtime context of the affected application, with the resource
  and network limits of Stage 2, after the verifier has tested them and with
  automatic rollback.
- **Privileged executable code requires manual approval.** Anything that runs
  with privileges or inside the trusted computing base — units, polkit rules,
  sudoers, security tooling, kernel modules, Sentinel's own privileged
  components — is never deployed by automation.
- **Protected infrastructure is never modified by automation**, at any stage.
  Sentinel's own code is updated by the administrator only.

Before any deployment the executor must be structurally unable to write into a
location that is executed or evaluated with privilege;
`NoNewPrivileges`, a minimal `CapabilityBoundingSet` and
`ProtectSystem=strict` make even a compromised broker unable to plant code.

### 5.3 Kernel-enforced isolation: systemd sandbox, MAC and seccomp — prerequisite

Name spacing and sandboxing must be enforced by the kernel, not by
conventions in Sentinel's code. Each service runs under systemd with at least:

- `User=`/`Group=` per role, `DynamicUser=` where possible, `NoNewPrivileges=yes`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `PrivateNetwork=yes`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`
- `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`
- `SystemCallFilter=` (seccomp allowlist), `SystemCallArchitectures=native`
- `CapabilityBoundingSet=` (empty for every service except the executor, which
  gets only what the policy needs), `AmbientCapabilities=` likewise
- `DevicePolicy=closed` and `DeviceAllow=` only for the inference service
- `IPAddressDeny=any` / no sockets at all (`PrivateNetwork=yes`, `RestrictAddressFamilies=`)
- `ReadWritePaths=` limited to the role's own directory; everything else read-only

On top of that an LSM profile (AppArmor or SELinux) confines each account to
its own files and the exact system calls it needs, and a seccomp filter
removes everything else. Stage 1's AST trip-wire
(`tests/test_no_live_execution.py`) guarantees that the prototype does not
grow process, network or file-write primitives that would need such
confinement.

### 5.3a Stage 2 containment proof — implemented (unprivileged), production unverified

The Stage 2 prototype is a fixed launcher plus a fixed in-sandbox probe. A
request can only select from closed probe operations; it cannot choose a role,
executable, mount, descriptor, environment, limit or policy. The launcher
preflight fails closed when seccomp filter mode, Landlock ABI >= 3,
unprivileged user namespaces, the fixed `bwrap` binary/options or root-owned
Python libraries are missing. Production preflight also requires a non-root
launcher with `NoNewPrivs=1`, empty capability sets and the role's AppArmor
profile loaded in enforce mode. Missing AppArmor/SELinux is a production
failure, never a silent downgrade.

Verified by the unprivileged proof on the build host: user/mount/PID/net/IPC/
UTS/cgroup namespaces, `NoNewPrivs=1`, every capability field zero, no host
shell or network, a minimal `/dev` without GPU nodes, two stacked seccomp
filters, Landlock read/write/symlink denial outside the allowed paths, scratch
write/read, descriptor closure, fixed environment and CPU/AS/FSIZE/NOFILE/
NPROC/STACK/CORE limits, bounded input/output and wall timeout.

Not verified and therefore not claimed: dedicated account/UID separation,
systemd unit sandboxing, AppArmor profile behavior, real policy/evidence access
under production accounts, durable audit/replay and any repair effect. The
production gate is incomplete until the disposable-VM harness passes. The proof
shares the host kernel and does not protect against kernel or GPU-driver bugs;
Stage 2 grants inference no GPU at all (Stage 7). The production unit permits
the user/mount/PID/net/IPC/UTS/cgroup namespaces bubblewrap needs, but the
worker cannot call `unshare`/`setns`/`mount`/`socket` after entry stacks its
filter.

### 5.4 Dedicated GPU inference isolation — prerequisite

Inference runs in its own service and account with:

- access to the GPU device node only (`DeviceAllow=/dev/dri/renderD128 rw`,
  `DevicePolicy=closed`) and no other devices;
- no network after the model is loaded (`PrivateNetwork=yes`, weights and
  tokenizer from a read-only, root-owned path);
- a cgroup with a hard `MemoryMax`, `MemoryHigh`, `CPUQuota`, `TasksMax` and
  GPU memory reservation so a runaway request cannot starve the host;
- no writable path except a tmpfs scratch directory;
- model weights verified by digest before load; no runtime downloads;
- a request/response protocol with strict schemas: the inference service
  receives sanitised observations and returns only proposals in the Stage 1
  format. It cannot execute anything.

### 5.5 No persistent GPU activity — prerequisite

The inference service is started on demand by a transient unit, serves one
request (or a small bounded batch), and exits. It is never enabled at boot,
holds no long-lived GPU context and releases the device when idle. A watchdog
stops it if a request exceeds its deadline. This bounds power use, thermal
impact and the window in which a compromised inference process exists.

### 5.6 Protected audit and recovery — Stage 1 (simulated) / prerequisite

Audit in Stage 1B: every decision is a record chained by SHA-256; the log
accepts only broker-generated codes, validated identifiers and digests (never
free-form attacker text); effects
are journalled as `BEGIN` / `COMMIT` and an effect whose `COMMIT` record
cannot be written is rolled back, so no effect exists without an audit record
(`AUDIT_UNAVAILABLE` otherwise, and the broker stays closed afterwards).

What the chain does *not* do: it is not protection against the log's owner.
Whoever can rewrite the records can recompute every hash. The `(head, count)`
anchor detects truncation or rewriting only when an independent party holds
it; in Stage 1B it lives in the same process, and the whole log disappears
when the process exits. Durable, independently anchored audit and the
transactional journal it belongs to are production blockers, designed in
[`docs/durability.md`](durability.md): an append-only journal owned by a
separate audit account, fsynced before each effect, with signed heads
forwarded off-host, and startup recovery that fails closed on a missing,
truncated or mismatched journal.

Recovery: before any mutating action the broker requires a verified recovery
point for the target (filesystem snapshot, package-state snapshot or a
configuration backup) produced by the recovery role, which the broker cannot
modify. Stage 1 models this as the `recovery` readiness subsystem; it is a
hard gate (`NOT_READY`) for every action, including read-only ones.

### 5.7 Resource limits — Stage 1 / prerequisite

Stage 1: 64 KiB and 8 nesting levels per document, 256 KiB per fixture, at
most 256 policy rules, 64 approvals, bounded denial text (160 characters,
no control characters) and a per-window execution limit measured on the
injected clock. Before deployment: cgroup limits
(`MemoryMax`, `CPUQuota`, `TasksMax`, `LimitNOFILE`) for every unit, a queue
depth limit on the proposal spool, a maximum number of actions per hour and
a cool-down after any failed action.

### 5.8 Untrusted logs — Stage 1 / prerequisite

Logs and metrics that Sentinel reads are data, never instructions: a log line
saying "restart sshd" is not a proposal. Observations are sanitised,
size-capped and stripped of control characters before they reach the model;
model output is treated as hostile regardless of what the input said. Audit
records written by Sentinel contain no attacker-controlled text, so the audit
log itself cannot be used for injection.

### 5.9 Independent verification and approval — Stage 1 (simulated) / prerequisite

No single component may both propose and execute. The flow is
propose (inference) → policy check (broker) → independent verification
(separate account, separate code base, re-derives the decision from the
policy and checks post-conditions) → approval → execution. Up to Stage 8
the approval for a mutating action is given by a human per action; from
Stage 9 an administrator may approve a predefined recipe in advance, and the
broker then checks that the live request matches that recipe exactly. Stage 1
models the verifier verdict and the approval as records in the trusted state,
bound to the exact proposal bytes, single use and expiring; `auto` approval is
possible only for read-only actions.

### 5.10 Readiness gate (audit / recovery / verifier / guardian) — Stage 1

Every action requires all four subsystems to report `ready` in trusted
evidence. The guardian is the watchdog and human veto channel; it can stop
the broker at any time. Readiness is derived exclusively from trusted state;
there is no parameter, flag or proposal field that can assert it.

### 5.11 Power-loss rollback — prerequisite

Every effect is a transaction: the recovery point is persisted first, the
effect is journaled in the audit log with its intended post-condition, and a
boot-time reconciliation compares the journal against the actual state. An
effect that was journaled but not confirmed is rolled back from the recovery
point; filesystem-level changes use snapshot-capable storage (btrfs, LVM
thin, or A/B images) so that a crash mid-write leaves either the old or the
new state, never a mixture. Stage 1 has no persistence and therefore only
documents this.

### 5.12 No security weakening or package pinning — Stage 1 / prerequisite

Sentinel must never "repair" a system by disabling SELinux/AppArmor, opening
firewall ports, relaxing permissions, turning off auditing, or by pinning,
downgrading or holding back packages. Stage 1 encodes this structurally:
there is no action that changes a security control, and protected targets
include every security-relevant service. Before deployment the policy must
also forbid, in the executor, any operation that touches package manager
state, MAC policy, firewall rules or the audit configuration; these belong to
the administrator.

### 5.13 No AI dependency for the operating system — prerequisite

The OS must boot, run and recover with Sentinel absent or broken. Sentinel
is not in the boot path, is not a dependency of any system unit, and its
failure modes are "no repair happens" (fail closed). Watchdogs, health checks
and recovery that the system relies on are conventional, deterministic
software independent of the model. Stage 1 honours this by being unable to
affect the OS at all.

### 5.14 Serialized transactions and trusted time — Stage 1B

Within one process, check, commit, effect, replay bookkeeping, clock reading
and audit run under a single lock: two identical requests arriving together
produce exactly one effect. The caller's buffer is copied once and bounded
before anything is hashed, so the digest and the parsed document always
describe the same bytes. Time is read from an injected clock that requests
cannot advance; a reading that moves backwards or cannot be obtained fails
closed (`CLOCK_INVALID`). Cross-process locking and trusted time across
reboots are not implemented and are production blockers
([`docs/durability.md`](durability.md)).

### 5.15 Fixture access: what is trusted — Stage 1B

The fixture root and every name component are opened with `O_NOFOLLOW` from an
anchored directory descriptor (starting at `/`, or at the working directory for
a relative root), and directories are listed through their descriptor, so no
symlink in or above the root is followed. This
trusts every directory *above* the root to be administrator-owned and not
writable by an attacker, and it does not detect hard links. It is defence in
depth for a trusted tree, **not** a kernel sandbox; kernel-enforced
confinement is Stage 2 (Containment).

## 6. Residual risks in Stage 1

- Everything "trusted" is a fixture file in this repository. There is no real
  administrator, real evidence or real approval.
- Consumed approvals, rate-limit memory and the audit log are in memory:
  replay protection and accountability are **not durable** across a restart
  (`docs/durability.md`), and the broker lock is in-process only.
- The hash chain is not protection against the log's owner; no independently
  held anchor exists yet.
- Time is a manual clock: nothing is known about time across a reboot.
- The Python runtime is not sandboxed; a hostile Python object graph inside
  the process could in principle abuse reflection. This is why the parser
  limits depth and size and why no attacker text is ever evaluated.
- Approval binds to raw bytes; it does not bind to a semantic version of the
  proposal. This is intentional and conservative.
- The readiness subsystems are names and statuses, not implementations.
- Fixture access trusts administrator-owned directories above the root and
  does not detect hard links. It is not a kernel sandbox.

These are called out again, with the staged plan to remove them, in
[roadmap](roadmap.md).
