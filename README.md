# Sentinel

**Stage 5 is in progress.** The [observation experiments](docs/observation.md)
exercise a read-only worker and a disposable Linux service on GitHub Actions.
The [roadmap](docs/roadmap.md) tracks the earlier recovery and controlled
execution gates. No general host deployment is enabled.

## Stages 1–2

Sentinel is a design for a local, AI-assisted, self-healing Linux service.
Stage 1 is **not** host integration. It is the security foundation: a small,
strict, default-deny policy evaluator and a **simulated** repair broker that
treats every piece of AI output and generated code as hostile. Stage 1B
hardened the prototype after an independent review; it is still simulation
only.

Stage 2 adds a separately packaged, kernel-backed **containment prototype**:
bubblewrap namespaces, Landlock, stacked seccomp filters, descriptor hygiene,
resource limits and bounded I/O around a fixed probe. It also contains a static
production plan for dedicated accounts, systemd units and AppArmor profiles.
The production gate passed on Ubuntu 24.04 in [GitHub run 49638465760](https://github.com/andr8076/Sentinel/actions/runs/49638465760). Stage 2 still
has no executor, no host observation, no network/GPU access and no live
deployment.

The Stage 1 simulation uses synthetic state in `fixtures/`. Later integration
tests create accounts, load policies and change services on disposable runners.
Keep privileged test harnesses off personal and production machines.

## What Stage 1 demonstrates

| Property | How |
| --- | --- |
| Default deny | Every proposal is denied unless an administrator policy rule matches the *exact* action type *and* target identifier. |
| Typed action allowlist | Four action types (`service.restart`, `service.reload`, `config.restore`, `diagnostics.capture`). No paths, commands, users or environment. |
| Strict intake | JSON only, no duplicate keys, no floats, bounded size and depth, no unknown fields, exact types (booleans are never integers). |
| Protected infrastructure | A code-level set (`systemd`, `sshd`, `sudo`, `auditd`, `sentinel`, …) can never be targeted; a policy that tries to allow it fails to load. |
| Trust separation | Administrator policy, readiness evidence and approvals are immutable trusted snapshots, re-validated on every use. Proposals are untrusted bytes and cannot contribute to authorization or readiness. |
| Approval requirement | Mutating actions need a trusted approval bound to the SHA-256 of the exact proposal bytes, carrying an independent verifier verdict, single use, expiring. |
| Readiness gate | `audit`, `recovery`, `verifier` and `guardian` must all be ready according to trusted evidence; anything else fails closed. |
| Serialized transactions | Within one process, check, commit, effect, replay bookkeeping, clock and audit run under one lock: identical simultaneous requests produce exactly one effect. |
| Trusted time | Time comes from an injected clock that only the harness advances. A flood of denied requests can neither refill the rate-limit budget nor expire an approval. |
| Fail closed | A bad trusted snapshot, an unavailable audit log or a broken clock means no effect. |
| Replay and TOCTOU | Applied proposals cannot be reused within a process; the trusted snapshot is re-read at commit time and any change aborts the operation. |
| Audit | An in-memory, hash-chained log with `BEGIN`/`COMMIT` journalling; only codes, validated identifiers and digests are recorded, never free-form proposal text. |
| Anchored fixture access | The CLI accepts fixture *names* only; the root and every component are opened with `O_NOFOLLOW` from an anchored directory descriptor. |

## What Stage 2 adds (prototype only)

| Property | How |
| --- | --- |
| Kernel-backed proof | Fixed `/usr/bin/bwrap` invocation with user/mount/PID/net/IPC/UTS/cgroup namespaces, `--cap-drop ALL`, NNP and a minimal root. |
| Filesystem confinement | Landlock ABI >= 3 rules: read-only runtime/data, selected devices, write/create/remove only under a private tmpfs scratch, never execute. |
| Syscall confinement | First seccomp allowlist for the minimal Python runtime, then a stacked denylist removing exec/fork/socket/ptrace/mount/unshare/privilege/module calls. |
| No request-selected controls | The launcher chooses role, executable, mounts, fds, environment and policy; requests are bounded JSON for a closed probe vocabulary. |
| Bounds | 16 KiB input, 64 KiB output, 2.5 s wall timeout, 2 s CPU, 128 MiB address space, 256 KiB file size, 32 fds, one process. |
| Role design | Seven roles with distinct accounts/groups/profiles; inference has no authority, network, host shell or GPU in Stage 2; broker alone reads policy/evidence. |
| Static production plan | Root-owned install layout, immutable policy/evidence, no-autostart systemd template, per-role AppArmor design and install/remove scripts. |

Run the real kernel proof and see the production gate limitations:

```sh
PYTHONPATH=src python3 -m containment.launcher preflight \
  --mode unprivileged-poc --role broker

printf '%s' '{"probes":[{"op":"read","path":"/data/admin/policy.json"}]}' |
  PYTHONPATH=src python3 -m containment.launcher run \
    --mode unprivileged-poc --role broker

# production mode must fail closed on this host (no active AppArmor/layout)
PYTHONPATH=src python3 -m containment.launcher preflight \
  --mode production --role broker
```

Details: [docs/containment.md](docs/containment.md). The unprivileged proof is
**not** production enforcement; the full account/systemd/AppArmor gate runs
on a disposable GitHub runner. Use the Sentinel Stage 2 containment workflow
to repeat the test without installing anything on your machine.

```sh
# Production gate: disposable VM only; never run on the build host.
# Requires systemd-vmspawn, qemu and a bootable disposable rootfs/image.
sudo deploy/vm/stage2-vm-gate.sh --rootfs /var/tmp/sentinel-stage2-vm --apply
# or: sudo deploy/vm/stage2-vm-gate.sh --image /var/tmp/sentinel-stage2.qcow2 --apply
```

## What Stage 1 does not provide

- **Durability.** Consumed approvals, rate-limit memory and the audit log are
  not durable: they are lost when the broker process exits. Locking is
  in-process only, and time is a manual clock. These are production blockers;
  the design to remove them is in [docs/durability.md](docs/durability.md).
- **Tamper proof audit.** The hash chain detects changes only for a party that
  holds an independent anchor. It is not protection against the log's owner,
  and in Stage 1 the anchor lives in the same process.
- **A production sandbox.** Fixture access trusts administrator-owned
  directories above the fixture root and does not detect hard links. The Stage 2
  unprivileged proof uses real kernel controls but is not production role
  separation; the hosted run tests this separately.
- **Any real authority or verification.** Every trusted value is a labelled,
  synthetic fixture.

## Quick start

Run from the repository root. Stage 1 needs no installation, no `sudo` and no services. The only `sudo` command shown is the explicitly gated disposable-VM harness, which is not run here.

```sh
# full test-suite
python3 -m unittest discover -s tests -v

# fixture proposals, replay, TOCTOU, a request flood and the restart limitation
PYTHONPATH=src python3 -m sentinel.cli demo

# evaluate a single fixture proposal by name (exit code 0 = simulated, 2 = denied, 3 = error)
PYTHONPATH=src python3 -m sentinel.cli evaluate 03_restart_sshd_protected.json

# validate the synthetic trusted state
PYTHONPATH=src python3 -m sentinel.cli verify-fixtures
```

`demo`, `evaluate` and `verify-fixtures` each print `SENTINEL STAGE 1 - SIMULATION ONLY`.

## Repository layout

```
src/sentinel/
  jsonutil.py    strict JSON decoding (duplicate keys, NaN, floats, size, depth)
  codes.py       closed set of outcome codes
  schema.py      typed actions, protected targets, strict proposal parsing
  policy.py      administrator policy loader + default-deny evaluator
  trust.py       immutable trusted snapshots (policy, readiness, approvals)
  readiness.py   fail-closed readiness gate
  clock.py       injected clock (ManualClock: only the harness advances it)
  audit.py       hash-chained in-memory audit log with a pluggable sink
  broker.py      simulated repair broker (serialized two-phase evaluate/commit)
  fixtures.py    read-only, anchored, O_NOFOLLOW fixture access
  cli.py         demo / evaluate / verify-fixtures
fixtures/
  policy.json            administrator policy (synthetic)
  state.json             synthetic trusted state: readiness evidence, approvals, services
  proposals/*.json       benign and adversarial proposals, one expected outcome each
  expected_outcomes.json manifest used by the demo and the tests
tests/                   unittest suite; sandboxes live under /tmp/opencode only
src/containment/         Stage 2 launcher, profiles, BPF, entry and fixed worker
deploy/                  static systemd/AppArmor/install plan + synthetic fixtures
  install-manifest.json  roles, accounts, paths, modes, unit directives
  install-stage2.sh      root-owned install plan (never run on the build host)
  systemd/sentinel@.service  no-autostart sandboxed unit template
  apparmor/sentinel-*    design-only per-role profiles
  vm/stage2-vm-gate.sh   optional local VM wrapper
docs/
  design.md              architecture, data flow, decision codes, extension rules
  threat_model.md        assets, boundaries, adversaries, controls (current and planned)
  durability.md          what is not durable yet and the design that makes it durable
  containment.md         Stage 2 proof, roles, hosted validation and limits
  roadmap.md             the twelve gated stages with prerequisites and test gates
```

## How a proposal is judged

```
untrusted bytes ─▶ freeze + bound ─▶ clock ─▶ trusted snapshot ─▶ strict parse ─▶ policy (default deny)
                                                                                  │
        ┌─────────────────────────────────────────────────────────────────────────┘
        ▼
   readiness ─▶ approval ─▶ replay ─▶ rate limit + target ─▶ audit BEGIN ─▶ in-memory effect ─▶ audit COMMIT
```

Every step runs under one lock and fails closed. An approval is a record in
`fixtures/state.json`, never a field in the proposal. `"approved": true`,
`"readiness": {...}` or `"run_as": "root"` inside a proposal are rejected as
unknown fields.

## Documentation

- [Design](docs/design.md)
- [Threat model](docs/threat_model.md)
- [Durability, restart and trusted time](docs/durability.md)
- [Stage 2 containment](docs/containment.md)
- [Roadmap (12 stages) and current limitations](docs/roadmap.md)

Automated repairs are part of the roadmap: they are introduced at the gates
that make them safe (Stage 9 for approved recipes, Stage 10 for AI-generated
patches and configuration under bounded privileges), not prohibited forever.

## Status

Prototype. Do not deploy. Stage 1 confers no privileged authority, performs no
actual verification of anything on a host and must not be pointed at one.
Stage 2's kernel proof is unprivileged; its production account/systemd/AppArmor
gate passed on a disposable runner. No deployment was enabled.
