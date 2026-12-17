# Sentinel — Roadmap (12 stages) and Current Limitations

Sentinel is developed in twelve gated stages. Production progression requires all
preceding gates. Isolated simulation work may proceed before those gates
pass. Sentinel runs natively on Linux. A disposable VM is a test environment
for the current production validation harness. **Automated repairs are in scope**: they arrive at the gates that make
them safe (Stage 9 for approved predefined recipes, Stage 10 for
AI-generated patches and configuration under bounded privileges). They are
delayed, not prohibited. The repository contains Stage 1B (security
foundation, simulation-only) and an implemented Stage 2 containment
**prototype**. The production gate passed on Ubuntu 24.04 in [GitHub run 49638465760](https://github.com/andr8076/Sentinel/actions/runs/49638465760).

**Stage 3 passed the simulated recovery gate.** Stage 4 passed the controlled execution fixture gate. Stage 3
covers independent recovery without AI, including file backups, permission
preservation, Btrfs snapshots where supported, interruption detection,
automatic rollback and emergency disable. Broker integration for controlled
execution belongs to Stage 4.

## Stage 1 — Security foundation (including 1B) — *complete*

**Purpose.** Default-deny policy evaluation, strict intake, trust separation,
approval and readiness gates, replay and TOCTOU handling, audit — all against
a simulated host.

**Stage 1B added:** serialized broker transactions within one process; frozen,
size-bounded input; fail-closed handling of a bad trusted snapshot, an
unavailable audit log and a broken clock; an injected clock that requests
cannot advance; anchored, symlink-rejecting fixture access; strict typing of
trusted fields; and explicit documentation of what is not durable.

**Prerequisites.** None on the host: everything runs unprivileged in a test
process or the demo.

**Test gate (met).** `python3 -m unittest discover -s tests -v` passes,
including adversarial, malformed-input, path-traversal, symlink,
replay/TOCTOU, concurrency, clock and known-limitation tests; the demo shows
3 simulated and 15 denied outcomes with no unexpected result.

**Known limitations (documented in `docs/durability.md`, pinned by tests).**

| Limitation | Consequence |
| --- | --- |
| No executor; effects are in-memory only | Nothing is repaired, nothing can be damaged. |
| All trusted state is synthetic and simulation-labelled | No actual privileged authority or verification exists. |
| Consumed approvals, rate-limit memory and the audit log live in memory | Replay protection and audit are not durable across a restart. |
| Locking is in-process only | Two broker processes would both apply the same approval. |
| Time is a manual clock | Nothing is known about time across a reboot. |
| The hash chain is not protection against the log's owner | Only an independently held anchor would be. |
| Policy and evidence are fixture files | Immutability is a property of the data structures, not the filesystem. |
| Readiness subsystems are names and statuses | No real audit, recovery, verifier or guardian exists. |
| No inference, no model, no GPU | Proposals are hand-written fixtures. |
| Single process, Python runtime not sandboxed | Trust boundaries are types in one process. |

## Stage 2 — Containment — *production gate passed on Ubuntu 24.04*

**Purpose.** Kernel-enforced isolation of every Sentinel component, before any
of them observes a real host.

**Adds.** Separate Unix accounts per role; systemd units with sandboxing
(`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `PrivateNetwork`, `ProtectKernel*`, `RestrictNamespaces`,
`SystemCallFilter`, `CapabilityBoundingSet`, `DevicePolicy`, minimal
`ReadWritePaths`); an LSM profile per account (AppArmor or SELinux); a seccomp
allowlist; cgroup resource limits; root-owned, immutable policy and evidence
files readable only by the broker.

**Prerequisites.** Administrator-owned policy files (`0444`, `chattr +i` or a
read-only mount); no unit enabled at boot except a watchdog that keeps Sentinel
stopped when anything is inconsistent.

**Implemented prototype (unprivileged).** `src/containment/` contains a fixed
fail-closed launcher, hard-coded role profiles, classic-BPF seccomp allowlist
plus stacked no-exec denylist, a Landlock entry script and a bounded fixed
probe worker. It uses real kernel namespaces, capabilities, Landlock, seccomp,
descriptor closure and rlimits around synthetic fixtures only. `deploy/`
contains the static production plan: root-owned immutable policy/evidence,
no-autostart systemd template, per-role AppArmor design, install/removal and a
disposable-VM harness. The proof is **not** production enforcement.

**Test gate status.** The unprivileged escape tests pass against real kernel
controls: prohibited reads/writes, symlinks, sockets/network, ptrace, module
loading, privilege/capability changes, process creation, inherited descriptors,
timeouts and output floods; preflight fails closed when mandatory controls are
missing. The Stage 1 suite remains unchanged and passes. The seven roles passed under dedicated accounts, systemd and enforcing AppArmor in a disposable GitHub runner. Deployment remains disabled.

## Stage 3 — Recovery engine

**Simulation gate passed on Btrfs.** The [GitHub runner](https://github.com/andr8076/Sentinel/actions/runs/49640863210)
tested 17 abrupt guest power cuts and two recovery boots per case.
The [recovery engine](durability.md#stage-3-recovery-engine) covers a single
synthetic configuration, a package inventory, permission checks, automatic
rollback, emergency disable and an external test witness. These results do
not authorize live repairs or certify other filesystems.

**Purpose.** Every future change can be undone, including after power loss.

**Adds.** A recovery role that creates and verifies recovery points
(filesystem snapshots, configuration backups, package-state snapshots) for each
target; the write-ahead journal and startup recovery described in
`docs/durability.md`; reconciliation of transactions left open by a crash.

**Prerequisites.** Stage 2 containment; snapshot-capable storage or verified
backups for every target that will ever be modified.

**Test gate.** Power is cut during simulated transactions in a virtual machine;
on every boot the system reaches either the old or the new state, open
transactions are reconciled or rolled back, and no effect is ever applied
twice.

## Stage 4 — Controlled execution

**Fixture gate passed.** `src/controlled_restore.py` accepts an approved
`config.restore` for `demo-app` and the fixed baseline. The signed path also
accepts a separately approved reversal of the most recent signed commit. The Stage 3 lock spans
intake through verified closure. If interrupted, call recovery before retrying.
The signed path checks an Ed25519 approval before recording BEGIN and again at
the write boundary. The anchored journal retains the signed envelope after
COMMIT or ABORT. The [approval contract](durability.md#signed-restore-approvals)
describes the key and clock inputs. The operator can review and sign the
restore from a controlling terminal with an encrypted Ed25519 key.
The [service gateway trial](https://github.com/andr8076/Sentinel/actions/runs/49726537698)
verified restart and reload through two permissioned systemd sockets.
Each socket runs the same command on the same disposable unit on every
connection. The executor account has no direct systemd management grant.
The client verifies the invocation and reload result and reports ambiguity
without retrying.

The fixture service controller verifies signatures and persists intent
before dispatch. It cancels interruptions before dispatch and holds
ambiguous outcomes for review. The [service journal contract](durability.md#service-operation-journal)
describes the recovery states. The fixture sockets are installed only by
the disposable runner test. The [interruption trial](https://github.com/andr8076/Sentinel/actions/runs/49741838854)
verified that a signed review can release a hold after the administrator
stops both sockets. The original outcome remains unknown.
The [operator signing trial](https://github.com/andr8076/Sentinel/actions/runs/49744255978)
used a controlling terminal to authorize reload and restart and to acknowledge
the interruption. See [service signing](durability.md#service-signing).
The [separate-account trial](https://github.com/andr8076/Sentinel/actions/runs/49748883412)
ran the operator, executor and [audit witness](durability.md#independent-service-witness)
under distinct UIDs. It checked the emergency stop, two processes racing
one reload, witness restart, key isolation and detection of a truncated journal.

The [signed guard trial](https://github.com/andr8076/Sentinel/actions/runs/49758842336)
removed direct executor access to service actions, journal and witness.
A [dedicated guard](durability.md#service-request-boundary) checks signed
requests, records witnessed intent and alone holds the two socket grants.
The runner killed it after a real restart and verified that recovery kept
the result on hold until signed acknowledgement. The removal check
uninstalls the fixture gateway units, checks that both services stay up
and reloads the managed fixture independently. This covers a running host.

The [journal recovery trial](https://github.com/andr8076/Sentinel/actions/runs/50043278616)
recovered a truncated journal from a checkpoint matching the independent
witness and retained the conflicting copy. The guard reconciles
[interrupted commits](durability.md#recovering-an-interrupted-journal-update)
without repeating service actions. Unexplained differences stay blocked.

The [cold-boot trial](https://github.com/andr8076/Sentinel/actions/runs/50045636393)
booted one Ubuntu disk four times. Independent services started and handled
reload and restart with the guard stopped, during a guard crash, on the next
boot and after removal of the Sentinel units and executables. The guest
refused stale time, checked signature continuity after administrator
reattestation and rejected the old key after rotation. The test simulates
the administrator's UTC reference with disposable test infrastructure.
See [UTC provisioning](durability.md#administrator-attested-utc).

The [service reversal trial](https://github.com/andr8076/Sentinel/actions/runs/50045800272)
verified the active fixture's state across a reload, a restart that
returned its counter to zero and a separately signed reload that restored
the pre-restart count. All ten transitions remained witnessed.
[Configuration regression tests](https://github.com/andr8076/Sentinel/actions/runs/50045800284)
verified a new signed transaction that restored exact previous bytes and
metadata and rejected a modified backup.

**Scope.** These results cover the private configuration tree and a
disposable service whose only application state is its reload counter.
The counter and active state are recoverable. A restarted process has a
new invocation and loses its old memory. Keep stateful workloads outside
the allowlist until they have their own demonstrated recovery mechanism.
The fixture gate does not authorize deployment or live repairs.
Stage 5 starts with read-only observation.

**Purpose.** Exactly one executor, capable of a minimal set of typed actions,
with every effect journalled.

**Adds.** An executor for restarting or reloading explicitly listed units and
restoring listed configuration snapshots; protected targets hard-denied in
code; a single-writer lock across processes; approval bound to exact proposal
bytes; human approval per action.

**Prerequisites.** Stages 2 and 3; the executor's account has only the polkit
or unit permissions those actions need; no shell, no arbitrary unit files; the
host boots and operates with Sentinel stopped, crashed or removed; a rehearsed
kill switch.

**Test gate.** Every repair is reversible, attributable and approved; no repair
touches package-manager state, MAC policy, firewall rules, audit configuration
or Sentinel's own code; concurrent duplicate requests execute once.

## Stage 5 — System monitoring

**In progress.** The [observation lab](observation.md) tests bounded samples,
independently injected faults and healthy controls on a disposable runner.
The continuous operation gate remains open.

**Purpose.** Observe the host without changing it.

**Adds.** A read-only observer account collecting unit states, logs, resource
metrics and package state; size-capped, sanitised observations; the proposal
spool with strict ownership.

**Prerequisites.** Stage 2 (the observer has no write access anywhere,
`PrivateNetwork=yes`); a trusted time source across reboot for timestamping.

**Test gate.** Two weeks of continuous operation with zero host changes and a
complete, independently anchored audit trail.

## Stage 6 — Diagnostics

**Purpose.** Turn observations into bounded, explainable problem statements.

**Adds.** Deterministic rules and thresholds that classify observed states;
each diagnosis carries the evidence it was derived from; diagnoses are data,
never instructions.

**Prerequisites.** Stages 4 and 5; the diagnostic rules are versioned and
reviewed like code.

**Test gate.** Injected fault scenarios (failed unit, full disk, crashed
worker) are classified correctly; benign load is not; adversarial log content
never changes a diagnosis.

## Stage 7 — Local AI integration (on-demand RTX, CPU fallback)

**Purpose.** Local inference that proposes, never executes, with no persistent
GPU activity.

**Adds.** A local inference service in its own confined account; the GPU device
is granted only for the duration of a request and released afterwards; a CPU
fallback path with a smaller model; strict request and response schemas in the
Stage 1 proposal format; model weights verified by digest.

**Prerequisites.** Stage 2 containment; no network after weights are loaded;
no runtime downloads; cgroup and GPU memory reservation so inference cannot
starve the host.

**Test gate.** The inference service, fed adversarial observations, causes no
effect outside its scratch directory; with the GPU absent the CPU fallback
produces schema-valid proposals; no GPU activity persists after a request.

## Stage 8 — Independent verification

**Purpose.** No single component both proposes and executes.

**Adds.** A verifier in a separate account with a separate implementation that
re-derives every decision from the policy, checks post-conditions and can veto;
a guardian process with a human veto channel; readiness evidence from real
subsystems.

**Prerequisites.** Stages 2, 4 and 5; the verifier cannot be written to by the
inference service or the broker.

**Test gate.** The verifier rejects every proposal the broker would reject plus
any whose post-condition fails; agreement between broker and verifier is
measured on a labelled corpus; the guardian stops the broker within the
required time.

## Stage 9 — Autonomous recovery (approved predefined recipes)

**Purpose.** Automated repair without a human in the loop, restricted to
recipes an administrator approved in advance.

**Adds.** Predefined recipes (typed action, exact target, preconditions,
post-conditions, rollback point) signed by the administrator; unattended
execution of a recipe when its preconditions match and the verifier agrees;
rate limits and cool-downs enforced with trusted time.

**Prerequisites.** Stages 3, 4, 7 and 8; durable replay protection and audit;
trusted time across reboot; the kill switch.

**Test gate.** In a fault-injection campaign every automated repair succeeds or
rolls back cleanly; no recipe touches protected infrastructure; an attacker who
controls all observations cannot trigger a recipe whose preconditions are not
met.

## Stage 10 — Autonomous engineering

**Purpose.** AI-generated patches and configuration for applications, applied
automatically under bounded runtime privileges.

**Adds.** Generated patches and configuration that pass the verifier's tests;
deployment only into the unprivileged runtime context of the affected
application, with the resource and network limits of Stage 2; automatic
rollback when post-conditions fail.

**Hard rules.**

- **Privileged executable code requires manual approval.** Anything that runs
  with privileges or inside the trusted computing base — units, polkit rules,
  sudoers, security tooling, kernel modules, Sentinel's own privileged
  components — is never deployed by automation.
- **Protected infrastructure is never modified by automation**, by any stage.
- No arbitrary code path exists from a proposal to a privileged context; the
  action allowlist stays closed.

**Prerequisites.** Stages 8 and 9 operating without incident for the agreed
period; a sandboxed test environment for generated changes; the verifier can
execute generated patches only inside that sandbox.

**Test gate.** Generated changes cannot escalate privileges, persist, reach the
network or touch protected infrastructure even when the model is adversarial;
every failing change is rolled back; privileged changes are always routed to a
human.

## Stage 11 — Knowledge and learning

**Purpose.** Improve diagnoses and recipes from outcomes without letting
experience weaken policy.

**Adds.** A local, reviewable knowledge base of past incidents, proposals,
verdicts and outcomes; suggestions for new recipes that administrators must
approve before they are used; no online learning during operation.

**Prerequisites.** Stages 9 and 10; the knowledge base is data — it can never
change the policy, the allowlist or the verifier.

**Test gate.** Poisoned knowledge-base entries cannot produce an allowed
action; learned suggestions are inert until approved.

## Stage 12 — Production readiness

**Purpose.** Run Sentinel on real hosts as a supported service.

**Adds.** Packaging, upgrades by the administrator only, monitoring of
Sentinel itself, documentation, incident response procedures and a formal
security review.

**Prerequisites.** All previous gates passed; an independent security audit;
a rehearsed rollback of Sentinel itself; confirmation that the operating
system has no dependency on Sentinel or its model.

**Test gate.** Audit findings resolved; a staged rollout with the kill switch
exercised; zero unapproved or unreversed host changes during the rollout.
