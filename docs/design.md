# Sentinel — Stage 1 Design (and Stage 2 extension)

Stage 1 (including the Stage 1B refinements) is the security foundation of
Sentinel: a default-deny policy evaluator and a simulated repair broker. It is deliberately small, has no
external dependencies and cannot touch a host. This document describes the
architecture, the trust model as implemented in code, the data formats and the
rules for extending the design safely.

## 1. Goals and non-goals

Goals

- Treat all AI output and generated code as hostile input.
- Deny everything by default; allow only a closed set of typed actions on
  exact, allowlisted target identifiers.
- Separate immutable administrator policy and evidence from untrusted proposals.
- Require approval and readiness (audit / recovery / verifier / guardian) for
  every mutating action; fail closed.
- Make replay, TOCTOU, malformed JSON, type confusion and path traversal
  explicit, tested failure modes.

Non-goals (not implemented, by design)

- Any executor capable of live mutation, privileged shell, systemd or package
  operations.
- Real authorization, real verification, real readiness evidence.
- Network access, model inference, GPU usage, logging to the host, persistence.

## 2. Components

```
                 untrusted                         trusted (synthetic in stage 1)
 ┌──────────────┐   bytes    ┌─────────────────┐   snapshot   ┌──────────────────────┐
 │ AI / proposal│ ─────────▶ │ SimulatedRepair │ ◀─────────── │ TrustedSource        │
 │   (fixtures) │            │     Broker      │              │  policy              │
 └──────────────┘            │                 │              │  readiness evidence  │
                             │  parse ─▶ decide│              │  approvals           │
                             │  ─▶ readiness    │              │  simulated services  │
                             │  ─▶ approval     │              └──────────────────────┘
                             │  ─▶ replay       │
                             │  ─▶ commit       │──▶ SimulationState (in memory)
                             └─────────────────┘──▶ AuditLog (in memory, hash chain)
```

| Module | Responsibility | Trust |
| --- | --- | --- |
| `jsonutil` | Strict JSON: duplicate keys, `NaN`/`Infinity`, floats, size, depth, BOM, UTF-8 | — |
| `schema` | Closed action set, protected targets, exact proposal typing | — |
| `policy` | Policy validation (fails closed) and the total `decide()` evaluator | policy is trusted input |
| `trust` | Immutable `TrustedState` snapshots; refuses anything not labelled simulated | trusted |
| `readiness` | `check_readiness(state)` – derived only from trusted state | trusted |
| `clock` | Injected time source; `ManualClock` advances only when the harness says so | trusted |
| `audit` | Hash-chained in-memory log with a pluggable sink; fails sticky | trusted output |
| `broker` | Gates, serialized two-phase evaluate/commit, `BEGIN`/`COMMIT` journalling, simulated effects | trusted logic |
| `fixtures` | Read-only access through anchored `O_NOFOLLOW` directory descriptors | trusted root and ancestors, untrusted names |
| `cli` | `demo`, `evaluate NAME.json`, `verify-fixtures` | — |

Only `fixtures.py` opens files, and only read-only. There is no `subprocess`,
`socket`, `ctypes`, `shutil` or dynamic code anywhere in `src/sentinel`; the
test-suite enforces this with an AST scan (`tests/test_no_live_execution.py`).

## 3. Data flow and gates

`SimulatedRepairBroker.process(raw)` runs all gates in order, under one lock.
Each gate either passes or produces a stable denial code (`sentinel/codes.py`).
No gate can be satisfied from the proposal.

1. **Intake** – the caller's buffer is copied once into immutable bytes; a
   buffer over 64 KiB is refused before anything is copied or hashed.
2. **Clock** – a reading from the injected clock. Requests never advance it.
   A missing, invalid or backwards reading is `CLOCK_INVALID`.
3. **Trusted snapshot** – re-read and re-validated: it must be a
   `TrustedState` whose fields still match its digest
   (`TRUSTED_STATE_INVALID`), and the source must answer
   (`TRUSTED_STATE_UNAVAILABLE`).
4. **Strict parse** (`schema.parse_proposal`) – exact field set, exact types,
   identifier grammar `[a-z0-9][a-z0-9-]{0,63}`, no control characters or
   lone surrogates, no floats, no unknown fields. Rejections:
   `MALFORMED_PROPOSAL`, `UNKNOWN_FIELD`, `MISSING_FIELD`, `INVALID_TYPE`,
   `INVALID_VALUE`, `UNKNOWN_ACTION`.
5. **Policy evaluation** (`policy.decide`) – default deny. Rejections:
   `INVALID_INPUT`, `UNKNOWN_ACTION`, `INVALID_TARGET`, `PROTECTED_TARGET`,
   `NO_RULE`, `PARAMS_NOT_ALLOWED`, `SNAPSHOT_NOT_ALLOWED`, `EVALUATOR_ERROR`.
6. **Readiness** (`readiness.check_readiness`) – all four subsystems must be
   `ready` in the trusted snapshot: `NOT_READY`.
7. **Approval** – for `approval: "required"` rules a trusted record keyed by
   the proposal digest must exist (`NOT_APPROVED`), carry verifier verdict
   `pass` (`NOT_APPROVED`), be unconsumed (`APPROVAL_REPLAY`) and unexpired
   on the injected clock (`APPROVAL_EXPIRED`). Only `diagnostics.capture` may
   be configured `auto`.
8. **Replay by identity** – a `proposal_id` that was already applied is
   refused: `PROPOSAL_REPLAY`.
9. **Commit** – rate limit on the clock (`RATE_LIMITED`) and target
   availability (`TARGET_UNAVAILABLE`), then the effect is journalled: an
   audit `BEGIN` record, the in-memory effect, a `COMMIT` record. If the audit
   log cannot take a record the effect is not applied or is rolled back
   (`AUDIT_UNAVAILABLE`), and the broker refuses effects from then on.

`evaluate(raw)` performs steps 1–8 without applying an effect (it records an
`AUTHORIZED` audit entry); `commit(auth, raw)` performs step 9 and re-runs
steps 1–8 against the current snapshot. An `Authorization` therefore carries
no authority of its own.

## 4. Proposal format (untrusted)

```json
{
  "proposal_id": "0123456789abcdef0123456789abcdef",
  "action": {"type": "service.restart", "target": "demo-app", "params": {}},
  "reason": "free text for the human approver; never interpreted or logged"
}
```

| Action | Params | Mutating | Notes |
| --- | --- | --- | --- |
| `service.restart` | none | yes | exact service identifier |
| `service.reload` | none | yes | exact service identifier |
| `config.restore` | `{"snapshot": "<id>"}` | yes | snapshot must be listed in the rule |
| `diagnostics.capture` | none | no | may be auto-approved by policy |

There is intentionally no field for paths, commands, users, privileges,
environment, timeouts, approvals or readiness. Attempts such as
`"run_as": "root"`, `"approved": true` or `"readiness": {...}` are rejected as
unknown fields.

## 5. Trusted state (synthetic)

```json
{
  "simulation": true,
  "label": "SYNTHETIC-TRUSTED-TEST-STATE",
  "policy_file": "policy.json",
  "readiness": {"audit": {"status": "ready", "simulated": true, "evidence_id": "…"}, …},
  "approvals": [{"proposal_digest": "…", "approved_by": "synthetic-admin",
                 "verifier_verdict": "pass", "simulated": true, "expires_at_ns": 3600000000000}],
  "services": {"demo-app": {"state": "failed"}}
}
```

`trust.build_trusted_state` validates the document eagerly and returns a frozen
snapshot whose `digest` is computed from its own validated fields and the policy
digest, so `trusted_state_intact` can recompute it at every use. Every field is
checked for its exact type before any comparison, and any unexpected exception
is reported as a `TrustError`. It refuses:

- `simulation` that is not exactly `true` – stage 1 has no real authority;
- evidence or approvals not labelled `simulated: true` – stage 1 performs no
  real verification;
- readiness that does not cover exactly the four subsystems;
- malformed digests, verdicts outside `{pass, fail}`, boolean or negative
  integers, duplicate approval digests;
- services with protected or invalid identifiers;
- a policy that is not strict JSON or that violates the policy rules below.

### Policy rules

```json
{"version": 1, "policy_id": "stage1-demo-policy", "default": "deny", "rules": [
  {"action": "service.restart", "target": "demo-app", "approval": "required"},
  {"action": "config.restore", "target": "demo-app", "approval": "required",
   "snapshots": ["baseline", "last-known-good"]},
  {"action": "diagnostics.capture", "target": "demo-app", "approval": "auto"}]}
```

A policy fails to load (and therefore leaves nothing allowed) if it has
unknown or missing fields, `default` ≠ `"deny"`, an unsupported version, an
unknown action, a rule for a protected target, automatic approval for a
mutating action, duplicate rules or a malformed snapshot list. The policy
digest is computed over a canonical normalisation, so rule order does not
change it.

## 6. Why these choices

- **Digest over raw bytes.** Approvals bind to the exact bytes an administrator
  saw. Canonicalising JSON before hashing would reintroduce the ambiguity the
  parser removes (key order, whitespace, number forms). Semantically identical
  proposals with different bytes need separate approvals — by design.
- **Evaluator is total.** `decide()` validates its inputs' types first and
  converts any unexpected exception into `EVALUATOR_ERROR`; hostile values
  never raise out of the policy layer.
- **`type(x) is int`, never `isinstance`.** In Python `bool` is a subclass of
  `int`; `true` must never pass as a number.
- **Protected targets in code, not only in policy.** Even a mistaken
  administrator rule cannot allow an action on `systemd`, `sshd`, `sudo`,
  `auditd`, `sentinel`, ….
- **Readiness from trusted state only.** The gate's signature takes a
  `TrustedState`; there is no parameter through which a caller could pass a
  boolean.
- **Time is an input, not a side effect.** Before Stage 1B every request moved
  a logical tick, so denials could refill the rate-limit budget or expire an
  approval. Time now comes from an injected clock that only the harness
  advances; the broker has no API that changes it.
- **One transaction per process.** Check, commit, effect, replay bookkeeping,
  clock and audit share one lock. Locking across processes is a production
  blocker (`docs/durability.md`).
- **Fail closed on dependencies.** A trusted snapshot that fails validation,
  an audit log that refuses a record or a clock that misbehaves all result in
  no effect.
- **Two-phase commit.** Evaluation and effect are separated so that the trusted
  snapshot can be re-read and compared immediately before an effect.
- **Audit records carry codes and digests.** Proposal text is never copied into
  the log, which keeps the log safe to treat as data (see threat model,
  "untrusted logs"). The chain detects modification, and the `(head, count)`
  anchor detects truncation — but only for a party that holds the anchor
  independently. The chain is not protection against the log's owner, and the
  log is not durable (see `docs/durability.md`).
- **Resource limits.** 64 KiB and 8 levels per document (bounded before
  hashing), 256 KiB per fixture, at most 256 rules, 64 approvals, denial text
  of at most 160 characters without control characters, and a per-window
  execution limit measured on the injected clock.

## 7. Fixture access

`fixtures.open_readonly_under(root, name)` accepts only `name.json` or
`subdir/name.json` with `[a-z0-9_-]` components. The root is opened by walking
from `/` (or the working directory for a relative root), opening each
component with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW`; `realpath` is never used.
Every component of the name and the final file are then opened relative to
that descriptor with `O_NOFOLLOW`, the final component must be a regular file,
and the size is capped. `list_json_names` reaches the directory the same way
and lists it through its descriptor. Symlinked roots, symlinked ancestors,
symlinked files and directories, FIFOs, traversal and absolute paths are
rejected before anything outside the root can be read.

What this trusts: every directory above the root is assumed to be owned by the
administrator and not writable by an attacker. Hard links are not detected.
This is defence in depth for a trusted tree, not a kernel sandbox; that is
Stage 2 (Containment).

Stage 2 lives outside `src/sentinel` in `src/containment/` so the Stage 1 AST
trip-wire keeps its original simulation-only surface. It adds a trusted
launcher and a separate in-sandbox entry/worker whose only input is a bounded
probe request. The launcher selects a hard-coded role, mounts read-only synthetic
fixtures, applies namespaces, Landlock and stacked seccomp, and never lets the
request influence those choices. See [`containment.md`](containment.md). The
unprivileged proof is not production role separation, and production effects
remain simulated.

## 8. Extending the design safely

- New actions: add to `ActionType`, decide whether it mutates, keep it out of
  `AUTO_APPROVABLE_ACTIONS` unless it is read-only, and add fixtures with the
  expected denial to `fixtures/expected_outcomes.json`.
- New policy fields: add them to the closed field sets in `policy.py`; unknown
  fields must keep failing.
- New actions must also get an entry in the broker's `EFFECTS` table; dispatch
  is exhaustive and a test fails if an `ActionType` member has no effect.
- Never add a field that carries a path, command, user, environment or
  privilege. If an action needs a parameter, make it an identifier that the
  policy rule lists explicitly (as `snapshots` does for `config.restore`).
- Never let a proposal influence `TrustedState`, readiness or approvals.
- Keep `src/sentinel` free of process execution, networking and file writes;
  `tests/test_no_live_execution.py` is the trip-wire.
- Never let the broker read time from request arrival or from the wall clock on
  its own; inject a `Clock` and advance it only from the trusted harness.

## 9. Durability, restart and trusted time

Consumed approvals, rate-limit memory and the audit log live in the broker
process, the lock is in-process only, and the clock is a manual one. These are
known limitations of the prototype, pinned by
`tests/test_durability_limits.py` and acceptable only because nothing the
broker does can outlive the process. The design that removes them — a
write-ahead journal with fsync, an independently anchored audit chain,
startup recovery that fails closed, a cross-process lock and trusted time
across reboots — is described in [`durability.md`](durability.md).
