# Sentinel — Durability, Restart and Trusted Time (Stage 1B design note)

**Production design.** A separate simulation covers a subset of replay. Stage 1B
performs no persistent host writes, by design; this note exists so that the
gaps are explicit, the target design is reviewable, and the stages that depend
on it have concrete prerequisites.

## 1. Production blockers: what Stage 1B keeps in memory

| In-memory state | Lost on restart | Consequence | Blocks |
| --- | --- | --- | --- |
| Consumed approvals and proposal ids | Replay protection | An approved proposal can be applied again after a restart. | any stage with real effects |
| Audit log (hash chain, anchor) | Every record | Effects before the restart are unaccounted for. | any stage with real effects |
| Rate-limit history | The budget | The execution limit resets on restart. | any stage with real effects |
| The broker lock | — | It serializes one process only. Two brokers (or two hosts sharing storage) would both apply the same approval. | any multi-process or long-running deployment |
| Clock reading | — | The injected clock is a stand-in; nothing is known about time across a reboot. | approval expiry, rate limits |
| Trusted state | Nothing, if reloaded | Safe only if the policy and evidence files are administrator-owned and immutable. | Stage 2 |

The tests in `tests/test_durability_limits.py` pin each of the first four
behaviours as a **known limitation**. They are expected to be rewritten when
the design below is implemented.

## 2. Durable, transactional audit and replay protection

### 2.1 Storage

- A journal owned by a dedicated audit account, in a directory the broker
  cannot rename, truncate or rewrite (append-only file with `chattr +a`, or a
  read-only bind mount plus an append-only descriptor). The broker writes
  through a narrow IPC channel to an audit service, never directly.
- "Append-only for the owner" is a weak guarantee on its own. Every record is
  hash-chained and the chain head `(hash, count)` is **anchored independently**:
  published (signed) to an account the broker cannot write — ideally a separate
  host. The chain detects modification by someone who cannot recompute the
  chain; it does **not** protect against the log's owner, who can rewrite every
  hash. Only the independent anchor does.
- The journal is the single source of truth for replay protection. There is no
  separate "consumed approvals" table that could drift from it.

### 2.2 Transaction protocol (write-ahead)

```
1. BEGIN   txid, proposal_digest, proposal_id, action, target,
           approval_digest, trusted_state_digest, clock reading,
           recovery_point_id                         -- fsync before any effect
2. EFFECT  (the one allowlisted operation)
3. COMMIT  txid, observed post-condition             -- fsync
```

- If anything fails between 1 and 3, an `ABORT` record is written when that is
  still possible. An approval is consumed by its `BEGIN` record, so the
  consumption is durable the moment the intent is journaled.
- Stage 1B already follows this shape in memory (`BEGIN`, effect, `COMMIT`,
  with the effect rolled back if `COMMIT` cannot be recorded); it lacks the
  fsync, the reboot recovery and the independent anchor.

### 2.3 Startup recovery — fail closed

| Finding at startup | Behaviour |
| --- | --- |
| Journal missing, unreadable, or shorter than the anchored count | Broker starts in deny-all (`AUDIT_UNAVAILABLE`) and raises an administrator alert. |
| Journal head does not match the independently anchored head | Deny-all; treat as tampering. |
| `BEGIN` without `COMMIT`/`ABORT` for some target | Unknown outcome: the target is marked *needs reconciliation*. Every action on it is denied until the verifier confirms the post-condition or the recovery engine rolls back to `recovery_point_id`. |
| Replay of the journal yields an unknown action type or rule | Deny-all: the policy and journal disagree. |
| Clock not trustworthy (section 3) | Deny-all (`TIME_UNTRUSTED`) until time is trustworthy. |

Only after a clean replay does the broker rebuild consumed approvals,
rate-limit history and proposal ids from the journal and open for requests.

### 2.4 Cross-process locking

- Exactly one broker per host holds an exclusive lock (a lock file in its own
  state directory, or a systemd-activated single instance with no shared
  socket). A second instance fails to acquire the lock and exits without
  serving.
- The in-process lock of Stage 1B remains: it serializes threads inside the one
  broker. It is not a substitute for the cross-process lock.

## 3. Trusted time across reboots

Time decides approval expiry and rate limits, so an untrustworthy clock must
fail closed rather than be guessed.

**Requirements.** Monotonic within one boot; comparable across boots; never
derived from request arrival or from anything an attacker controls.

**Sources.** `CLOCK_MONOTONIC` (resets at boot), `CLOCK_REALTIME` (wall time,
can step), the real-time clock, the boot identifier, and whether the system
clock is synchronised.

**Persisted broker state.** `boot_id`, `last_monotonic_ns`, `last_wall_ns`, and
a strictly increasing sequence number, written with every `COMMIT`.

**Startup.**

1. If `boot_id` differs from the stored value, a reboot happened and the
   monotonic clock restarted. No approval or rate-limit decision is made until
   time is trusted.
2. Time is trusted only when the wall clock is synchronised (for example
   `systemd-timesyncd` reports synchronised), the real-time clock is present
   and sane, and wall time is not earlier than `last_wall_ns` (small tolerance).
3. Otherwise the broker runs deny-all (`TIME_UNTRUSTED`) until an
   administrator attests the time or synchronisation completes.

**Decisions.** Approvals carry `issued_at` and `expires_at` in wall time and
are checked against trusted wall time. Rate limits use the monotonic clock
within a boot and, at startup, conservatively treat the budget as exhausted
until the wall-clock check passes.

**During operation.** If the wall clock moves backwards beyond tolerance, or
the monotonic clock does, the broker fails closed until an administrator
intervenes. Stage 1B already denies a reading that moves backwards
(`CLOCK_INVALID`).

## 4. Power loss

- The `BEGIN` record is fsynced before the effect, so a crash can only leave
  "intent without outcome", never "outcome without intent".
- On the next boot the recovery engine (Stage 3) reconciles every open
  transaction: check the post-condition; if unmet, roll back to the recovery
  point; if met, record `COMMIT (recovered)`.
- Filesystem changes are made on snapshot-capable storage so that a crash
  mid-write leaves either the old or the new state.

## 5. What this means for the roadmap

- Stage 2 (Containment) must already provide the accounts and directories this
  design assumes.
- The journal, startup recovery and cross-process lock are prerequisites for
  Stage 4 (Controlled execution) and everything after it.
- Trusted time across reboot is a prerequisite for any stage that honours
  approval expiry on a real host.
- Until then the prototype stays simulation-only: its in-memory limits are
  acceptable precisely because nothing it does can outlive the process.

## Simulation

`src/sentinel/recovery.py` models a single demo-app configuration restore.
Each record binds the phase, transaction digest, approval digest and hashes
of the original and desired bytes. Start with GENESIS and hash the previous
binary digest concatenated with canonical JSON for each record. Supply the
count and final hex digest from a separate trusted source. Tests compute
these from fixtures. There is no independent storage yet.

An open BEGIN blocks another transaction. A verified observation of the
old bytes proposes ABORT, the new bytes propose COMMIT, and anything else
keeps the target blocked. Replay the extended journal against its new anchor
before considering the transaction closed. Both outcomes spend the approval.
The broker remains unchanged. This model performs no writes, verification
of caller identity, filesystem restoration, production policy checks or clock
recovery. Passing these tests cannot enable execution.

### Simulated rollback

1. Capture the original and desired configuration before the change. Each
   is limited to 64 KiB. Keep the immutable original separately and journal
   the proposed BEGIN. Verify the point against the replayed state.
2. To undo a known change, request ROLLBACK while the observed bytes match
   the desired digest. Anchor and replay that intent before simulating a
   restore. Reserve room for both ROLLBACK and ABORT.
3. After a restart, the intent prevents COMMIT even if the new bytes are
   still present. Recheck the snapshot and observation before returning the
   original bytes. Already restored bytes pass through unchanged. Unknown
   bytes require investigation and remain blocked.
4. Only a separate verified observation of the original bytes permits ABORT.
   Replay the anchored ABORT to close the transaction. The approval stays spent.

All states passed to these helpers must come from trusted replay. Callers
model persistence and verification in memory. An older reader rejects the
new ROLLBACK phase. No live broker or storage path uses this protocol.

## Persistent simulation storage

The separate Linux module `src/recovery_store.py` persists synthetic demo-app
state. Use a dedicated, pre-existing, durable 0700 directory under trusted
ancestors on a local filesystem. Provision once with initialize(directory).
On restart call recover(directory, expected_anchor). Never initialize to
repair a missing checkpoint. Supply the returned anchor to append along
with a record and, for BEGIN only, the recovery point.

Each writer locks the directory, verifies the previous generation and
replays the proposed journal. It writes the complete history and active
snapshot to a private 0600 file, syncs it, atomically replaces the previous
checkpoint, syncs the directory and reads back the result. The 2 MiB limit
bounds each generation. Terminal records drop the active snapshot. Crashes
can leave private .pending-* files containing synthetic data. Recovery
ignores them. This is a full rewrite per transition.

Stop on any error. A failed directory sync can leave the new generation
visible. Reconcile against independently retained evidence before retrying.
Omitting the expected anchor checks local consistency only. A writer with
directory access can replace the whole history. The Stage 3 harness keeps the witness on the runner outside the guest.
A production trust service, physical hardware tests and broker integration
remain open. Only synthetic configuration bytes belong here.

## Stage 3 recovery engine

`src/recovery_engine.py` operates on a trusted, disposable fixture tree.
The single target is `target/demo.conf`. The engine snapshots the bytes
and numeric owner, group and mode of this file and `target/packages.json`.
The inventory is evidence only. A change to it blocks recovery. The engine
never invokes a package manager. Only ordinary single-link files up to
32 KiB each with safe modes fit this model. The combined encoded image
must also fit the journal's 64 KiB snapshot limit. ACLs, extended attributes
and arbitrary host paths are outside this fixture contract.

The portable backup is part of BEGIN. On Btrfs the test also creates and
checks a read-only subvolume snapshot before BEGIN. Restart restores from
the journal, verifies readback, and records ABORT. Only an explicit matching
transaction decision can commit the desired state. An existing rollback
intent wins over a later approval. Unknown bytes or metadata block writes.
The separate Stage 4 broker must authenticate decisions before live use.

An administrator can place a DISABLED entry in the trusted root to stop
new and resumed operations at the next check. This cannot cancel a rename
already in progress. Remove the entry only after review, then restart.
The fixture assumes exclusive access by cooperating writers. The root
lock covers journal replay, backup, replacement, readback and reconciliation.

### Witness and crash boundary

The disposable guest sends journal generations over a private virtual
serial connection. The runner durably stores an allowed pair consisting of
the confirmed anchor and the prepared successor before acknowledging.
When the guest reopens a valid checkpoint, the runner accepts only a member
of that pair and narrows it to a single confirmed anchor. No effect begins
until BEGIN is confirmed. This detects a rewound confirmed checkpoint in
the simulation. The runner and guest code are trusted. A compromised guest
or an attacker who controls both storage locations is outside this test.

The Stage 3 recovery workflow builds a minimal Linux guest, with no network
and only a blank Btrfs virtual disk. It stops QEMU without guest shutdown,
boots the same disk twice, and compares terminal generation and contents.
An external counter rejects repeat application. Cuts around rename may
leave either adjacent generation visible. An uncommitted effect must be
undone. A durable COMMIT must survive. VM power cuts do not model physical
controller caches, disk failure, or loss of the external witness.

## Signed restore approvals

`src/signed_restore.py` adds an authenticated entry point to the fixed
`demo-app` restore. The fixture harness provisions a unique 32-byte instance
ID as lowercase hex, a map from operator ID to raw Ed25519 public key, and a
trusted clock. The operator's private key stays with the signing client.
The approved operator must match the name in the broker's trusted approval.

The envelope is canonical ASCII JSON. Its `claims` object holds
`audience`, `actor`, `expires_ns`, `trusted_digest`, `transaction`,
`proposal_digest`, `before` and `after`. The two target digests bind the
configuration bytes, inventory, ownership and mode to the approval. Sign
the canonical claims prefixed with the bytes in `signed_restore.DOMAIN`.
The outer `signature` field uses lowercase hex. Python's cryptography
package provides Ed25519 verification.

The engine rechecks signature validity, expiry and current broker approval
before replacing the fixture and before closing it. Signed BEGIN retains
the envelope through closure, with the terminal record carrying the outcome.
`recovery_store.history` takes the independently retained terminal anchor.
Use `ApprovalKeys.verify_record` on its signed BEGIN to verify attribution
with the historical public key. Older journal entries replay in their
original representation. The earlier unsigned fixture entry point remains
available for existing simulations.

The signed path uses the fixture broker and a test witness. The service
guard requires a signed UTC issue time. The injected-clock configuration
tests can still read older envelopes. Use `require_issue=True` with
`ApprovalKeys` for the UTC approval window.

### Reversing a committed configuration change

Before a signed change reaches BEGIN, the executor saves the original
configuration under its full image digest in the private journal directory
and syncs the file and directory. These files contain the original bytes.
Protect them along with the journal. Keep the preimage for as long as
reversal can be required.

For a reversal, prepare a new `config.restore` proposal for `demo-app`
using the existing `last-known-good` snapshot selector. It selects the
preimage of the latest signed commit. It does not certify the old
configuration as healthy. Inspect the displayed bytes. Require a new
proposal ID, a matching trusted approval and a separate signature.
The executor checks the current configuration, ownership, permissions
and package inventory against the anchored commit and verifies the
complete old image. A missing or altered preimage or intervening state
change blocks reversal. The reversal has its own BEGIN and COMMIT.
Earlier approvals remain spent. Restoration of an interrupted write
continues to use the Stage 3 recovery point.

### Operator review and signing

Run the command from the repository with `PYTHONPATH=src`. Use the same
trusted fixture snapshot, recovery root and instance ID that the executor
uses. Supply an expiry in nanoseconds on the executor's clock. The signer
checks that the expiry fits the trusted approval. The executor checks the
current time before applying the restore.

```bash
PYTHONPATH=src python3 -m approve_restore \
  --proposal fixtures/proposals/07_restore_config_baseline.json \
  --trusted-root fixtures \
  --recovery-root "$SENTINEL_FIXTURE_ROOT" \
  --instance-id "$SENTINEL_FIXTURE_INSTANCE" \
  --expires-ns "$SENTINEL_APPROVAL_EXPIRY"
```

The review shows the exact old and new bytes, file metadata, package
inventory as hex, proposal reason, and signed claims. Add
`--key /path/to/operator.pem` to sign. Use an encrypted Ed25519 PEM file
with mode 0600 or 0400. Register its public key for the operator named in
the trusted approval. Signing requires typing the full review fingerprint
and entering the key passphrase on the terminal. Redirect stdout to a
private file to save the canonical envelope for the signed executor.

## Service request boundary

The GitHub fixture gives the executor account access to one systemd
sequential-packet socket, /run/sentinel-phase4/guard.sock. Only the
dedicated guard account can open the two fixed effect sockets and the
witness socket. The guard owns the private service journal. Its systemd unit
runs without capabilities and with a read-only system tree except for
its state directory. Each side checks kernel peer credentials.

The guard takes one bounded request per connection. It loads the instance,
operator public key, boot ID and policy from root-owned files. The executor
cannot supply a unit path, trusted identity, time, policy or audit head.
The guard reconciles interrupted intents before handling a new request.
It checks the service precondition again after witnessing dispatch intent,
then rechecks the proposal, approval, key provisioning and emergency stop
immediately before connecting. The administrator can create
/run/sentinel-phase4/DISABLED to block new dispatches. To drain the fixture,
stop the two action sockets and wait for accepted jobs to finish.

Use `service_guard.request(service_guard.execute_packet(raw, envelope))`
from the fixture executor with the exact proposal and signed envelope bytes.
A confirmed result means the postcondition and witness acknowledgement both
succeeded. A blocked request cannot establish the outcome of an earlier
request. Treat a lost response as unknown. Do not retry an action to find
out what happened. After draining, the executor can request incident evidence
with `request(b"?")` and submit a signed acknowledgement with
`request(b"R" + resolution)`. The trusted operator retains the original
approval independently.

The fixture provisions a random instance ID and an Ed25519 public key
over a private startup channel. The guard checks the signed issue and
expiry times using [administrator-attested UTC](#administrator-attested-utc).
The guard and administrator are trusted. A compromised executor can
withhold messages or submit valid unused approvals within their scope,
but cannot issue a raw restart or reload through its own socket grants.

## Service operation journal

`src/controlled_service.py` accepts typed restart and reload proposals for the
disposable demo service. It requires the existing broker decision and an
Ed25519 envelope signed under the service-specific domain. Claims bind the
verb, fixed unit, proposal ID and digest, operator, instance ID, expiry,
trusted-state digest, and observed invocation and reload count. The test
uses an ephemeral operator key and drives the terminal signer for
restart, reload and acknowledgement.

The controller holds a directory lock from intake through result recording.
It saves the exact proposal, signed envelope, precondition and state in
SQLite using DELETE journal mode and EXTRA synchronization. The controller
records dispatch intent before connecting to the fixed socket. Both the
proposal ID and the proposal digest are unique for the life of the journal.

| State at startup | Recovery behavior |
| --- | --- |
| Prepared | Close as cancelled. The controller could not have connected. |
| Dispatching | Preserve the observed state if readable and hold for review. |
| Needs review | Keep the hold in place and deny further service requests. |
| Reviewed unknown | Preserve both signatures and the original observations. Reject replay. |
| Confirmed or cancelled | Preserve the outcome and reject another use of the same proposal. |

A changed invocation after an interruption is evidence of a change, with
no attribution to the pending request. Startup never connects to an action
socket and cannot clear an ambiguous result. In-flight service operations
may finish after the process that requested them exits. The DISABLED flag
blocks new dispatches and does not cancel jobs already accepted by systemd.

The caller supplies a trusted, private journal directory on a local
filesystem. The test verifies process interruption and durable replay.
The controller checks the journal against the independent witness below. Systemd restart cannot restore an old process or
its memory. Service operations remain limited to the disposable fixture.

### Closing an interrupted service request

The administrator stops both fixture sockets and keeps them stopped
throughout review. The harness checks that both are inactive and dead,
that no active or transitioning handlers remain and that systemd has
no queued fixture jobs. These checks rely on exclusive administrative
control during the review. The executor cannot stop or start the sockets.

1. Call `review_binding()` after reconciliation. It returns the incident
   fields, authorized actor and trusted digest. The fields include the
   original approval hash, precondition, recovery observation and current
   state. An unavailable recovery observation stays null.
2. The original approver must explicitly accept the observed state with
   the outcome unknown. Sign the canonical claims with a fresh expiry,
   audience, actor and trusted digest under `REVIEW_DOMAIN`. The test uses
   an ephemeral key. Use the terminal workflow below.
3. Pass the envelope to `resolve()`. Under the directory lock, it checks
   the signature, repeats the drain, observation and authorization checks,
   and stores the signature and `reviewed_unknown` state in one update.
   The administrator can then restart the sockets separately.

If authority has changed or the broker no longer approves the original
proposal, the hold remains. A review never dispatches, clears DISABLED,
attributes the change or permits reuse of the proposal. Version 1 journals
upgrade to version 2 in a single transaction on first locked access.

### Administrator-attested UTC

The administrator enrolls a verified raw 32-byte Ed25519 public key
and supplies an independently trusted UTC reference in Unix nanoseconds.
Run the root-owned `guard_authority.py` from the installed fixture with
`enroll --public-key operator.pub --utc-ns "$UTC_NS"`. The operator keeps
the encrypted private key. The administrator must authenticate the public
key out of band. Initial enrollment is exclusive. A new boot or expiry of
the one-hour attestation requires `attest --utc-ns "$UTC_NS"`. This
preserves the instance and key. The test administrator uses disposable
credentials and simulates a trusted reference with the runner or guest
clock. The tests do not establish external clock accuracy.

Provision only while the guard is stopped. Use `rotate --public-key
replacement.pub --utc-ns "$UTC_NS"` to replace the key and instance
together. Preserve old public keys for audit. Resolve pending holds
before a planned rotation. If an emergency rotation invalidates the
original approver, keep the incident blocked for independent investigation.

The guard records a durable generation, boot ID, elapsed boot time,
UTC high-water mark and sequence in its private clock database. Every
successful trusted read persists the new floor. A backward clock,
more than five seconds of deviation from the attested reference plus
elapsed boot time, or a stale boot or generation blocks approvals.
A later administrator attestation must clear the prior time floor.
Missing clock state cannot be reinitialized by a request. This design
trusts the administrator, kernel and guard storage. It cannot detect
coordinated rollback of all trusted storage.

### Service signing

Use the operator account on the disposable fixture host. Keep the encrypted
Ed25519 PEM key private (0400 or 0600) and obtain the instance ID, policy,
approval window and original public key from trusted provisioning.
The following example assumes the fixture service is running and the
administrator supplies the provisioned instance ID and the operator uses
UTC nanoseconds for ISSUED_NS and EXPIRES_NS. The signed window can be
at most ten minutes. Use the provisioned fixture directory, including
the trusted approval for this exact proposal.

```bash
umask 077
export PYTHONPATH=src
common=(--proposal "$TRUST/proposals/01_restart_demo_app.json"
        --trusted-root "$TRUST" --instance-id "$INSTANCE_ID"
        --issued-ns "$ISSUED_NS" --expires-ns "$EXPIRES_NS")
python3 -m approve_service authorize "${common[@]}"
python3 -m approve_service authorize "${common[@]}" --key operator.pem > approval.json
```

Without a key the command prints a preview. Check the action, reason,
unit, observed invocation, reload count and signed claims. Signing requires
the complete fingerprint on the controlling terminal and a passphrase.
Only the signed envelope goes to stdout. Send its exact bytes with the original proposal through the
[service request boundary](#service-request-boundary). The command itself
never dispatches. The checked-in reload fixture is deliberately unapproved.

For a hold, export the first value of `review_binding()` as canonical JSON
without a trailing newline to incident.json. Retain the original signed
approval unchanged. Refresh both times in the common arguments and keep
both sockets stopped. Supply the trusted 32-byte raw public key separately.

```bash
review=(acknowledge-unknown "${common[@]}" --incident incident.json
        --approval approval.json --public-key operator.pub)
python3 -m approve_service "${review[@]}"
python3 -m approve_service "${review[@]}" --key operator.pem > resolution.json
```

Check the recovery observation against the current state before accepting
the unknown outcome. Send resolution.json through the guard for `resolve()`. The controller
matches the evidence against its journal under lock. The terminal checks
the original signature, live observation and gateway inactivity independently.
The hosted test runs the terminal under a separate operator account with
a disposable key. A private channel carries the public key, approvals and
review evidence between the two test processes.

### Independent service witness

The fixture provisions one empty guard journal and one empty witness
database together. The witness runs under sentinel-phase4-audit with
its own 0700 state directory. A systemd-owned Unix sequential packet socket
accepts fixed-size requests from the guard UID. Neither operator nor
executor can connect directly to action or witness sockets.

The witness commits each transition with SQLite EXTRA synchronization.
A preparation commits to the previous closed history, proposal ID, exact
proposal bytes, approval, action and service precondition. Later transitions
must retain that identity and follow the allowed state machine. An
acknowledgement must retain the recovery observation. The witness rejects
duplicate request IDs and proposal hashes. It replays its bounded event
sequence on each exchange. The controller checks the ordered journal
against the witness before execution, reconciliation, review and verified
history reads. Use `ControlledService.history()` for verified reads.
`ServiceJournal.history()` reads only local evidence.

### Recovering an interrupted journal update

Every service transition now uses three durable steps under the guard
directory lock.

1. The guard opens a local SQLite transaction and computes the resulting
   history digest. The witness verifies the proposed transition against
   its committed history and saves one pending commitment.
2. The guard commits the local transaction.
3. The witness compares the local digest with the pending commitment
   and commits the matching event. Dispatch requires acknowledgement of
   this final step for the dispatch intent.

Reconciliation runs before processing a new request. An exact match
with the proposed digest completes the pending event. An exact match
with its predecessor records the abandoned attempt separately and keeps
the previous committed history. Any other digest blocks both paths and
preserves the pending commitment. Reads and checkpoint recovery cannot
settle a pending event. A lost final reply requires reconciliation, never
a second dispatch. A committed dispatch without a committed outcome still
requires operator review. Only a committed signed resolution releases it.

Upgrade the fixture guard and witness together while stopped. On first
access the witness adds staging tables to an existing version-zero
ledger. It never creates a new ledger during recovery. The legacy append
message cannot authorize dispatch under the new protocol. A mismatch
from before staging was introduced still requires investigation.

### Offline service checkpoint recovery

The [runner trial](https://github.com/andr8076/Sentinel/actions/runs/50043278616)
removed a signed resolution from the local journal, confirmed that reads
failed, then recovered the exact witnessed state without a service action.
This procedure assumes the witness is independently trusted and intact.

- As the fixture guard account, run `service_guard.py checkpoint` against
  a healthy, nonempty journal. It saves a private SQLite snapshot under
  `/var/lib/sentinel-phase4-guard/checkpoint` and prints the verified digest.
  Archive snapshots securely outside the guard account. Move an existing
  checkpoint aside before taking another. Existing files are never replaced.
- If the local history diverges, preserve both databases. An administrator
  must create the root-owned `/run/sentinel-phase4/DISABLED` marker,
  stop the guard socket and service, stop both action sockets and drain
  the handlers. Keep the witness available. Keep the system stopped while
  investigating and restoring.
- For a readable local journal, place the matching checkpoint back in its
  original directory with guard ownership, directory mode 0700 and file
  mode 0600. As the guard account run `service_guard.py restore-checkpoint`.
  It verifies the full ordered history against the witness, saves the
  conflicting database in a new private `conflict-*` directory and prints
  its path. It checks the reconstructed rows and maintenance conditions
  again before committing. The stop marker remains in place.
- Review the retained evidence and reconcile before resuming. Missing,
  empty, stale or altered checkpoints cannot repair a conflict. An
  unreadable database, missing witness, unresolved staging conflict or
  absence of an exact snapshot requires further investigation. Never
  recreate a witness from the guard's copy.

The witness retains commitments, not backups of signed documents.
It cannot prove an effect occurred, prevent direct use of an action
socket by a compromised guard or detect coordinated rollback of both stores.
