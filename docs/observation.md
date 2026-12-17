# Stage 5 observation lab

Use [Sentinel Stage 5 experiments](https://github.com/andr8076/Sentinel/actions/workflows/stage5-experiments.yml)
on a disposable GitHub-hosted Ubuntu 24.04 runner. The workflow summary lists
each check and its timing. The root controller creates three temporary accounts,
starts systemd units, mounts a 2 MiB tmpfs, changes test inputs and cleans up.
Do not run the controller on a workstation or server.

## What counts as a pass

| Controlled input | Required observation |
| --- | --- |
| Healthy startup, repeat samples and recovery | Active running unit, expected hashes, exact event counts and disk space |
| Fake failure text with control characters | Only the unknown event count increases. The unit stays active and the private marker stays out of output. |
| Oversized or missing log | Explicit oversized or unavailable field |
| Modified configuration, full disk, then both together | Matching config digest and available bytes. A further write must actually fail with ENOSPC. |
| 16 MiB allocation under a 64 MiB limit | At least 12 MiB of measured cgroup growth, unit still active |
| Closed private loopback endpoint | The fixture confirms connection refusal and emits one event. No external network is involved. |
| Exit code 42 | Failed unit with an exit-code result |
| Stopped observer socket | Explicit unavailable response and unsuccessful exit, followed by a fresh observation after restart |
| Three independently timed SIGKILLs | Signal failure observed within five seconds each. At most one unavailable poll per transition. |

The controller checks fixture bytes, canary, unit invocation, PID, active state
and disk space before and after each stable sample. It verifies the package
database digest independently. The final control runs after all three crashes.
Only the controller restarts the fixture.

Sample times cover launching the isolated sampler through receiving its output.
Crash times start at signal dispatch and end at receipt of the first matching
failed state. Polls target 250 ms spacing. A gap counts an unavailable response
during a transition. The controller checks the exit signal independently.
Three timings describe one runner run. They cannot establish a latency guarantee
or a long-term false alarm rate.

## Boundaries

The unprivileged sampler reads fixed systemd properties before and after the
worker request. A change in state, invocation ID or main PID invalidates the
sample. The sampler uses a private network namespace, read-only mounts and
local Unix sockets. It cannot see the fixture directory. Only its group and
root can connect to the systemd socket. A separate account tests that denial.

Each connection starts one worker with no request parser, no capabilities,
a private network, systemd syscall restrictions and read-only mounts. It opens
fixed regular files read-only, checks the dedicated disk mount and installs
an empty Landlock ruleset before parsing source contents. It checks read,
write and socket denials on each invocation. The lab targets x86-64 Linux
with Landlock ABI 3 or newer. These units are separate from the Stage 2 role
profiles and do not modify their grants.

The worker caps event data at 8 KiB, configuration at 4 KiB and dpkg status at
32 MiB. It publishes only counts, hashes, numeric metrics, a boot ID, boot-relative
times and explicit missing or oversized states. The sampler checks a 2 KiB
worker packet against an exact schema and the current boot and request window.
The final record is capped at 2304 bytes plus a newline. A digest indicates byte
identity. A log event is an untrusted claim, even when it matches a known token.

## Open gate

The experiment covers one fixed unit and fixture log. It has no repair route.
Diagnosis and false alarm scoring belong to Stage 6. The lab does not yet
cover sustained memory pressure, host-wide network loss or general host logs.
Before a two-week trial, integrate the production role protections, trusted
cross-boot timestamps, strictly owned proposal spool and independent audit
anchor. Fixture comparisons alone cannot establish zero changes across a host.
