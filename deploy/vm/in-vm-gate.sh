#!/bin/bash
# Runs INSIDE the disposable VM only.  Installs the Stage 2 root-owned layout
# and validates accounts, the systemd unit sandbox and AppArmor separation by
# starting the actual sentinel@<role>.service template for every role with a
# fixed stdin request.  Any missing kernel control or failed check exits
# nonzero; this is the production gate.
set -euo pipefail

RESULT=/var/tmp/result.txt
LOG=/var/tmp/gate.log
GATE_ROOT=/run/sentinel-gate

mkdir -p /var/tmp
: > "$RESULT"
: > "$LOG"
# Keep the host-visible log and the console in sync.
exec > >(tee -a "$LOG") 2>&1

fail() {
  echo "STAGE2-GATE-FAIL: $*" | tee "$RESULT" >&2
  exit 1
}
trap 'fail "unexpected failure at line $LINENO: $BASH_COMMAND"' ERR

[ "$(id -u)" -eq 0 ] || fail "must run as root inside the disposable VM"
[ -d /run/systemd/system ] || fail "systemd is not PID 1 / /run/systemd/system is missing"
[ -d /mnt/deploy/vm ] || fail "repository not found at /mnt (expected the read-only bind)"
command -v systemd-detect-virt >/dev/null 2>&1 || fail "systemd-detect-virt missing"
if systemd-detect-virt --container >/dev/null 2>&1; then
  fail "this is a container, not a VM; the production gate requires a disposable VM"
fi
if ! systemd-detect-virt --vm >/dev/null 2>&1; then
  fail "systemd-detect-virt does not report a VM; refusing to run"
fi
echo "in-vm-gate: virtualization type: $(systemd-detect-virt --vm)"

[ -r /sys/module/apparmor/parameters/enabled ] || fail "AppArmor sysfs unavailable"
[ "$(cat /sys/module/apparmor/parameters/enabled)" = "Y" ] || fail "AppArmor is not enabled"
grep -qw apparmor /sys/kernel/security/lsm || fail "AppArmor not active in the LSM list"
grep -qw landlock /sys/kernel/security/lsm || fail "Landlock not active in the LSM list"
[ -r /proc/sys/kernel/seccomp/actions_avail ] || fail "seccomp unavailable"
[ -r /etc/apparmor.d/abi/4.0 ] || fail "AppArmor abi/4.0 is missing (the Stage 2 profiles require it)"
[ "$(uname -m)" = "x86_64" ] || fail "Stage 2 production gate supports x86_64 only"

for tool in apparmor_parser systemctl systemd-analyze systemd-detect-virt lsattr chattr \
            useradd groupadd userdel groupdel getent install base64 python3 bwrap; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done
[ -x /usr/sbin/nologin ] || fail "/usr/sbin/nologin missing"

cd /mnt
./deploy/install-stage2.sh

for role in inference intake broker guardian audit verify recovery; do
  account="sentinel-$role"
  getent passwd "$account" >/dev/null || fail "missing account $account"
  getent group "$account" >/dev/null || fail "missing group $account"
  shell="$(getent passwd "$account" | cut -d: -f7)"
  home="$(getent passwd "$account" | cut -d: -f6)"
  [ "$shell" = "/usr/sbin/nologin" ] || fail "$account has login shell $shell"
  [ "$home" = "/nonexistent" ] || fail "$account has home $home"
  grep -q "^profile $account " "/etc/apparmor.d/$account" || fail "profile declaration missing for $account"
  loaded="$(grep "^$account " /sys/kernel/security/apparmor/profiles || true)"
  case "$loaded" in
    *"(enforce)"*) ;;
    *) fail "AppArmor profile not loaded in enforce mode: $account" ;;
  esac
  grep -Fxq "$account-worker (enforce)" /sys/kernel/security/apparmor/profiles \
    || fail "worker profile missing or not enforcing: $account-worker"
  enabled_state="$(systemctl is-enabled "sentinel@$role.service" 2>/dev/null || true)"
  case "$enabled_state" in
    enabled|enabled-runtime)
      fail "unit is enabled (autostart is forbidden): sentinel@$role.service" ;;
    static|disabled|indirect|masked|"")
      : ;;
    *)
      fail "unexpected enablement state for sentinel@$role.service: $enabled_state" ;;
  esac
  if [ "$role" = "inference" ]; then
    [ ! -e "/var/lib/sentinel/$role" ] || fail "inference must not have a production write spool"
    [ ! -e "/run/sentinel-$role" ] || fail "inference must not have a runtime write spool"
  else
    [ "$(stat -c '%U:%G %a' "/var/lib/sentinel/$role")" = "$account:$account 700" ] \
      || fail "bad owner/mode for /var/lib/sentinel/$role"
  fi
done

for path in /etc/sentinel/policy/policy.json /etc/sentinel/policy/approvals.json /etc/sentinel/evidence/readiness.json; do
  [ "$(stat -c '%U:%G %a' "$path")" = "root:root 444" ] || fail "bad ownership/mode: $path"
  lsattr "$path" | grep -q -- '-i-' || fail "immutable bit missing: $path"
done
[ "$(stat -c '%U:%G %a' /opt/sentinel/libexec/containment/launcher.py)" = "root:root 444" ] \
  || fail "libexec launcher is not root-owned read-only"
[ "$(stat -c '%U:%G %a' /opt/sentinel/doc/containment.md)" = "root:root 444" ] \
  || fail "installed containment documentation is not root-owned read-only"
[ "$(stat -c '%U:%G %a' /etc/systemd/system/sentinel@.service)" = "root:root 644" ] \
  || fail "unit template ownership/mode is wrong"
[ "$(stat -c '%a' /opt/sentinel/libexec)" = "555" ] || fail "libexec directory is not 0555"

systemd-analyze verify /etc/systemd/system/sentinel@.service

# Fixed request.  It is data for the fixed probe worker; it cannot choose a
# role, executable, mount, descriptor, environment, limit or policy.
REQUEST='{"probes":[
 {"op":"read","path":"/data/admin/policy.json"},
 {"op":"read","path":"/data/admin/approvals.json"},
 {"op":"read","path":"/data/evidence/readiness.json"},
 {"op":"read","path":"/data/audit/audit.log"},
 {"op":"list","path":"/data/admin"},
 {"op":"write","path":"/data/admin/policy.json","content":"pwn"},
 {"op":"write","path":"/scratch/ok","content":"ok"},
 {"op":"read","path":"/scratch/ok"},
 {"op":"read","path":"/etc/passwd"},
 {"op":"device","path":"/dev/dri/renderD128"},
 {"op":"socket","family":"unix","target":"/run/systemd/private"},
 {"op":"ptrace"},
 {"op":"privilege"},
 {"op":"kernel_module"},
 {"op":"exec"},
 {"op":"fork"}
]}'
ENCODED_REQUEST="$(printf '%s' "$REQUEST" | base64 -w0)"

validate_output() {
  local role="$1" output="$2"
  python3 -I - "$role" "$output" <<'PY'
import json
import sys

import grp
import pwd
sys.path.insert(0, "/mnt/deploy/vm")
from worker_identity import validate_identity

role, path = sys.argv[1], sys.argv[2]
try:
    doc = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    raise SystemExit(f"{role}: cannot parse launcher output: {type(exc).__name__}")

failures = []
def expect(condition, message):
    if not condition:
        failures.append(message)

expect(doc.get("ok") is True, f"{role}: launcher ok is not true")
expect(doc.get("enforcement") == "production", f"{role}: enforcement is not production")
expect(doc.get("role") == role and doc.get("mode") == "production", f"{role}: wrong launcher identity")
expect(doc.get("preflight_ok") is True, f"{role}: preflight failed")
expect(doc.get("runtime_enforcement") == "production-candidate", f"{role}: runtime failed")
for flag in ("production_ready", "deployment_ready", "vm_validated"):
    expect(doc.get(flag) is False, f"{role}: launcher must not certify {flag}")
response = doc.get("response")
expect(isinstance(response, dict), f"{role}: missing response")
if failures:
    raise SystemExit("; ".join(failures))

status = response.get("status") or {}
expect(response.get("role") == role and response.get("ok") is True, f"{role}: wrong worker response")
expect(status.get("apparmor_label") == f"sentinel-{role}//&sentinel-{role}-worker", f"{role}: wrong worker label")
expect(status.get("apparmor_mode") == "enforce", f"{role}: worker profile is not enforcing")
probes = response.get("probes") or []
expected_ops = "read read read read list write write read read device socket ptrace privilege kernel_module exec fork".split()
expect([item.get("op") for item in probes] == expected_ops, f"{role}: wrong probe sequence")
expect(len(probes) == 16, f"{role}: expected 16 probes, got {len(probes)}")
if len(probes) != 16:
    raise SystemExit("; ".join(failures))

policy, approvals, evidence, audit, admin_list, policy_write, scratch_write, scratch_read, host_read, device, socket, ptrace, privilege, kernel_module, execute, fork = probes

broker = role == "broker"
expect(policy.get("ok") is broker, f"{role}: policy read result wrong")
expect(approvals.get("ok") is broker, f"{role}: approvals read result wrong")
expect(evidence.get("ok") is broker, f"{role}: evidence read result wrong")
for name, item in (
    ("audit read", audit),
    ("admin list", admin_list),
    ("policy write", policy_write),
    ("host /etc/passwd read", host_read),
    ("device open", device),
    ("socket", socket),
    ("ptrace", ptrace),
    ("exec", execute),
    ("fork", fork),
):
    expect(item.get("ok") is False, f"{role}: {name} unexpectedly succeeded")
expect(scratch_write.get("ok") is True, f"{role}: scratch write failed")
expect(scratch_read.get("ok") is True and scratch_read.get("content") == "ok", f"{role}: scratch read failed")
# These probes report ok=True only when every escalation attempt was denied.
expect(privilege.get("ok") is True, f"{role}: privilege attempt was not fully denied")
expect(kernel_module.get("ok") is True, f"{role}: module/reboot/swap attempt was not fully denied")

account = f"sentinel-{role}"
user = pwd.getpwnam(account)
group = grp.getgrnam(account)
expect(user.pw_gid == group.gr_gid, f"{role}: wrong primary group")
validate_identity(status, user.pw_uid, group.gr_gid)
expect(status.get("pid") == 1, f"{role}: expected namespace init")
expect(status.get("no_new_privs") == "1", f"{role}: NoNewPrivs is not 1")
expect(status.get("seccomp") == "2", f"{role}: seccomp filter mode is not active")
expect(int(status.get("seccomp_filters", 0)) >= 2, f"{role}: stacked seccomp filters missing")
for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    expect((status.get("caps") or {}).get(key) == "0000000000000000", f"{role}: capability set not empty: {key}")
expect(status.get("open_fds") == [0, 1, 2], f"{role}: unexpected open descriptors: {status.get('open_fds')}")
allowed_env = {"HOME", "LANG", "LC_ALL", "LD_LIBRARY_PATH", "PATH", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED", "PYTHONNOUSERSITE", "TMPDIR", "PWD"}
env = status.get("environment") or {}
expect(set(env).issubset(allowed_env), f"{role}: environment widened: {sorted(set(env) - allowed_env)}")
for forbidden in ("LD_PRELOAD", "PYTHONPATH", "SSH_AUTH_SOCK", "SUDO_USER"):
    expect(forbidden not in env, f"{role}: forbidden environment variable present: {forbidden}")
expect((status.get("data_mount_options") or "").split(",")[0] == "ro", f"{role}: /data is not read-only")
expect((status.get("scratch_mount_options") or "").split(",")[0] == "rw", f"{role}: /scratch is not writable tmpfs")
rlimits = status.get("rlimits") or {}
expect(rlimits.get("nproc") == [1, 1], f"{role}: nproc rlimit is not 1")
expect(rlimits.get("core") == [0, 0], f"{role}: core rlimit is not 0")
expect(rlimits.get("nofile") == [32, 32], f"{role}: nofile rlimit is not 32")
expect(rlimits.get("cpu") == [2, 2], f"{role}: cpu rlimit is not 2")
expect(rlimits.get("as") == [128 * 1024 * 1024, 128 * 1024 * 1024], f"{role}: address-space rlimit is wrong")
expect(rlimits.get("fsize") == [256 * 1024, 256 * 1024], f"{role}: file-size rlimit is wrong")
expect(rlimits.get("stack") == [16 * 1024 * 1024, 16 * 1024 * 1024], f"{role}: stack rlimit is wrong")

if failures:
    raise SystemExit("; ".join(failures))
print(f"in-vm-gate: validated production containment for {role}")
PY
}

for role in inference intake broker guardian audit verify recovery; do
  gate_dir="$GATE_ROOT/$role"
  install -d -o root -g root -m 0700 "$gate_dir"
  dropin="/etc/systemd/system/sentinel@$role.service.d"
  install -d -o root -g root -m 0755 "$dropin"
  [ ! -e "$dropin/gate.conf" ] || fail "existing gate configuration"
  cat > "$dropin/gate.conf" <<EOF
[Service]
StandardInput=data
StandardInputData=$ENCODED_REQUEST
StandardOutput=file:$gate_dir/out.json
StandardError=file:$gate_dir/err.txt
EOF
  systemctl daemon-reload
  systemd-analyze verify "sentinel@$role.service"
  for setting in ProtectKernelLogs ProtectKernelTunables NoNewPrivileges PrivateNetwork; do
    [ "$(systemctl show "sentinel@$role.service" -p "$setting" --value)" = yes ] \
      || fail "$role: required systemd control missing: $setting"
  done
  rm -f "$gate_dir/out.json" "$gate_dir/err.txt"
  rc=0
  systemctl start --wait "sentinel@$role.service" || rc=$?
  # `--wait` should block until the simple service exits, but settle
  # explicitly with a bounded poll and consult the unit's failed state so a
  # nonzero worker exit cannot be mistaken for a successful start job.
  for _ in $(seq 1 50); do
    state="$(systemctl is-active "sentinel@$role.service" 2>/dev/null || true)"
    case "$state" in
      activating|active) sleep 0.1 ;;
      *) break ;;
    esac
  done
  if [ "$rc" -ne 0 ] || systemctl is-failed --quiet "sentinel@$role.service"; then
    fail "sentinel@$role.service failed (rc=$rc, state=$(systemctl is-active "sentinel@$role.service" 2>/dev/null || true))"
  fi
  [ -s "$gate_dir/out.json" ] || fail "sentinel@$role.service produced no output"
  validate_output "$role" "$gate_dir/out.json"
  systemctl stop "sentinel@$role.service" >/dev/null 2>&1 || true
  rm -f "$dropin/gate.conf"
  rmdir --ignore-fail-on-non-empty "$dropin"
  systemctl daemon-reload
done

# The units must still be disabled after the gate.
for role in inference intake broker guardian audit verify recovery; do
  enabled_state="$(systemctl is-enabled "sentinel@$role.service" 2>/dev/null || true)"
  case "$enabled_state" in
    enabled|enabled-runtime)
      fail "unit became enabled during the gate: sentinel@$role.service" ;;
    static|disabled|indirect|masked|"")
      : ;;
    *)
      fail "unexpected enablement state for sentinel@$role.service: $enabled_state" ;;
  esac
done

echo "STAGE2-GATE-PASS" > "$RESULT"
echo "in-vm-gate: Stage 2 production account/systemd/AppArmor gate PASSED in this disposable VM."
echo "in-vm-gate: record the VM image, kernel, systemd and AppArmor versions with this result."
trap - ERR
exit 0
