#!/bin/bash
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true ]] || ! systemd-detect-virt --vm --quiet; then
  echo "Use a disposable GitHub-hosted VM for this test." >&2
  exit 1
fi

fixture=sentinel-phase4-fixture.service
control=sentinel-phase4-control.service
account=sentinel-phase4-exec
if getent passwd "$account" >/dev/null || [[ -e /opt/sentinel-phase4 || -e /run/sentinel-phase4 ]]; then
  echo "Phase 4 fixture already provisioned." >&2
  exit 1
fi

useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
install -d -o root -g root -m 0755 /opt/sentinel-phase4 /run/sentinel-phase4
install -m 0644 tests/terminal_support.py tests/service_control/{fixture.py,launch_roles.py,check.py,check_journal.py} \
  src/{guard_authority,service_checkpoint,service_guard,service_witness,approve_service,operator_terminal,service_gateway,service_journal,controlled_service,controlled_restore,signed_restore,recovery_engine,recovery_store}.py /opt/sentinel-phase4/
install -d -m 0755 /opt/sentinel-phase4/{sentinel,fixtures,fixtures/proposals}
install -m 0644 src/sentinel/*.py /opt/sentinel-phase4/sentinel/
install -m 0644 fixtures/{state,policy}.json /opt/sentinel-phase4/fixtures/
install -m 0644 fixtures/proposals/{01_restart_demo_app,02_reload_demo_app_unapproved}.json \
  /opt/sentinel-phase4/fixtures/proposals/
install -m 0644 tests/service_control/{*.service,*.socket} /etc/systemd/system/
install -m 0644 "tests/service_control/$fixture" "/etc/systemd/system/$control"

guard=sentinel-phase4-guard
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$guard"
mkdir -m 0700 "/var/lib/$guard"
chown "$guard:$guard" "/var/lib/$guard"
runuser -u "$guard" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_guard.py initialize
touch /run/sentinel-phase4/DISABLED
# Keep the acknowledgement pending long enough to terminate the guard after restart.
install -d /etc/systemd/system/sentinel-phase4-restart@.service.d
cat >/etc/systemd/system/sentinel-phase4-restart@.service.d/window.conf <<'UNIT'
[Service]
ExecStartPost=
ExecStartPost=/usr/bin/sleep 3
ExecStartPost=/usr/bin/printf "sentinel-ok\\n"
UNIT

audit=sentinel-phase4-audit
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$audit"
mkdir -m 0700 "/var/lib/$audit"
chown "$audit:$audit" "/var/lib/$audit"
runuser -u "$audit" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_witness.py initialize
if runuser -u "$account" -- test -w "/var/lib/$audit/events.db"; then exit 1; fi
systemctl daemon-reload
systemctl start "$audit.socket" "$guard.socket"
systemd-analyze verify "$fixture" "$control" sentinel-phase4-restart.socket sentinel-phase4-reload.socket
systemctl start "$fixture" "$control" sentinel-phase4-restart.socket sentinel-phase4-reload.socket
control_id=$(systemctl show -p InvocationID --value "$control")

# Only the guard gets the two action sockets.
for verb in restart reload; do
  [[ $(stat -c '%U:%G %a' "/run/sentinel-phase4/$verb.sock") == "root:$guard 660" ]]
  handler="sentinel-phase4-$verb@1.service"
  for setting in NoNewPrivileges ProtectKernelTunables ProtectKernelLogs PrivateNetwork; do
    [[ $(systemctl show "$handler" -p "$setting" --value) == yes ]]
  done
  runuser -u nobody -- /usr/bin/python3 -I -S -c '
import socket, sys
with socket.socket(socket.AF_UNIX) as sock:
    try:
        sock.connect(sys.argv[1])
    except PermissionError:
        pass
    else:
        sys.exit("unrelated account connected")
' "/run/sentinel-phase4/$verb.sock"
done

before=$(systemctl show -p InvocationID --value "$fixture")
for role in "$account" "$guard"; do
  for unit in "$fixture" "$control"; do
    for verb in restart reload; do
      if runuser -u "$role" -- /usr/bin/systemctl --system --no-ask-password --job-mode=fail "$verb" "$unit"; then
        echo "Unexpected direct systemd authority for $role" >&2
        exit 1
      fi
    done
  done
done
[[ $(systemctl show -p InvocationID --value "$fixture") == "$before" ]]
[[ $(systemctl show -p InvocationID --value "$control") == "$control_id" ]]

runuser -u "$account" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/check.py
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin sentinel-phase4-operator
signal_dir=$(mktemp -d)
chown "$account" "$signal_dir"
/usr/bin/python3 -I -B /opt/sentinel-phase4/launch_roles.py "$signal_dir/ready" &
review_pid=$!
for attempt in {1..300}; do
  [[ -e "$signal_dir/ready" ]] && break
  kill -0 "$review_pid" || break
  sleep 0.1
done
[[ -e "$signal_dir/ready" ]]
rm /run/sentinel-phase4/DISABLED
for attempt in {1..300}; do
  current=$(systemctl show -p InvocationID --value "$fixture")
  if [[ -n "$current" && "$current" != "$before" ]] && systemctl is-active --quiet "$fixture"; then
    break
  fi
  kill -0 "$review_pid" || break
  sleep 0.1
done
[[ -n "$current" && "$current" != "$before" ]]
systemctl kill --kill-whom=main --signal=KILL "$guard.service"
systemctl restart "$audit.service"
systemctl stop sentinel-phase4-restart.socket sentinel-phase4-reload.socket
for attempt in {1..100}; do
  if [[ -z $(systemctl list-units --plain --no-legend --state=activating,active,deactivating 'sentinel-phase4-restart@*.service') ]]; then
    break
  fi
  sleep 0.1
done
systemctl reset-failed "$guard.service" || true
touch /run/sentinel-phase4/drained
for attempt in {1..300}; do
  [[ -e "$signal_dir/reviewed" ]] && break
  kill -0 "$review_pid" || break
  sleep 0.1
done
[[ -e "$signal_dir/reviewed" ]]
systemctl start sentinel-phase4-restart.socket sentinel-phase4-reload.socket
touch /run/sentinel-phase4/resumed
wait "$review_pid"
systemctl stop sentinel-phase4-restart.socket sentinel-phase4-reload.socket
systemctl stop "$guard.socket" "$guard.service"
runuser -u "$guard" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_guard.py checkpoint
# Deliberate local corruption after all effects. The independent database stays intact.
runuser -u "$guard" -- /usr/bin/python3 -s -B -c '
import sys
sys.path.insert(0, "/opt/sentinel-phase4")
from service_guard import load_guard, RecoveryDenied
controller = load_guard()
assert [r["state"] for r in controller.history()] == ["confirmed", "reviewed_unknown", "confirmed"]
with controller.journal.locked() as db:
    db.execute("DELETE FROM operations WHERE resolution IS NOT NULL")
try:
    controller.history()
except RecoveryDenied:
    print("Independent witness rejected a truncated guard journal.")
else:
    raise AssertionError("truncation accepted")
'
if runuser -u "$guard" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_guard.py restore-checkpoint 2>/dev/null; then
  echo "Journal restore bypassed the administrator stop" >&2
  exit 1
fi
touch /run/sentinel-phase4/DISABLED
archive=$(runuser -u "$guard" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_guard.py restore-checkpoint)
runuser -u "$guard" -- /usr/bin/python3 -s -B -c '
import sys
sys.path.insert(0, "/opt/sentinel-phase4")
from service_guard import load_guard, ServiceJournal
assert [r["state"] for r in ServiceJournal(sys.argv[1]).history()] == ["confirmed", "confirmed"]
controller = load_guard()
assert controller.reconcile() is None
assert [r["state"] for r in controller.history()] == ["confirmed", "reviewed_unknown", "confirmed"]
print("Exact checkpoint restored and conflicting journal retained without service dispatch.")
' "$archive"
systemctl stop "$audit.socket" "$audit.service"
runuser -u "$audit" -- /usr/bin/python3 -I -c '
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("SELECT count(*) FROM events").fetchone() == (10,)
print("Ten durable transitions retained under the independent witness account.")
' "/var/lib/$audit/events.db"
[[ $(systemctl show -p InvocationID --value "$control") == "$control_id" ]]
# Remove only the disposable guard, witness and gateway units installed above.
for name in guard audit restart reload; do
  rm "/etc/systemd/system/sentinel-phase4-$name.socket"
done
rm /etc/systemd/system/sentinel-phase4-{guard,audit,restart@,reload@}.service
rm /etc/systemd/system/sentinel-phase4-restart@.service.d/window.conf
systemctl daemon-reload
for name in guard audit restart reload; do
  [[ $(systemctl show -p LoadState --value "sentinel-phase4-$name.socket") == not-found ]]
done
[[ $(systemctl show -p InvocationID --value "$fixture") == "$current" ]]
[[ $(systemctl show -p InvocationID --value "$control") == "$control_id" ]]
systemctl is-active --quiet "$fixture"
systemctl is-active --quiet "$control"
systemctl reload "$fixture"
[[ $(systemctl show -p StatusText --value "$fixture") == "phase4 reloads=2" ]]
echo "Both services survived gateway removal and the fixture reloaded independently."
systemctl stop "$fixture" "$control"
echo "Verified socket permissions and confirmed that neither operation reached the control unit."
