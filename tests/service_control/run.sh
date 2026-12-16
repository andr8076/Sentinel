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
  src/{service_witness,approve_service,operator_terminal,service_gateway,service_journal,controlled_service,controlled_restore,signed_restore,recovery_engine,recovery_store}.py /opt/sentinel-phase4/
install -d -m 0755 /opt/sentinel-phase4/{sentinel,fixtures,fixtures/proposals}
install -m 0644 src/sentinel/*.py /opt/sentinel-phase4/sentinel/
install -m 0644 fixtures/{state,policy}.json /opt/sentinel-phase4/fixtures/
install -m 0644 fixtures/proposals/{01_restart_demo_app,02_reload_demo_app_unapproved}.json \
  /opt/sentinel-phase4/fixtures/proposals/
install -m 0644 tests/service_control/{*.service,*.socket} /etc/systemd/system/
install -m 0644 "tests/service_control/$fixture" "/etc/systemd/system/$control"

audit=sentinel-phase4-audit
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$audit"
mkdir -m 0700 "/var/lib/$audit"
chown "$audit:$audit" "/var/lib/$audit"
runuser -u "$audit" -- /usr/bin/python3 -s -B /opt/sentinel-phase4/service_witness.py initialize
if runuser -u "$account" -- test -w "/var/lib/$audit/events.db"; then exit 1; fi
systemctl daemon-reload
systemctl start "$audit.socket"
systemd-analyze verify "$fixture" "$control" sentinel-phase4-restart.socket sentinel-phase4-reload.socket
systemctl start "$fixture" "$control" sentinel-phase4-restart.socket sentinel-phase4-reload.socket
control_id=$(systemctl show -p InvocationID --value "$control")

# The configured client gets the two sockets. It has no direct systemd grant.
for verb in restart reload; do
  [[ $(stat -c '%U:%G %a' "/run/sentinel-phase4/$verb.sock") == "root:$account 660" ]]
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
for unit in "$fixture" "$control"; do
  if runuser -u "$account" -- /usr/bin/systemctl --system --no-ask-password --job-mode=fail restart "$unit"; then
    echo "The client account unexpectedly has direct systemd authority." >&2
    exit 1
  fi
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
systemctl restart "$audit.service"
systemctl stop sentinel-phase4-restart.socket sentinel-phase4-reload.socket
wait "$review_pid"
systemctl stop "$audit.socket" "$audit.service"
runuser -u "$audit" -- /usr/bin/python3 -I -c '
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("SELECT count(*) FROM events").fetchone() == (7,)
print("Seven durable transitions retained under the independent witness account.")
' "/var/lib/$audit/events.db"
[[ $(systemctl show -p InvocationID --value "$control") == "$control_id" ]]
systemctl stop sentinel-phase4-restart.socket sentinel-phase4-reload.socket "$fixture" "$control"
echo "Verified socket permissions and confirmed that neither operation reached the control unit."
