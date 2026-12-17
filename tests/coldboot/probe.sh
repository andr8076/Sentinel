#!/bin/bash
set -euo pipefail
trap 'echo "PROBE FAILED line $LINENO"; journalctl -b -p err --no-pager -n 12; systemctl poweroff --no-block' ERR
mode=$(sed -n 's/.*trial=\([a-z]*\).*/\1/p' /proc/cmdline)
boot=$(cat /proc/sys/kernel/random/boot_id)
systemctl is-active --quiet multi-user.target
guard=sentinel-phase4-guard
fixture=sentinel-phase4-fixture.service
systemctl is-active --quiet "$fixture"
systemctl is-active --quiet control.service
test "$(systemctl show -p StatusText --value "$fixture")" = 'phase4 reloads=0'
if [[ "$mode" != removed ]]; then
  /usr/bin/python3 -s -B /opt/sentinel-phase4/authority.py "$mode"
fi
case "$mode" in
  stopped)
    test "$(systemctl show -p LoadState --value "$guard.service")" = loaded
    test "$(systemctl show -p ActiveState --value "$guard.service")" = inactive
    ;;
  crashed)
    systemctl start "$guard.socket" "$guard.service"
    sleep 2
    systemctl is-active --quiet "$guard.service"
    systemctl kill --kill-whom=main --signal=KILL "$guard.service"
    sleep 1
    systemctl is-failed --quiet "$guard.service"
    test "$(systemctl show -p Result --value "$guard.service")" = signal
    ;;
  recovered)
    test "$(cat /previous)" = crashed
    test "$(systemctl show -p ActiveState --value "$guard.service")" = inactive
    rm /etc/systemd/system/sentinel-phase4-{audit,guard,restart@,reload@}.service
    rm /etc/systemd/system/sentinel-phase4-{audit,guard,restart,reload}.socket
    find /opt/sentinel-phase4 -maxdepth 1 -type f ! -name fixture.py -delete
    rm -r /opt/sentinel-phase4/sentinel
    ;;
  removed)
    test "$(cat /previous)" = recovered
    test "$(systemctl show -p LoadState --value "$guard.service")" = not-found
    test ! -e /opt/sentinel-phase4/service_guard.py
    ;;
  *) false ;;
esac
systemctl reload "$fixture"
test "$(systemctl show -p StatusText --value "$fixture")" = 'phase4 reloads=1'
systemctl restart control.service
systemctl is-active --quiet control.service
echo "$mode" > /previous
sync
echo "BOOT_OK $mode $boot"
systemctl poweroff --no-block
