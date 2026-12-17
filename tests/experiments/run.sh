#!/bin/bash
set -euo pipefail
[[ $EUID = 0 && ${GITHUB_ACTIONS:-} = true && ${RUNNER_ENVIRONMENT:-} = github-hosted ]]
systemd-detect-virt --vm
[[ $(uname -m) = x86_64 && -e /sys/fs/cgroup/cgroup.controllers ]]
export LC_ALL=C
accounts=(sentinel-observer sentinel-sampler sentinel-fixture)
units=(sentinel-observer.socket sentinel-observer@.service sentinel-lab.service)
for name in "${accounts[@]}"; do
    if getent passwd "$name" || getent group "$name"; then exit 1; fi
done
for unit in "${units[@]}"; do
    if systemctl cat "$unit" &>/dev/null; then exit 1; fi
done
for path in /opt/sentinel-lab /run/sentinel-lab /run/sentinel-observer.sock; do
    [[ ! -e $path && ! -L $path ]]
done
mkdir -m 0755 /opt/sentinel-lab /run/sentinel-lab
cleanup() {
    set +e
    systemctl stop sentinel-observer.socket sentinel-lab.service
    systemctl stop 'sentinel-observer@*.service'
    if mountpoint -q /run/sentinel-lab/disk; then
        umount /run/sentinel-lab/disk || exit 1
    fi
    for unit in "${units[@]}"; do rm -f "/run/systemd/system/$unit"; done
    systemctl daemon-reload
    rm -rf /opt/sentinel-lab /run/sentinel-lab
    for name in "${accounts[@]}"; do userdel "$name"; done
}
trap cleanup EXIT
for name in "${accounts[@]}"; do
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
done
install -m 0444 src/observer{,_sampler}.py tests/experiments/fixture.py /opt/sentinel-lab/
install -m 0644 deploy/lab/sentinel-observer* tests/experiments/sentinel-lab.service /run/systemd/system/
mkdir /run/sentinel-lab/disk
mount -t tmpfs -o size=2M,nodev,nosuid,noexec,mode=0755 tmpfs /run/sentinel-lab/disk
printf 'mode=normal\n' > /run/sentinel-lab/config
touch /run/sentinel-lab/events.log /run/sentinel-lab/canary
chmod 0666 /run/sentinel-lab/canary
systemctl daemon-reload
systemctl start sentinel-observer.socket sentinel-lab.service
# A different unprivileged user must see EACCES before reaching the worker.
runuser -u sentinel-fixture -- /usr/bin/python3 -I -S -B - <<'PY'
import errno
import socket
with socket.socket(socket.AF_UNIX) as sock:
    assert sock.connect_ex("/run/sentinel-observer.sock") == errno.EACCES
PY
if ! timeout 100 /usr/bin/python3 -I -S -B tests/experiments/scenarios.py; then
    journalctl -b --no-pager -u 'sentinel-observer*' -u sentinel-lab.service -n 40 || true
    exit 1
fi
