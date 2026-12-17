#!/bin/bash
set -euo pipefail
root=$1
units="$root/etc/systemd/system"
app="$root/opt/sentinel-phase4"
install -d "$app" "$units"/{graphical.target.wants,multi-user.target.wants}
cp -r src/sentinel src/*.py "$app/"
install -m 0644 tests/service_control/fixture.py tests/coldboot/authority.py "$app/"
install -d "$app/fixtures"
install -m 0644 tests/service_control/*.service tests/service_control/*.socket "$units/"
cp "$units/sentinel-phase4-fixture.service" "$units/control.service"
for unit in control sentinel-phase4-fixture; do
  ln -s "../$unit.service" "$units/multi-user.target.wants/$unit.service"
done
for role in exec guard audit; do
  chroot "$root" useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "sentinel-phase4-$role"
done
for role in guard audit; do
  chroot "$root" install -d -m 0700 -o "sentinel-phase4-$role" "/var/lib/sentinel-phase4-$role"
done
echo '/dev/vda / ext4 defaults 0 0' > "$root/etc/fstab"
echo 'sentinel-test' > "$root/etc/hostname"
install -m 0755 tests/coldboot/probe.sh "$root/usr/local/bin/probe"
cat > "$units/probe.service" <<'UNIT'
[Unit]
After=multi-user.target
[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStart=/usr/local/bin/probe
TimeoutStartSec=90
UNIT
ln -s ../probe.service "$units/graphical.target.wants/probe.service"
