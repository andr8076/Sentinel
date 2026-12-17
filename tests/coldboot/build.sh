#!/bin/bash
set -euo pipefail
out=$1
mkdir "$out"
root="$out/root"
kernel=$(ls /boot/vmlinuz-*-generic | sort -V | tail -1)
sudo cat "$kernel" > "$out/kernel"
sudo mkinitramfs -o "$out/initrd" "${kernel#/boot/vmlinuz-}"
sudo chmod 644 "$out/initrd"
sudo debootstrap --variant=minbase --include=systemd-sysv,dbus,python3 \
  noble "$root" https://archive.ubuntu.com/ubuntu/ > "$out/bootstrap.log" || {
    tail -30 "$out/bootstrap.log"
    sudo tail -80 "$root/debootstrap/debootstrap.log"
    exit 1
  }
# Resolve virtual Python dependencies with apt after the base system is configured.
echo 'deb https://archive.ubuntu.com/ubuntu noble main' | sudo tee "$root/etc/apt/sources.list"
sudo chroot "$root" apt-get -o Acquire::Retries=2 update -qq
sudo chroot "$root" apt-get -o Dpkg::Use-Pty=0 install -y --no-install-recommends python3-cryptography
sudo bash tests/coldboot/install.sh "$root"
truncate -s 2G "$out/system.img"
sudo mkfs.ext4 -q -F -d "$root" "$out/system.img"
