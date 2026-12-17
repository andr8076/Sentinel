#!/bin/bash
set -euo pipefail
out=$1
mkdir "$out"
root="$out/root"
kernel=$(ls /boot/vmlinuz-*-generic | sort -V | tail -1)
sudo cat "$kernel" > "$out/kernel"
sudo mkinitramfs -o "$out/initrd" "${kernel#/boot/vmlinuz-}"
sudo chmod 644 "$out/initrd"
sudo debootstrap --variant=minbase --include=systemd-sysv,dbus,python3,python3-cryptography \
  noble "$root" https://archive.ubuntu.com/ubuntu/ > "$out/bootstrap.log" || {
    tail -30 "$out/bootstrap.log"
    exit 1
  }
sudo bash tests/coldboot/install.sh "$root"
truncate -s 2G "$out/system.img"
sudo mkfs.ext4 -q -F -d "$root" "$out/system.img"
