#!/bin/bash
set -euo pipefail
out=$1
cpu=(-accel tcg -cpu max)
if [[ -w /dev/kvm ]]; then cpu=(-accel kvm -cpu host); fi
for mode in stopped crashed recovered removed; do
  log="$out/$mode.log"
  timeout 160 qemu-system-x86_64 "${cpu[@]}" -m 1200 -smp 2 -no-reboot \
    -display none -serial stdio -monitor none -nic none \
    -drive "file=$out/system.img,format=raw,if=virtio" \
    -kernel "$out/kernel" -initrd "$out/initrd" \
    -append "root=/dev/vda rw console=ttyS0 panic=1 systemd.unit=graphical.target systemd.mask=serial-getty@ttyS0.service trial=$mode" \
    > "$log" 2>&1 || { tail -60 "$log"; exit 1; }
  grep -E 'TIME_AND_SIGNATURE_OK|FRESH_ATTESTATION_REQUIRED|KEY_ROTATION_OK' "$log" || true
  grep -E "^BOOT_OK $mode [0-9a-f-]{36}" "$log" || { tail -60 "$log"; exit 1; }
done
test "$(grep -h '^BOOT_OK ' "$out"/*.log | awk '{print $3}' | sort -u | wc -l)" = 4
