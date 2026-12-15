#!/bin/bash
set -euo pipefail
out=$1
root=$out/root
mkdir -p "$root"/{bin,dev,sys,proc,tmp,work,app,usr/lib,usr/bin}
kernel=$(ls /boot/vmlinuz-*-generic | sort -V | tail -1)
version=${kernel#/boot/vmlinuz-}
sudo cat "$kernel" > "$out/kernel"
cp /bin/busybox "$root/bin"
ln -s busybox "$root/bin/sh"
cp -L /usr/bin/python3 "$root/usr/bin/python3"
cp "$(command -v btrfs)" "$root/bin/btrfs"
cp -a /usr/lib/python3.12 "$root/usr/lib/"
cp -r src/sentinel src/recovery*.py tests/powercut/guest.py "$root/app/"
find "$root/usr" "$root/bin" -type f \( -name '*.so' -o -name python3 -o -name btrfs \) -exec ldd {} + |
  awk '/=> \// {print $3} $1 ~ /^\/.*ld-linux/ {print $1}' | sort -u |
  while read -r lib; do cp -L --parents "$lib" "$root"; done
for m in virtio_pci virtio_blk btrfs; do
  modprobe -S "$version" --show-depends "$m" >> "$out/modules"
done
awk '/^insmod/ && !seen[$2]++ {print $2}' "$out/modules" |
while read -r mod; do
  name=$(basename "$mod" | cut -d. -f1)
  case "$mod" in
    *.zst) zstd -dc "$mod" ;;
    *.xz) xz -dc "$mod" ;;
    *) cat "$mod" ;;
  esac > "$root/$name.ko"
  echo "/bin/busybox insmod /$name.ko" >> "$root/load"
done
cat > "$root/init" <<'INIT'
#!/bin/sh
set -e
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
. /load
sleep 0.3
mount -t btrfs /dev/vda /work
stty raw -echo < /dev/ttyS0
exec /usr/bin/python3 -B -S -u /app/guest.py </dev/ttyS0 >/dev/ttyS0 2>&1
INIT
chmod +x "$root/init"
(cd "$root"; find . -print0 | cpio --null -o -H newc | gzip -1 > "$out/initrd")
truncate -s 256M "$out/blank"
mkfs.btrfs -q "$out/blank"
