#!/bin/bash
# Host-side gate for the Stage 2 production account/systemd/AppArmor checks.
#
# THIS SCRIPT IS NOT RUN ON THE BUILD HOST.  It requires an explicitly supplied
# disposable VM root directory or disk image and systemd-vmspawn/qemu.  It
# refuses to touch anything without --apply and a boot target.
#
# It boots the disposable target *ephemerally* (guest writes are discarded),
# bind-mounts this repository read-only into the guest, and bind-mounts a small
# host result directory so the in-guest gate can return its verdict.  The VM
# is a real virtual machine, not a systemd-nspawn container: the in-guest gate
# refuses to run unless systemd-detect-virt reports a VM.
#
# Exact use (after building a disposable VM with systemd, AppArmor enabled,
# Landlock, seccomp, util-linux, Python 3, bubblewrap, AppArmor tools and
# systemd-analyze):
#   sudo deploy/vm/stage2-vm-gate.sh --rootfs /var/tmp/sentinel-stage2-vm --apply
# or, for a disk image:
#   sudo deploy/vm/stage2-vm-gate.sh --image /var/tmp/sentinel-stage2.qcow2 --apply
#
# If the VM needs an explicit kernel/initrd for direct boot, add
# --linux /path/to/vmlinuz --initrd /path/to/initrd.  A directory rootfs may
# need the kernel and initrd supplied by the caller; this script refuses to
# guess host paths.
set -euo pipefail

ROOTFS=""
IMAGE=""
LINUX=""
INITRD=""
APPLY=0

usage() {
  echo "usage: $0 (--rootfs DIR | --image FILE) [--linux KERNEL] [--initrd INITRD] [--apply]" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --rootfs)
      [ $# -ge 2 ] || usage
      ROOTFS="$2"; shift 2 ;;
    --rootfs=*)
      ROOTFS="${1#--rootfs=}"; shift ;;
    --image)
      [ $# -ge 2 ] || usage
      IMAGE="$2"; shift 2 ;;
    --image=*)
      IMAGE="${1#--image=}"; shift ;;
    --linux)
      [ $# -ge 2 ] || usage
      LINUX="$2"; shift 2 ;;
    --initrd)
      [ $# -ge 2 ] || usage
      INITRD="$2"; shift 2 ;;
    --apply)
      APPLY=1; shift ;;
    *)
      usage ;;
  esac
done

echo "Stage 2 production gate: NOT RUN by the repository build; requires a disposable VM."
if [ "$APPLY" -ne 1 ]; then
  echo "Refusing without --apply (this boots a VM and installs/validates artifacts inside it)." >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "stage2-vm-gate: must run as root on the host to start systemd-vmspawn" >&2
  exit 1
fi
if ! command -v systemd-vmspawn >/dev/null 2>&1; then
  echo "stage2-vm-gate: systemd-vmspawn is missing; install systemd-vmspawn/qemu" >&2
  exit 1
fi
if ! command -v qemu-system-x86_64 >/dev/null 2>&1 && ! command -v qemu-kvm >/dev/null 2>&1; then
  echo "stage2-vm-gate: qemu is missing; install qemu-system-x86_64 (or qemu-kvm)" >&2
  exit 1
fi
if [ -n "$ROOTFS" ] && [ -n "$IMAGE" ]; then
  echo "stage2-vm-gate: choose exactly one of --rootfs or --image" >&2
  exit 1
fi
if [ -z "$ROOTFS" ] && [ -z "$IMAGE" ]; then
  echo "stage2-vm-gate: one of --rootfs or --image is required" >&2
  exit 1
fi

if [ -n "$ROOTFS" ]; then
  [ -d "$ROOTFS" ] || { echo "stage2-vm-gate: --rootfs is not a directory" >&2; exit 1; }
  ROOTFS="$(realpath -e -- "$ROOTFS")"
  case "$ROOTFS" in
    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/boot|/boot/*|/etc|/etc/*)
      echo "stage2-vm-gate: refusing host-critical rootfs path: $ROOTFS" >&2
      exit 1
      ;;
  esac
  for required in "$ROOTFS/sbin/init" "$ROOTFS/usr/bin/python3" "$ROOTFS/usr/bin/bwrap" "$ROOTFS/bin/bash"; do
    [ -e "$required" ] || { echo "stage2-vm-gate: rootfs is missing $required" >&2; exit 1; }
  done
else
  [ -f "$IMAGE" ] || { echo "stage2-vm-gate: --image is not a regular file" >&2; exit 1; }
  IMAGE="$(realpath -e -- "$IMAGE")"
  case "$IMAGE" in
    /dev/*|/proc/*|/sys/*)
      echo "stage2-vm-gate: refusing host device/securityfs path: $IMAGE" >&2
      exit 1
      ;;
  esac
fi
for extra in "$LINUX" "$INITRD"; do
  if [ -n "$extra" ]; then
    [ -f "$extra" ] || { echo "stage2-vm-gate: not a regular file: $extra" >&2; exit 1; }
  fi
done

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p /tmp/opencode
RESULT_DIR="$(mktemp -d /tmp/opencode/sentinel-stage2-gate.XXXXXX)"
chmod 0700 "$RESULT_DIR"

# Bind the repository to /mnt and the result directory to /var/tmp.  Both
# target directories exist in a normal rootfs, so no guest-side mkdir is
# needed before the mounts.  /mnt and /var/tmp are hidden inside the
# disposable VM only.
VM_ARGS=(
  --ephemeral
  --machine sentinel-stage2-gate
  --register=no
  --console=native
  --bind-ro "$REPO_ROOT:/mnt"
  --bind "$RESULT_DIR:/var/tmp"
)
if [ -n "$ROOTFS" ]; then
  VM_ARGS+=(--directory "$ROOTFS")
else
  VM_ARGS+=(--image "$IMAGE")
fi
if [ -n "$LINUX" ]; then
  VM_ARGS+=(--linux "$LINUX")
fi
if [ -n "$INITRD" ]; then
  VM_ARGS+=(--initrd "$INITRD")
fi

echo "stage2-vm-gate: booting disposable VM ephemerally; repository is read-only at /mnt."
echo "stage2-vm-gate: host result directory: $RESULT_DIR"
set +e
systemd-vmspawn "${VM_ARGS[@]}" -- /bin/bash /mnt/deploy/vm/in-vm-gate.sh
vm_rc=$?
set -e

RESULT_FILE="$RESULT_DIR/result.txt"
LOG_FILE="$RESULT_DIR/gate.log"
if [ -f "$RESULT_FILE" ] && grep -q '^STAGE2-GATE-PASS' "$RESULT_FILE"; then
  echo "stage2-vm-gate: in-VM production gate PASSED."
  [ -f "$LOG_FILE" ] && tail -n 40 "$LOG_FILE"
  exit 0
fi

echo "stage2-vm-gate: in-VM production gate did NOT pass (vmspawn rc=$vm_rc)." >&2
if [ -f "$RESULT_FILE" ]; then
  cat "$RESULT_FILE" >&2
elif [ -f "$LOG_FILE" ]; then
  tail -n 80 "$LOG_FILE" >&2
else
  echo "stage2-vm-gate: no result file; check the VM image, kernel/initrd, console and systemd boot." >&2
fi
exit 1
