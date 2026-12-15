#!/bin/bash
# Sentinel Stage 2 containment - removal plan (NEVER RUN ON THE BUILD HOST).
# Removes installed templates, profiles and synthetic fixtures.  Stops any
# manually started instance units first; nothing was ever enabled/autostarted.
# Use --purge to remove /var/lib/sentinel role spools and --purge-accounts to
# remove the sentinel-* system accounts (off by default).
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "remove-stage2: must run as root inside the disposable VM" >&2
  exit 1
fi

PURGE=0
PURGE_ACCOUNTS=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --purge-accounts) PURGE_ACCOUNTS=1 ;;
    *) echo "remove-stage2: unknown argument: $arg" >&2; exit 2 ;;
  esac
done

# Stop only explicit manually-started instances; no enable/start operations.
for role in inference intake broker guardian audit verify recovery; do
  systemctl stop "sentinel@${role}.service" >/dev/null 2>&1 || true
done

if [ -f /etc/systemd/system/sentinel@.service ]; then
  rm -f -- /etc/systemd/system/sentinel@.service
  systemctl daemon-reload || true
fi

for profile in sentinel-inference sentinel-intake sentinel-broker sentinel-guardian sentinel-audit sentinel-verify sentinel-recovery; do
  if [ -f "/etc/apparmor.d/$profile" ]; then
    if command -v apparmor_parser >/dev/null 2>&1; then
      apparmor_parser -R "/etc/apparmor.d/$profile" || true
    fi
    rm -f -- "/etc/apparmor.d/$profile"
  fi
done

# Release immutable attributes before removal.  Ignore only the case where the
# file does not exist; any other chattr failure is fatal.
for path in /etc/sentinel/policy /etc/sentinel/policy/policy.json /etc/sentinel/policy/approvals.json /etc/sentinel/evidence /etc/sentinel/evidence/readiness.json; do
  if [ -e "$path" ]; then
    chattr -i "$path"
  fi
done

rm -rf -- /opt/sentinel
rm -rf -- /etc/sentinel

if [ "$PURGE" -eq 1 ]; then
  rm -rf -- /var/lib/sentinel
  for role in inference intake broker guardian audit verify recovery; do
    rm -rf -- "/run/sentinel-${role}"
  done
else
  echo "remove-stage2: retaining /var/lib/sentinel role spools (use --purge to remove)." >&2
fi

if [ "$PURGE_ACCOUNTS" -eq 1 ]; then
  for account in sentinel-inference sentinel-intake sentinel-broker sentinel-guardian sentinel-audit sentinel-verify sentinel-recovery; do
    if id -u "$account" >/dev/null 2>&1; then
      userdel "$account"
    fi
    if getent group "$account" >/dev/null; then
      groupdel "$account"
    fi
  done
fi

echo "remove-stage2: Stage 2 containment artifacts removed."
