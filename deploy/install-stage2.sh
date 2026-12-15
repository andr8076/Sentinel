#!/bin/bash
# Sentinel Stage 2 containment - static installation plan (NEVER RUN ON THE BUILD HOST).
# Run only inside a disposable VM as root after reading docs/containment.md.
# It installs root-owned files, role accounts, systemd templates and AppArmor
# profiles, but never enables or starts a service and never starts a live host
# integration.
set -euo pipefail
umask 077

if [ "$(id -u)" -ne 0 ]; then
  echo "install-stage2: must run as root inside the disposable VM" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
MANIFEST="$SCRIPT_DIR/install-manifest.json"
[ -f "$MANIFEST" ] || { echo "install-stage2: manifest missing" >&2; exit 1; }

# Fail closed: production MAC, seccomp, Landlock and bwrap must exist before
# touching the filesystem or creating accounts.  AppArmor is required because
# the Stage 2 production design relies on per-role AppArmor profiles.
[ -r /sys/module/apparmor/parameters/enabled ] || { echo "install-stage2: AppArmor sysfs unavailable" >&2; exit 1; }
[ "$(cat /sys/module/apparmor/parameters/enabled)" = "Y" ] || { echo "install-stage2: AppArmor is not enabled in the kernel; refusing" >&2; exit 1; }
grep -qw apparmor /sys/kernel/security/lsm 2>/dev/null || { echo "install-stage2: AppArmor not active in /sys/kernel/security/lsm" >&2; exit 1; }
for tool in apparmor_parser useradd groupadd getent install chattr lsattr stat find cp chown chmod userdel groupdel; do
  command -v "$tool" >/dev/null 2>&1 || { echo "install-stage2: required tool missing: $tool" >&2; exit 1; }
done
for binary in /usr/bin/bwrap /usr/bin/python3; do
  [ -x "$binary" ] || { echo "install-stage2: required binary missing: $binary" >&2; exit 1; }
done
[ -r /proc/sys/kernel/seccomp/actions_avail ] || { echo "install-stage2: seccomp unavailable" >&2; exit 1; }
if grep -Eiq '\blandlock\b' /sys/kernel/security/lsm 2>/dev/null; then :; else
  echo "install-stage2: Landlock not active in the kernel LSM list; refusing" >&2
  exit 1
fi
if [ "$(uname -m)" != "x86_64" ]; then
  echo "install-stage2: Stage 2 prototype supports x86_64 only" >&2
  exit 1
fi

# Install root-owned read-only runtime and synthetic fixtures.
install -d -o root -g root -m 0755 /opt/sentinel /opt/sentinel/libexec
install -d -o root -g root -m 0755 /opt/sentinel/libexec/containment
install -m 0444 -o root -g root "$REPO_ROOT"/src/containment/*.py /opt/sentinel/libexec/containment/
chmod 0555 /opt/sentinel/libexec /opt/sentinel/libexec/containment
install -d -o root -g root -m 0555 /opt/sentinel/doc
install -o root -g root -m 0444 "$REPO_ROOT/docs/containment.md" /opt/sentinel/doc/containment.md

install -d -o root -g root -m 0755 /opt/sentinel/stage2-fixtures
cp -R --no-dereference "$SCRIPT_DIR/stage2-fixtures/." /opt/sentinel/stage2-fixtures/
find /opt/sentinel/stage2-fixtures -type d -exec chown root:root {} + -exec chmod 0555 {} +
find /opt/sentinel/stage2-fixtures -type f -exec chown root:root {} + -exec chmod 0444 {} +
if find /opt/sentinel/stage2-fixtures -type l | grep -q .; then
  echo "install-stage2: symlinks are not allowed in the synthetic fixture tree" >&2
  exit 1
fi

# Root-owned policy/evidence are readable only through the broker AppArmor
# profile and become immutable with chattr +i (failure is fatal).  Release
# flags from a previous run first so the install is idempotent.
for path in /etc/sentinel/policy /etc/sentinel/policy/policy.json \
            /etc/sentinel/policy/approvals.json /etc/sentinel/evidence \
            /etc/sentinel/evidence/readiness.json; do
  if [ -e "$path" ]; then
    chattr -i "$path" 2>/dev/null || true
  fi
done
install -d -o root -g root -m 0755 /etc/sentinel
install -d -o root -g root -m 0555 /etc/sentinel/policy
install -o root -g root -m 0444 "$SCRIPT_DIR/stage2-fixtures/admin/policy.json" /etc/sentinel/policy/policy.json
install -o root -g root -m 0444 "$SCRIPT_DIR/stage2-fixtures/admin/approvals.json" /etc/sentinel/policy/approvals.json
install -d -o root -g root -m 0555 /etc/sentinel/evidence
install -o root -g root -m 0444 "$SCRIPT_DIR/stage2-fixtures/evidence/readiness.json" /etc/sentinel/evidence/readiness.json

# Role accounts/groups: one dedicated system account per role, no login shell,
# no home, no supplementary groups.  Existing names are validated strictly so
# an installation can never silently reuse an unrelated or misconfigured
# account/group collision.
fail() {
  echo "install-stage2: $*" >&2
  exit 1
}

ensure_role_account() {
  local role="$1" account="sentinel-$1"
  local entry uid gid home shell group_gid group_members primary_gid groups
  if getent group "$account" >/dev/null; then
    group_gid="$(getent group "$account" | cut -d: -f3)"
    group_members="$(getent group "$account" | cut -d: -f4)"
    [ "$group_gid" != "0" ] || fail "refusing root-owned group collision: $account"
    [ -z "$group_members" ] || fail "group collision: $account has members: $group_members"
  else
    groupadd --system "$account"
  fi
  group_gid="$(getent group "$account" | cut -d: -f3)"
  if id -u "$account" >/dev/null 2>&1; then
    entry="$(getent passwd "$account")"
    uid="$(printf '%s\n' "$entry" | cut -d: -f3)"
    primary_gid="$(printf '%s\n' "$entry" | cut -d: -f4)"
    home="$(printf '%s\n' "$entry" | cut -d: -f6)"
    shell="$(printf '%s\n' "$entry" | cut -d: -f7)"
    [ "$uid" != "0" ] || fail "refusing root-owned account collision: $account"
    [ "$primary_gid" = "$group_gid" ] || fail "account collision: $account primary gid is not $group_gid"
    [ "$home" = "/nonexistent" ] || fail "account collision: $account home is $home"
    case "$shell" in
      /usr/sbin/nologin|/sbin/nologin) : ;;
      *) fail "account collision: $account has login shell $shell" ;;
    esac
    groups="$(id -G "$account")"
    [ "$groups" = "$group_gid" ] || fail "account collision: $account has supplementary groups: $groups"
  else
    useradd --system --gid "$account" --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$account"
  fi
}

install -d -o root -g root -m 0755 /var/lib/sentinel
for role in inference intake broker guardian audit verify recovery; do
  ensure_role_account "$role"
done

for pair in "intake:sentinel-intake" "broker:sentinel-broker" "guardian:sentinel-guardian" "audit:sentinel-audit" "verify:sentinel-verify" "recovery:sentinel-recovery"; do
  role="${pair%%:*}"
  account="${pair##*:}"
  install -d -o "$account" -g "$account" -m 0700 "/var/lib/sentinel/$role"
done

# Unit template: no [Install] section, never enabled/started here.
install -o root -g root -m 0644 "$SCRIPT_DIR/systemd/sentinel@.service" /etc/systemd/system/sentinel@.service

# AppArmor profiles: design-only until this script is validated in the VM.
for profile in "$SCRIPT_DIR"/apparmor/sentinel-*; do
  install -o root -g root -m 0644 "$profile" "/etc/apparmor.d/$(basename "$profile")"
  apparmor_parser -r "/etc/apparmor.d/$(basename "$profile")"
done

chattr +i /etc/sentinel/policy /etc/sentinel/policy/policy.json /etc/sentinel/policy/approvals.json
chattr +i /etc/sentinel/evidence /etc/sentinel/evidence/readiness.json

# Verify the installed layout before declaring success.  Every check is
# read-only and fails closed; this script still never enables or starts a unit.
check_owner_mode() {
  local path="$1" expected="$2"
  [ -e "$path" ] || fail "installed path missing: $path"
  [ ! -L "$path" ] || fail "installed path is a symlink: $path"
  [ "$(stat -c '%U:%G %a' "$path")" = "$expected" ] || fail "bad owner/mode for $path (expected $expected)"
}
for path in /opt/sentinel/libexec /opt/sentinel/libexec/containment \
            /opt/sentinel/doc /opt/sentinel/stage2-fixtures; do
  check_owner_mode "$path" "root:root 555"
done
check_owner_mode /opt/sentinel "root:root 755"
for path in /etc/sentinel /etc/sentinel/policy /etc/sentinel/evidence; do
  check_owner_mode "$path" "root:root 555"
done
check_owner_mode /etc/sentinel "root:root 755"
for path in /etc/sentinel/policy/policy.json /etc/sentinel/policy/approvals.json \
            /etc/sentinel/evidence/readiness.json /opt/sentinel/doc/containment.md; do
  check_owner_mode "$path" "root:root 444"
done
for path in /opt/sentinel/libexec/containment/*.py; do
  check_owner_mode "$path" "root:root 444"
done
[ "$(stat -c '%U:%G %a' /etc/systemd/system/sentinel@.service)" = "root:root 644" ] \
  || fail "bad unit template owner/mode"
for path in /etc/sentinel/policy /etc/sentinel/policy/policy.json \
            /etc/sentinel/policy/approvals.json /etc/sentinel/evidence \
            /etc/sentinel/evidence/readiness.json; do
  lsattr "$path" | grep -q -- '-i-' || fail "immutable bit missing: $path"
done
if find /opt/sentinel/stage2-fixtures -type l | grep -q .; then
  fail "installed synthetic fixture tree contains a symlink"
fi
for path in /etc/apparmor.d/sentinel-*; do
  [ -f "$path" ] || fail "missing installed AppArmor profile: $path"
done

# Load the new unit definition without enabling or starting anything.
systemctl daemon-reload

echo "install-stage2: installed Stage 2 containment artifacts (no service enabled or started)."
echo "install-stage2: validate with the disposable-VM gate in docs/containment.md; production_ready is still false until it passes."
