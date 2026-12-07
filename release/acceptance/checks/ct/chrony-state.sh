#!/bin/sh
# Record the chrony state of THIS host, read-only (CT-4 before, CT-9 after
# apply, CT-12 after restore). Run on the isolated test VM by the operator
# (the Owner's terminal), never through the tunnel:
#
#   sh chrony-state.sh > before.state      # as root, or with sudo for the
#   sh chrony-state.sh > after-restore.state  # SELinux label of /etc files
#   sh chrony-compare.sh before.state after-restore.state
#
# It changes nothing: no package query writes, no service action, no time
# adjustment, no network access of its own. `chronyc` (if present) only
# talks to the local chronyd over its socket; its output is recorded in the
# "volatile" section and is never compared.
# Output: one "key=value" per line; values never contain newlines.
set -u
LC_ALL=C
export LC_ALL

emit() { printf '%s=%s\n' "$1" "$2"; }

. /etc/os-release 2>/dev/null || true
emit os.id "${ID:-unknown}"
emit os.version_id "${VERSION_ID:-unknown}"
emit os.arch "$(uname -m)"

# Debian family uses /etc/chrony/chrony.conf and the unit "chrony";
# the RHEL family uses /etc/chrony.conf and "chronyd".
if [ -e /etc/chrony/chrony.conf ] || [ "${ID:-}" = ubuntu ] || [ "${ID:-}" = debian ]; then
  conf=/etc/chrony/chrony.conf; unit=chrony.service
else
  conf=/etc/chrony.conf; unit=chronyd.service
fi
emit chrony.conf_path "$conf"
emit chrony.unit "$unit"

if command -v rpm >/dev/null 2>&1; then
  # `rpm -q` prints "package chrony is not installed" on stdout with rc 1:
  # keep the value only on success so the record stays one line per key.
  if v=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' chrony 2>/dev/null); then :; else v=not-installed; fi
  emit pkg.chrony "$v"
elif command -v dpkg-query >/dev/null 2>&1; then
  v=$(dpkg-query -W -f='${Status} ${Version}' chrony 2>/dev/null) || v=not-installed
  emit pkg.chrony "$v"
else
  emit pkg.chrony unknown-package-manager
fi

if [ -e "$conf" ] || [ -L "$conf" ]; then
  emit file.exists yes
  if [ -L "$conf" ]; then emit file.kind symlink; else emit file.kind "$(stat -c %F "$conf")"; fi
  emit file.sha256 "$(sha256sum "$conf" | cut -d' ' -f1)"
  emit file.size "$(stat -c %s "$conf")"
  emit file.owner "$(stat -c %U:%G "$conf")"
  emit file.uid_gid "$(stat -c %u:%g "$conf")"
  emit file.mode "$(stat -c %a "$conf")"
  ctx=$(stat -c %C "$conf" 2>/dev/null) || ctx=
  emit file.selinux_context "${ctx:-none}"
  emit file.nlink "$(stat -c %h "$conf")"
  # The directives the CT recipe may touch (server/pool/makestep/local
  # stratum lines), as a digest so the record holds no addresses.
  emit file.directives_sha256 "$(grep -E '^[[:space:]]*(server|pool|peer|makestep|local|allow|deny)[[:space:]]' "$conf" | sha256sum | cut -d' ' -f1)"
else
  emit file.exists no
fi

if command -v getenforce >/dev/null 2>&1; then emit selinux.mode "$(getenforce)"; else emit selinux.mode none; fi

emit unit.active "$(systemctl is-active "$unit" 2>/dev/null || true)"
emit unit.enabled "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
emit unit.load_state "$(systemctl show -p LoadState --value "$unit" 2>/dev/null || true)"
emit unit.fragment "$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null || true)"
emit unit.dropins_sha256 "$(systemctl show -p DropInPaths --value "$unit" 2>/dev/null | sha256sum | cut -d' ' -f1)"

# Volatile (recorded, never compared): restarts, PID, time sync.
emit volatile.main_pid "$(systemctl show -p MainPID --value "$unit" 2>/dev/null || true)"
emit volatile.active_enter "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$unit" 2>/dev/null || true)"
emit volatile.n_restarts "$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || true)"
if command -v timedatectl >/dev/null 2>&1; then
  emit volatile.ntp_synchronized "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
fi
if command -v chronyc >/dev/null 2>&1; then
  emit volatile.chronyc_leap "$(chronyc -n tracking 2>/dev/null | awk -F': ' '/Leap status/{print $2}')"
  emit volatile.chronyc_sources "$(chronyc -n sources 2>/dev/null | grep -c '^[\^=#]' || true)"
fi
