#!/usr/bin/env bash
# G-12 (RELEASE.md Step 4, gate host): after gate-host-prepare.sh and a reboot,
# before the first gate command, confirm that
#   - the host was rebooted after the preparation (boot id changed),
#   - ssh.service is active and ssh.socket is not,
#   - ports 22 and 2222 are listened on, and only by ssh.service's main PID.
# Read-only apart from one record: on success it writes the current boot id to
# /var/lib/relv/gate-postreboot-ok, which linux-gate.sh requires (the check must
# have passed in the boot the gate runs in). Run as root after
# RELV_HOST_CONFIRM=<short host name>.
# Exit 0 = all confirmed, 4 = a check failed, 3 = wrong host.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

relv_require_host gate root

marker="$RELV_ROOT/var/lib/relv/gate-prepare-boot-id"
[ -s "$marker" ] || relv_die 4 "no preparation record ($marker): run gate-host-prepare.sh first"
prepared=$(cat "$marker")
now=$(cat "$RELV_ROOT/proc/sys/kernel/random/boot_id")
[ "$prepared" != "$now" ] || relv_die 4 "the host has not been rebooted since the preparation"
relv_log "rebooted since the preparation"

state=$(systemctl is-active ssh.service 2> /dev/null || true)
[ "$state" = active ] || relv_die 4 "ssh.service is $state, not active"
sock=$(systemctl is-active ssh.socket 2> /dev/null || true)
[ "$sock" != active ] && [ "$sock" != activating ] || relv_die 4 "ssh.socket is $sock"
main=$(systemctl show -p MainPID --value ssh.service)
printf '%s' "$main" | grep -Eq '^[1-9][0-9]*$' || relv_die 4 "ssh.service has no main PID ($main)"
relv_log "ssh.service active (main PID $main), ssh.socket $sock"

listen=$(ss -H -ltnp)
for port in 22 2222; do
  lines=$(printf '%s\n' "$listen" | awk -v p=":$port" '{ n = length($4) - length(p); if (n > 0 && substr($4, n + 1) == p) print }')
  [ -n "$lines" ] || relv_die 4 "nothing listens on port $port"
  pids=$(printf '%s\n' "$lines" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
  [ -n "$pids" ] || relv_die 4 "no owning process shown for port $port"
  [ "$pids" = "$main" ] || relv_die 4 "port $port is owned by PID(s) $(printf '%s' "$pids" | tr '\n' ' ')not by ssh.service ($main)"
  relv_log "port $port owned by ssh.service ($main)"
done
printf '%s\n' "$now" > "$RELV_ROOT/var/lib/relv/gate-postreboot-ok"
relv_log "post-reboot SSH control plane confirmed"
