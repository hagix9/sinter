#!/bin/bash
# ============================================================================
# Sinter local acceptance — VM host side of the Lima driver (v1.17.0,
# docs/design/v1.17.0/acceptance-model.md §5.4–§5.6). It runs ON the VM host
# (copied there per run by run-lima-target.sh and checked by SHA-256) and does
# only VM lifecycle and host facts; it never opens a shell in the guest
# (no `limactl shell`) and never reads Lima's generated ssh config.
#
# Configuration (environment, all required): LIMA_HOME, SINTER_LIMA_VOLUME
# (mount point), SINTER_LIMA_VOLUME_UUID, SINTER_LIMA_WS (project workspace on
# that volume), LIMACTL (path of limactl).
# Instance names must match ^sacc-[a-z0-9-]{1,40}$: instances of anyone else
# (including the project's long-lived VMs) are never created, stopped or
# deleted by this script.
#
# Actions (one per call; output is key=value lines):
#   precheck <arch> <mem_gib> <min_free_gib> <max_vms> <max_x86>
#   lock <name> <run_id> | unlock <name> <run_id>   (name x86: the host-wide x86_64 lock
#                        locks/x86.lock shared with the project's other x86_64 users)
#   create <name> <yaml> | start <name> <timeout> | info <name>
#   serial <name>        the guest serial console log (vz: serialv.log)
#   keyscan <port>       ssh-keyscan of 127.0.0.1:<port> (host loopback only)
#   delete <name>        stop (forced) and delete the instance
# Exit 0 = done; 2 = refused (precondition); 3 = failed; 64 = bad arguments.
# ============================================================================
set -u
ACTION=${1:-}; shift || true
for v in LIMA_HOME SINTER_LIMA_VOLUME SINTER_LIMA_VOLUME_UUID SINTER_LIMA_WS LIMACTL; do
  [ -n "${!v:-}" ] || { echo "ERROR=missing $v"; exit 64; }
done
export LIMA_HOME
L=$LIMACTL
WS=$SINTER_LIMA_WS
name_ok() { printf '%s' "$1" | grep -qE '^sacc-[a-z0-9-]{1,40}$'; }
rid_ok() { printf '%s' "$1" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'; }

# The volume must be mounted at its path with the recorded UUID, and the
# workspace and LIMA_HOME must be on it; checked before every write.
volume_ok() {
  local uuid mp
  uuid=$(diskutil info "$SINTER_LIMA_VOLUME" 2>/dev/null | sed -n 's/^ *Volume UUID: *//p')
  mp=$(diskutil info "$SINTER_LIMA_VOLUME" 2>/dev/null | sed -n 's/^ *Mount Point: *//p')
  [ "$uuid" = "$SINTER_LIMA_VOLUME_UUID" ] && [ "$mp" = "$SINTER_LIMA_VOLUME" ] || { echo "REFUSED=volume identity (uuid or mount point differs)"; return 1; }
  case "$WS/" in "$SINTER_LIMA_VOLUME"/*) : ;; *) echo "REFUSED=workspace not on the volume"; return 1 ;; esac
  case "$LIMA_HOME/" in "$WS"/*) : ;; *) echo "REFUSED=LIMA_HOME not in the workspace"; return 1 ;; esac
  [ -d "$WS" ] && [ -d "$LIMA_HOME" ] || { echo "REFUSED=workspace or LIMA_HOME missing"; return 1; }
  return 0
}

vm_rows() { "$L" list --format '{{.Name}} {{.Status}} {{.Arch}}' 2>/dev/null; }   # one "<name> <status> <arch>" per instance

case "$ACTION" in
precheck)
  ARCH=${1:-}; MEM=${2:-}; FREE=${3:-}; MAXV=${4:-}; MAXX=${5:-}
  case "$ARCH" in aarch64|x86_64) : ;; *) echo "ERROR=arch"; exit 64 ;; esac
  for v in "$MEM" "$FREE" "$MAXV" "$MAXX"; do printf '%s' "$v" | grep -qE '^[0-9]{1,4}$' || { echo "ERROR=numbers"; exit 64; }; done
  volume_ok || exit 2
  echo "VOLUME=ok"
  free_gib=$(df -g "$SINTER_LIMA_VOLUME" | awk 'NR==2 {print $4}')
  echo "FREE_GIB=$free_gib"
  [ "${free_gib:-0}" -ge "$FREE" ] || { echo "REFUSED=free space ${free_gib} GiB < ${FREE} GiB"; exit 2; }
  pg=$(sysctl -n hw.pagesize); total=$(sysctl -n hw.memsize)
  avail_pages=$(vm_stat | awk '/Pages free|Pages inactive|Pages speculative|Pages purgeable/ {gsub("\\.","",$NF); s+=$NF} END {print s+0}')
  avail_gib=$(( avail_pages * pg / 1073741824 ))
  echo "MEM_TOTAL_GIB=$(( total / 1073741824 )) MEM_AVAILABLE_GIB=$avail_gib"
  [ "$avail_gib" -ge $(( MEM + 1 )) ] || { echo "REFUSED=available memory ${avail_gib} GiB < ${MEM}+1 GiB"; exit 2; }
  rows=$(vm_rows)
  run_all=$(printf '%s\n' "$rows" | awk '$2 == "Running"' | grep -c .)
  run_x86=$(printf '%s\n' "$rows" | awk '$2 == "Running" && $3 == "x86_64"' | grep -c .)
  echo "PROJECT_VMS_RUNNING=$run_all PROJECT_X86_RUNNING=$run_x86"
  printf '%s\n' "$rows" | awk '$2 == "Running" {print "RUNNING_VM=" $1 " " $3}'
  echo "OTHER_QEMU_PROCESSES=$(pgrep -f 'qemu-system' 2>/dev/null | wc -l | tr -d ' ') UTM_RUNNING=$(pgrep -x UTM >/dev/null 2>&1 && echo yes || echo no)"
  [ $(( run_all + 1 )) -le "$MAXV" ] || { echo "REFUSED=project VM limit ($run_all running, max $MAXV)"; exit 2; }
  if [ "$ARCH" = x86_64 ] && [ $(( run_x86 + 1 )) -gt "$MAXX" ]; then echo "REFUSED=x86_64 VM limit"; exit 2; fi
  echo "LIMA_VERSION=$("$L" --version 2>/dev/null | awk '{print $NF}')"
  echo "PRECHECK=ok"; exit 0 ;;
lock|unlock)
  N=${1:-}; R=${2:-}
  { [ "$N" = x86 ] || name_ok "$N"; } && rid_ok "$R" || { echo "ERROR=name or run id"; exit 64; }
  volume_ok || exit 2
  D="$WS/locks/$N.lock"
  if [ "$ACTION" = lock ]; then
    mkdir -p "$WS/locks" && mkdir "$D" 2>/dev/null || { echo "REFUSED=lock held: $D"; exit 2; }
    printf 'agent=acc run_id=%s pid=%s started=%s\n' "$R" "$$" "$(date -u +%FT%TZ)" > "$D/owner" || exit 3
    echo "LOCK=held"; exit 0
  fi
  grep -q "run_id=$R " "$D/owner" 2>/dev/null || { echo "REFUSED=lock not owned by this run"; exit 2; }
  rm -f "$D/owner" && rmdir "$D" && { echo "LOCK=released"; exit 0; }
  exit 3 ;;
create)
  N=${1:-}; Y=${2:-}
  name_ok "$N" || { echo "ERROR=name"; exit 64; }
  volume_ok || exit 2
  [ ! -e "$LIMA_HOME/$N" ] || { echo "REFUSED=instance exists: $N"; exit 2; }
  [ -s "$Y" ] || { echo "ERROR=yaml"; exit 64; }
  grep -qx 'mounts: \[\]' "$Y" || { echo "REFUSED=yaml has mounts"; exit 2; }
  out=$("$L" create --name "$N" --tty=false "$Y" 2>&1) || { printf '%s\n' "$out" | tail -5 | sed 's/^/CREATE_ERR=/'; echo "CREATE=failed"; exit 3; }
  echo "CREATE=ok"; exit 0 ;;
start)
  N=${1:-}; T=${2:-10m}
  name_ok "$N" || { echo "ERROR=name"; exit 64; }
  printf '%s' "$T" | grep -qE '^[0-9]{1,3}m$' || { echo "ERROR=timeout"; exit 64; }
  volume_ok || exit 2
  t0=$(date +%s)
  "$L" start --tty=false --timeout "$T" "$N" > "$LIMA_HOME/$N/acc-start.log" 2>&1; rc=$?
  echo "START_RC=$rc START_SECONDS=$(( $(date +%s) - t0 ))"
  [ "$rc" = 0 ] || exit 3; exit 0 ;;
info)
  N=${1:-}; name_ok "$N" || { echo "ERROR=name"; exit 64; }
  "$L" list --format 'STATUS={{.Status}}
SSH_PORT={{.SSHLocalPort}}
VM_TYPE={{.VMType}}
ARCH={{.Arch}}
CPUS={{.CPUs}}
MEMORY={{.Memory}}
DISK={{.Disk}}' "$N" 2>/dev/null
  exit 0 ;;
serial)
  N=${1:-}; name_ok "$N" || { echo "ERROR=name"; exit 64; }
  found=0   # every serial log of the instance (vz: serialv.log; qemu: serial.log, serialv.log, serialp.log)
  for f in serialv.log serial.log serialp.log; do
    [ -f "$LIMA_HOME/$N/$f" ] && { echo "=== SINTER-SERIAL-LOG $f ==="; cat "$LIMA_HOME/$N/$f"; echo; found=1; }
  done
  [ "$found" = 1 ] && exit 0
  exit 3 ;;
keyscan)
  P=${1:-}; T=${2:-10}   # T: per-connection timeout (scaled under emulation)
  printf '%s' "$P" | grep -qE '^[0-9]{2,5}$' && printf '%s' "$T" | grep -qE '^[0-9]{1,3}$' || { echo "ERROR=port or timeout"; exit 64; }
  for kt in ed25519 ecdsa rsa; do ssh-keyscan -T "$T" -p "$P" -t "$kt" 127.0.0.1 2>/dev/null | grep -v '^#'; done
  exit 0 ;;
delete)
  N=${1:-}; name_ok "$N" || { echo "ERROR=name"; exit 64; }
  volume_ok || exit 2
  [ -e "$LIMA_HOME/$N" ] || { echo "DELETE=absent"; exit 0; }
  "$L" stop -f "$N" > /dev/null 2>&1
  "$L" delete -f "$N" > /dev/null 2>&1
  [ ! -e "$LIMA_HOME/$N" ] && { echo "DELETE=ok"; exit 0; }
  echo "DELETE=failed"; exit 3 ;;
*) echo "ERROR=unknown action"; exit 64 ;;
esac
