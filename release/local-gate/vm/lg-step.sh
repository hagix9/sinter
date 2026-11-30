#!/bin/bash
# Local gate/builder (release/local-gate): start, observe or stop one detached
# step on the disposable VM. Run as root (the controller calls it through the
# login user's sudo -n). A step runs as a transient systemd unit slg-<name>, so
# it survives a lost SSH connection and a restart of ssh.service by the tests;
# its output goes to /var/lib/relv/out/<name>.out and its exit status to
# /var/lib/relv/out/<name>.rc (written only when the step ended).
#
#   lg-step.sh start  <name> <timeout_s> <root|user> <command> [args...]
#   lg-step.sh status <name> [<watch file>]   (progress of a step that writes its own log,
#                                              e.g. linux-gate.sh: size, last "== step" line)
#   lg-step.sh stop   <name>
#
# A step is started at most once per VM (<name>.started): a resumed controller
# observes it instead of starting it again. The command's environment is the
# allow-listed RELV_* values of /var/lib/relv/run.env (lg-exec.sh), nothing else
# from the caller. Exit 0 = done; 2 = refused; 64 = usage.
set -u
here=$(cd "$(dirname "$0")" && pwd)
OUTD=/var/lib/relv/out
[ "$(id -u)" = 0 ] || { echo "lg-step: must run as root"; exit 2; }
act=${1:-}; name=${2:-}
printf '%s' "$name" | grep -Eq '^[a-z0-9][a-z0-9-]{0,31}$' || { echo "lg-step: bad step name"; exit 64; }
case $act in
start)
  tmo=${3:-}; user=${4:-}
  shift 4 2> /dev/null || { echo "lg-step: usage"; exit 64; }
  printf '%s' "$tmo" | grep -Eq '^[1-9][0-9]{0,5}$' || { echo "lg-step: bad timeout"; exit 64; }
  printf '%s' "$user" | grep -Eq '^[a-z][a-z0-9.-]{0,31}$' || { echo "lg-step: bad user"; exit 64; }
  [ $# -ge 1 ] || { echo "lg-step: no command"; exit 64; }
  install -d -m 755 "$OUTD"
  if [ -e "$OUTD/$name.started" ]; then echo "STEP-ALREADY-STARTED $name"; exit 0; fi
  date -u +%Y-%m-%dT%H:%M:%SZ > "$OUTD/$name.started"
  systemd-run --quiet --unit="slg-$name" --collect --no-block \
    /bin/bash "$here/lg-exec.sh" "$name" "$tmo" "$user" "$@" || { echo "lg-step: systemd-run failed"; exit 2; }
  echo "STEP-STARTED $name"
  ;;
status)
  if [ -f "$OUTD/$name.rc" ]; then echo "RC=$(cat "$OUTD/$name.rc")"
  elif [ -e "$OUTD/$name.started" ]; then echo "RUNNING unit=$(systemctl is-active "slg-$name" 2> /dev/null || true)"
  else echo "NOT-STARTED"; fi
  w=${3:-}
  if [ -n "$w" ] && printf '%s' "$w" | grep -Eq '^/[A-Za-z0-9._/-]+$' && [ -f "$w" ]; then
    echo "OUT_BYTES=$(( $(stat -c %s "$w") + $(stat -c %s "$OUTD/$name.out" 2> /dev/null || echo 0) ))"
    echo "STEP $(grep -E '^== (step|gate end)' "$w" | tail -n 1 | cut -c1-120) RESULTS=$(grep -c '^test result' "$w")"
    tail -n 1 "$w" | LC_ALL=C tr -c '\n -~' '?' | cut -c1-200 | sed 's/^/TAIL /'
  elif [ -f "$OUTD/$name.out" ]; then
    echo "OUT_BYTES=$(stat -c %s "$OUTD/$name.out")"
    tail -n 2 "$OUTD/$name.out" | LC_ALL=C tr -c '\n -~' '?' | cut -c1-200 | sed 's/^/TAIL /'
  fi
  echo "LOAD $(cut -d' ' -f1-3 /proc/loadavg) MEM_AVAIL_KB $(awk '/MemAvailable/ {print $2}' /proc/meminfo) SWAP_FREE_KB $(awk '/SwapFree/ {print $2}' /proc/meminfo)"
  ;;
stop)
  systemctl stop "slg-$name" 2> /dev/null || true
  echo "STOPPED $name"
  ;;
*) echo "lg-step: usage"; exit 64 ;;
esac
