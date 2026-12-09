# Process identity helpers for vm-sigkill.sh (OD-PREP-R1, 2026-12-09; Owner
# #62 MEDIUM-01). Sourced by vm-sigkill.sh (root in the disposable guest) and
# by mig/test_sigkill_lib.py. bash 3.2 compatible.
#
# Rules:
#  * Only processes this step launched are signalled: the test-owned PID
#    ($! of the launch) and its descendants (ppid walk), each identified by
#    PID + start time (+ executable for the target and its children), recorded
#    when first seen and re-checked immediately before every signal. Never
#    pgrep/pkill by name or command line.
#  * The kill outcome is an observation, never a verdict: SK_RESULT is one of
#      KILLED              kill point reached, SIGKILL sent, target gone
#      NOT-REACHED         kill point not reached within the bound
#      EXITED-BEFORE-KILL  the target (or the launch) ended on its own first
#      IDENTITY-MISMATCH   the recorded identity no longer matched: no signal
#      TIMEOUT             the target or the launch did not end within its bound
#
# Process readers (Linux /proc). The test replaces these six functions on
# hosts without /proc; the logic below them is shared.
SK_PROC=${SK_PROC:-/proc}
sk_pids()  { local d; for d in "$SK_PROC"/[0-9]*; do echo "${d##*/}"; done; }
sk_statf() { # PID: fields from 3 (state) on, comm with spaces/parens removed
  local s; { read -r s < "$SK_PROC/$1/stat"; } 2>/dev/null || return 1; echo "${s##*) }"; }
sk_state() { local f; f=$(sk_statf "$1") || return 0; set -- $f; echo "$1"; }
sk_ppid()  { local f; f=$(sk_statf "$1") || return 0; set -- $f; echo "$2"; }
sk_start() { local f; f=$(sk_statf "$1") || return 0; set -- $f; shift 19; echo "$1"; }   # field 22
sk_exe()   { readlink "$SK_PROC/$1/exe" 2>/dev/null; }
sk_ppid_table() { local p; for p in $(sk_pids); do echo "$p $(sk_ppid "$p")"; done; }   # "pid ppid" lines

SK_OWNED=""      # lines "pid<TAB>ident<TAB>label" of every process seen as test-owned
SK_TAB=$(printf '\t')

# sk_root_id PID: identity of the launched PID (start time only: the launch
# may exec, so its executable changes legitimately). Empty when gone/zombie.
sk_root_id() { local st; st=$(sk_state "$1"); [ -n "$st" ] && [ "$st" != Z ] && sk_start "$1"; }
# sk_ident PID: start time | executable. Empty when gone or zombie.
sk_ident() { local st; st=$(sk_state "$1"); [ -n "$st" ] && [ "$st" != Z ] && echo "$(sk_start "$1")|$(sk_exe "$1")"; }
sk_register() { SK_OWNED="$SK_OWNED$1$SK_TAB$2$SK_TAB$3
"; }
# sk_desc ROOT: ROOT and all its live descendants (ppid walk over all PIDs)
sk_desc() {
  sk_ppid_table | awk -v r="$1" '
    { pp[$1] = $2 }
    END { f[r] = 1; ch = 1
          while (ch) { ch = 0; for (p in pp) if (!(p in f) && (pp[p] in f)) { f[p] = 1; ch = 1 } }
          for (p in f) print p }'
}
sk_is_desc() { # PID ROOT
  local p=$1 i=0
  while [ $i -lt 64 ]; do
    [ "$p" = "$2" ] && return 0
    p=$(sk_ppid "$p"); [ -z "$p" ] || [ "$p" = 0 ] && return 1
    i=$((i+1))
  done
  return 1
}
# sk_signal PID IDENT SIG [ROOT]: signal only if the identity (and, with ROOT,
# the descent from ROOT) still holds. 0 sent, 2 not sent.
sk_signal() {
  [ -n "$2" ] && [ "$(sk_ident "$1")" = "$2" ] || return 2
  if [ -n "${4:-}" ]; then sk_is_desc "$1" "$4" || return 2; fi
  kill -"$3" "$1" 2>/dev/null || return 2
  return 0
}
sk_bytes() { if [ -d "$1" ]; then du -sb -- "$1" 2>/dev/null | cut -f1; else stat -c %s -- "$1" 2>/dev/null || echo 0; fi; }
sk_residue() { find "$SK_DIR" -maxdepth 1 -name "$1" 2>/dev/null | head -1; }

# sk_killrun NAME ROOT ROOT_ID EXE PATTERN KILL_AT MAXWAIT
# Waits (bounded by MAXWAIT seconds) for the target (EXE, ROOT or a
# descendant of ROOT) and for residue PATTERN in $SK_DIR of at least KILL_AT
# bytes; then SIGKILLs the target after re-checking its identity, confirms it
# is gone (10 s bound) and TERMs its recorded children (identity-checked).
sk_killrun() {
  local name=$1 root=$2 rid=$3 exe=$4 pat=$5 at=$6 max=$7
  local end=$((SECONDS + max)) t="" tid="" p r n kids="" k kid i
  SK_RESULT=""; SK_TARGET=""; SK_TARGET_ID=""
  if [ -z "$rid" ]; then SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the launched process was gone before its identity was recorded"; return 1; fi
  sk_register "$root" "$rid" "$name launch"
  while [ $SECONDS -lt $end ]; do
    if [ -z "$t" ]; then
      for p in $(sk_desc "$root"); do
        [ "$(sk_exe "$p")" = "$exe" ] || continue
        tid=$(sk_ident "$p"); [ -n "$tid" ] || continue
        t=$p; sk_register "$t" "$tid" "$name target"
        echo "   $name: target pid $t recorded (exe $exe, descendant of the test-owned pid $root)"
        break
      done
    fi
    if [ -n "$t" ] && [ "$(sk_ident "$t")" != "$tid" ]; then
      SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the target ended on its own before the kill point"; return 1
    fi
    if [ -z "$t" ] && [ "$(sk_root_id "$root")" != "$rid" ]; then
      SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the launch ended before the target was seen"; return 1
    fi
    if [ -n "$t" ]; then
      r=$(sk_residue "$pat"); n=0; [ -n "$r" ] && n=$(sk_bytes "$r")
      if [ "${n:-0}" -ge "$at" ]; then
        echo "   $name: kill point reached: $n bytes in ${r##*/}"
        kids=""
        for k in $(sk_desc "$t"); do
          [ "$k" = "$t" ] && continue
          kid=$(sk_ident "$k"); [ -n "$kid" ] || continue
          kids="$kids $k=$kid"; sk_register "$k" "$kid" "$name child"
        done
        if ! sk_signal "$t" "$tid" KILL "$root"; then
          SK_RESULT=IDENTITY-MISMATCH; echo "   $name: IDENTITY-MISMATCH: pid $t no longer matches the recorded target; no signal sent"; return 1
        fi
        SK_TARGET=$t; SK_TARGET_ID=$tid
        echo "   $name: SIGKILL sent to pid $t (start time and exe re-checked, descendant of $root)"
        i=0; while [ "$(sk_ident "$t")" = "$tid" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
        if [ "$(sk_ident "$t")" = "$tid" ]; then
          SK_RESULT=TIMEOUT; echo "   $name: TIMEOUT: pid $t still present 10 s after SIGKILL"
        else
          SK_RESULT=KILLED; echo "   $name: target gone after SIGKILL (pid $t terminated)"
        fi
        for k in $kids; do
          kid=${k#*=}; k=${k%%=*}
          if sk_signal "$k" "$kid" TERM; then echo "   $name: child pid $k ($(sk_exe "$k" | sed 's#.*/##')) terminated (identity re-checked)"
          else echo "   $name: child pid $k already gone or no longer the recorded process (not signalled)"; fi
        done
        [ "$SK_RESULT" = KILLED ]; return
      fi
    fi
    sleep 0.05
  done
  SK_RESULT=NOT-REACHED; echo "   $name: NOT REACHED: kill point (>= $at bytes) not reached within $max s"; return 1
}

# sk_stop_tree ROOT ROOT_ID: TERM, then KILL after 2 s, the launch and its
# descendants, each identity-checked (used on NOT-REACHED / TIMEOUT / trap).
sk_stop_tree() {
  local root=$1 rid=$2 p list="" id i
  [ -n "$rid" ] && [ "$(sk_root_id "$root")" = "$rid" ] || return 0
  for p in $(sk_desc "$root"); do id=$(sk_ident "$p"); [ -n "$id" ] && list="$list $p=$id"; done
  for p in $list; do sk_signal "${p%%=*}" "${p#*=}" TERM; done
  i=0; while [ $i -lt 40 ]; do [ "$(sk_root_id "$root")" = "$rid" ] || break; sleep 0.05; i=$((i+1)); done
  for p in $list; do sk_signal "${p%%=*}" "${p#*=}" KILL; done
  return 0
}

# sk_wait_root NAME ROOT ROOT_ID MAXWAIT: bounded wait for the launched job,
# then `wait` for its status (SK_WAIT_STATUS). On the bound: TIMEOUT, the tree
# is stopped (identity-checked) and then reaped.
sk_wait_root() {
  local name=$1 root=$2 rid=$3 max=$4 end=$((SECONDS + $4))
  while [ $SECONDS -lt $end ] && [ -n "$rid" ] && [ "$(sk_root_id "$root")" = "$rid" ]; do sleep 0.1; done
  if [ -n "$rid" ] && [ "$(sk_root_id "$root")" = "$rid" ]; then
    SK_RESULT=TIMEOUT; echo "   $name: TIMEOUT: the launched job did not end within $max s; stopping it (identity-checked)"
    sk_stop_tree "$root" "$rid"
  fi
  wait "$root" 2>/dev/null; SK_WAIT_STATUS=$?
}

# sk_cleanup_owned: TERM then KILL every recorded process that still has its
# recorded identity (EXIT trap).
sk_cleanup_owned() {
  local pid id label n=0
  [ -n "$SK_OWNED" ] || return 0
  while IFS="$SK_TAB" read -r pid id label; do
    [ -n "$pid" ] || continue
    if [ "${label% launch}" != "$label" ]; then [ "$(sk_root_id "$pid")" = "$id" ] && kill -TERM "$pid" 2>/dev/null && n=$((n+1))
    else sk_signal "$pid" "$id" TERM && n=$((n+1)); fi
  done <<EOF
$SK_OWNED
EOF
  [ $n = 0 ] || { sleep 2; while IFS="$SK_TAB" read -r pid id label; do
    [ -n "$pid" ] || continue
    if [ "${label% launch}" != "$label" ]; then [ "$(sk_root_id "$pid")" = "$id" ] && kill -KILL "$pid" 2>/dev/null
    else sk_signal "$pid" "$id" KILL; fi
  done <<EOF
$SK_OWNED
EOF
  }
  echo "   (cleanup) test-owned processes still running and signalled: $n"
}
