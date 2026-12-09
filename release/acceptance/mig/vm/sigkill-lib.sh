# Process identity helpers for vm-sigkill.sh (OD-PREP-R1, 2026-12-09; Owner
# #62 MEDIUM-01; OD-PREP-R2 R2-M01, Owner #63). Sourced by vm-sigkill.sh (root
# in the disposable guest) and by mig/test_sigkill_lib.py. bash 3.2 compatible.
#
# Rules:
#  * Only processes this step launched are meant to be signalled: the
#    test-owned PID ($! of the launch) and its descendants (ppid walk), each
#    identified by PID + start time (+ executable for everything but the
#    launch), recorded when first seen and re-checked immediately before every
#    signal (and, for the target at the kill point, its descent from the
#    launch). Never pgrep/pkill by name or command line.
#  * Residual race (stated, not hidden): the window between the identity
#    re-check and kill(2) cannot be closed from a shell (no pidfd). The
#    re-check runs immediately before each signal and the start time is read
#    again right after it (a different start time is reported as a WARNING),
#    which minimizes the PID-reuse risk but does NOT guarantee it away.
#  * "Signal sent" (kill rc 0) is never reported as "terminated": termination
#    is the recorded identity no longer being present (gone or zombie),
#    observed by a bounded poll after TERM and after KILL, for the launch, the
#    target and every recorded descendant.
#  * No unbounded wait: `wait` is called on the test-owned job only after the
#    job is observed gone (it then returns at once). A process that is still
#    present after TERM and KILL is reported as TIMEOUT / STOP-IMPOSSIBLE,
#    recorded in SK_LEFTOVERS, SK_STOP_FAILED=1, and never waited for.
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
# Signal primitive (the tests replace it to simulate a process that survives).
sk_kill() { kill -"$1" "$2" 2>/dev/null; }   # SIG PID

SK_OWNED=""      # lines "pid<TAB>ident<TAB>label" of every process seen as test-owned
SK_TAB=$(printf '\t')
SK_TERM_GRACE=${SK_TERM_GRACE:-2}       # s between SIGTERM and SIGKILL
SK_KILL_CONFIRM=${SK_KILL_CONFIRM:-10}  # s to observe termination after SIGKILL
SK_STOP_FAILED=0 # 1 once a test-owned process stayed present after TERM and KILL
SK_LEFTOVERS=""  # " pid(label)" of test-owned processes observed still present
SK_RACE_NOTE="note: the window between the identity re-check and kill(2) cannot be closed from a shell (no pidfd); the identity is re-checked immediately before each signal and the start time right after it, which minimizes but does NOT guarantee protection against PID reuse"

# sk_root_id PID: identity of the launched PID (start time only: the launch
# may exec, so its executable changes legitimately). Empty when gone/zombie.
sk_root_id() { local st; st=$(sk_state "$1"); [ -n "$st" ] && [ "$st" != Z ] && sk_start "$1"; }
# sk_ident PID: start time | executable. Empty when gone or zombie.
sk_ident() { local st; st=$(sk_state "$1"); [ -n "$st" ] && [ "$st" != Z ] && echo "$(sk_start "$1")|$(sk_exe "$1")"; }
# sk_present PID IDENT: 0 while PID still carries IDENT (an IDENT without "|"
# is a launch identity: start time only). Gone or zombie = not present.
sk_present() {
  [ -n "$2" ] || return 1
  case $2 in
    *"|"*) [ "$(sk_ident "$1")" = "$2" ];;
    *)     [ "$(sk_root_id "$1")" = "$2" ];;
  esac
}
sk_register() { SK_OWNED="$SK_OWNED$1$SK_TAB$2$SK_TAB$3
"; }
sk_is_registered() { case "$SK_OWNED" in "$1$SK_TAB"*|*"
$1$SK_TAB"*) return 0;; esac; return 1; }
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
# the descent from ROOT) still holds. 0 sent (kill rc 0: NOT a termination),
# 2 not sent. The re-check is the last action before kill(2); the window in
# between cannot be closed from a shell (see SK_RACE_NOTE). The start time is
# read again right after the signal and a change is reported.
sk_signal() {
  local st
  sk_present "$1" "$2" || return 2
  if [ -n "${4:-}" ]; then sk_is_desc "$1" "$4" || return 2; fi
  sk_kill "$3" "$1" || return 2
  st=$(sk_start "$1")
  if [ -n "$st" ] && [ "$st" != "${2%%|*}" ]; then
    echo "   WARNING: pid $1 shows a different start time right after SIG$3 (possible PID reuse inside the check-to-kill window, which a shell cannot close); reviewer to judge"
  fi
  return 0
}
# sk_await_gone PID IDENT SECONDS: bounded poll (0.05 s steps); 0 once the
# identity is no longer present, 1 if it still is at the bound.
sk_await_gone() {
  local i=0 n=$(( $3 * 20 ))
  while sk_present "$1" "$2"; do
    [ $i -ge $n ] && return 1
    sleep 0.05; i=$((i+1))
  done
  return 0
}
sk_leftover() { # PID LABEL
  case " $SK_LEFTOVERS " in *" $1("*) ;; *) SK_LEFTOVERS="$SK_LEFTOVERS $1($2)";; esac
  SK_STOP_FAILED=1
}

# sk_stop_list NAME LIST: LIST holds lines "pid<TAB>ident<TAB>label" (the
# SK_OWNED format; an exe path may contain spaces). SIGTERM every listed
# process that still has its identity, wait up to SK_TERM_GRACE s, SIGKILL
# the ones still present, observe each for up to SK_KILL_CONFIRM s. One line
# per process for "signal sent" and one for "terminated" / "STILL PRESENT".
# Returns 1 when any listed process is still present at the end.
sk_stop_list() {
  local name=$1 p id lb i end left=0
  while IFS="$SK_TAB" read -r p id lb <&3; do
    [ -n "$p" ] || continue
    if ! sk_present "$p" "$id"; then echo "   $name: $lb pid $p: already gone (identity no longer present); not signalled"; continue; fi
    if sk_signal "$p" "$id" TERM; then echo "   $name: $lb pid $p: SIGTERM sent (kill rc 0; termination not yet observed)"
    elif sk_present "$p" "$id"; then echo "   $name: $lb pid $p: SIGTERM NOT sent (kill failed; identity still present)"
    else echo "   $name: $lb pid $p: ended or changed identity before SIGTERM; not signalled"; fi
  done 3<<EOF
$2
EOF
  i=0; end=$(( SK_TERM_GRACE * 20 ))
  while [ $i -lt $end ]; do
    left=0
    while IFS="$SK_TAB" read -r p id lb <&3; do
      [ -n "$p" ] && sk_present "$p" "$id" && left=1
    done 3<<EOF
$2
EOF
    [ $left = 0 ] && break
    sleep 0.05; i=$((i+1))
  done
  while IFS="$SK_TAB" read -r p id lb <&3; do
    [ -n "$p" ] && sk_present "$p" "$id" || continue
    if sk_signal "$p" "$id" KILL; then echo "   $name: $lb pid $p: still present ${SK_TERM_GRACE} s after SIGTERM; SIGKILL sent (kill rc 0; termination not yet observed)"
    else echo "   $name: $lb pid $p: SIGKILL NOT sent (identity changed or kill failed)"; fi
  done 3<<EOF
$2
EOF
  left=0
  while IFS="$SK_TAB" read -r p id lb <&3; do
    [ -n "$p" ] || continue
    if sk_await_gone "$p" "$id" "$SK_KILL_CONFIRM"; then
      echo "   $name: $lb pid $p: terminated (recorded identity no longer present)"
    else
      echo "   $name: $lb pid $p: STILL PRESENT after SIGTERM and SIGKILL (stop impossible within $((SK_TERM_GRACE + SK_KILL_CONFIRM)) s)"
      sk_leftover "$p" "$lb"; left=1
    fi
  done 3<<EOF
$2
EOF
  return $left
}
sk_line() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }   # PID IDENT LABEL -> one list line

sk_bytes() { if [ -d "$1" ]; then du -sb -- "$1" 2>/dev/null | cut -f1; else stat -c %s -- "$1" 2>/dev/null || echo 0; fi; }
sk_residue() { find "$SK_DIR" -maxdepth 1 -name "$1" 2>/dev/null | head -1; }

# sk_killrun NAME ROOT ROOT_ID EXE PATTERN KILL_AT MAXWAIT
# Waits (bounded by MAXWAIT seconds) for the target (EXE, ROOT or a
# descendant of ROOT) and for residue PATTERN in $SK_DIR of at least KILL_AT
# bytes; then SIGKILLs the target after re-checking its identity, observes
# whether it terminated (SK_KILL_CONFIRM s bound) and stops its recorded
# children (identity-checked TERM, then KILL, each termination observed).
sk_killrun() {
  local name=$1 root=$2 rid=$3 exe=$4 pat=$5 at=$6 max=$7
  local end=$((SECONDS + max)) t="" tid="" p r n kids="" k kid
  SK_RESULT=""; SK_TARGET=""; SK_TARGET_ID=""
  if [ -z "$rid" ]; then SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the launched process was gone before its identity was recorded"; return 1; fi
  sk_register "$root" "$rid" "$name-launch"
  while [ $SECONDS -lt $end ]; do
    if [ -z "$t" ]; then
      for p in $(sk_desc "$root"); do
        [ "$(sk_exe "$p")" = "$exe" ] || continue
        tid=$(sk_ident "$p"); [ -n "$tid" ] || continue
        t=$p; sk_register "$t" "$tid" "$name-target"
        echo "   $name: target pid $t recorded (exe $exe, descendant of the test-owned pid $root)"
        break
      done
    fi
    if [ -n "$t" ] && ! sk_present "$t" "$tid"; then
      SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the target ended on its own before the kill point"; return 1
    fi
    if [ -z "$t" ] && ! sk_present "$root" "$rid"; then
      SK_RESULT=EXITED-BEFORE-KILL; echo "   $name: EXITED-BEFORE-KILL: the launch ended before the target was seen"; return 1
    fi
    if [ -n "$t" ]; then
      r=$(sk_residue "$pat"); n=0; [ -n "$r" ] && n=$(sk_bytes "$r")
      if [ "${n:-0}" -ge "$at" ]; then
        echo "   $name: kill point reached: $n bytes in ${r##*/}"
        kids=""
        for k in $(sk_desc "$root"); do
          [ "$k" = "$t" ] && continue
          kid=$(sk_ident "$k"); [ -n "$kid" ] || continue
          if sk_is_desc "$k" "$t"; then
            kids="$kids$(sk_line "$k" "$kid" "$name-child")
"; sk_register "$k" "$kid" "$name-child"
          elif ! sk_is_registered "$k"; then
            sk_register "$k" "$kid" "$name-tree"   # rest of the launched tree: checked at the end
          fi
        done
        echo "   $name: $SK_RACE_NOTE"
        if ! sk_signal "$t" "$tid" KILL "$root"; then
          SK_RESULT=IDENTITY-MISMATCH; echo "   $name: IDENTITY-MISMATCH: pid $t no longer matches the recorded target; no signal sent"; return 1
        fi
        SK_TARGET=$t; SK_TARGET_ID=$tid
        echo "   $name: SIGKILL sent to pid $t (kill rc 0; start time and exe re-checked, descendant of $root)"
        if sk_await_gone "$t" "$tid" "$SK_KILL_CONFIRM"; then
          SK_RESULT=KILLED; echo "   $name: target gone after SIGKILL (pid $t terminated: recorded identity no longer present)"
        else
          SK_RESULT=TIMEOUT; sk_leftover "$t" "$name-target"
          echo "   $name: TIMEOUT: pid $t still present ${SK_KILL_CONFIRM} s after SIGKILL (signal sent, termination not observed)"
        fi
        if [ -n "$kids" ]; then
          sk_stop_list "$name" "$kids" || echo "   $name: recorded child process(es) still present:$SK_LEFTOVERS"
        else
          echo "   $name: no live child of the target recorded at the kill point"
        fi
        [ "$SK_RESULT" = KILLED ]; return
      fi
    fi
    sleep 0.05
  done
  SK_RESULT=NOT-REACHED; echo "   $name: NOT REACHED: kill point (>= $at bytes) not reached within $max s"; return 1
}

# sk_stop_tree [NAME] ROOT ROOT_ID: TERM, then KILL, the launch and its live
# descendants (each recorded and identity-checked), each termination
# observed (used on NOT-REACHED / IDENTITY-MISMATCH / TIMEOUT). Returns 1
# when any of them is still present.
sk_stop_tree() {
  [ $# -ge 3 ] || set -- stop "$@"   # the OD-PREP-R1 form ROOT ROOT_ID is still accepted
  local name=$1 root=$2 rid=$3 p list="" id
  if ! sk_present "$root" "$rid"; then echo "   $name: launch pid $root already gone; no tree to stop"; return 0; fi
  list="$(sk_line "$root" "$rid" "$name-launch")
"
  for p in $(sk_desc "$root"); do
    [ "$p" = "$root" ] && continue
    id=$(sk_ident "$p"); [ -n "$id" ] || continue
    list="$list$(sk_line "$p" "$id" "$name-desc")
"
    sk_is_registered "$p" || sk_register "$p" "$id" "$name-desc"
  done
  sk_stop_list "$name" "$list"
}

# sk_wait_root NAME ROOT ROOT_ID MAXWAIT: bounded poll for the launched job;
# on the bound: TIMEOUT and the tree is stopped (identity-checked, every
# termination observed). `wait` (SK_WAIT_STATUS) is called only once the job
# is observed gone; a job still present after TERM and KILL is NOT waited for
# (STOP-IMPOSSIBLE, SK_STOP_FAILED=1, SK_WAIT_STATUS=none, return 1).
sk_wait_root() {
  local name=$1 root=$2 rid=$3 max=$4 end=$((SECONDS + $4)) st
  SK_WAIT_STATUS=none
  if [ -z "$rid" ]; then
    # no identity was recorded: only the job's own state is polled (an
    # unreaped child of this shell keeps its PID); never signalled
    while [ $SECONDS -lt $end ]; do st=$(sk_state "$root"); [ -z "$st" ] || [ "$st" = Z ] && break; sleep 0.1; done
    st=$(sk_state "$root")
    if [ -n "$st" ] && [ "$st" != Z ]; then
      SK_RESULT=TIMEOUT; sk_leftover "$root" "$name-launch"
      echo "   $name: TIMEOUT: STOP-IMPOSSIBLE: launch pid $root has no recorded identity and is still present after $max s; not signalled, not waited for"
      return 1
    fi
  else
    while [ $SECONDS -lt $end ] && sk_present "$root" "$rid"; do sleep 0.1; done
    if sk_present "$root" "$rid"; then
      SK_RESULT=TIMEOUT; echo "   $name: TIMEOUT: the launched job did not end within $max s; stopping it (identity-checked)"
      sk_stop_tree "$name" "$root" "$rid"
    fi
    if sk_present "$root" "$rid"; then
      SK_RESULT=TIMEOUT; sk_leftover "$root" "$name-launch"
      echo "   $name: TIMEOUT: STOP-IMPOSSIBLE: the test-owned pid $root is still present after SIGTERM and SIGKILL; not waited for (no unbounded wait); evidence and files kept"
      return 1
    fi
  fi
  wait "$root" 2>/dev/null; SK_WAIT_STATUS=$?   # the job is gone: returns at once
  return 0
}

# sk_cleanup_owned [NAME]: stop every recorded process that still has its
# recorded identity (TERM, then KILL, each termination observed) and report
# leftovers. Used after each case and by the EXIT trap. Returns 1 when any
# recorded process is still present (SK_LEFTOVERS, SK_STOP_FAILED=1).
sk_cleanup_owned() {
  local name=${1:-(cleanup)} pid id label list="" n=0 rc=0
  if [ -n "$SK_OWNED" ]; then
    while IFS="$SK_TAB" read -r pid id label; do
      [ -n "$pid" ] || continue
      sk_present "$pid" "$id" || continue
      case "$list" in "$pid$SK_TAB"*|*"
$pid$SK_TAB"*) continue;; esac
      list="$list$(sk_line "$pid" "$id" "$label")
"; n=$((n+1))
    done <<EOF
$SK_OWNED
EOF
  fi
  echo "   $name test-owned processes still running and signalled: $n"
  if [ $n -gt 0 ]; then sk_stop_list "$name" "$list" || rc=1; fi
  [ -z "$SK_LEFTOVERS" ] || rc=1
  if [ $rc = 0 ]; then echo "   $name recorded test-owned processes still present: none"
  else echo "   $name recorded test-owned processes still present:$SK_LEFTOVERS"; fi
  return $rc
}

# sk_remove_if_clear PATH...: remove the test's files only when no recorded
# test-owned process is still present; otherwise keep them (a remaining
# process may still read or write them) and say what was kept and why.
sk_remove_if_clear() {
  local f
  if [ "$SK_STOP_FAILED" = 1 ] || [ -n "$SK_LEFTOVERS" ]; then
    for f in "$@"; do
      [ -e "$f" ] && echo "   kept (a test-owned process is still present and may use it:$SK_LEFTOVERS): $f"
    done
    return 1
  fi
  for f in "$@"; do rm -rf -- "$f"; done
  return 0
}
