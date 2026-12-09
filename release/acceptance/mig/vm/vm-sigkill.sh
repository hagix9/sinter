set -u; source /root/snmige/lib.sh; cd $W
# SIGKILL residue of collection and restore-recipe (OD-PREP, 2026-12-09).
# Root in ONE disposable guest, after vm-setup.sh (driver: run-mig-e2e.sh
# --steps sigkill). Synthetic data only; never prints a key, hash or file
# content: residue is described by name, size, type and counts only. Every
# fixture, the residue included, is removed by its own trap after it is
# recorded.
#
# Plan: ADDENDUM-MIGCLOSE §3 :59 — required on at least rocky10 and
# ubuntu2604; residue is recorded and must match the documentation (residue
# that the documentation states is allowed). The reviewer compares the
# observations below with the DOCUMENTED lines and records the verdict with
# lib/acc_record.py; the exit status is not a verdict.
# Documented statements compared:
#   docs-site/src/content/docs/en/guides/migration.md:455-460 (both cases)
#   docs/design/v1.18.0/migration-collect-restore.md:699-707 (collection temp
#     file, ciphertext only) and :910-918 (restore staging directory)
#   src/restore_recipe.rs:859 RESIDUE_NOTE (printed by restore-recipe)
#
# Product interfaces (src/main.rs of work/v1.18.0):
#   discover --secrets encrypt ... --secrets-output   src/main.rs:204-235
#   secrets restore-recipe ... --output-dir           src/main.rs:582-652
# Names: collection temp file .sinter-tmp-<pid>-<nanos> beside the output
# (src/secrets_cli.rs:575); staging directory .sinter-restore-staging-<pid>-
# <nanos> beside --output-dir (src/restore_recipe.rs:854, :919-930).
#
# Kill point (the plan does not fix it; a choice for audit): the run is
# polled every 0.05 s and sent SIGKILL as soon as the temp file (collection)
# or the staging directory (restore-recipe) holds at least KILL_AT bytes, so
# the residue contains streamed data rather than only a header. The 16 MiB
# synthetic file of vm-setup.sh makes the stream long enough.
#
# Process management (OD-PREP-R1, Owner #62 MEDIUM-01; helpers in
# sigkill-lib.sh next to this script): the script launches each run itself
# and records the test-owned PID ($!) with its start time; the sinter process
# is identified as that PID or a descendant of it (ppid walk) whose
# executable is the binary under test, and is recorded with PID + start time
# + executable. The identity (and the descent) is re-checked immediately
# before SIGKILL; children are only the descendants of the target recorded
# just before the kill and are TERMed only while they still match. No
# pgrep/pkill. After the kill the target must be gone within 10 s.
# OD-PREP-R2 (Owner #63 R2-M01): "signal sent" (kill rc 0) and "terminated"
# (recorded identity no longer present) are printed separately for the
# target, its recorded children and, on a stop, the launch and every
# descendant. The launched job is `wait`ed for only after it is observed
# gone; a test-owned process still present after SIGTERM and SIGKILL is a
# TIMEOUT / STOP-IMPOSSIBLE: the case's residue is listed, the step prints
# SIGKILL_SAFETY_STOP and SIGKILL_PROC_STATE=PROCESSES-REMAIN, keeps $K and
# its outputs (a remaining process may still use them; the setup fixtures and
# the binary are removed only by the cleanup step, which must then be
# skipped) and exits 3. Only a run with no remaining test-owned process
# prints SIGKILL_PROC_STATE=clean. Residual race: the window between the
# identity re-check and kill(2) cannot be closed from a shell (no pidfd); the
# re-check runs immediately before each signal and the start time right
# after it, which minimizes the PID-reuse risk but does not guarantee it away
# (printed at each kill point).
# Observations printed (never PASS): "kill point reached", "target gone after
# SIGKILL", the exit status (K-1: SINTER_EXIT of the pty shell; K-2: the wait
# status of the launched sinter; 137 = 128 + signal 9), and a RESULT line:
# KILLED | NOT-REACHED | EXITED-BEFORE-KILL | IDENTITY-MISMATCH | TIMEOUT.
# Only a KILLED case has residue to compare with the documentation.
# Time bounds: kill point wait KILL_WAIT=300 s, post-kill confirmation 10 s,
# children stop 2 + 10 s, launched job end JOB_WAIT=30 s, tree stop 2 + 10 s,
# per-case stop of recorded leftovers 2 + 10 s: each case ends within about
# 380 s; the K-2 input collection is bounded by `timeout 600`. The whole step
# stays inside the driver's 1800 s step timeout. A bound that is hit prints
# TIMEOUT (or NOT REACHED), never PASS, and the cleanup still runs.
# Evidence order: each case's residue listing (names, types, sizes, content
# class and counts; never contents) is printed to the step output, which is
# the driver's evidence file, before anything is removed; the EXIT trap lists
# residue that was not listed yet before it removes $K.
K=/srv/${P}2e-kill; KILL_AT=1048576; KILL_WAIT=300; JOB_WAIT=30
source "$(dirname "$0")/sigkill-lib.sh" || { echo "ABORT: sigkill-lib.sh missing next to this script"; exit 3; }
SK_DIR=$K; EXE=$(readlink -f "$S")
LISTED=""        # residue paths already listed in the output
# cleanup: stop recorded test-owned processes (identity-checked, termination
# observed), list residue not listed yet, remove $K only when no test-owned
# process remains. Returns 1 on a safety stop or a failed removal.
cleanup() {
  local r rc=0
  sk_cleanup_owned "(cleanup)" || rc=1
  for r in $(find $K -maxdepth 1 -name '.sinter-*' 2>/dev/null); do
    case " $LISTED " in *" $r "*) ;; *) echo "   (trap) residue not listed yet, listed before removal:"; describe "$r";; esac
  done
  if sk_remove_if_clear "$K"; then
    [ -e "$K" ] && { echo "   (cleanup) removal of $K failed: kept"; rc=1; }
  fi
  if [ "$SK_STOP_FAILED" = 1 ] || [ -n "$SK_LEFTOVERS" ]; then
    echo "SIGKILL_SAFETY_STOP: test-owned process(es) still present:$SK_LEFTOVERS; kept $K and $W/out-kill-*.txt; the setup fixtures ($D, $W) and the binary ($S) must stay until those processes are gone, so the driver's cleanup step must not run; record TIMEOUT / safety stop"
    echo "SIGKILL_PROC_STATE=PROCESSES-REMAIN"
    return 1
  fi
  echo "SIGKILL_PROC_STATE=clean"
  return $rc
}
on_exit() { local rc=$?; trap - EXIT; cleanup || rc=3; exit $rc; }
# safety_stop CASE: a test-owned process could not be stopped: evidence is
# already printed; stop the step (the EXIT trap keeps the files and exits 3)
safety_stop() { echo "   $1: SAFETY-STOP: test-owned process(es) still present after SIGTERM and SIGKILL:$SK_LEFTOVERS; later cases not run"; exit 3; }
[ -e $K ] && { echo "ABORT: $K exists before the test"; exit 3; }
[ -x "$EXE" ] || { echo "ABORT: binary $S missing"; exit 3; }
trap on_exit EXIT
trap 'exit 3' HUP INT TERM
mkdir -m 0700 $K
cat > $K/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $K/hosts.yaml
CAN=$(cat $W/canary.txt); H=$(getent -s files shadow ${P}u1 | cut -d: -f2)
echo "== SIGKILL residue ($( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)); kill point: >= $KILL_AT bytes streamed; binary $EXE"
# sk_count MODE PATTERN FILE: lines of FILE holding PATTERN (MODE F = fixed string, empty = basic regex).
# Three states are kept apart (OD-MEASURE LOW-02): a count (the check ran; 0 included), "n/a (no value)"
# (nothing to search for) and "CHECK-FAILED rc=N" (grep failed: never shown as 0 or n/a). The former
# expression (grep -c, then echo n/a on a non-zero exit) printed "0" and then "n/a" for a zero count.
sk_count() { local m=$1 p=$2 f=$3 n r
  [ -n "$p" ] || { echo "n/a (no value)"; return 0; }
  n=$(LC_ALL=C grep -ca$m -- "$p" "$f" 2>/dev/null); r=$?
  case $r in 0|1) echo "$n";; *) echo "CHECK-FAILED rc=$r";; esac; }
# describe PATH: name, type, size, content class; counts only
describe() {
  local r=$1 f
  [ -e "$r" ] || return 0
  LISTED="$LISTED $r"
  find "$r" | sort | while read -r f; do
    if [ -d "$f" ]; then echo "     dir  ${f#$K/} mode $(stat -c %a "$f")"; continue; fi
    local cls
    if [ "$(head -c 21 "$f" 2>/dev/null)" = "age-encryption.org/v1" ]; then cls="age ciphertext (header present)"
    elif [ ! -s "$f" ]; then cls="empty"
    elif LC_ALL=C grep -qI . "$f" 2>/dev/null; then cls="text (plaintext; metadata expected only)"
    else cls="binary without an age header"; fi
    echo "     file ${f#$K/} mode $(stat -c %a "$f") size $(stat -c %s "$f") class: $cls"
    echo "          canary: $(sk_count F "${CAN:-}" "$f") ; ${P}u1 hash: $(sk_count F "${H:-}" "$f") ; private-key header: $(sk_count '' '-----BEGIN [A-Z0-9 ]*PRIVATE KEY' "$f") ; age secret key: $(sk_count F 'AGE-SECRET-KEY-1' "$f")"
  done
}
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")

echo "== K-1 SIGKILL during collection (discover --secrets encrypt)"
echo "   DOCUMENTED: a killed collection can leave a .sinter-tmp-… file holding only ciphertext (migration.md:457-460); \"ciphertext only (… possibly truncated …)\", never deleted automatically (design :701-707)"
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${PRE[@]}") --include-secret $D/big-16MiB.bin --include-secret $D/app.conf --secrets-output $K/col-kill.age; echo SINTER_EXIT=\$?"
( printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-kill-col.txt 2>&1 ) & ROOT=$!; RID=$(sk_root_id $ROOT)
echo "   launched: test-owned pid $ROOT (pty wrapper; sinter runs as its descendant)"
sk_killrun K-1 $ROOT "$RID" "$EXE" '.sinter-tmp-*' $KILL_AT $KILL_WAIT; R1=$SK_RESULT
case $R1 in NOT-REACHED|IDENTITY-MISMATCH|TIMEOUT) sk_stop_tree K-1 $ROOT "$RID";; esac
sk_wait_root K-1 $ROOT "$RID" $JOB_WAIT || R1=TIMEOUT; [ "$SK_RESULT" = TIMEOUT ] && R1=TIMEOUT
sk_cleanup_owned K-1 || R1=TIMEOUT
X1=$(tr -d '\r' < $W/out-kill-col.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
echo "   sinter exit status reported by the pty shell: ${X1:-none}$([ "$X1" = 137 ] && echo ' (128 + 9: stopped by SIGKILL)')"
tr -d '\r' < $W/out-kill-col.txt | grep -E 'sinter:|refused|measured' | head -4 | sed 's/^/   | /'
[ "$R1" = KILLED ] && [ "$X1" != 137 ] && echo "   note: target gone after SIGKILL but the shell did not report 137; reviewer to judge"
echo "   K-1 RESULT: $R1 (observation, not a verdict; only KILLED has residue to compare)"
echo "   artifact published: $(ls $K/col-kill.age 2>/dev/null | wc -l) ; temp files: $(find $K -maxdepth 1 -name '.sinter-tmp-*' | wc -l)"
for r in $(find $K -maxdepth 1 -name '.sinter-tmp-*'); do describe "$r"; done
[ "$SK_STOP_FAILED" = 1 ] && safety_stop K-1

echo "== K-2 SIGKILL during secrets restore-recipe"
echo "   DOCUMENTED: a killed restore-recipe can leave a .sinter-restore-staging-… directory holding ciphertext and plaintext metadata (paths, owners, modes, user names, uids, lock and aging values), never secret content or hashes (migration.md:455-460; design :910-918; RESIDUE_NOTE src/restore_recipe.rs:859)"
# input artifact: collection as in col() of lib.sh, bounded by timeout 600.
# The bound wraps `script` from outside (as tcol of vm-a1-depth.sh): inside the
# pty a `timeout` without --foreground puts sinter in a background process
# group, the prompt read stops it with SIGTTIN (OD-MEASURE odm-r10b, 2026-12-09).
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${PRE[@]}") --include-secret $D/big-16MiB.bin --include-secret $D/app.conf --include-password-hash ${P}u1 --secrets-output $K/src.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | timeout -k 10 600 script -qc "$cmd" /dev/null > $W/out-kill-src.txt 2>&1; XT=$?
XS=$(tr -d '\r' < $W/out-kill-src.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
echo "-- K-2 input collection: rc=${XS:-none} (timeout wrapper rc=$XT$([ "$XT" = 124 ] || [ "$XT" = 137 ] && echo ': TIMEOUT (600 s)'))"
tr -d '\r' < $W/out-kill-src.txt | grep -v '^$' | grep -E 'SINTER_EXIT|encrypted artifact|ciphertext sha256|sinter:|refused' | head -6 | sed 's/^/   | /'
SHA=$(tr -d '\r' < $W/out-kill-src.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
if [ -z "$SHA" ]; then
  echo "   no input artifact: K-2 not run (record NOT VERIFIED; on a release build of an unmeasured OS the gate refuses collection)"
  echo "   K-2 RESULT: NOT-RUN"
else
  $S secrets restore-recipe $K/src.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA --output-dir $K/rr-kill > $W/out-kill-rr.txt 2>&1 < /dev/null & ROOT=$!; RID=$(sk_root_id $ROOT)
  echo "   launched: test-owned pid $ROOT (sinter itself)"
  sk_killrun K-2 $ROOT "$RID" "$EXE" '.sinter-restore-staging-*' $KILL_AT $KILL_WAIT; R2=$SK_RESULT
  case $R2 in NOT-REACHED|IDENTITY-MISMATCH|TIMEOUT) sk_stop_tree K-2 $ROOT "$RID";; esac
  sk_wait_root K-2 $ROOT "$RID" $JOB_WAIT || R2=TIMEOUT; [ "$SK_RESULT" = TIMEOUT ] && R2=TIMEOUT
  sk_cleanup_owned K-2 || R2=TIMEOUT
  echo "   restore-recipe wait status: $SK_WAIT_STATUS$([ "$SK_WAIT_STATUS" = 137 ] && echo ' (128 + 9: stopped by SIGKILL)')"
  [ "$R2" = KILLED ] && [ "$SK_WAIT_STATUS" != 137 ] && echo "   note: target gone after SIGKILL but the wait status is not 137; reviewer to judge"
  grep -E 'sinter:|staging|remove' $W/out-kill-rr.txt | head -4 | sed 's/^/   | /'
  echo "   K-2 RESULT: $R2 (observation, not a verdict; only KILLED has residue to compare)"
  echo "   output dir published: $(ls -d $K/rr-kill 2>/dev/null | wc -l) ; staging dirs: $(find $K -maxdepth 1 -name '.sinter-restore-staging-*' | wc -l)"
  for r in $(find $K -maxdepth 1 -name '.sinter-restore-staging-*'); do describe "$r"; done
  [ "$SK_STOP_FAILED" = 1 ] && safety_stop K-2
fi

echo "== residue outside $K (names only)"
echo "   .sinter-* under /tmp /var/tmp /root/snmige /srv (outside $K): $(find /tmp /var/tmp /root/snmige /srv -xdev -name '.sinter-*' 2>/dev/null | grep -v "^$K/" | wc -l)"
hits=$(grep -rlF -- "$CAN" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v -e '^/root/snmige/canary.txt$' -e '^/var/tmp/snmige2e-build/')
echo "   canary in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
echo "   canary in this step's outputs: $(cat $W/out-kill-*.txt | tr -d '\r' | grep -cF -- "$CAN")"
echo "   sinter processes left (count of all processes with the binary under test as exe): $(for p in $(sk_pids); do [ "$(sk_exe $p)" = "$EXE" ] && echo $p; done | wc -l)"
trap - EXIT; unset CAN H
cleanup || { echo "   fixtures left: $(ls -d $K 2>/dev/null | wc -l) (kept, see above)"; exit 3; }
echo "   residue removed after recording: fixtures left $(ls -d $K 2>/dev/null | wc -l)"
echo "SIGKILL_DONE"
