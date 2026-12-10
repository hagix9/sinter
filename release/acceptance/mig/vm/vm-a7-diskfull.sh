set -u; source /root/snmige/lib.sh; cd $W
# MIG-A7 disk full (OD-R2-1, Owner #63, 2026-12-09). Root in ONE disposable
# guest, after vm-setup.sh (driver: run-mig-e2e.sh --steps a7). Needs a build
# whose COLLECT_MEASURED admits this environment (measure-only or formal RC);
# otherwise only the gate refusal is observed.
# Synthetic data only (prefix snmige); never prints a key, hash, canary or file
# content (canary hits are counted, never shown). Every fixture this script
# creates is removed by its own trap. Never a verdict: observations labelled
# with case id, expected text and doc:line; the reviewer records the verdict
# with lib/acc_record.py.
#
# ISOLATION: the full filesystem is a tmpfs mounted by this script on its own
# empty directory under /var/tmp (size=8m and size=96m; source name
# "snmige-a7"). The guest root filesystem and the host are never filled: the
# filler file is written only after findmnt confirms that the target directory
# resolves to that tmpfs (verify_iso), else the script aborts before writing.
# tmpfs uses guest RAM: MemAvailable >= 384 MiB is required (fail closed).
# Where the product writes (why the case reaches the full filesystem):
#   discover --secrets encrypt streams the ciphertext to .sinter-tmp-<pid>-
#   <nanos> in the directory of --secrets-output (src/securefile.rs:272-289,
#   src/collect.rs:2062) and publishes it there (publish_noreplace :306-327);
#   the free-space rule (src/securefile.rs:431-437, src/collect.rs:1999) uses
#   statvfs of that directory. So --secrets-output on the tmpfs puts every
#   controller write of the artifact on it. The managed host's side is the same
#   guest (localhost): its /tmp and /var/tmp are scanned for the canary.
#   restore-recipe --output-dir on the full tmpfs (case A7-DF3).
# LIMITATION: the free-space rule needs >= planned + 1 % + 64 MiB
# (design migration-collect-restore.md :687-688), so a small filesystem alone
# only reaches that pre-check (A7-DF1). The ENOSPC path during the ciphertext
# write (A7-DF2) is reached by filling the 96 MiB tmpfs while discover waits at
# its confirmation prompt (the free-space check runs before the prompt,
# src/collect.rs:1999 then :2022). That ordering is a product detail read from
# the code, recorded here so that the auditor can check it.
#
# Expected values (source of truth):
#   ADDENDUM-MIG :25  MIG-A7 "ディスク容量不足" -> "失敗し、何も公開しない（exit 5）、平文の
#                     一時ファイルなし"
#   design :687-688   §8.5 step 2: not enough space -> exit 5 before any read
#   design :689-691   step 3: ENOSPC or any write error aborts
#   design :699-701   step 5: an abort removes the temp file; nothing published
#   design :810-812   collection exit 5: operation failed (disk ...); nothing published
#   design :814-816   restore-recipe: 5 operation failed; nothing published
#   discover-enroll-and-secrets.md :1198  S-10 disk full: the older design puts
#                     the controller's filesystem image on the external SSD; here
#                     the controller is the guest itself (localhost target), so
#                     the small filesystem is a tmpfs inside the guest
#   design :1167, :1439  13.4 / MEDIUM-1: disk full -> exit 5, staging removed
# Product texts (to know what to look for, not a pass rule): src/collect.rs:2003
#   "not enough free space in DIR for the artifact"; :2063 "the temporary file
#   could not be created"; :2090 "the artifact could not be written"; all end
#   "nothing was published" (:253-258); exit 5 = Apply (src/error.rs:27).
os_supported || { echo "ABORT: unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"; exit 3; }
A7=$W/a7; M1=/var/tmp/snmige-a7-small; M2=/var/tmp/snmige-a7-big; SRC=snmige-a7
T=900; PROC=/proc; OWNER_UID=0
[ -e $A7 ] && { echo "ABORT: $A7 exists before the test"; exit 3; }
for m in $M1 $M2; do [ -e $m ] && { echo "ABORT: $m exists before the test"; exit 3; }; done
for c in findmnt mountpoint timeout script dd df; do command -v $c >/dev/null || { echo "ABORT: $c missing"; exit 3; }; done
MA=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
[ "${MA:-0}" -ge 393216 ] || { echo "ABORT: MemAvailable ${MA:-?} kB < 384 MiB (tmpfs needs RAM; fail closed)"; exit 3; }
# CLEANUP / SAFETY STOP (OD-MEASURE M-01, Owner #64; same policy as A11 and
# SIGKILL): the trap removes only what this script mounted and can identify
# (source, type and target of the tmpfs plus the owner token written at mount
# time), only with a plain umount (one retry, never a lazy umount), and only
# when no process uses the mount and no product process is still running.
# The /proc scan has an explicit result (A7_SCAN=ok|unreadable|incomplete,
# Owner #65 MEDIUM-01): unless it is ok with no user, no umount and no rmdir
# runs at all. The work directory is removed only when it is the one this run
# created (real directory, owner, token) and its absence is verified after the
# removal (MEDIUM-02); no forced or wider removal, no permission change.
# Anything left or not checkable -> A7_SAFETY_STOP lines,
# A7_CLEANUP_STATE=SAFETY-STOP, the mounts, the work directory and the
# evidence are kept, exit 3; the driver then skips its cleanup step and the
# operator recovers on the console (REQUIRED-FIVE.md §3). Only a fully
# verified cleanup prints A7_CLEANUP_STATE=clean.
cleanup() {
  local rc=$1 m why= hold= r
  trap - EXIT INT TERM HUP
  stopwhy() { why="$why; $*"; echo "   A7_SAFETY_STOP: $*"; }
  if ! a7_scan; then
    hold=1; stopwhy "process use of the test mounts cannot be checked (scan $A7_SCAN:${A7_UNCHECKED:- $PROC not readable}); nothing is unmounted or removed"
  fi
  [ -n "$A7_USERS" ] && { hold=1; stopwhy "processes still use the test mounts or run the product:$A7_USERS (nothing is signalled, unmounted or removed)"; }
  for m in "$M1" "$M2"; do
    if [ -n "$hold" ]; then
      echo "   (trap) $m left as is: $(mountpoint -q "$m" 2>/dev/null && echo mounted || { [ -e "$m" ] && echo 'directory, not mounted' || echo absent; })"; continue
    fi
    if mountpoint -q "$m" 2>/dev/null; then
      if ! a7_owned "$m"; then stopwhy "$m is mounted but is not the tmpfs this run mounted (left untouched)"; continue; fi
      umount "$m" 2>/dev/null || { sleep 2; umount "$m" 2>/dev/null; } || { stopwhy "umount $m failed (no lazy umount)"; continue; }
      mountpoint -q "$m" 2>/dev/null && { stopwhy "$m still mounted after umount"; continue; }
    fi
    if [ -d "$m" ]; then rmdir "$m" 2>/dev/null || stopwhy "$m could not be removed (not empty or busy)"; fi
  done
  mntout=$(findmnt -n -S $SRC 2>/dev/null); mntrc=$?
  # findmnt -S contract (Owner #76 §3.3): rc 0 with output lists matches;
  # rc 1 with empty output is the normal no-match. rc 0 with empty output,
  # rc 1 with output and rc>=2 are not trustworthy lists and are never read
  # as zero mounts. (The guest observation behind this: real findmnt exits
  # 1 with empty output when no $SRC mount remains, commit f83dc4ad.)
  mntok=0; { [ $mntrc -eq 1 ] && [ -z "$mntout" ]; } || { [ $mntrc -eq 0 ] && [ -n "$mntout" ]; } && mntok=1
  if [ $mntok = 0 ]; then stopwhy "the $SRC mount list could not be obtained (findmnt rc $mntrc)"
  elif [ -n "$mntout" ]; then stopwhy "a $SRC mount is still listed"; fi
  [ -z "$(ls -d "$M1" "$M2" 2>/dev/null)" ] || stopwhy "a mount directory is still present"
  mntleft=unreadable; [ $mntok = 1 ] && mntleft=$(if [ -z "$mntout" ]; then echo 0; else printf '%s\n' "$mntout" | wc -l | tr -d ' '; fi)
  echo "   (trap) $SRC mounts left: $mntleft; mount dirs left: $(ls -d "$M1" "$M2" 2>/dev/null | wc -l | tr -d ' ')"
  # the work directory (evidence): only after every mount check passed
  if [ -z "$why" ] && { [ -e "$A7" ] || [ -L "$A7" ]; }; then
    if ! a7_ownwork; then stopwhy "$A7 is not the work directory this run created (left untouched)"
    else
      rm -rf -- "$A7"; r=$?
      [ $r = 0 ] || stopwhy "removal of $A7 returned $r (no forced or wider removal)"
      if ! ls -A "${A7%/*}" >/dev/null 2>&1; then stopwhy "removal of $A7 cannot be verified (${A7%/*} not readable)"
      elif [ -e "$A7" ] || [ -L "$A7" ]; then stopwhy "$A7 still present after removal ($(find "$A7" 2>/dev/null | wc -l | tr -d ' ') entries left)"; fi
    fi
  fi
  echo "   (trap) work dir left: $( { [ -e "$A7" ] || [ -L "$A7" ]; } && echo yes || echo no)"
  if [ -n "$why" ]; then
    echo "A7_SAFETY_STOP: $A7 and every mount listed above are left as they are; recover on the guest console (mig/REQUIRED-FIVE.md §3)"
    echo "A7_CLEANUP_STATE=SAFETY-STOP"
    exit 3
  fi
  echo "A7_CLEANUP_STATE=clean"
  exit $rc
}
A7TOK=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
[ ${#A7TOK} = 32 ] || { echo "ABORT: owner token could not be made"; exit 3; }
trap 'cleanup $?' EXIT
trap 'exit 3' INT TERM HUP
mkdir -m 0700 $A7 && printf '%s\n' "$A7TOK" > $A7/.snmige-a7-owner && chmod 0400 $A7/.snmige-a7-owner || exit 3
: > $A7/start
# verify_iso MOUNT SIZE_KIB: the mount is our tmpfs (source/type/target and,
# Owner #76 §3.1, the a7_owned ownership proof: root-owned directory and this
# run's owner token), of the expected size, and MOUNT/out resolves to it.
# Returns 1 otherwise (callers abort or decline): nothing is filled.
dfk() { local out rc   # POSIX df -Pk: 1=filesystem 2=size 3=used 4=avail (KiB) 6=mounted-on
  # Owner #76 §3.2: df's own exit code is preserved; the output must be
  # exactly a header plus one row that corresponds to the requested path
  # (mounted-on == $1), with numeric size/used/avail, 0 <= avail <= size
  # (size itself must be > 0; avail 0 is the valid disk-full state) and
  # a bounded digit count so later shell arithmetic cannot overflow or
  # misread a huge value. Any failure returns 1 with nothing printed:
  # a failed read is never treated as 0 or as a usable value.
  out=$(df -Pk "$1" 2>/dev/null); rc=$?
  [ $rc -eq 0 ] || return 1
  printf '%s' "$out" | awk -v c=$2 -v p="$1" '
    NR==1{ if ($0 !~ /^Filesystem/) exit 1; next }
    NR==2{ mo=""; for (i=6;i<=NF;i++) mo=mo $i (i<NF?" ":"")
           if (NF<6 || mo!=p) exit 1
           if ($2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/) exit 1
           if (length($2)>15 || length($3)>15 || length($4)>15) exit 1
           if ($2+0<=0 || $4+0>$2+0) exit 1; v=$c; next }
    { exit 1 }
    END{ if (NR!=2 || v=="") exit 1; print v }'; }
# a7_owned MOUNT: the tmpfs this run mounted (source, type, target, root-owned
# directory, owner token written at mount time). No token yet = not ours.
a7_owned() { local m=$1 line rc
  line=$(findmnt -n -o SOURCE,FSTYPE,TARGET -M "$m" 2>/dev/null); rc=$?
  [ $rc -eq 0 ] || return 1
  line=$(printf '%s' "$line" | awk '{$1=$1}1')
  [ "$line" = "$SRC tmpfs $m" ] || return 1
  [ "$(ls -ldn "$m" 2>/dev/null | awk '{print $3}')" = "$OWNER_UID" ] || return 1
  [ -n "${A7TOK:-}" ] && [ "$(cat "$m/.snmige-a7-owner" 2>/dev/null)" = "$A7TOK" ]; }
# a7_ownwork: $A7 is the work directory this run created (real directory, not
# a link, owner, owner token).
a7_ownwork() { [ ! -L "$A7" ] && [ -d "$A7" ] && [ "$(ls -ldn "$A7" 2>/dev/null | awk '{print $3}')" = "$OWNER_UID" ] \
  && [ -n "${A7TOK:-}" ] && [ "$(cat "$A7/.snmige-a7-owner" 2>/dev/null)" = "$A7TOK" ]; }
# a7_pidkind PIDDIR: gone (the /proc entry vanished: the process exited during
# the scan), zombie, kthread (PF_KTHREAD 0x200000 in /proc/PID/stat), live, or
# unknown (the entry exists but its stat cannot be read or parsed).
a7_pidkind() { local s r st fl
  s=$(cat "$1/stat" 2>/dev/null) || { [ -d "$1" ] && echo unknown || echo gone; return 0; }
  r=${s##*) }; read -r st _ _ _ _ _ fl _ <<< "$r"
  case "$st" in Z|X|x) echo zombie; return 0;; esac
  case "$fl" in ''|*[!0-9]*) echo unknown; return 0;; esac
  if [ $(( fl & 2097152 )) -ne 0 ]; then echo kthread; else echo live; fi; }
# a7_link PIDDIR LINK: prints the link target (0); 1 = nothing to check (the
# process exited, is a zombie or a kernel thread, or the fd was closed during
# the scan); 2 = a live process whose link cannot be read (not checkable).
a7_link() { local t
  t=$(readlink "$2" 2>/dev/null) && { printf '%s\n' "$t"; return 0; }
  case $(a7_pidkind "$1") in gone|zombie|kthread) return 1;; esac
  case $2 in */fd/*) [ -L "$2" ] || [ -e "$2" ] || return 1;; esac
  return 2; }
a7_hit() { case "$1" in "$M1"|"$M1"/*|"$M2"|"$M2"/*) return 0;; esac; return 1; }
# a7_scan: read-only /proc scan; nothing is signalled. Sets A7_SCAN=ok |
# unreadable (no /proc, or no process entry readable) | incomplete (a live
# process could not be checked: listed in A7_UNCHECKED), and A7_USERS (pids
# whose cwd, root or an open file is under a test mount, or that run the
# product binary). Returns 0 only for ok. A process that exits during the scan
# is not "unchecked"; a live process that cannot be read is never "no user".
a7_scan() { local d p l t rc n=0 hit sx fds f
  A7_SCAN=ok; A7_USERS=; A7_UNCHECKED=
  [ -d "$PROC/self" ] || { A7_SCAN=unreadable; return 1; }
  sx=$(readlink -f "$S" 2>/dev/null || echo "$S")
  for d in "$PROC"/[0-9]*; do
    [ -d "$d" ] || continue
    p=${d##*/}; n=$((n+1)); [ "$p" = "$$" ] && continue
    hit=; rc=0
    for l in cwd root exe; do
      t=$(a7_link "$d" "$d/$l"); rc=$?
      [ $rc = 1 ] && break
      [ $rc = 2 ] && { A7_UNCHECKED="$A7_UNCHECKED $p($l)"; continue; }
      if [ $l = exe ]; then [ "$t" = "$sx" ] && A7_USERS="$A7_USERS $p(product)"
      elif [ -z "$hit" ] && a7_hit "$t"; then hit=1; A7_USERS="$A7_USERS $p"; fi
    done
    [ $rc = 1 ] && continue
    if ! fds=$(ls -A "$d/fd" 2>/dev/null); then
      case $(a7_pidkind "$d") in gone|zombie|kthread) ;; *) A7_UNCHECKED="$A7_UNCHECKED $p(fd)";; esac; continue
    fi
    for f in $fds; do
      t=$(a7_link "$d" "$d/fd/$f"); rc=$?
      [ $rc = 2 ] && { A7_UNCHECKED="$A7_UNCHECKED $p(fd/$f)"; continue; }
      [ $rc = 0 ] && [ -z "$hit" ] && a7_hit "$t" && { hit=1; A7_USERS="$A7_USERS $p"; }
    done
  done
  [ $n -gt 0 ] || { A7_SCAN=unreadable; return 1; }
  [ -z "$A7_UNCHECKED" ] || { A7_SCAN=incomplete; return 1; }
  return 0; }
verify_iso() { local m=$1 k=$2 line t sz rc av4
  line=$(findmnt -n -o SOURCE,FSTYPE,TARGET -M "$m" 2>/dev/null); rc=$?
  [ $rc -eq 0 ] || { echo "ISOLATION CHECK FAILED: findmnt failed for $m (rc $rc)"; return 1; }
  line=$(printf '%s' "$line" | awk '{$1=$1}1')
  [ "$line" = "$SRC tmpfs $m" ] || { echo "ISOLATION CHECK FAILED: $m is not the isolated tmpfs ($line)"; return 1; }
  # Owner #76 §3.1: before anything is written, the mount must also pass the
  # same ownership proof cleanup uses (root-owned directory plus the owner
  # token this run wrote at mount time), not only the findmnt line shape.
  a7_owned "$m" || { echo "ISOLATION CHECK FAILED: $m is not the tmpfs this run mounted (ownership)"; return 1; }
  t=$(findmnt -n -o TARGET -T "$m/out" 2>/dev/null); rc=$?
  [ $rc -eq 0 ] || { echo "ISOLATION CHECK FAILED: findmnt -T failed for $m/out (rc $rc)"; return 1; }
  [ "$t" = "$m" ] || { echo "ISOLATION CHECK FAILED: $m/out resolves to $t, not $m"; return 1; }
  sz=$(dfk "$m" 2) || { echo "ISOLATION CHECK FAILED: df failed for $m"; return 1; }
  [ "$sz" = "$k" ] || { echo "ISOLATION CHECK FAILED: $m size ${sz} KiB, expected $k"; return 1; }
  av4=$(dfk "$m" 4) || { echo "ISOLATION CHECK FAILED: df avail failed for $m"; return 1; }
  echo "   isolated: $line size=${sz}KiB avail=${av4}KiB root-fs=$(findmnt -n -o SOURCE -T /)"; }
mnt() { mkdir -m 0700 $1 && mount -t tmpfs -o size=$2,mode=0700,uid=0,gid=0,nosuid,nodev,noexec $SRC $1 \
  && printf '%s\n' "$A7TOK" > $1/.snmige-a7-owner && chmod 0400 $1/.snmige-a7-owner && install -d -m 0700 -o root -g root $1/out \
  && echo "   mounted: $(findmnt -n -o SOURCE,FSTYPE,TARGET,OPTIONS -M "$1")"; }
fill() { # fill MOUNT LEAVE_KIB SIZE_KIB: zero filler on the verified tmpfs only.
  # rc 0 = filled to the target (avail <= LEAVE + 1 MiB, = 0 for LEAVE 0);
  # rc 1 = isolation check failed (nothing written: safety stop);
  # rc 2 = the fill failed or the target was not reached: the case is NOT-RUN,
  #        never an ENOSPC result (M-01).
  local m=$1 leave=$2 av n now
  verify_iso "$m" "$3" || return 1
  av=$(dfk "$m" 4) || { echo "   FILL-NOT-REACHED: free space of $m unreadable"; return 2; }
  n=$(( (av - leave) / 1024 ))
  if [ $n -gt 0 ]; then
    dd if=/dev/zero of=$m/snmige-a7-fill bs=1024k count=$n status=none 2>/dev/null || { echo "   FILL-FAILED: dd to $m failed before the target"; return 2; }
  fi
  if [ "$leave" = 0 ]; then
    # Owner #77 §4.2: re-verify ownership/isolation immediately before the
    # second write too; a failure here is a safety stop (rc 1), never an
    # ENOSPC case, and the second dd does not run.
    verify_iso "$m" "$3" > /dev/null || return 1
    dd if=/dev/zero of=$m/snmige-a7-fill2 bs=4k status=none 2>/dev/null   # runs until ENOSPC by design
  fi
  verify_iso "$m" "$3" > /dev/null || return 1
  now=$(dfk "$m" 4) || { echo "   FILL-NOT-REACHED: free space of $m unreadable"; return 2; }
  case "$now" in ''|*[!0-9]*) echo "   FILL-NOT-REACHED: free space of $m unreadable"; return 2;; esac
  if [ "$leave" = 0 ]; then [ "$now" -eq 0 ] || { echo "   FILL-NOT-REACHED: $m has $now KiB free, wanted 0"; return 2; }
  else [ "$now" -le $((leave + 1024)) ] || { echo "   FILL-NOT-REACHED: $m has $now KiB free, wanted <= $((leave + 1024))"; return 2; }; fi
  echo "   FILL-OK $m: avail now $now KiB"; }
CAN=$(cat $W/canary.txt)
canary_hits() { # count files holding the canary (never printed)
  { grep -rlF -- "$CAN" $M1 $M2 2>/dev/null
    find /tmp /var/tmp -xdev -type f -newer $A7/start -size -20M 2>/dev/null | grep -v "^$M1/\|^$M2/" | while IFS= read -r f; do grep -qF -- "$CAN" "$f" 2>/dev/null && echo "$f"; done; } | wc -l; }
listing() { echo "   listing $1 (mode size name):"; ls -la $1 2>/dev/null | awk 'NR>1{print "     " $1 " " $5 " " $NF}'; }
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")
CMDARGS=("${PRE[@]}" --include-secret $D/app.conf --include-secret $D/big-16MiB.bin)
tail_rc() { tr -d '\r' < $1 | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1; }
show() { tr -d '\r' < $1 | sed 's/\x1b\[[0-9;]*m//g' | grep -v '^$' | grep -v '^[[:space:]]*$' | sed 's/^/   | /' | head -${LINES_MAX:-14}
  # the product's error lines come after the prompt and were cut by the head above (OD-MEASURE A7-DF2):
  # print the last error-like lines too, marked "!", so the failure path (e.g. ENOSPC) is in the evidence
  tr -d '\r' < $1 | sed 's/\x1b\[[0-9;]*m//g' | grep -iE 'no space|enospc|error|failed|refus|sinter:' | grep -v 'confirm the collection' | tail -4 | sed 's/^/   ! /'; }
expect() { echo "   EXPECT $1: $2 [$3]"; }
EX5="exit 5, nothing published (no .age, no sidecar, no .sinter-tmp-*), no plaintext temporary file, canary hits 0"

echo "== A7 isolated filesystems"
mnt $M1 8m || { echo "ABORT: mount $M1 failed"; exit 3; }; verify_iso "$M1" 8192 || { echo "ABORT"; exit 3; }
mnt $M2 96m || { echo "ABORT: mount $M2 failed"; exit 3; }; verify_iso "$M2" 98304 || { echo "ABORT"; exit 3; }

echo "== A7-DF1 output directory on an 8 MiB filesystem (free-space rule)"
expect A7-DF1 "$EX5; refused before any read" "ADDENDUM-MIG :25; design :687-688"
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${CMDARGS[@]}") --secrets-output $M1/out/df1.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | timeout -k 10 $T script -qc "$cmd" /dev/null > $W/out-a7-df1.txt 2>&1
echo "-- case a7-df1: rc=$(tail_rc $W/out-a7-df1.txt)"; show $W/out-a7-df1.txt; listing $M1/out
echo "   OBS A7-DF1 artifacts: $(ls $M1/out/*.age* 2>/dev/null | wc -l) temp: $(ls -a $M1/out | grep -c '^\.sinter-tmp-') canary hits: $(canary_hits)"

echo "== A7-DF0 harness control: the same collection on the empty 96 MiB filesystem"
expect A7-DF0 "exit 0 (shows that DF2 fails only because of the fill); not a plan case" "harness control"
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${CMDARGS[@]}") --secrets-output $M2/out/df0.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | timeout -k 10 $T script -qc "$cmd" /dev/null > $W/out-a7-df0.txt 2>&1
echo "-- case a7-df0: rc=$(tail_rc $W/out-a7-df0.txt)"; show $W/out-a7-df0.txt; listing $M2/out
SHA0=$(tr -d '\r' < $W/out-a7-df0.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
mkdir -m 0700 $A7/ctrl; mv $M2/out/df0.age* $A7/ctrl/ 2>/dev/null   # ciphertext only, for DF3
echo "   control artifact kept for DF3: $(ls $A7/ctrl | wc -l) file(s); expect-sha256 known: $([ -n "$SHA0" ] && echo yes || echo no)"

echo "== A7-DF2 ENOSPC while the ciphertext is written (96 MiB filled to 4 MiB free at the prompt)"
expect A7-DF2 "$EX5" "ADDENDUM-MIG :25; design :689-691, :699-701, :810-812, :1439"
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${CMDARGS[@]}") --secrets-output $M2/out/df2.age; echo SINTER_EXIT=\$?"
O2=$W/out-a7-df2.txt; : > $O2
feeder() { local i=0
  while [ $i -lt 300 ]; do
    grep -q 'confirm the collection' $O2 2>/dev/null && break
    grep -q '^SINTER_EXIT=' $O2 2>/dev/null && { echo "PROMPT-NOT-SEEN (sinter exited)" > $A7/feed.txt; return 0; }
    sleep 1; i=$((i+1)); done
  [ $i -ge 300 ] && { echo "PROMPT-NOT-SEEN (300 s)" > $A7/feed.txt; return 0; }
  fill "$M2" 4096 98304 > $A7/feed.txt 2>&1; local frc=$?
  if [ $frc = 0 ]; then printf 'yes\n%s\n' "$TAILC"
  elif [ $frc = 1 ]; then echo "ISOLATION-FAILED: answered no, nothing filled" >> $A7/feed.txt; printf 'no\n'
  else echo "FILL-INCOMPLETE: answered no (not an ENOSPC case)" >> $A7/feed.txt; printf 'no\n'; fi; }
feeder | timeout -k 10 $T script -qc "$cmd" /dev/null > $O2 2>&1
echo "-- case a7-df2: rc=$(tail_rc $O2)"; sed 's/^/   feeder: /' $A7/feed.txt; show $O2; listing $M2/out
grep -q '^ISOLATION-FAILED' $A7/feed.txt && { echo "   A7_SAFETY_STOP: isolation check failed at DF2"; exit 3; }
if grep -q 'FILL-OK' $A7/feed.txt; then
  echo "   OBS A7-DF2 artifacts: $(ls $M2/out/*.age* 2>/dev/null | wc -l) temp: $(ls -a $M2/out | grep -c '^\.sinter-tmp-') canary hits: $(canary_hits)"
else
  echo "   NOT-RUN A7-DF2: the prompt was not seen or the fill did not reach the target (feeder lines above); not an ENOSPC result, the reviewer records NOT VERIFIED"
fi

echo "== A7-DF3 restore-recipe output directory on a full filesystem"
expect A7-DF3 "exit 5, nothing published (no restore.yaml, no secrets/), no plaintext staging left, canary hits 0" "ADDENDUM-MIG :25; design :814-816"
if [ -n "$SHA0" ] && [ -f $A7/ctrl/df0.age ]; then
  fill "$M1" 0 8192; frc=$?
  [ $frc = 1 ] && { echo "   A7_SAFETY_STOP: isolation check failed before DF3"; exit 3; }
fi
if [ -n "$SHA0" ] && [ -f $A7/ctrl/df0.age ] && [ "${frc:-2}" = 0 ]; then
  timeout -k 10 $T $S secrets restore-recipe $A7/ctrl/df0.age --identity $W/col.key --target-host snmige-src --output-dir $M1/out/rr --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA0 > $W/out-a7-df3.txt 2>&1
  echo "-- case a7-df3: rc=$?"; show $W/out-a7-df3.txt; listing $M1/out; listing $M1/out/rr
  echo "   OBS A7-DF3 restore.yaml: $(ls $M1/out/rr/restore.yaml 2>/dev/null | wc -l) staging: $(ls -a $M1/out $M1 | grep -c '^\.sinter-restore-staging-') canary hits: $(canary_hits)"
else
  echo "   NOT-RUN A7-DF3: no control artifact (DF0 did not publish) or the 8 MiB fs was not filled (FILL-* above); the reviewer records NOT VERIFIED"
fi
unset CAN
echo "A7_DONE"
