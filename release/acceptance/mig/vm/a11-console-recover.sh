# MIG-A11 console recovery (b3-R2, B3R1-M01). On the guest's ROOT CONSOLE (bash):
#   source /tmp/snmige-e2e-scripts/a11-console-recover.sh
# or paste this whole block (it is also in A11-RECOVERY.md; the tests check that both are identical). It only defines two functions and then calls a11_recover once. Each function body runs
# in a subshell `( ... )`: a failed check ends that subshell (and nothing after it in the function
# runs), the interactive root shell stays open, and no `set -e` is needed. Nothing else in the paste
# runs after the call.
#
#   a11_recover                       checks the backup, copies it back, checks the result, restarts
#                                     the ssh unit only when every check passed. Never removes the backup.
#   a11_cleanup STRICT-RECONNECT-OK   only after the controller reconnected with StrictHostKeyChecking=yes
#                                     pinned to the console fingerprint; re-checks the keys, then removes
#                                     the backup and runs the skipped cleanup step.
#
# Every outcome line starts with A11_CONSOLE_RECOVERY=. Anything but
# `A11_CONSOLE_RECOVERY=RESTARTED-AWAITING-STRICT-RECONNECT` (or, from a11_cleanup, `=CLEAN`) means
# RECOVERY-REQUIRED: keep the backup, stop and report.
A11_BK=/var/lib/snmige-a11-hostkey-backup
A11_SSH=/etc/ssh
A11_UNIT=${A11_UNIT:-sshd}    # Ubuntu: run `A11_UNIT=ssh` first (the unit is ssh there)
a11_recover() (
  set -f; set -u; umask 077
  BK=$A11_BK; D=$A11_SSH; U=$A11_UNIT
  fail() { echo "A11_CONSOLE_RECOVERY=RECOVERY-REQUIRED step=$1: $2"; echo "   keep $BK; nothing after this step ran; stop and report"; exit 1; }
  # 1. the backup directory and its control files
  [ -d "$BK" ] && [ ! -L "$BK" ] || fail backup "$BK is not a directory (or is a link)"
  [ -d "$D" ] && [ ! -L "$D" ] || fail target "$D is not a directory (or is a link)"
  for f in files files/SHA256SUMS manifest fp_own; do [ ! -L "$BK/$f" ] || fail backup "$BK/$f is a link"; done
  [ -d "$BK/files" ] && [ -f "$BK/files/SHA256SUMS" ] && [ -f "$BK/manifest" ] && [ -f "$BK/fp_own" ] || fail backup "files/, files/SHA256SUMS, manifest or fp_own missing"
  [ -s "$BK/files/SHA256SUMS" ] && [ -s "$BK/manifest" ] && [ -s "$BK/fp_own" ] || fail backup "SHA256SUMS, manifest or fp_own is empty"
  # 2. the name lists: well-formed, no duplicates, the same set in SHA256SUMS and manifest
  bad=$(awk '!( NF == 2 && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 && $2 ~ /^ssh_host_[A-Za-z0-9._-]+$/ && $2 !~ /\.\./ ) { print NR }' "$BK/files/SHA256SUMS") || fail names "awk failed on SHA256SUMS"
  [ -z "$bad" ] || fail names "SHA256SUMS line(s) $(echo $bad) not '<sha256>  ssh_host_<name>'"
  bad=$(awk '!( NF == 4 && $1 ~ /^ssh_host_[A-Za-z0-9._-]+$/ && $1 !~ /\.\./ && $2 ~ /^[0-7]+$/ && $3 ~ /^[^:]+:[^:]+$/ ) { print NR }' "$BK/manifest") || fail names "awk failed on manifest"
  [ -z "$bad" ] || fail names "manifest line(s) $(echo $bad) not 'name mode owner:group context'"
  S=$(awk '{print $2}' "$BK/files/SHA256SUMS" | LC_ALL=C sort) && M=$(awk '{print $1}' "$BK/manifest" | LC_ALL=C sort) || fail names "cannot list names"
  [ -n "$S" ] || fail names "no names"
  [ -z "$(printf '%s\n' "$S" | uniq -d)" ] || fail names "duplicate name in SHA256SUMS"
  [ -z "$(printf '%s\n' "$M" | uniq -d)" ] || fail names "duplicate name in manifest"
  [ "$S" = "$M" ] || fail names "SHA256SUMS and manifest name different files"
  printf '%s\n' "$S" | grep -qx 'ssh_host_ed25519_key.pub' || fail names "no ssh_host_ed25519_key.pub in the backup"
  for n in $S; do
    [ -f "$BK/files/$n" ] && [ ! -L "$BK/files/$n" ] || fail names "$BK/files/$n is not a regular file"
    [ ! -L "$D/$n" ] || fail names "$D/$n is a symbolic link (cp would write through it)"
    [ ! -e "$D/$n" ] || [ -f "$D/$n" ] || fail names "$D/$n exists and is not a regular file"
  done
  echo "A11_CONSOLE_STEP=names-ok count=$(printf '%s\n' "$S" | wc -l | tr -d ' ')"
  # 3. the backup content (nothing is copied when this fails)
  ( cd "$BK/files" && sha256sum --quiet -c SHA256SUMS ) || fail backup-sha256 "the backup does not verify; nothing was copied"
  echo "A11_CONSOLE_STEP=backup-ok"
  # 4. copy back by name with the absolute cp (no alias, no function, no glob); the first failure stops
  for n in $S; do /usr/bin/cp -p -f -- "$BK/files/$n" "$D/$n" || fail copy "copy of $n failed; files before it were copied"; done
  ( cd "$D" && sha256sum --quiet -c "$BK/files/SHA256SUMS" ) || fail copy-sha256 "the copied key set does not equal the backup"
  echo "A11_CONSOLE_STEP=copy-ok"
  # 5. SELinux: restorecon without -F (type only); then the WHOLE context must equal the manifest
  e=Disabled; if command -v getenforce >/dev/null 2>&1; then e=$(getenforce) || fail selinux "getenforce failed"; fi
  if [ "$e" != Disabled ]; then
    for n in $S; do restorecon -v -- "$D/$n" || fail selinux "restorecon $n failed"; done
  fi
  # 6. name, mode, owner:group and the whole context, one file at a time (an empty read is a failure)
  k=0
  while read -r n mo ow cx; do
    g=$(stat -c '%a %U:%G' -- "$D/$n") && [ -n "$g" ] || fail attrs "stat $n failed"
    if [ "$cx" = - ]; then
      [ "$e" = Disabled ] || fail attrs "manifest has no context for $n but SELinux is $e"
      c=-
    else
      [ "$e" != Disabled ] || fail attrs "manifest has a context for $n but SELinux is Disabled"
      c=$(stat -c %C -- "$D/$n") && [ -n "$c" ] || fail attrs "stat %C $n failed"
    fi
    [ "$g $c" = "$mo $ow $cx" ] || fail attrs "DIFF $n: $g $c (manifest $mo $ow $cx)"
    echo "MATCH $n"; k=$((k+1))
  done < "$BK/manifest"
  [ "$k" = "$(printf '%s\n' "$S" | wc -l | tr -d ' ')" ] || fail attrs "manifest read incompletely ($k lines)"
  # 7. every private key matches its .pub; the ed25519 fingerprint equals the console value
  for n in $S; do
    case $n in *.pub) continue;; esac
    printf '%s\n' "$S" | grep -qx "$n.pub" || fail keys "no $n.pub in the backup"
    a=$(ssh-keygen -y -f "$D/$n" | ssh-keygen -l -E sha256 -f - | awk '{print $2}') && [ -n "$a" ] || fail keys "cannot read $n"
    b=$(ssh-keygen -l -E sha256 -f "$D/$n.pub" | awk '{print $2}') && [ -n "$b" ] || fail keys "cannot read $n.pub"
    [ "$a" = "$b" ] || fail keys "$n does not match $n.pub"
    echo "PAIR-OK $n"
  done
  f=$(ssh-keygen -l -E sha256 -f "$D/ssh_host_ed25519_key.pub" | awk '{print $2}') && [ -n "$f" ] || fail fp "cannot read the ed25519 fingerprint"
  o=$(awk 'NR==1{print $1}' "$BK/fp_own")
  [ -n "$o" ] && [ "$f" = "$o" ] || fail fp "ed25519 $f differs from the console value $o"
  echo "A11_CONSOLE_STEP=keys-ok"
  # 8. only now: sshd -t (its output is shown; a key mismatch line fails even with exit 0), restart, active
  t=$(/usr/sbin/sshd -t 2>&1); r=$?; [ -z "$t" ] || printf '%s\n' "$t"
  [ "$r" = 0 ] || fail sshd-t "sshd -t exit $r; the unit was NOT restarted"
  case $t in *"does not match"*) fail sshd-t "sshd -t reports a key mismatch; the unit was NOT restarted";; esac
  systemctl restart "$U" || fail restart "systemctl restart $U failed"
  [ "$(systemctl is-active "$U")" = active ] || fail active "$U is not active after the restart"
  date -u +%FT%TZ > "$BK/CONSOLE-RESTARTED" || fail marker "cannot write $BK/CONSOLE-RESTARTED"
  echo "A11_CONSOLE_RECOVERY=RESTARTED-AWAITING-STRICT-RECONNECT"
  echo "   still RECOVERY-REQUIRED until the controller reconnects with StrictHostKeyChecking=yes pinned to $o;"
  echo "   then (and only then) run: a11_cleanup STRICT-RECONNECT-OK"
)
a11_cleanup() (
  set -f; set -u
  BK=$A11_BK; D=$A11_SSH
  fail() { echo "A11_CONSOLE_RECOVERY=RECOVERY-REQUIRED step=cleanup: $1"; echo "   the backup is kept"; exit 1; }
  [ "${1:-}" = STRICT-RECONNECT-OK ] || fail "give STRICT-RECONNECT-OK only after the strict pinned reconnect succeeded"
  [ -d "$BK" ] && [ ! -L "$BK" ] && [ -f "$BK/CONSOLE-RESTARTED" ] || fail "a11_recover has not finished (no $BK/CONSOLE-RESTARTED)"
  ( cd "$D" && sha256sum --quiet -c "$BK/files/SHA256SUMS" ) || fail "the key set no longer equals the backup"
  /usr/bin/rm -rf -- "$BK" || fail "removing $BK failed"
  bash /tmp/snmige-e2e-scripts/vm-r3-13-cleanup.sh || { echo "A11_CONSOLE_RECOVERY=CLEANUP-FAILED: the keys were verified and the backup removed; the cleanup step failed: stop and report"; exit 1; }
  /usr/bin/rm -rf -- /tmp/snmige-a11-xfer /tmp/snmige-a11-in.tar || fail "removing the transfer files failed"
  echo "A11_CONSOLE_RECOVERY=CLEAN"
)
a11_recover
