# MIG-A11 stage (b) host key backup / recovery helpers (OD-PREP-R1, 2026-12-09;
# OD-PREP-R2 R2-M02, Owner #63: explicit states).
# Sourced by vm-a11-b.sh (root in the disposable guest) and by
# mig/test_a11_recovery.py (temp dirs and PATH stubs). Written for bash 3.2
# and later (no associative arrays, no mapfile, no ${x,,}).
#
# Never prints key bytes or key digests: only "equal: yes/NO", modes,
# owners, SELinux contexts and public fingerprints.
#
# Defaults are the real paths and commands; tests override the variables:
#   HK_SSH_DIR   directory of the host keys            (/etc/ssh)
#   HK_BK        root-only backup directory, OUTSIDE everything a trap or the
#                cleanup step removes ($W, /srv/snmige*, /var/tmp/snmige2e*,
#                /tmp/snmige*)              (/var/lib/snmige-a11-hostkey-backup)
#   HK_SSHD_BIN  sshd for `sshd -t`                    (/usr/sbin/sshd)
#   HK_UNIT      ssh service unit                      ($SSHD_UNIT of lib.sh)
#   HK_EL        1 = EL (restorecon + %C compare), 0 = Ubuntu (N/A line)
#   HK_CTL_KEY   client key of the loopback reconnect  ($W/ctl_key)
#   HK_TIMEOUT   seconds for each sshd / systemctl / ssh command (60)
#   HK_ACTIVE_WAIT  seconds to wait for the unit to report active (15)
#
# Recovery contract (MIGCLOSE :43 condition 6; Owner #62 HIGH-01):
#   hk_backup        backs up every /etc/ssh/ssh_host_* file and verifies the
#                    copy (sha256, mode, owner; the SELinux context of the
#                    original is recorded) BEFORE anything is overwritten;
#                    refuses if the backup directory already exists.
#   hk_orig_phase    after the product wrote the ORIGINAL host's key: verify
#                    it, sshd -t, restart the unit, unit active, reconnect
#                    pinned to the original key.
#   hk_own_phase     put the rebuilt host's own key set back from the backup,
#                    verify it, sshd -t, restart, active, reconnect pinned to
#                    the own key; only then write the RECOVERED marker and
#                    remove the backup.
#   hk_recover_fail  any failure in the two phases: print RECOVERY REQUIRED
#                    (backup path, manual console commands), keep the backup,
#                    exit 3 (safety stop). Nothing after it runs.
#   hk_finish        for the EXIT trap: prints A11_HOSTKEY_STATE=clean only for
#                    before-backup (nothing created), for recovery-verified
#                    with the backup removed, or for a backup-verified /
#                    keys-changed run whose key set is verified unchanged
#                    (unit never restarted) and whose backup was removed.
#
# States (HK_STATE; OD-PREP-R2). HK_FAIL_PHASE keeps the state in which an
# abnormal stop happened; mig/A11-RECOVERY.md says what to do for each.
#   before-backup       nothing created or changed by this run
#   backup-in-progress  $HK_BK being created / filled / verified
#   backup-verified     backup verified; host keys not yet touched by the run
#   keys-changed        the product or the recovery may have written host keys
#   recovery-verified   own key set back and verified (content, owner, mode,
#                       context on EL, key pairs, sshd -t, restart + active,
#                       strict pinned reconnect); backup removal follows
#   awaiting-recovery   abnormal stop: A11_HOSTKEY_STATE=RECOVERY-REQUIRED and
#                       A11_HOSTKEY_PHASE=<HK_FAIL_PHASE> are printed, the
#                       backup (complete or partial), the fixtures and the
#                       evidence are kept, nothing is cleaned up, exit 3.
#                       Also used for a backup directory that existed before
#                       the run (phase pre-existing-backup: refused before
#                       anything is touched, the directory is not written to).
HK_SSH_DIR=${HK_SSH_DIR:-/etc/ssh}
HK_BK=${HK_BK:-/var/lib/snmige-a11-hostkey-backup}
HK_SSHD_BIN=${HK_SSHD_BIN:-/usr/sbin/sshd}
HK_UNIT=${HK_UNIT:-${SSHD_UNIT:-sshd}}
HK_EL=${HK_EL:-${IS_EL:-0}}
HK_CTL_KEY=${HK_CTL_KEY:-${W:-/root/snmige}/ctl_key}
HK_TIMEOUT=${HK_TIMEOUT:-60}
HK_ACTIVE_WAIT=${HK_ACTIVE_WAIT:-15}
HK_STATE=before-backup  # see "States" above
HK_FAIL_PHASE=""        # state at the abnormal stop (or pre-existing-backup)
HK_RESTARTED=0          # the unit was restarted at least once by this run
HK_BACKED_UP=0          # 1 only in backup-verified and later states

hk_sha() { sha256sum < "$1" | cut -c1-64; }
hk_modeown() { stat -c '%a %U:%G' -- "$1"; }
hk_ctx() { if [ "$HK_EL" = 1 ]; then stat -c '%C' -- "$1"; else echo -; fi; }
hk_list() { local f; for f in "$HK_SSH_DIR"/ssh_host_*; do [ -f "$f" ] && [ ! -L "$f" ] && echo "${f##*/}"; done; }
# Public fingerprint of a PRIVATE key derived from the private key itself.
# `ssh-keygen -l -f <private>` is not used: when <private>.pub exists it
# prints the fingerprint of the .pub file (checked with OpenSSH 10.5), which
# would hide a private/public mismatch.
hk_priv_fp() { # PRIVATE OUT_PUB
  ssh-keygen -y -f "$1" > "$2" 2>/dev/null || return 1
  ssh-keygen -l -E sha256 -f "$2" 2>/dev/null | awk '{print $2}'
}
hk_pub_fp() { ssh-keygen -l -E sha256 -f "$1" 2>/dev/null | awk '{print $2}'; }

# hk_src_pair KEY WORKDIR: the collection source's key pair must match BEFORE
# anything is collected (Owner #69 C68-AUDIT-L01). Prints one line; returns 0
# only when KEY.pub exists, `ssh-keygen -y -f KEY` exits 0 with a well-formed
# public key line, and its type and key blob equal those of KEY.pub. Any other
# case (missing .pub, derivation failure, malformed output, mismatch) returns 1.
hk_src_pair() {
  local k=$1 d=$2 got want
  [ -f "$k" ] && [ ! -L "$k" ] || { echo "   source pair: $k is not a regular file: NO"; return 1; }
  [ -f "$k.pub" ] && [ ! -L "$k.pub" ] || { echo "   source pair: $k.pub missing: NO"; return 1; }
  ssh-keygen -y -f "$k" > "$d/src-derived.pub" 2>/dev/null || { echo "   source pair: public key could not be derived from $k: NO"; return 1; }
  got=$(cut -d' ' -f1,2 "$d/src-derived.pub")
  printf '%s\n' "$got" | grep -Eq '^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]+) [A-Za-z0-9+/]+={0,2}$' \
    || { echo "   source pair: derived public key malformed: NO"; return 1; }
  want=$(cut -d' ' -f1,2 "$k.pub")
  [ -n "$want" ] && [ "$got" = "$want" ] || { echo "   source pair: $k does not match $k.pub: NO"; return 1; }
  echo "   source pair: $k matches $k.pub ($(hk_pub_fp "$k.pub")): yes"
}

# Manual console recovery (printed on failure and written to the backup dir).
hk_recovery_text() {
  cat <<EOF
RECOVERY REQUIRED: the guest's ssh host key state is not verified.
  Do NOT rebuild, re-run or clean up this guest before the steps below.
  Backup of the rebuilt host's own key set (root-only, kept): $HK_BK
    files/            copies of every $HK_SSH_DIR/ssh_host_* file
    files/SHA256SUMS  sha256sum -c list of those copies
    manifest          name mode owner:group selinux-context of the originals
    fp_own            the console fingerprint given to the step
  On the guest CONSOLE (Hyper-V serial / VM console), as root:
    cd $HK_BK/files && sha256sum -c SHA256SUMS
    cp -p -- $HK_BK/files/ssh_host_* $HK_SSH_DIR/
    cd $HK_SSH_DIR && sha256sum -c $HK_BK/files/SHA256SUMS
    stat -c '%n %a %U:%G' $HK_SSH_DIR/ssh_host_*      # compare with manifest
    restorecon -v $HK_SSH_DIR/ssh_host_* && stat -c '%n %C' $HK_SSH_DIR/ssh_host_*   # EL only; Ubuntu: N/A
    for k in $HK_SSH_DIR/ssh_host_*_key; do ssh-keygen -y -f \$k | ssh-keygen -l -E sha256 -f -; ssh-keygen -l -E sha256 -f \$k.pub; done
    ssh-keygen -l -E sha256 -f $HK_SSH_DIR/ssh_host_ed25519_key.pub   # must equal: cat $HK_BK/fp_own
    $HK_SSHD_BIN -t && systemctl restart $HK_UNIT && systemctl is-active $HK_UNIT
  From the controller: connect with the console fingerprint in known_hosts
  (StrictHostKeyChecking=yes; never accept-new / no). Then, on the guest:
    rm -rf -- $HK_BK
    bash /tmp/snmige-e2e-scripts/vm-r3-13-cleanup.sh   # the skipped cleanup step
  Record the stage as NOT VERIFIED / safety stop. Procedure: mig/A11-RECOVERY.md
EOF
}
# hk_abnormal PHASE REASON: enter awaiting-recovery (no exit). Writes the
# reason into $HK_BK/RECOVERY-REQUIRED.txt unless the directory existed
# before this run (pre-existing-backup: never written to).
hk_abnormal() {
  HK_FAIL_PHASE=$1; HK_STATE=awaiting-recovery
  echo "!! $2"
  echo "!! state at the stop: $1 (mig/A11-RECOVERY.md, section \"$1\")"
  if [ "$1" != pre-existing-backup ] && [ -d "$HK_BK" ] && [ ! -L "$HK_BK" ]; then
    { echo "$2"; echo "state at the stop: $1"; hk_recovery_text; } > "$HK_BK/RECOVERY-REQUIRED.txt" 2>/dev/null
  fi
  echo "A11_HOSTKEY_STATE=RECOVERY-REQUIRED"
  echo "A11_HOSTKEY_PHASE=$1"
}
hk_recover_fail() { # REASON: abnormal stop while host keys may be changed
  local ph=$HK_STATE
  [ "$ph" = awaiting-recovery ] && ph=${HK_FAIL_PHASE:-keys-changed}
  echo "!! $1"
  hk_recovery_text | sed 's/^/!! /'
  hk_abnormal "$ph" "$1"
  exit 3
}

hk_backup() { # OWN_FP (console fingerprint of the ed25519 key)
  local n names m0 m1 bad=0 cnt=0
  if [ -e "$HK_BK" ] || [ -L "$HK_BK" ]; then
    echo "ABORT: backup directory $HK_BK already exists (an earlier run did not finish its recovery?)."
    echo "       Nothing was overwritten and the directory was not touched. Follow mig/A11-RECOVERY.md before any new run."
    hk_abnormal pre-existing-backup "backup directory $HK_BK existed before this run: refused; no cleanup"
    return 3
  fi
  if [ "$HK_STATE" != before-backup ]; then
    hk_abnormal "$HK_STATE" "hk_backup called in state $HK_STATE: refused"; return 3
  fi
  # from here on, any failure leaves a (partial) backup: never clean
  HK_STATE=backup-in-progress
  ( umask 077; mkdir -m 0700 -- "$HK_BK" && mkdir -m 0700 -- "$HK_BK/files" "$HK_BK/work" ) || { echo "ABORT: cannot create $HK_BK"; hk_abnormal backup-in-progress "backup directory could not be created completely; whatever exists of $HK_BK is kept"; return 3; }
  if [ -L "$HK_BK" ] || [ ! -O "$HK_BK" ] || [ "$(stat -c %a -- "$HK_BK")" != 700 ]; then
    echo "ABORT: $HK_BK is not a directory owned by this user with mode 0700"; hk_abnormal backup-in-progress "backup directory not private; kept for review"; return 3
  fi
  names=$(hk_list)
  [ -n "$names" ] || { echo "ABORT: no $HK_SSH_DIR/ssh_host_* files"; hk_abnormal backup-in-progress "no host key files to back up; partial backup kept"; return 3; }
  : > "$HK_BK/manifest"; : > "$HK_BK/files/SHA256SUMS"; printf '%s\n' "$1" > "$HK_BK/fp_own"
  for n in $names; do
    cp -p -- "$HK_SSH_DIR/$n" "$HK_BK/files/$n" || { echo "ABORT: copy of $n failed"; hk_abnormal backup-in-progress "backup incomplete (copy of $n failed); nothing overwritten; partial backup kept"; return 3; }
    printf '%s %s %s\n' "$n" "$(hk_modeown "$HK_SSH_DIR/$n")" "$(hk_ctx "$HK_SSH_DIR/$n")" >> "$HK_BK/manifest"
    printf '%s  %s\n' "$(hk_sha "$HK_SSH_DIR/$n")" "$n" >> "$HK_BK/files/SHA256SUMS"
  done
  hk_recovery_text > "$HK_BK/README-RECOVERY.txt"
  # verification of the backup against the originals, before any overwrite
  for n in $names; do
    cnt=$((cnt+1))
    [ "$(hk_sha "$HK_BK/files/$n")" = "$(hk_sha "$HK_SSH_DIR/$n")" ] || { echo "   backup $n: sha256 equal: NO"; bad=1; }
    m0=$(hk_modeown "$HK_SSH_DIR/$n"); m1=$(hk_modeown "$HK_BK/files/$n")
    [ "$m0" = "$m1" ] || { echo "   backup $n: mode/owner $m1, original $m0: NO"; bad=1; }
    if [ "$HK_EL" = 1 ]; then
      [ -n "$(hk_ctx "$HK_SSH_DIR/$n")" ] || { echo "   backup $n: SELinux context of the original not readable"; bad=1; }
    fi
  done
  ( cd "$HK_BK/files" && sha256sum -c --quiet SHA256SUMS ) >/dev/null 2>&1 || { echo "   backup SHA256SUMS self-check: NO"; bad=1; }
  if [ $bad != 0 ]; then
    echo "ABORT: backup verification failed: nothing overwritten; backup kept at $HK_BK (remove it after review)"
    hk_abnormal backup-in-progress "backup verification failed; nothing overwritten; backup kept"
    return 3
  fi
  [ "$HK_EL" = 1 ] && echo "   backup: SELinux contexts of the originals recorded in the manifest" || echo "   N/A (SELinux not enabled on Ubuntu): backup context record is '-'"
  echo "   backup of the own key set verified: $cnt files (sha256, mode, owner) in $HK_BK (0700)"
  HK_BACKED_UP=1; HK_STATE=backup-verified
  return 0
}

# hk_mark_keys_changing: called right before the first command that may
# write a host key (the first apply). Requires a verified backup.
hk_mark_keys_changing() {
  case $HK_STATE in
    backup-verified|keys-changed) HK_STATE=keys-changed;;
    *) hk_abnormal "$HK_STATE" "host keys about to change in state $HK_STATE (no verified backup): refused"; exit 3;;
  esac
}

# hk_check_file NAME WANT_SHA "MODE OWNER:GROUP" WANT_CTX: verify one file now
# in HK_SSH_DIR; prints one line per check, returns 1 on any mismatch.
hk_check_file() {
  local f=$HK_SSH_DIR/$1 bad=0 got
  if [ ! -f "$f" ] || [ -L "$f" ]; then echo "   $1: not a regular file: NO"; return 1; fi
  if [ "$(hk_sha "$f")" = "$2" ]; then echo "   $1: copy sha256 equal: yes"; else echo "   $1: copy sha256 equal: NO"; bad=1; fi
  got=$(hk_modeown "$f")
  if [ "$got" = "$3" ]; then echo "   $1: mode owner:group $got: yes"; else echo "   $1: mode owner:group $got, expected $3: NO"; bad=1; fi
  if [ "$HK_EL" = 1 ]; then
    restorecon -- "$f" || { echo "   $1: restorecon failed: NO"; bad=1; }
    got=$(stat -c '%C' -- "$f")
    if [ "$got" = "$4" ]; then echo "   $1: SELinux context after restorecon $got: yes"; else echo "   $1: SELinux context after restorecon $got, expected $4: NO"; bad=1; fi
  else
    echo "   N/A (SELinux not enabled on Ubuntu): context of $f"
  fi
  return $bad
}

# hk_cycle_sshd LABEL: sshd -t, restart the unit, unit active. Fails closed.
# The output of sshd -t is captured and shown (prefixed); a key pair warning
# ("Public key for ... does not match private key", odm-c67 A11-b) is a failure
# even when sshd -t exits 0: the unit is NOT restarted in that state (Owner #68 M-03).
hk_cycle_sshd() {
  local i=0 out rc
  out=$(timeout "$HK_TIMEOUT" "$HK_SSHD_BIN" -t 2>&1); rc=$?
  [ -n "$out" ] && printf '%s\n' "$out" | sed "s/^/   $1: sshd -t says: /"
  [ $rc = 0 ] || hk_recover_fail "$1: sshd -t failed: unit NOT restarted"
  if printf '%s\n' "$out" | grep -qi 'does not match'; then
    hk_recover_fail "$1: sshd -t reports a private/public key mismatch: unit NOT restarted"
  fi
  echo "   $1: sshd -t ok (no key pair warning)"
  HK_RESTARTED=1
  timeout "$HK_TIMEOUT" systemctl restart "$HK_UNIT" || hk_recover_fail "$1: systemctl restart $HK_UNIT failed"
  while ! timeout "$HK_TIMEOUT" systemctl is-active --quiet "$HK_UNIT"; do
    i=$((i+1)); [ $i -ge "$HK_ACTIVE_WAIT" ] && hk_recover_fail "$1: $HK_UNIT not active after restart (${HK_ACTIVE_WAIT} s)"
    sleep 1
  done
  echo "   $1: $HK_UNIT restarted and active"
}

# hk_reconnect LABEL PUBFILE: loopback ssh with strict host key checking pinned
# to PUBFILE (known_hosts built from the local .pub; HostKeyAlias localhost;
# the global known_hosts is the same pinned file). Up to 3 attempts.
hk_reconnect() {
  local kh=$HK_BK/work/kh-$1 i rc=1
  printf 'localhost %s\n' "$(cut -d' ' -f1,2 "$2")" > "$kh"; chmod 0600 "$kh"
  for i in 1 2 3; do
    timeout "$HK_TIMEOUT" ssh -i "$HK_CTL_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
      -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$kh" -o GlobalKnownHostsFile="$kh" \
      -o HostKeyAlias=localhost root@localhost true < /dev/null && { rc=0; break; }
    sleep 2
  done
  [ $rc = 0 ] || hk_recover_fail "$1: reconnect with strict host key checking pinned to $(hk_pub_fp "$2") failed"
  echo "   $1: reconnect (strict, pinned to $(hk_pub_fp "$2")) rc=0"
}

# hk_orig_phase KEYNAME WANT_SHA "MODE OWNER:GROUP" WANT_CTX WANT_FP PUB_SHA "PUB_MODE OWNER:GROUP" PUB_CTX
# The product has written the ORIGINAL host's key pair: KEYNAME and KEYNAME.pub
# (Owner #68 M-03: the pair is restored together; the private key alone left the
# rebuilt host's .pub in place). Both files are verified against the record of
# (a), and the private key must match the .pub, before sshd -t and the restart.
hk_orig_phase() {
  local fp pfp
  [ "$HK_BACKED_UP" = 1 ] || hk_recover_fail "original key: no verified backup in this run"
  [ $# -eq 8 ] || hk_recover_fail "original key: hk_orig_phase needs the record of the key and of its .pub (8 arguments, got $#; unit not restarted)"
  HK_STATE=keys-changed
  echo "-- recovery (original key pair in place): verify, sshd -t, restart, reconnect"
  hk_check_file "$1" "$2" "$3" "$4" || hk_recover_fail "original key: verification of $HK_SSH_DIR/$1 failed (unit not restarted)"
  hk_check_file "$1.pub" "$6" "$7" "$8" || hk_recover_fail "original key: verification of $HK_SSH_DIR/$1.pub failed (unit not restarted)"
  fp=$(hk_priv_fp "$HK_SSH_DIR/$1" "$HK_BK/work/orig.pub")
  [ -n "$fp" ] && [ "$fp" = "$5" ] || hk_recover_fail "original key: fingerprint derived from the private key ($fp) differs from the recorded source key $5 (unit not restarted)"
  echo "   $1: fingerprint derived from the private key $fp equals the recorded source key: yes"
  pfp=$(hk_pub_fp "$HK_SSH_DIR/$1.pub")
  [ -n "$pfp" ] && [ "$pfp" = "$fp" ] || hk_recover_fail "original key: $1 private key does not match $1.pub ($pfp) (unit not restarted)"
  echo "   $1: key pair: the private key matches $1.pub ($pfp): yes"
  hk_cycle_sshd "original key"
  hk_reconnect orig "$HK_BK/work/orig.pub"
}

# hk_own_phase: put the own key set back from the backup and verify it.
hk_own_phase() {
  local n mo ow ctx want fp own extra
  echo "-- recovery (rebuilt host's own key set back): copy, verify, sshd -t, restart, reconnect"
  [ "$HK_BACKED_UP" = 1 ] || hk_recover_fail "own key: no verified backup in this run"
  ( cd "$HK_BK/files" && sha256sum -c --quiet SHA256SUMS ) >/dev/null 2>&1 || hk_recover_fail "own key: the backup no longer matches its SHA256SUMS"
  HK_STATE=keys-changed
  while read -r n mo ow ctx; do
    cp -p -- "$HK_BK/files/$n" "$HK_SSH_DIR/$n" || hk_recover_fail "own key: copy of $n back to $HK_SSH_DIR failed"
  done < "$HK_BK/manifest"
  while read -r n mo ow ctx; do
    want=$(awk -v n="$n" '$2==n{print $1}' "$HK_BK/files/SHA256SUMS")
    hk_check_file "$n" "$want" "$mo $ow" "$ctx" || hk_recover_fail "own key: verification of $HK_SSH_DIR/$n failed"
  done < "$HK_BK/manifest"
  extra=$(hk_list | while read -r n; do grep -q "^$n " "$HK_BK/manifest" || echo "$n"; done)
  [ -z "$extra" ] || hk_recover_fail "own key: host key files not in the backup: $(echo $extra)"
  own=$(cat "$HK_BK/fp_own")
  for n in $(awk '{print $1}' "$HK_BK/manifest" | grep '_key$'); do
    fp=$(hk_priv_fp "$HK_SSH_DIR/$n" "$HK_BK/work/own-$n.pub")
    [ -n "$fp" ] && [ "$fp" = "$(hk_pub_fp "$HK_SSH_DIR/$n.pub")" ] || hk_recover_fail "own key: $n private key does not match $n.pub"
  done
  fp=$(hk_pub_fp "$HK_SSH_DIR/ssh_host_ed25519_key.pub")
  [ "$fp" = "$own" ] || hk_recover_fail "own key: ed25519 fingerprint $fp differs from the console value $own"
  echo "   key integrity: every private key matches its .pub; ed25519 equals the console value $own: yes"
  hk_cycle_sshd "own key"
  hk_reconnect own "$HK_SSH_DIR/ssh_host_ed25519_key.pub"
  # positive record first, then (and only then) remove the backup
  date -u +%FT%TZ > "$HK_BK/RECOVERED" || hk_recover_fail "own key: verified, but the RECOVERED marker could not be written"
  HK_STATE=recovery-verified
  echo "   own key set verified after reconnect (state recovery-verified)"
  rm -rf -- "$HK_BK" 2>/dev/null
  if [ -e "$HK_BK" ] || [ -L "$HK_BK" ]; then
    echo "   backup removed: NO"
    hk_abnormal recovery-verified "own key set verified, but the backup $HK_BK could not be removed (partly removed?): not clean; review it, then remove it on the console"
    exit 3
  fi
  echo "   backup removed: yes"
}

# hk_unchanged: every backed-up file still equals its backup (sha, mode, owner)
# and no host key file was added.
hk_unchanged() {
  local n mo ow ctx want
  [ "$HK_BACKED_UP" = 1 ] || return 1
  while read -r n mo ow ctx; do
    want=$(awk -v n="$n" '$2==n{print $1}' "$HK_BK/files/SHA256SUMS")
    [ -f "$HK_SSH_DIR/$n" ] && [ "$(hk_sha "$HK_SSH_DIR/$n")" = "$want" ] && [ "$(hk_modeown "$HK_SSH_DIR/$n")" = "$mo $ow" ] || return 1
  done < "$HK_BK/manifest"
  [ "$(hk_list | wc -l)" -eq "$(wc -l < "$HK_BK/manifest")" ]
}

# hk_finish: EXIT-trap part. Returns 0 (= caller may remove its fixtures)
# only for a positively recorded recovery or a verified untouched key set.
hk_finish() {
  case $HK_STATE in
    before-backup)
      # nothing was created or changed by this run (a pre-existing backup is
      # awaiting-recovery, never before-backup)
      echo "   (trap) state before-backup: nothing created or changed"
      echo "A11_HOSTKEY_STATE=clean"; return 0;;
    recovery-verified)
      if [ ! -e "$HK_BK" ] && [ ! -L "$HK_BK" ]; then echo "A11_HOSTKEY_STATE=clean"; return 0; fi
      hk_abnormal recovery-verified "own key set verified, but the backup $HK_BK still exists: not clean"
      echo "   (trap) kept: backup $HK_BK, the step's fixtures and evidence"
      return 1;;
    awaiting-recovery)
      echo "   (trap) RECOVERY REQUIRED (state at the stop: ${HK_FAIL_PHASE:-unknown}): backup $HK_BK and the step's fixtures and evidence are kept; no cleanup"
      return 1;;
    backup-in-progress)
      # interrupted while the backup was being made (signal): partial backup
      hk_abnormal backup-in-progress "the run ended while the backup was being made: partial backup kept; nothing overwritten by the run"
      echo "   (trap) kept: backup $HK_BK, the step's fixtures and evidence; no cleanup"
      return 1;;
    backup-verified|keys-changed)
      if [ "$HK_RESTARTED" = 0 ] && hk_unchanged; then
        rm -rf -- "$HK_BK" 2>/dev/null
        if [ -e "$HK_BK" ] || [ -L "$HK_BK" ]; then
          hk_abnormal "$HK_STATE" "host key set verified unchanged, but the backup $HK_BK could not be removed: not clean"
          echo "   (trap) kept: backup $HK_BK, the step's fixtures and evidence"
          return 1
        fi
        echo "   (trap) host key set verified unchanged and the unit never restarted: backup removed"
        echo "A11_HOSTKEY_STATE=clean"; return 0
      fi
      # interrupted after the key set was changed: one verified own-key put
      # back (the same checks; a failure there prints RECOVERY REQUIRED and
      # exits 3; a backup that cannot be removed afterwards exits 3 too)
      echo "   (trap) the run ended before its recovery: putting the own key set back (verified)"
      hk_own_phase
      echo "A11_HOSTKEY_STATE=clean"; return 0;;
  esac
  hk_abnormal "${HK_STATE:-unknown}" "unknown host key state ${HK_STATE:-empty}: not clean"
  return 1
}

# hk_exit_trap: the EXIT trap of vm-a11-b.sh. Removes HK_FIXTURES (the step's
# fixture paths, one per line) only when hk_finish returns 0; otherwise keeps them, the
# backup and the outputs, and exits 3.
HK_FIXTURES=${HK_FIXTURES:-}
hk_exit_trap() {
  local rc=$? f oifs=$IFS
  trap - EXIT
  if hk_finish; then
    IFS='
'
    for f in $HK_FIXTURES; do [ -n "$f" ] && rm -rf -- "$f"; done
    IFS=$oifs
  else
    echo "   (trap) kept for recovery and review: $HK_BK $HK_FIXTURES"
    rc=3   # every state that is not clean is a safety stop (OD-PREP-R2)
  fi
  exit $rc
}
