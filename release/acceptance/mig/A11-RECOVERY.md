# MIG-A11 stage (b): host key recovery

Stage (b) (`vm/vm-a11-b.sh`, driver `run-mig-e2e.sh --steps a11-b`)
deliberately overwrites the disposable guest's ssh host key with the
original host's key and restarts the ssh unit (MIGCLOSE :43 condition 6).
A failed or interrupted recovery can leave a guest that only the console
can repair. This file is the operator procedure (OD-PREP-R1, 2026-12-09;
states added in OD-PREP-R2, Owner #63 R2-M02).

## Before the run (mandatory)

1. Log in as root on the guest **console** (Hyper-V serial console or VM
   console; not ssh) and keep that session usable for the whole stage.
2. Read the guest's ed25519 fingerprint there
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), register it in the
   acceptance `known_hosts` and pass it as `--a11-console-fp`.
3. Only then pass `--a11-console-ready`. Without it the driver refuses
   `--steps a11-b` (exit 2), and `vm-a11-b.sh` refuses without
   `--console-ready` before changing anything.
4. `/var/lib/snmige-a11-hostkey-backup` must not exist; the step refuses
   if it does (a previous run did not finish its recovery) before touching
   anything, and reports `A11_HOSTKEY_PHASE=pre-existing-backup` (never
   `clean`), so the driver skips the cleanup step.

## What the step does

- Backs up every `/etc/ssh/ssh_host_*` file to
  `/var/lib/snmige-a11-hostkey-backup` (root, 0700; outside every path a
  trap or `vm-r3-13-cleanup.sh` removes) and verifies the copy (sha256,
  mode, owner; SELinux context of each original recorded on EL) before the
  first apply. A failed verification aborts before any overwrite.
- After the product wrote the original key pair (private key and `.pub`,
  both collected in stage a since Owner #68 M-03): verifies both files against
  the record of (a) and that the private key matches the `.pub`, then `sshd -t`
  (its output is shown; a "does not match private key" line is a failure even
  with exit 0: the unit is not restarted),
  restarts the unit, checks it is active, reconnects with strict host key
  checking pinned to the original key.
- At the end: copies the own key set back, verifies it (sha256, mode,
  owner, `restorecon` + context on EL, every private key matches its
  `.pub`, ed25519 equals the console value), `sshd -t`, restart, active,
  reconnects pinned to the own key. Only then it writes the `RECOVERED`
  marker, removes the backup and prints `A11_HOSTKEY_STATE=clean`.
- Any failure: prints `RECOVERY REQUIRED` with the commands below (also in
  `/var/lib/snmige-a11-hostkey-backup/RECOVERY-REQUIRED.txt` and
  `README-RECOVERY.txt`), stops with exit 3 and keeps the backup, the
  step's fixtures (`/root/snmige/a11b`, `/srv/snmige2e-a11`) and its outputs
  (`/root/snmige/out-a11-b-*.txt`). The driver skips the transfer removal
  and the cleanup step whenever `A11_HOSTKEY_STATE=clean` is missing
  (failure, step timeout, lost session) and exits 3.

## Host key states

The step keeps one state (`HK_STATE` in `vm/a11-hostkey-lib.sh`). Only the
cases marked "clean" print `A11_HOSTKEY_STATE=clean`; every abnormal stop
prints `A11_HOSTKEY_STATE=RECOVERY-REQUIRED` and
`A11_HOSTKEY_PHASE=<state at the stop>`, keeps the backup (complete or
partial), the fixtures and the outputs, does no cleanup and exits 3. The
driver then skips the transfer removal and the cleanup step and exits 3.

| State | Meaning | End of the step | Operator action (on the console) |
|---|---|---|---|
| `before-backup` | nothing created or changed | refusal before any change: `clean` | none; fix the reported precondition |
| `pre-existing-backup` (phase only) | the backup directory existed at the start; refused, the directory is not written to | `RECOVERY-REQUIRED` | the earlier run's recovery is unfinished: follow "Recovery on the console" with that backup; if its `files/SHA256SUMS` does not verify, see "Partial backup" |
| `backup-in-progress` | the backup was being created, filled or verified; host keys not touched by the run | `RECOVERY-REQUIRED` | "Partial backup" below |
| `backup-verified` | backup verified; host keys not yet touched | if the key set is verified unchanged and the unit never restarted, the backup is removed: `clean`; if that removal fails: `RECOVERY-REQUIRED` | removal failed: check that `/etc/ssh/ssh_host_*` equals the backup (`sha256sum -c`), then remove the backup and run the cleanup step |
| `keys-changed` | the product apply or the recovery may have written host keys | the EXIT trap puts the own key set back with all checks; any failed check: `RECOVERY-REQUIRED` | "Recovery on the console" |
| `recovery-verified` | own key set back and verified: content (sha256), owner, mode, SELinux context (EL), every key pair, `sshd -t`, restart + active, strict pinned reconnect; the `RECOVERED` marker is written | backup removed: `clean`; removal failed: `RECOVERY-REQUIRED` | removal failed: the keys are verified; review the remains of the backup, remove it, run the cleanup step |
| `awaiting-recovery` | abnormal stop in any of the states above (phase = that state) | `RECOVERY-REQUIRED`, exit 3 | the row of the reported phase |

A lost session or a driver step timeout leaves no state line at all; the
driver treats that like `RECOVERY-REQUIRED`. Read the step output
(`a11-b.txt` in the evidence directory) and `RECOVERY-REQUIRED.txt` in the
backup directory to find the last state, and start with "Recovery on the
console".

### Partial backup (`backup-in-progress`)

The run stopped before or while making the backup and did not overwrite
any host key, but this is not verified automatically. On the console:

```sh
BK=/var/lib/snmige-a11-hostkey-backup
ls -la "$BK" "$BK/files" 2>/dev/null; cat "$BK/RECOVERY-REQUIRED.txt" 2>/dev/null
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub   # must equal the console value given to the step
for k in /etc/ssh/ssh_host_*_key; do
  ssh-keygen -y -f "$k" | ssh-keygen -l -E sha256 -f -; ssh-keygen -l -E sha256 -f "$k.pub"
done                                               # each pair must be equal
/usr/sbin/sshd -t && systemctl is-active "$UNIT"   # UNIT=sshd (EL) or ssh (Ubuntu)
```

When everything matches and the controller connects with
`StrictHostKeyChecking=yes`, the partial backup is not needed: record its
listing (names, sizes; never contents), remove it with
`rm -rf -- /var/lib/snmige-a11-hostkey-backup` and run the cleanup step as
below. When anything differs, do not remove the backup; stop and report.

## Recovery on the console (root)

The recovery is one block (b3-R2, B3R1-M01). Do not type or paste its commands one by
one: a pasted list of commands keeps running after a failed line. The block defines
`a11_recover` and `a11_cleanup`, whose bodies run in a subshell, and calls `a11_recover`
once; the first failed check ends the subshell, nothing after it runs, and the root
console shell stays open.

Use either

```sh
source /tmp/snmige-e2e-scripts/a11-console-recover.sh   # the same text as below (step scripts directory)
```

or paste the whole block below (`vm/a11-console-recover.sh`). On Ubuntu run `A11_UNIT=ssh`
first (the unit is `ssh` there; EL: `sshd`, the default):

```sh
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
```

`a11_recover` refuses before copying anything when the backup does not verify
(`sha256sum -c`), when a name in `files/SHA256SUMS` or `manifest` is malformed, empty,
duplicated or not the same set in both, when a backup file is not a regular file, or when
a destination is a symbolic link or not a regular file. It copies with the absolute
`/usr/bin/cp -p -f` (no alias, no glob) and stops at the first failed copy. After the copy
it checks the content (`sha256sum -c`), name, mode, owner:group and the whole SELinux
context against `manifest` (`restorecon` without `-F` first, EL only), every private key
against its `.pub`, and the ed25519 fingerprint against `fp_own`. Only when all of that
passed it runs `sshd -t` (a "does not match" line fails even with exit 0) and only then
restarts the unit and checks it is active. It never removes the backup.

Note: `ssh-keygen -l -f <private key>` prints the fingerprint of the
`.pub` file when one exists, so the private key is checked through
`ssh-keygen -y`.

Then, from the controller, connect with the console fingerprint in `known_hosts` and
`StrictHostKeyChecking=yes` (never `accept-new` or `no`). Only when that connection
works, on the console:

```sh
a11_cleanup STRICT-RECONNECT-OK   # re-checks the keys, removes the backup, runs the skipped cleanup step
```

Any line `A11_CONSOLE_RECOVERY=RECOVERY-REQUIRED ...`, a missing
`A11_CONSOLE_RECOVERY=RESTARTED-AWAITING-STRICT-RECONNECT`, a failed reconnect or a
failed restart: keep the backup, do not run `a11_cleanup`, stop and report.

Record the stage as a safety stop (NOT VERIFIED) with `lib/acc_record.py`.
Keep the driver evidence directory; it is never overwritten. If the console
recovery fails too, stop and report to the Owner; the guest is disposable,
but do not delete it before its state has been recorded.

## Proof of the strict reconnect (Owner decision 2026-12-15, §2.3)

Typing `a11_cleanup STRICT-RECONNECT-OK` on the console is not a proof that the
strict reconnect worked; it only lets the cleanup run. Before it is typed, the
operator records, on the controller, a file per reconnect with:

- the full ssh options (key paths and the proxy masked), including
  `StrictHostKeyChecking=yes` (never `accept-new` or `no`), `BatchMode=yes`, one fixed
  `UserKnownHostsFile` and `GlobalKnownHostsFile=/dev/null`;
- the ssh exit code, the SHA-256 of that `known_hosts` file;
- the ed25519 fingerprint read over that connection, the expected fingerprint (the
  console value, or `fp_own` of the backup) and whether they match;
- the verdict `STRICT_RECONNECT=PROVEN` only when the exit code is 0 and the
  fingerprints match, otherwise `NOT-PROVEN`.

Only after `PROVEN` is `a11_cleanup STRICT-RECONNECT-OK` typed, and the report cites
that file, not the typed string. On `NOT-PROVEN`, a failed connection or a missing
record: keep the backup, do not run `a11_cleanup`, stop and report; no retry. The
same record is made after each A11 stage that changes the host keys, also when no
recovery was needed.
