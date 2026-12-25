set -u; source /root/snmige/lib.sh; cd $W
# MIG-A11 stage (b): the REBUILT host (new host key) (OD-PREP, 2026-12-09).
#   vm-a11-b.sh SHA256:<b's ed25519 key as read on the guest console> --console-ready
# Root in a guest rebuilt by the operator from the same base image, after
# vm-setup.sh; the driver (run-mig-e2e.sh --steps a11-b) has copied stage
# (a)'s export to /tmp/snmige-a11-in.tar. Synthetic data only; never prints a
# key, hash or file content. The fixtures are removed by the EXIT trap only
# after b's own host key set is back and verified (or was never touched; see
# "Host key recovery" below); the export tar for stage (c) is fetched and then
# deleted by the driver.
#
# Plan: ADDENDUM-MIGCLOSE §2 :36-46 conditions 1-4 and 6 (:43), pass rule
# :44 (canary grep 0), host key path :42 (the SHA256 given to
# --rebuilt-host-recovery is the console value); ADDENDUM-MIG-R1 :49, :88.
# Observations only; the reviewer records verdicts with lib/acc_record.py.
#
# Product interfaces (src/main.rs of work/v1.18.0):
#   secrets restore-recipe FILE --identity --target-host --output-dir
#     --recipient --expect-sha256 --allow-private-keys --allow-host-keys
#     --confirm-source-host-key --rebuilt-host-recovery --allow-overwrite
#                                                     src/main.rs:566, :582-652 (:610-612 allow_overwrite)
#   plan / apply RECIPE SELECTOR --inventory [--format json] (no --verbose)
#                                                     src/main.rs:67-70, :1737-1766
# Warning texts (expected values come from MIG-R1 :88 / MIGCLOSE :43, these are
# only where they are produced): src/result.rs:195-230, src/resources.rs:509-560.
#
# Choices the plan does not fix (for audit):
#  * on_conflict: on (b) the host key path already holds b's own key and
#    restore-recipe emits on_conflict: refuse unless --allow-overwrite
#    (src/restore_recipe.rs:1906-1910). The plan names only
#    `restore-recipe --rebuilt-host-recovery SHA256:<new key>`. The script
#    records the plan of that literal recipe (B-0), then runs conditions 1-6
#    on a recipe generated with --allow-overwrite.
#  * condition 6, "current key is the recorded source key": after apply the
#    key file holds a's key but sshd still presents b's key; the script
#    checks `sshd -t` and restarts the ssh unit so that a's key is presented,
#    and connects with a known_hosts entry derived from the restored key
#    (its fingerprint must equal a's recorded one). At the end b's own key is
#    put back and the unit restarted again, so the driver (strict host key
#    checking, b's console key) can run the cleanup step.
#
# Host key recovery (OD-PREP-R1, Owner #62 HIGH-01; helpers in
# a11-hostkey-lib.sh next to this script):
#  0. Precondition: the operator asserts an independent console recovery path
#     (Hyper-V serial / VM console with a root login) with --console-ready;
#     the driver passes it only with --a11-console-ready. Without it the step
#     refuses before anything is changed.
#  1. Before the first apply (condition 2 writes a's key over b's), every
#     /etc/ssh/ssh_host_* file is copied to $HK_BK (/var/lib/snmige-a11-
#     hostkey-backup, root 0700, outside $W, /srv/snmige*, /tmp and every
#     path a trap or vm-r3-13-cleanup.sh removes) and the copy is verified
#     (sha256, mode, owner; the SELinux context of each original recorded on
#     EL). A verification failure aborts before any overwrite.
#  2. Condition 6 (original key presented): verify the key file (sha256 =
#     a's recorded digest, mode/owner = a's record, restorecon then %C = a's
#     record on EL), the fingerprint derived from the private key = a's
#     recorded one, then sshd -t, restart $SSHD_UNIT, unit active, loopback
#     reconnect pinned to a's key (StrictHostKeyChecking=yes).
#  3. At the end b's own key set is copied back from the backup and verified
#     the same way (plus every private key matches its .pub, ed25519 = the
#     console value), sshd -t, restart, active, reconnect pinned to b's key.
#     Only after that reconnect succeeds is the RECOVERED marker written and
#     the backup removed.
#  Any failure in 2 or 3: RECOVERY REQUIRED block (backup path, manual
#  console commands; also written to $HK_BK/RECOVERY-REQUIRED.txt), nothing
#  else runs, exit 3; the EXIT trap keeps the backup, $B and the outputs, and
#  prints no A11_HOSTKEY_STATE=clean, so the driver skips the cleanup step.
#  Interrupted run (signal, driver timeout, lost session): HUP and PIPE are
#  ignored so the recovery is not cut by a closed session; every recovery
#  command has its own timeout. If the guest still ends up interrupted, follow
#  mig/A11-RECOVERY.md on the console: check $HK_BK, copy files/ back, verify
#  with SHA256SUMS, restorecon (EL), sshd -t, restart, reconnect strictly,
#  then remove $HK_BK and run vm-r3-13-cleanup.sh.
# Host key states (OD-PREP-R2 R2-M02, Owner #63; table in mig/A11-RECOVERY.md):
#  before-backup -> backup-in-progress -> backup-verified -> keys-changed
#  (hk_mark_keys_changing right before the first apply) -> recovery-verified
#  (after the strict pinned reconnect) -> backup removed -> clean. Any abnormal
#  stop -> awaiting-recovery: A11_HOSTKEY_STATE=RECOVERY-REQUIRED and
#  A11_HOSTKEY_PHASE=<state at the stop>, backup (complete or partial),
#  fixtures and outputs kept, exit 3, no cleanup. A partial backup, a
#  backup directory that existed before the run (refused before anything is
#  touched) and a backup that cannot be removed after a verified recovery
#  are never reported clean.
# --allow-overwrite is used ONLY because this test intentionally restores a
# host key over the existing one on an isolated disposable guest; the plan
# without it is recorded first and must refuse (B-0). No product default is
# changed by this kit.
# pre_abort MSG: refusal before anything was created or changed; the host key
# set is untouched, so the driver may run its cleanup step (marker below) --
# unless a backup directory of an earlier run exists: that is an unfinished
# recovery (awaiting-recovery, phase pre-existing-backup), never clean.
HK_BK_DEFAULT=/var/lib/snmige-a11-hostkey-backup
pre_existing() { echo "ABORT: ${HK_BK:-$HK_BK_DEFAULT} exists (an earlier run did not finish its recovery); nothing touched; follow mig/A11-RECOVERY.md (pre-existing-backup) on the console first"; echo "A11_HOSTKEY_STATE=RECOVERY-REQUIRED"; echo "A11_HOSTKEY_PHASE=pre-existing-backup"; exit 3; }
pre_abort() {
  if [ -e "${HK_BK:-$HK_BK_DEFAULT}" ] || [ -L "${HK_BK:-$HK_BK_DEFAULT}" ]; then echo "ABORT: $1"; pre_existing; fi
  echo "ABORT: $1"; echo "A11_HOSTKEY_STATE=clean"; exit "${2:-3}"; }
CFP=${1:-}
printf '%s' "$CFP" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || pre_abort "usage: vm-a11-b.sh SHA256:<console fingerprint of this guest's ed25519 host key> --console-ready" 2
[ "${2:-}" = --console-ready ] || pre_abort "--console-ready missing: an independent console recovery path (root login on the VM console) must be confirmed before host keys are overwritten (mig/A11-RECOVERY.md); nothing changed" 2
B=$W/a11b; CD=/srv/${P}2e-a11; XF=/tmp/snmige-a11-xfer; IN=/tmp/snmige-a11-in.tar; HKF=/etc/ssh/ssh_host_ed25519_key
source "$(dirname "$0")/a11-hostkey-lib.sh" || pre_abort "a11-hostkey-lib.sh missing next to this script"
HK_CTL_KEY=$W/ctl_key
HK_FIXTURES="$B
$CD
$IN"   # removed by hk_exit_trap only after a clean host key state; outputs $W/out-a11-b-*.txt are never removed here
trap '' HUP PIPE
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || pre_abort "run through sudo by the transport user"
for x in $B $CD $XF; do [ -e $x ] && pre_abort "$x exists before the test"; done
[ -f $IN ] || pre_abort "$IN (stage a export) missing"
# a backup left by an earlier run means an unfinished recovery: no clean marker
{ [ -e "$HK_BK" ] || [ -L "$HK_BK" ]; } && pre_existing
trap hk_exit_trap EXIT
trap 'exit 3' INT TERM
mkdir -m 0700 $B $B/in $B/export
echo "== MIG-A11 (b) rebuilt host: $( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)"
echo "   console recovery path asserted by the operator (--console-ready)"
echo "   stage (a) export sha256: $(sha256sum $IN | cut -c1-64)"
tar -xf $IN -C $B/in --no-same-owner && chown -R root:root $B/in && rm -f $IN
[ -s $B/in/hk-pub-record ] && [ -s $B/in/hk-pub-bytes.sha ] || { echo "ABORT: the stage (a) export has no record of $HKF.pub (made by an older vm-a11-a.sh?): rerun stage (a) (Owner #68 M-03)"; exit 3; }
echo "   stage (a) os: $(cat $B/in/os)"
FP_A=$(cat $B/in/fp_a); FP_B=$(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}')
echo "   console fingerprint given:      $CFP"
echo "   guest fingerprint ($HKF.pub): $FP_B ; equal to console: $([ "$FP_B" = "$CFP" ] && echo yes || echo NO)"
echo "   recorded source key (a):        $FP_A ; b's key differs from a's (rebuilt, new key): $([ "$FP_B" != "$FP_A" ] && echo yes || echo NO)"
[ "$FP_B" = "$CFP" ] || { echo "ABORT: the console value does not match this guest's key; stop (MIGCLOSE :42)"; exit 3; }
printf '%s' "$FP_A" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || { echo "ABORT: stage (a) fingerprint record malformed"; exit 3; }
echo "== backup of the rebuilt host's own key set (before any overwrite)"
hk_backup "$CFP" || exit 3
printf 'localhost %s\n' "$(cut -d' ' -f1,2 $HKF.pub)" > $B/kh; chmod 0600 $B/kh
inv() { printf 'hosts:\n  snmige-src:\n    address: localhost\n    user: root\n    known_hosts: %s\n    identity_files: [%s]\n' "$2" "$W/ctl_key" > $1; chmod 0600 $1; }
inv $B/hosts.yaml $B/kh
export SINTER_IDENTITY=$W/re.key
RR=(secrets restore-recipe $B/in/hk.age --identity $B/in/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 "$(cat $B/in/hk.sha)" --allow-private-keys --allow-host-keys --confirm-source-host-key "$FP_A" --rebuilt-host-recovery "$CFP")
ph() { # NAME PHASE INVENTORY [--format json]
  local name=$1 phase=$2 iv=$3; shift 3
  $S $phase $B/rr/restore.yaml snmige-src --inventory $iv "$@" > $W/out-a11-b-$name.txt 2>&1; echo "-- $name: $phase rc=$?"
}
warn() { # NAME: WARNING lines (fingerprints only) and how each key is named
  local f=$W/out-a11-b-$1.txt
  # the text report prints typed warnings as "    note: WARNING: ..." (src/output.rs:230-231)
  sed 's/\x1b\[[0-9;]*m//g' $f | grep -E '^ *(note: )?WARNING' | head -3 | sed 's/^/   | /'
  echo "   $1: WARNING lines: $(grep -cE '^ *(note: )?WARNING: rebuilt-host recovery' $f) ; b's key named: $(grep -E 'WARNING' $f | grep -oF -- "$FP_B" | wc -l)x ; a's key named: $(grep -E 'WARNING' $f | grep -oF -- "$FP_A" | wc -l)x"
}
jwarn() { echo "   $1: JSON warnings kinds: $(grep -o '"kind": *"[^"]*"' $W/out-a11-b-$1.txt | sort | uniq -c | tr '\n' ' ')"; }

echo "== B-0 literal command of the plan (no --allow-overwrite): plan only, recorded for audit"
$S "${RR[@]}" --output-dir $B/rr-literal > $W/out-a11-b-rr-literal.txt 2>&1; echo "   restore-recipe rc=$?"
if [ -f $B/rr-literal/restore.yaml ]; then
  grep -E 'on_conflict' $B/rr-literal/restore.yaml | sort | uniq -c | sed 's/^/   > /'
  $S plan $B/rr-literal/restore.yaml snmige-src --inventory $B/hosts.yaml -dd > $W/out-a11-b-literal-plan.txt 2>&1; echo "   plan rc=$?"
  grep -iE 'WARNING|conflict|refus|summary' $W/out-a11-b-literal-plan.txt | head -4 | sed 's/^/   | /'
fi

echo "== B-1 restore-recipe --rebuilt-host-recovery $CFP --allow-overwrite (expect 0)"
$S "${RR[@]}" --allow-overwrite --output-dir $B/rr > $W/out-a11-b-rr.txt 2>&1; echo "   rc=$?"
grep -E 'not restored|entries|sinter:' $W/out-a11-b-rr.txt | head -4 | sed 's/^/   | /'
[ -f $B/rr/restore.yaml ] || { echo "   no recipe: conditions 1-6 not observable (record NOT VERIFIED)"; exit 1; }
grep -nE '^\s*(path|owner|group|mode|on_conflict|source_host):' $B/rr/restore.yaml | sed 's/^/   > /'
grep -o '"host_identity_path": *"[^"]*"' $B/rr/restore-report.json | sed 's/^/   report /'

echo "== condition 1: plan, current key = pinned rebuilt key (expect WARNING without --verbose; pinned and current shown separately; JSON warnings[].kind = rebuilt_host_recovery)"
ph plan1 plan $B/hosts.yaml; warn plan1
ph plan1-json plan $B/hosts.yaml --format json; jwarn plan1-json
echo "== condition 2: apply (expect the WARNING again, the key written)"
hk_mark_keys_changing
ph apply1 apply $B/hosts.yaml -dd; warn apply1
echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply1.txt)"; grep -vE '^\s*$' $W/out-a11-b-apply1.txt | tail -3 | sed 's/^/   | /'
echo "== condition 3: key, mode, owner, SELinux context as recorded on (a)"
ssh-keygen -y -f $HKF > $B/derived.pub 2>/dev/null
FP_R=$(ssh-keygen -lf $B/derived.pub -E sha256 | awk '{print $2}')
echo "   fingerprint of the key now in $HKF: $FP_R ; equals a's: $([ "$FP_R" = "$FP_A" ] && echo yes || echo NO)"
echo "   key bytes equal a's recorded digest: $([ "$(sha256sum < $HKF | cut -c1-64)" = "$(cat $B/in/hk-bytes.sha)" ] && echo yes || echo NO)"
if [ $IS_EL = 1 ]; then NOW=$(stat -c '%a %U:%G %C' $HKF); else NOW=$(stat -c '%a %U:%G -' $HKF); selinux_na "SELinux context of $HKF (record field '-')"; fi
echo "   recorded (a): $(cat $B/in/hk-record) ; now (b): $NOW ; equal: $([ "$NOW" = "$(cat $B/in/hk-record)" ] && echo yes || echo NO)"
if [ $IS_EL = 1 ]; then NOWP=$(stat -c '%a %U:%G %C' $HKF.pub); else NOWP=$(stat -c '%a %U:%G -' $HKF.pub); fi
echo "   $HKF.pub bytes equal a's recorded digest: $([ "$(sha256sum < $HKF.pub | cut -c1-64)" = "$(cat $B/in/hk-pub-bytes.sha)" ] && echo yes || echo NO)"
echo "   $HKF.pub recorded (a): $(cat $B/in/hk-pub-record) ; now (b): $NOWP ; equal: $([ "$NOWP" = "$(cat $B/in/hk-pub-record)" ] && echo yes || echo NO)"
echo "   key pair: fingerprint of $HKF.pub $(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}') equals the one derived from the private key: $([ "$(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}')" = "$FP_R" ] && echo yes || echo NO)"
echo "   canary file restored: $(grep -cF -- "$(cat $B/in/canary.value)" $CD/canary.conf 2>/dev/null || echo 0) match(es); mode $(stat -c %a $CD/canary.conf 2>/dev/null)"
echo "== condition 4: re-apply (expect no change; WARNING still shown)"
ph apply2 apply $B/hosts.yaml -dd; warn apply2
echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply2.txt)"

echo "== condition 6: current key = recorded source key (a's key presented after the ssh unit restart)"
printf 'localhost %s\n' "$(cut -d' ' -f1,2 $B/derived.pub)" > $B/kh2; chmod 0600 $B/kh2
echo "   known_hosts entry derived from the restored key: $FP_R (must equal a's $FP_A)"
read -r REC_MODE REC_OWN REC_CTX < $B/in/hk-record
read -r PUB_MODE PUB_OWN PUB_CTX < $B/in/hk-pub-record
hk_orig_phase "${HKF##*/}" "$(cat $B/in/hk-bytes.sha)" "$REC_MODE $REC_OWN" "$REC_CTX" "$FP_A" \
  "$(cat $B/in/hk-pub-bytes.sha)" "$PUB_MODE $PUB_OWN" "$PUB_CTX"
inv $B/hosts2.yaml $B/kh2
ph plan2 plan $B/hosts2.yaml -dd; warn plan2
ph plan2-json plan $B/hosts2.yaml --format json; jwarn plan2-json
ph apply3 apply $B/hosts2.yaml -dd; warn apply3
echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply3.txt)"

echo "== secrets in outputs and residue (MIGCLOSE :44: synthetic canary grep, expect 0; names/counts only)"
CAN=$(cat $B/in/canary.value); HK=$(sed -n 3p $HKF)
echo "   canary in this step's outputs: $(cat $W/out-a11-b-*.txt | grep -cF -- "$CAN") ; host key line: $(cat $W/out-a11-b-*.txt | grep -cF -- "$HK")"
hits=$(grep -rlF -- "$CAN" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v -e "^$B/in/canary.value$" -e '^/var/tmp/snmige2e-build/')
echo "   canary in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
hits=$(grep -rlF -- "$HK" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v '^/var/tmp/snmige2e-build/')
echo "   host key in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
echo "   canary / host key in the journal (this boot): $(journalctl -b --no-pager 2>/dev/null | grep -cF -- "$CAN") / $(journalctl -b --no-pager 2>/dev/null | grep -cF -- "$HK")"
unset CAN HK
echo "   staging leftovers: $(find /tmp /var/tmp /root/snmige /etc/ssh /srv -xdev -name '.sinter-*' 2>/dev/null | wc -l)"

echo "== export for stage (c): the recipe pinned to b's key, its re-encryption identity, fingerprints, canary"
cp -a $B/rr $B/export/rr; cp -p $W/re.key $B/export/re.key
printf '%s\n' "$CFP" > $B/export/fp_b; cp -p $B/in/fp_a $B/in/canary.value $B/export/
mkdir -m 0700 $XF && chown "$SUDO_USER" $XF || { echo "ABORT: cannot create $XF"; exit 3; }
( cd $B/export && tar -cf $XF/a11-b.tar ./* ) && chown "$SUDO_USER" $XF/a11-b.tar && chmod 0600 $XF/a11-b.tar
echo "   export tar sha256: $(sha256sum $XF/a11-b.tar | cut -c1-64)"

echo "== b's own host key set back (for the driver's strict connection and the cleanup comparison)"
hk_own_phase
trap - EXIT
if hk_finish; then rm -rf -- "$B" "$CD" "$IN"; else echo "   kept for recovery and review: $HK_BK $B $CD"; exit 3; fi
echo "   fixtures left: $(ls -d $B $CD $IN $HK_BK 2>/dev/null | wc -l) (export left for the driver: $XF/a11-b.tar)"
echo "A11_B_DONE"
