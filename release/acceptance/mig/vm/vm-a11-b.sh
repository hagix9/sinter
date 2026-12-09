set -u; source /root/snmige/lib.sh; cd $W
# MIG-A11 stage (b): the REBUILT host (new host key) (OD-PREP, 2026-12-09).
#   vm-a11-b.sh SHA256:<b's ed25519 key as read on the guest console>
# Root in a guest rebuilt by the operator from the same base image, after
# vm-setup.sh; the driver (run-mig-e2e.sh --steps a11-b) has copied stage
# (a)'s export to /tmp/snmige-a11-in.tar. Synthetic data only; never prints a
# key, hash or file content. Every fixture is removed by its own trap (b's own
# host key is put back and sshd restarted if it was) except the export tar for
# stage (c), which the driver fetches and then deletes.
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
CFP=${1:-}
printf '%s' "$CFP" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || { echo "ABORT: usage: vm-a11-b.sh SHA256:<console fingerprint of this guest's ed25519 host key>"; exit 2; }
B=$W/a11b; CD=/srv/${P}2e-a11; XF=/tmp/snmige-a11-xfer; IN=/tmp/snmige-a11-in.tar; HKF=/etc/ssh/ssh_host_ed25519_key
RESTARTED=0
restore_b() {
  if [ -f $B/b-orig/key ] && ! cmp -s $B/b-orig/key $HKF; then
    cp -p $B/b-orig/key $HKF; [ $IS_EL = 1 ] && restorecon $HKF
    echo "   (restore) b's own host key put back: $(cmp -s $B/b-orig/key $HKF && echo yes || echo NO)"
  fi
  if [ $RESTARTED = 1 ]; then
    if /usr/sbin/sshd -t; then systemctl restart $SSHD_UNIT; echo "   (restore) $SSHD_UNIT restarted rc=$?"; RESTARTED=0
    else echo "   (restore) sshd -t FAILED: unit not restarted; console needed"; fi
  fi
}
cleanup() { restore_b; rm -rf -- "$B" "$CD" "$IN"; }
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "ABORT: run through sudo by the transport user"; exit 3; }
for x in $B $CD $XF; do [ -e $x ] && { echo "ABORT: $x exists before the test"; exit 3; }; done
[ -f $IN ] || { echo "ABORT: $IN (stage a export) missing"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $B $B/in $B/b-orig $B/export
echo "== MIG-A11 (b) rebuilt host: $( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)"
echo "   stage (a) export sha256: $(sha256sum $IN | cut -c1-64)"
tar -xf $IN -C $B/in --no-same-owner && chown -R root:root $B/in && rm -f $IN
echo "   stage (a) os: $(cat $B/in/os)"
FP_A=$(cat $B/in/fp_a); FP_B=$(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}')
echo "   console fingerprint given:      $CFP"
echo "   guest fingerprint ($HKF.pub): $FP_B ; equal to console: $([ "$FP_B" = "$CFP" ] && echo yes || echo NO)"
echo "   recorded source key (a):        $FP_A ; b's key differs from a's (rebuilt, new key): $([ "$FP_B" != "$FP_A" ] && echo yes || echo NO)"
[ "$FP_B" = "$CFP" ] || { echo "ABORT: the console value does not match this guest's key; stop (MIGCLOSE :42)"; exit 3; }
cp -p $HKF $B/b-orig/key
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
  sed 's/\x1b\[[0-9;]*m//g' $f | grep -E '^ *WARNING' | head -3 | sed 's/^/   | /'
  echo "   $1: WARNING lines: $(grep -cE '^ *WARNING: rebuilt-host recovery' $f) ; b's key named: $(grep -E 'WARNING' $f | grep -oF -- "$FP_B" | wc -l)x ; a's key named: $(grep -E 'WARNING' $f | grep -oF -- "$FP_A" | wc -l)x"
}
jwarn() { echo "   $1: JSON warnings kinds: $(grep -o '"kind": *"[^"]*"' $W/out-a11-b-$1.txt | sort | uniq -c | tr '\n' ' ')"; }

echo "== B-0 literal command of the plan (no --allow-overwrite): plan only, recorded for audit"
$S "${RR[@]}" --output-dir $B/rr-literal > $W/out-a11-b-rr-literal.txt 2>&1; echo "   restore-recipe rc=$?"
if [ -f $B/rr-literal/restore.yaml ]; then
  grep -E 'on_conflict' $B/rr-literal/restore.yaml | sort | uniq -c | sed 's/^/   > /'
  $S plan $B/rr-literal/restore.yaml snmige-src --inventory $B/hosts.yaml > $W/out-a11-b-literal-plan.txt 2>&1; echo "   plan rc=$?"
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
ph apply1 apply $B/hosts.yaml; warn apply1
echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply1.txt)"; grep -vE '^\s*$' $W/out-a11-b-apply1.txt | tail -3 | sed 's/^/   | /'
echo "== condition 3: key, mode, owner, SELinux context as recorded on (a)"
ssh-keygen -y -f $HKF > $B/derived.pub 2>/dev/null
FP_R=$(ssh-keygen -lf $B/derived.pub -E sha256 | awk '{print $2}')
echo "   fingerprint of the key now in $HKF: $FP_R ; equals a's: $([ "$FP_R" = "$FP_A" ] && echo yes || echo NO)"
echo "   key bytes equal a's recorded digest: $([ "$(sha256sum < $HKF | cut -c1-64)" = "$(cat $B/in/hk-bytes.sha)" ] && echo yes || echo NO)"
if [ $IS_EL = 1 ]; then NOW=$(stat -c '%a %U:%G %C' $HKF); else NOW=$(stat -c '%a %U:%G -' $HKF); selinux_na "SELinux context of $HKF (record field '-')"; fi
echo "   recorded (a): $(cat $B/in/hk-record) ; now (b): $NOW ; equal: $([ "$NOW" = "$(cat $B/in/hk-record)" ] && echo yes || echo NO)"
echo "   canary file restored: $(grep -cF -- "$(cat $B/in/canary.value)" $CD/canary.conf 2>/dev/null || echo 0) match(es); mode $(stat -c %a $CD/canary.conf 2>/dev/null)"
echo "== condition 4: re-apply (expect no change; WARNING still shown)"
ph apply2 apply $B/hosts.yaml; warn apply2
echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply2.txt)"

echo "== condition 6: current key = recorded source key (a's key presented after the ssh unit restart)"
if /usr/sbin/sshd -t; then
  systemctl restart $SSHD_UNIT; echo "   $SSHD_UNIT restarted rc=$? (sshd -t ok)"; RESTARTED=1; sleep 2
  printf 'localhost %s\n' "$(cut -d' ' -f1,2 $B/derived.pub)" > $B/kh2; chmod 0600 $B/kh2
  echo "   known_hosts entry derived from the restored key: $FP_R (must equal a's $FP_A)"
  inv $B/hosts2.yaml $B/kh2
  ph plan2 plan $B/hosts2.yaml; warn plan2
  ph plan2-json plan $B/hosts2.yaml --format json; jwarn plan2-json
  ph apply3 apply $B/hosts2.yaml; warn apply3
  echo "   CHANGED lines: $(grep -c '^CHANGED' $W/out-a11-b-apply3.txt)"
else
  echo "   sshd -t failed with the restored key: unit not restarted; condition 6 (source key in place) not observed"
fi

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
install -d -m 0700 -o "$SUDO_USER" $XF
( cd $B/export && tar -cf $XF/a11-b.tar ./* ) && chown "$SUDO_USER" $XF/a11-b.tar && chmod 0600 $XF/a11-b.tar
echo "   export tar sha256: $(sha256sum $XF/a11-b.tar | cut -c1-64)"

echo "== b's own host key back (for the driver's strict connection and the cleanup comparison)"
restore_b
ssh -i $W/ctl_key -o UserKnownHostsFile=$B/kh -o StrictHostKeyChecking=yes -o BatchMode=yes root@localhost true < /dev/null
echo "   loopback ssh with b's own key (strict) rc=$?"
cleanup; trap - EXIT
echo "   fixtures left: $(ls -d $B $CD $IN 2>/dev/null | wc -l) (export left for the driver: $XF/a11-b.tar)"
echo "A11_B_DONE"
