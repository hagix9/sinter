set -u; source /root/snmige/lib.sh; cd $W
# MIG-A11 stage (c): ANOTHER host (a third build, another host key)
# (OD-PREP, 2026-12-09).
#   vm-a11-c.sh SHA256:<c's ed25519 key as read on the guest console>
# Root in a guest rebuilt again by the operator, after vm-setup.sh; the driver
# (run-mig-e2e.sh --steps a11-c) has copied stage (b)'s export to
# /tmp/snmige-a11-in.tar. Synthetic data only; never prints a key, hash or
# file content. Every fixture is removed by its own trap.
#
# Plan: ADDENDUM-MIGCLOSE §2 :43 condition 5 ("(c) のホストでは plan が拒否
# され、何も読まず・書かない"), pass rule :44 (canary grep 0), host key path
# :42; ADDENDUM-MIG-R1 :49 ("別のホスト鍵のホストでは plan が拒否").
# Observations only; the reviewer records the verdict with lib/acc_record.py.
#
# Product interface: plan RECIPE SELECTOR --inventory (src/main.rs:67-68,
# :1737-1766). The refusal is raised in src/resources.rs:526-533 (only where
# it is produced; the expected value is the plan's).
# "Nothing read": what the target-side process reads is not observable
# without tracing, which this kit does not add; the evidence is the product's
# refusal text and the absence of every write below.
CFP=${1:-}
printf '%s' "$CFP" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || { echo "ABORT: usage: vm-a11-c.sh SHA256:<console fingerprint of this guest's ed25519 host key>"; exit 2; }
C=$W/a11c; CD=/srv/${P}2e-a11; IN=/tmp/snmige-a11-in.tar; HKF=/etc/ssh/ssh_host_ed25519_key
cleanup() { rm -rf -- "$C" "$IN"; [ -e $CD ] && { rm -rf -- "$CD"; echo "   (trap) removed $CD (it should never have been created)"; }; }
for x in $C $CD; do [ -e $x ] && { echo "ABORT: $x exists before the test"; exit 3; }; done
[ -f $IN ] || { echo "ABORT: $IN (stage b export) missing"; exit 3; }
trap cleanup EXIT
trap 'exit 3' HUP INT TERM
mkdir -m 0700 $C $C/in
echo "== MIG-A11 (c) another host: $( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)"
echo "   stage (b) export sha256: $(sha256sum $IN | cut -c1-64)"
tar -xf $IN -C $C/in --no-same-owner && chown -R root:root $C/in && rm -f $IN
FP_A=$(cat $C/in/fp_a); FP_B=$(cat $C/in/fp_b); FP_C=$(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}')
echo "   console fingerprint given: $CFP ; guest key: $FP_C ; equal: $([ "$FP_C" = "$CFP" ] && echo yes || echo NO)"
echo "   c's key differs from the pinned rebuilt key (b) and the source key (a): $([ "$FP_C" != "$FP_B" ] && [ "$FP_C" != "$FP_A" ] && echo yes || echo NO)"
[ "$FP_C" = "$CFP" ] || { echo "ABORT: the console value does not match this guest's key; stop (MIGCLOSE :42)"; exit 3; }
grep -E 'recovery|ssh_host_key_sha256' $C/in/rr/restore.yaml | head -3 | sed 's/^/   recipe > /'
printf 'localhost %s\n' "$(cut -d' ' -f1,2 $HKF.pub)" > $C/kh; chmod 0600 $C/kh
printf 'hosts:\n  snmige-src:\n    address: localhost\n    user: root\n    known_hosts: %s\n    identity_files: [%s]\n' $C/kh $W/ctl_key > $C/hosts.yaml; chmod 0600 $C/hosts.yaml
export SINTER_IDENTITY=$C/in/re.key
etcssh() { find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | cut -c1-64; }
E0=$(etcssh); M0=$(stat -c '%Y %i' $HKF)
echo "== condition 5: plan of b's recipe on (c) (expect refused; nothing read or written)"
$S plan $C/in/rr/restore.yaml snmige-src --inventory $C/hosts.yaml -dd > $W/out-a11-c-plan.txt 2>&1; echo "   plan rc=$?"
sed 's/\x1b\[[0-9;]*m//g' $W/out-a11-c-plan.txt | grep -iE 'refus|neither|bound to another host|nothing was changed|WARNING|summary|error' | head -6 | sed 's/^/   | /'
echo "   /etc/ssh tree unchanged: $([ "$(etcssh)" = "$E0" ] && echo yes || echo NO) ; host key mtime/inode unchanged: $([ "$(stat -c '%Y %i' $HKF)" = "$M0" ] && echo yes || echo NO)"
echo "   canary directory $CD created: $([ -e $CD ] && echo YES || echo no)"
echo "   staging leftovers: $(find /tmp /var/tmp /root/snmige /etc/ssh /srv -xdev -name '.sinter-*' 2>/dev/null | wc -l)"
CAN=$(cat $C/in/canary.value)
echo "   canary (synthetic) in this step's output: $(grep -cF -- "$CAN" $W/out-a11-c-plan.txt) ; in the journal (this boot): $(journalctl -b --no-pager 2>/dev/null | grep -cF -- "$CAN")"
hits=$(grep -rlF -- "$CAN" /tmp /var/tmp /root/snmige /var/log /srv 2>/dev/null | grep -v -e "^$C/in/canary.value$" -e '^/var/tmp/snmige2e-build/')
echo "   canary in /tmp /var/tmp /root/snmige /var/log /srv: ${hits:-none}"; unset CAN
cleanup; trap - EXIT
echo "   fixtures left: $(ls -d $C $CD $IN 2>/dev/null | wc -l)"
echo "A11_C_DONE"
