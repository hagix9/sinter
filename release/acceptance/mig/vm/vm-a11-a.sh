set -u; source /root/snmige/lib.sh; cd $W
# MIG-A11 stage (a): the ORIGINAL host (OD-PREP, 2026-12-09). Root in a
# disposable guest built from the base image, after vm-setup.sh (driver:
# run-mig-e2e.sh --steps a11-a --a11-transfer DIR). Synthetic data only; never
# prints a key, hash or file content. Every fixture is removed by its own trap
# except the export tar, which the driver fetches and then deletes.
#
# Plan: ADDENDUM-MIGCLOSE §2 :36-46 (environment (a) :41, host key handling
# :42), ADDENDUM-MIG-R1 :49. This stage only collects and records; conditions
# 1-6 (MIGCLOSE :43) are observed in vm-a11-b.sh and vm-a11-c.sh. The script
# prints observations; the reviewer records verdicts with lib/acc_record.py.
#
# Product interfaces (src/main.rs of work/v1.18.0):
#   discover SELECTOR --inventory --no-ssh-config     src/main.rs:173-190
#   --secrets encrypt --secret-purpose restore --recipient --secrets-output
#                                                     src/main.rs:204-235
#   --include-secret (file or directory, repeatable)  src/main.rs:209-211
#   --allow-private-keys --allow-host-keys            src/main.rs:218-223
# Host identity collection needs a specific inventory label and purpose
# restore (docs-site .../guides/migration.md:240-245).
#
# Export (guest /tmp/snmige-a11-xfer/a11-a.tar, owner = the sudo invoker, 0600):
#   hk.age*        the encrypted artifact (host key + synthetic canary directory)
#   col.key        the synthetic age identity that opens it (test key)
#   hk.sha         ciphertext SHA-256 printed at collection (--expect-sha256)
#   fp_a           SHA256 fingerprint of a's ed25519 host key (public)
#   hk-record      mode, owner:group, SELinux context ("-" on Ubuntu) of the key
#   hk-bytes.sha   SHA-256 of the key bytes: compared on (b), never printed
#   canary.value   the synthetic canary (grep target on (b) and (c))
#   os             os-release ID VERSION_ID and arch of (a)
# The operator keeps it only in the --a11-transfer directory (0700, outside
# the evidence) and removes that directory after stage (c).
A=$W/a11a; CD=/srv/${P}2e-a11; XF=/tmp/snmige-a11-xfer; HKF=/etc/ssh/ssh_host_ed25519_key
cleanup() { rm -rf -- "$A" "$CD"; }
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "ABORT: run through sudo by the transport user (the export is handed to SUDO_USER)"; exit 3; }
for x in $A $CD $XF; do [ -e $x ] && { echo "ABORT: $x exists before the test"; exit 3; }; done
trap cleanup EXIT
trap 'exit 3' HUP INT TERM
mkdir -m 0700 $A $A/export
OSL="$( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)"
echo "== MIG-A11 (a) original host: $OSL"
# Owner #69 C68-AUDIT-L01: the source pair is a precondition, not a display.
source "$(dirname "$0")/a11-hostkey-lib.sh" || { echo "ABORT: a11-hostkey-lib.sh missing next to this script"; exit 3; }
hk_src_pair $HKF $A || { echo "ABORT: the source host key pair does not match or cannot be checked: nothing collected (record NOT VERIFIED / safety stop)"; exit 3; }
FP_A=$(ssh-keygen -lf $HKF.pub -E sha256 | awk '{print $2}')
echo "   host key fingerprint (from $HKF.pub on the guest): $FP_A"
echo "   compare with the console value the operator registered in known_hosts (MIGCLOSE :42)"
# known_hosts for the guest's own loopback connection, built from the local
# public key file (no keyscan; strict checking stays on)
printf 'localhost %s\n' "$(cut -d' ' -f1,2 $HKF.pub)" > $A/kh; chmod 0600 $A/kh
timeout 60 ssh -i $W/ctl_key -o IdentitiesOnly=yes -o UserKnownHostsFile=$A/kh -o GlobalKnownHostsFile=$A/kh -o HostKeyAlias=localhost -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 root@localhost true < /dev/null
echo "   loopback ssh with strict host key checking rc=$?"
cat > $A/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $A/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $A/hosts.yaml
echo "== record of the host key (MIGCLOSE :43 condition 3 compares with this)"
if [ $IS_EL = 1 ]; then stat -c '%a %U:%G %C' $HKF > $A/export/hk-record; else stat -c '%a %U:%G -' $HKF > $A/export/hk-record; selinux_na "SELinux context of $HKF"; fi
echo "   mode owner:group context: $(cat $A/export/hk-record)"
sha256sum < $HKF | cut -c1-64 > $A/export/hk-bytes.sha; echo "   key byte digest recorded in the export only (not printed)"
# the public half is collected and recorded too (Owner #68 M-03): the pair is restored together
if [ $IS_EL = 1 ]; then stat -c '%a %U:%G %C' $HKF.pub > $A/export/hk-pub-record; else stat -c '%a %U:%G -' $HKF.pub > $A/export/hk-pub-record; fi
sha256sum < $HKF.pub | cut -c1-64 > $A/export/hk-pub-bytes.sha
echo "   $HKF.pub mode owner:group context: $(cat $A/export/hk-pub-record) (pair checked before the collection)"
echo "== synthetic canary directory $CD"
mkdir -m 0755 $CD
CAN="SNMIGE-A11-CANARY-$(openssl rand -hex 8)"; printf '%s\n' "$CAN" > $A/export/canary.value
printf 'token = %s\n' "$CAN" > $CD/canary.conf; chmod 0640 $CD/canary.conf; unset CAN
echo "== collection (label snmige-src, purpose restore; host key pair + canary directory)"
cmd="$S discover snmige-src --inventory $A/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret $HKF --include-secret $HKF.pub --include-secret $CD --secrets-output $A/export/hk.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-a11-a-collect.txt 2>&1
tr -d '\r' < $W/out-a11-a-collect.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'SINTER_EXIT|encrypted artifact|ciphertext sha256|PARTIAL|refused|excluded|sinter:' | sed 's/^/   | /'
tr -d '\r' < $W/out-a11-a-collect.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1 > $A/export/hk.sha
[ -s $A/export/hk.sha ] && [ -f $A/export/hk.age ] || { echo "   no artifact: stage (a) did not produce the input of (b) (record NOT VERIFIED / INFRA)"; exit 1; }
printf '%s\n' "$FP_A" > $A/export/fp_a; printf '%s\n' "$OSL" > $A/export/os
cp -p $W/col.key $A/export/col.key
echo "   artifact files: $(cd $A/export && ls hk.age* | tr '\n' ' ')"
echo "== canary (synthetic) in this step's output: $(tr -d '\r' < $W/out-a11-a-collect.txt | grep -cF -- "$(cat $A/export/canary.value)")"
echo "== export for stage (b)"
# mkdir fails on any pre-existing path (also a symlink planted in /tmp); then hand it to the invoker
mkdir -m 0700 $XF && chown "$SUDO_USER" $XF || { echo "ABORT: cannot create $XF"; exit 3; }
( cd $A/export && tar -cf $XF/a11-a.tar ./* ) && chown "$SUDO_USER" $XF/a11-a.tar && chmod 0600 $XF/a11-a.tar
echo "   export tar sha256: $(sha256sum $XF/a11-a.tar | cut -c1-64) (entries: $(tar -tf $XF/a11-a.tar | wc -l))"
cleanup; trap - EXIT
echo "   fixtures left: $(ls -d $A $CD 2>/dev/null | wc -l) (export left for the driver: $XF/a11-a.tar)"
echo "A11_A_DONE"
