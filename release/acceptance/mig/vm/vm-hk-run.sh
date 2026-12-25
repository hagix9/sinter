set -u
# OD-PREP Ubuntu branch: OS helper (HK_STAT, SSHD_UNIT) from the lib.sh copy next to this script.
SNMIGE_OS_ONLY=1 source "$(dirname "$0")/lib.sh" || { echo "ABORT: OS helper missing"; exit 3; }
P=snmige; W=/root/$P; S=/var/tmp/snmige2e-build/target/debug/sinter; cd $W
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
TAILC=$(tail -c 9 $W/col.pub | head -c 8)
FP=$(awk '{print $3}' $W/hostkey.txt)
SSHO=(-i $W/ctl_key -o UserKnownHostsFile=$W/kh -o StrictHostKeyChecking=yes -o BatchMode=yes)
echo "== a long-lived SSH session opened before the restore (must survive)"
ssh "${SSHO[@]}" root@localhost 'sleep 600' < /dev/null > /dev/null 2>&1 & LONG=$!
sleep 2; echo "   long session alive: $(kill -0 $LONG 2>/dev/null && echo yes || echo no)"
echo "== collect the host key (label snmige-src, purpose restore)"
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $W/hk.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-hk.txt 2>&1
tr -d '\r' < $W/out-hk.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'SINTER_EXIT|encrypted artifact|sinter:' | sed 's/^/   | /'
HKSHA=$(tr -d '\r' < $W/out-hk.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
[ -n "$HKSHA" ] || { echo "ABORT: no artifact"; kill $LONG; exit 3; }
echo "== restore-recipe (same host, original path, confirmation = recorded source key)"
$S secrets restore-recipe $W/hk.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-hk --recipient "$(cat $W/re.pub)" --expect-sha256 $HKSHA --allow-private-keys --allow-host-keys --confirm-source-host-key "$FP" 2>&1 | grep -E 'not restored|entries|sinter: error' | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
grep -nE '^\s*(path|owner|group|mode|source_host|on_conflict):' $W/rr-hk/restore.yaml | sed 's/^/   > /'
grep -qE 'path: "/etc/ssh/ssh_host_ed25519_key"' $W/rr-hk/restore.yaml || { echo "ABORT: unexpected recipe path"; kill $LONG; exit 3; }
run() { local name=$1; shift; $S "$@" $W/rr-hk/restore.yaml snmige-src "${INV[@]}" > $W/out-$name.txt 2>&1; local rc=$?
  echo "== $name rc=$rc"; sed 's/\x1b\[[0-9;]*m//g' $W/out-$name.txt | grep -E 'source host|machine_id|entry_0|summary|status|error' | sed 's/^/   | /' | head -8; }
run plan plan -dd
run apply apply -dd
run audit audit
run reapply apply -dd
echo "   reapply CHANGED lines: $(grep -c '^CHANGED' $W/out-reapply.txt)"
echo "== after"
for f in /etc/ssh/ssh_host_*; do sha256sum "$f"; done > $W/hk-bytes.after
stat -c "$HK_STAT" /etc/ssh/ssh_host_* > $W/hk-meta.after
echo "   host key bytes equal: $(cmp -s $W/hk-bytes.before $W/hk-bytes.after && echo yes || echo NO)"
echo "   host key mode/owner/context equal: $(diff <(cut -d' ' -f1-4 $W/hk-meta.before) <(cut -d' ' -f1-4 $W/hk-meta.after) >/dev/null && echo yes || echo NO)"
echo "   host key inode equal (not replaced): $(cmp -s $W/hk-meta.before $W/hk-meta.after && echo yes || echo no)"
echo "   /etc/ssh tree equal: $([ "$(find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | cut -c1-64)" = "$(cat $W/etcssh.before)" ] && echo yes || echo NO)"
echo "   sshd unchanged (MainPID, active): $([ "$(systemctl show -p MainPID -p ActiveState $SSHD_UNIT | tr '\n' ' ')" = "$(cat $W/sshd.before)" ] && echo yes || echo NO)"
echo "   long session still alive: $(kill -0 $LONG 2>/dev/null && echo yes || echo NO)"
ssh "${SSHO[@]}" root@localhost true < /dev/null; echo "   new SSH login with strict host key checking rc=$?"
kill $LONG 2>/dev/null; wait $LONG 2>/dev/null
echo "== plaintext residue (names only)"
HK=$(sed -n 3p /etc/ssh/ssh_host_ed25519_key)
hits=$(grep -rlF -- "$HK" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v '^/var/tmp/snmige2e-build/')
echo "   host key in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
echo "   host key in the journal (this boot): $(journalctl -b --no-pager 2>/dev/null | grep -cF -- "$HK")"; unset HK
echo "   staging leftovers: $(find /tmp /var/tmp /root/snmige /etc/ssh -xdev \( -name '.sinter-*' \) 2>/dev/null | wc -l)"
