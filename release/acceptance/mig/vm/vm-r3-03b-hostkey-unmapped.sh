set -u; source /root/snmige/lib.sh; cd $W
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
HKSHA=$(tr -d '\r' < $W/out-hk.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
FP=$(awk '{print $3}' $W/hostkey.txt)
etcssh() { find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | cut -c1-64; }
E0=$(etcssh)
rm -rf $W/rr-hk-noconf $W/rr-hk-wrong $W/rr-hk-deploy $W/rr-hk /srv/${P}2e-hk
RR=(secrets restore-recipe $W/r3/hk.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $HKSHA --allow-private-keys --allow-host-keys)
echo "== 15a' recipe without --confirm-source-host-key (unmapped; recipe only)"
$S "${RR[@]}" --output-dir $W/rr-hk-noconf 2>&1 | grep -E 'not restored|entries' | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 15b' wrong confirmation"
$S "${RR[@]}" --confirm-source-host-key SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --output-dir $W/rr-hk-wrong 2>&1 | grep -E 'not restored|entries|sinter:' | head -3 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 15c' purpose deploy with the right confirmation"
$S "${RR[@]}" --confirm-source-host-key "$FP" --secret-purpose deploy --output-dir $W/rr-hk-deploy 2>&1 | grep -E 'not restored|entries|sinter:' | head -3 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 15d' restore purpose, right confirmation (recipe targets /etc/ssh: plan only, never apply)"
$S "${RR[@]}" --confirm-source-host-key "$FP" --output-dir $W/rr-hk 2>&1 | grep -E 'not restored|entries' | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
grep -nE '^\s*(path|source_host|on_conflict):' $W/rr-hk/restore.yaml | sed 's/^/   > /'
echo "== 15e' plan (read-only; expect machine_id: match)"
$S plan $W/rr-hk/restore.yaml snmige-src "${INV[@]}" > $W/out-plan-hk.txt 2>&1; echo "   rc=$?"
grep -E 'source host|machine_id|summary|OK |CHANGED|FAILED' $W/out-plan-hk.txt | sed 's/^/   | /' | head -8
echo "== 15f' machine_id mismatch (synthetic id bind-mounted over /etc/machine-id for one plan)"
printf '%s\n' "$(openssl rand -hex 16)" > $W/fake-machine-id; chmod 0444 $W/fake-machine-id
if [ $IS_EL = 1 ]; then chcon --reference=/etc/machine-id $W/fake-machine-id; else selinux_na "chcon --reference=/etc/machine-id (fake machine-id)"; fi
trap 'umount /etc/machine-id 2>/dev/null' EXIT
mount --bind $W/fake-machine-id /etc/machine-id; echo "   bind mount rc=$?"
$S plan $W/rr-hk/restore.yaml snmige-src "${INV[@]}" > $W/out-plan-hk-mismatch.txt 2>&1; echo "   plan rc=$?"
umount /etc/machine-id; echo "   umount rc=$?"; trap - EXIT
grep -E 'machine_id|summary' $W/out-plan-hk-mismatch.txt | sed 's/^/   | /' | head -4
echo "   machine-id mounts now: $(findmnt -n /etc/machine-id | wc -l)"
echo "   /etc/ssh unchanged: $([ "$(etcssh)" = "$E0" ] && echo yes || echo NO)"
