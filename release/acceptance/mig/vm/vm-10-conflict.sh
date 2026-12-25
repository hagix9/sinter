set -u; source /root/snmige/lib.sh; cd $W
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
SHA=$(cat $W/r3/tree.sha)
d() { sha256sum < "$1" | cut -c1-16; }
ORIG=$(d $D/app.conf)
echo "== 12a change app.conf on the host after collection"
printf 'token = changed-after-collection\n' > $D/app.conf
echo "   app.conf equals collected: $([ "$(d $D/app.conf)" = "$ORIG" ] && echo yes || echo no)"
echo "== 12b restore onto the original paths, on_conflict refuse"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-refuse --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA > /dev/null 2>&1; echo "   restore-recipe rc=$?"
grep -c 'on_conflict: refuse' $W/rr-refuse/restore.yaml | sed 's/^/   on_conflict refuse lines: /'
$S plan $W/rr-refuse/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-plan-refuse.txt 2>&1; echo "   plan rc=$?"
grep -E 'entry_9|summary|conflict' $W/out-plan-refuse.txt | sed 's/^/   | /'
$S apply $W/rr-refuse/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply-refuse.txt 2>&1; echo "   apply rc=$?"
grep -E 'entry_9|summary|status|conflict' $W/out-apply-refuse.txt | sed 's/^/   | /'
echo "   app.conf after refuse equals collected: $([ "$(d $D/app.conf)" = "$ORIG" ] && echo yes || echo no) (expect no: refused)"
echo "== 12c the same with --allow-overwrite (on_conflict replace)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-replace --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA --allow-overwrite > /dev/null 2>&1; echo "   restore-recipe rc=$?"
grep -c 'on_conflict: replace' $W/rr-replace/restore.yaml | sed 's/^/   on_conflict replace lines: /'
$S apply $W/rr-replace/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply-replace.txt 2>&1; echo "   apply rc=$?"
grep -E '^CHANGED|summary|status' $W/out-apply-replace.txt | sed 's/^/   | /'
echo "   app.conf after replace equals collected: $([ "$(d $D/app.conf)" = "$ORIG" ] && echo yes || echo no)"
$S audit $W/rr-replace/restore.yaml snmige-src "${INV[@]}" > $W/out-audit-replace.txt 2>&1; echo "   audit rc=$?"; grep -E '^summary|^status' $W/out-audit-replace.txt | sed 's/^/   | /'
$S apply $W/rr-replace/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply-replace2.txt 2>&1; echo "   re-apply rc=$? CHANGED=$(grep -c '^CHANGED' $W/out-apply-replace2.txt)"
echo "== 13 .ssh of u1 restored as u3's .ssh (private key permission, owner mapping)"
SSHA=$(tr -d '\r' < $W/out-ssh-dir.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
$S secrets restore-recipe $W/r3/ssh-dir.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-ssh-noperm --recipient "$(cat $W/re.pub)" --expect-sha256 $SSHA --map-path /home/${P}u1=/home/${P}u3 --map-owner ${P}u1=${P}u3 --map-group ${P}u1=${P}u3 > $W/out-rr-ssh-noperm.txt 2>&1; echo "   without --allow-private-keys rc=$?"
show_out $W/out-rr-ssh-noperm.txt
# 13-noperm (Owner #70 §9 B): the private key's refusal line itself, not an inference from the entry count
echo "   OBS 13-noperm recipe entry paths: $(grep -E '^ *path: ' $W/rr-ssh-noperm/restore.yaml 2>/dev/null | sed 's/^ *path: //' | tr -d '"' | tr '\n' ' ')"
grep -o '"path": *"[^"]*"\|"refused": *"[^"]*"' $W/rr-ssh-noperm/restore-report.json 2>/dev/null | sed 's/^/   OBS 13-noperm report> /'
echo "   OBS 13-noperm id_ed25519 in the recipe: $(grep -c 'path: .*/.ssh/id_ed25519\"*$' $W/rr-ssh-noperm/restore.yaml 2>/dev/null || true)"
$S secrets restore-recipe $W/r3/ssh-dir.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-ssh --recipient "$(cat $W/re.pub)" --expect-sha256 $SSHA --allow-private-keys --map-path /home/${P}u1=/home/${P}u3 --map-owner ${P}u1=${P}u3 --map-group ${P}u1=${P}u3 > $W/out-rr-ssh.txt 2>&1; echo "   with --allow-private-keys rc=$?"
show_out $W/out-rr-ssh.txt
$S apply $W/rr-ssh/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply-ssh.txt 2>&1; echo "   apply rc=$?"
grep -E '^CHANGED|summary|status|FAILED' $W/out-apply-ssh.txt | sed 's/^/   | /'
ls -la /home/${P}u3/.ssh 2>&1 | awk 'NR>1{print "   " $1 " " $3 ":" $4 " " $NF}'
echo "   key equal to u1's: $([ "$(d /home/${P}u1/.ssh/id_ed25519)" = "$(d /home/${P}u3/.ssh/id_ed25519 2>/dev/null)" ] && echo yes || echo no)"
ssh -i /home/${P}u1/.ssh/id_ed25519 -o UserKnownHostsFile=$W/kh -o StrictHostKeyChecking=yes -o BatchMode=yes ${P}u3@localhost true < /dev/null > /dev/null 2>&1; echo "   ssh as u3 with the restored authorized_keys rc=$?"
$S audit $W/rr-ssh/restore.yaml snmige-src "${INV[@]}" > $W/out-audit-ssh.txt 2>&1; echo "   audit rc=$?"; grep -E '^summary|^status' $W/out-audit-ssh.txt | sed 's/^/   | /'
$S apply $W/rr-ssh/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply-ssh2.txt 2>&1; echo "   re-apply rc=$? CHANGED=$(grep -c '^CHANGED' $W/out-apply-ssh2.txt)"
