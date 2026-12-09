set -u; source /root/snmige/lib.sh; cd $W
SHA=$(cat $W/r3/tree.sha)
echo "== 09a restore-recipe without a pin (expect 2)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-nopin --recipient "$(cat $W/re.pub)" 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"; art 09a-rr-nopin $W/rr-nopin
echo "== 09b restore-recipe with a wrong pin (expect 2)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-badpin --recipient "$(cat $W/re.pub)" --expect-sha256 $(printf '0%.0s' {1..64}) 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"; art 09b-rr-badpin $W/rr-badpin
echo "== 09c restore-recipe with a recipient outside the allow-list (expect 2)"
$S secrets keygen -o $W/stranger.key 2>/dev/null
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-stranger --recipient "$($S secrets keygen -y $W/stranger.key)" --expect-sha256 $SHA 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"; art 09c-rr-stranger $W/rr-stranger
echo "   OBS 09c restore staging directories left beside the output: $(ls -d $W/.sinter-restore-staging-* 2>/dev/null | wc -l)"
echo "== 09d restore-recipe mapped to /srv/snmige2e-restored (refuse on conflict)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-mapped --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA --map-path /srv/snmige2e=/srv/snmige2e-restored > $W/out-rr-mapped.txt 2>&1; echo "   rc=$?"
sed 's/^/   | /' $W/out-rr-mapped.txt
ls -la $W/rr-mapped $W/rr-mapped/secrets 2>&1 | awk '{print "   " $1 " " $5 " " $NF}'
echo "== recipe (head; secret values are references only)"
sed -n 1,80p $W/rr-mapped/restore.yaml | sed 's/^/   > /'
