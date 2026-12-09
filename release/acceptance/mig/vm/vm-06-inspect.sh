set -u; source /root/snmige/lib.sh; cd $W
SHA=$(tr -d '\r' < $W/out-tree.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
echo "   expect-sha256 from collection output: $SHA"; echo "$SHA" > $W/r3/tree.sha
echo "== 08a inspect without identity"
$S secrets inspect $W/r3/tree.age 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 08b inspect with the identity (table; never content or hashes)"
$S secrets inspect $W/r3/tree.age --identity $W/col.key > $W/inspect-tree.txt 2>&1; echo "   rc=$?"
sed 's/^/   | /' $W/inspect-tree.txt
echo "== 08c inspect --format json (counts)"
$S secrets inspect $W/r3/tree.age --identity $W/col.key --format json 2>/dev/null | head -c 1500; echo
echo "== 08d inspect with the wrong identity (expect refusal)"
$S secrets inspect $W/r3/tree.age --identity $W/re.key 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 08e truncated artifact (copy, cut in half; expect refusal, no output)"
install -m 0600 /dev/null $W/r3/trunc.age; head -c 8000000 $W/r3/tree.age > $W/r3/trunc.age
$S secrets inspect $W/r3/trunc.age --identity $W/col.key 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
rm -f $W/r3/trunc.age
echo "== 08f MIG-A7 mutated artifact (Owner #70 §9 H: a copy with one bit flipped in the payload)"
# Expected (ADDENDUM-MIG :25 MIG-A7): fails, publishes nothing (exit 5), no
# plaintext temporary file. The pin is the mutated file's own digest, so the
# pin check passes and the decryption itself must detect the change.
install -m 0600 /dev/null $W/r3/mut.age; cat $W/r3/tree.age > $W/r3/mut.age
OFF=$(( $(stat -c %s $W/r3/mut.age) / 2 ))
B=$(dd if=$W/r3/mut.age bs=1 skip=$OFF count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
printf "$(printf '\\%03o' $(( B ^ 1 )))" | dd of=$W/r3/mut.age bs=1 seek=$OFF count=1 conv=notrunc 2>/dev/null
echo "   OBS 08f one bit flipped at the middle offset; same size: $([ "$(stat -c %s $W/r3/mut.age)" = "$(stat -c %s $W/r3/tree.age)" ] && echo yes || echo NO); differs from the original: $(cmp -s $W/r3/tree.age $W/r3/mut.age && echo NO || echo yes)"
MSHA=$(sha256sum < $W/r3/mut.age | cut -c1-64)
touch $W/r3/mut.mark
echo "-- 08f-inspect"
$S secrets inspect $W/r3/mut.age --identity $W/col.key > $W/out-08f-inspect.txt 2>&1; echo "   rc=$?"; show_out $W/out-08f-inspect.txt
echo "-- 08f-restore-recipe (pinned to the mutated digest)"
$S secrets restore-recipe $W/r3/mut.age --identity $W/col.key --target-host snmige-src --output-dir $W/rr-mut --recipient "$(cat $W/re.pub)" --expect-sha256 $MSHA > $W/out-08f-rr.txt 2>&1; echo "   rc=$?"; show_out $W/out-08f-rr.txt
art 08f-rr-mut-output-dir $W/rr-mut
echo "   OBS 08f restore staging directories left: $(ls -d $W/.sinter-restore-staging-* 2>/dev/null | wc -l)"
echo "   OBS 08f files newer than the mark under /tmp /var/tmp $W (excluding the outputs above): $(find /tmp /var/tmp $W -xdev -type f -newer $W/r3/mut.mark ! -name 'out-08f-*' 2>/dev/null | wc -l)"
echo "   OBS 08f files holding the synthetic canary under /tmp /var/tmp $W/rr-mut: $(grep -rlF -- "$(cat $W/canary.txt)" /tmp /var/tmp $W/rr-mut 2>/dev/null | wc -l)"
echo "   EXPECT 08f: inspect and restore-recipe fail (plan: exit 5), nothing written, no staging, no plaintext [ADDENDUM-MIG :25]"
rm -f $W/r3/mut.age $W/r3/mut.mark; rm -rf $W/rr-mut
