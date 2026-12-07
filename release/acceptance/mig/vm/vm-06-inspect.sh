set -u; source /root/snmige/lib.sh; cd $W
SHA=$(tr -d '\r' < $W/out-tree.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
echo "   expect-sha256 from collection output: $SHA"; echo "$SHA" > $W/r3/tree.sha
echo "== 08a inspect without identity"
$S secrets inspect $W/r3/tree.age 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 08b inspect with the identity (table; never content or hashes)"
$S secrets inspect $W/r3/tree.age --identity $W/col.key > $W/inspect-tree.txt 2>&1; echo "   rc=$?"
sed 's/^/   | /' $W/inspect-tree.txt | head -70
echo "== 08c inspect --format json (counts)"
$S secrets inspect $W/r3/tree.age --identity $W/col.key --format json 2>/dev/null | head -c 1500; echo
echo "== 08d inspect with the wrong identity (expect refusal)"
$S secrets inspect $W/r3/tree.age --identity $W/re.key 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "== 08e truncated artifact (copy, cut in half; expect refusal, no output)"
install -m 0600 /dev/null $W/r3/trunc.age; head -c 8000000 $W/r3/tree.age > $W/r3/trunc.age
$S secrets inspect $W/r3/trunc.age --identity $W/col.key 2>&1 | sed 's/^/   | /' | head -5; echo "   rc=${PIPESTATUS[0]}"
rm -f $W/r3/trunc.age
