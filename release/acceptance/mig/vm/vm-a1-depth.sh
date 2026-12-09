set -u; source /root/snmige/lib.sh; cd $W
# MIG-A1 depth 16 / 17 (OD-R2-1, Owner #63, 2026-12-09). Root in ONE disposable
# guest, after vm-setup.sh (driver: run-mig-e2e.sh --steps a1). Needs a build
# whose COLLECT_MEASURED admits this environment (measure-only or formal RC,
# ADDENDUM-MIG-R1 :9, ADDENDUM-ACCPREP §2.2); on any other build the gate
# refusal is printed and nothing else of MIG-A1 can be observed.
# Synthetic data only (prefix snmige); never prints a key, hash or file
# content. Every fixture this script creates is removed by its own trap.
# Prints observations labelled with case id, expected text and doc:line;
# never a verdict (the reviewer records it with lib/acc_record.py).
#
# Expected values (source of truth):
#   ADDENDUM-MIG :19   MIG-A1 "深さ 16/17" -> "期待どおりの終了コード、成果物の内容が
#                      inspect の表と一致"
#   design migration-collect-restore.md :151  depth 17 -> the root is refused
#                      as a whole (exit 4, nothing of it used, depth_exceeded)
#   design :1023       depth below a root: 16 accepted
#   design :799-803    exit 4 (a): preflight refusal after contact, nothing
#                      read, nothing published
#   design :1162       13.1: depth 16 accepted, 17 root refused (depth_exceeded)
# Depth is find's %d (root = 0), design :151. Unit test of the same shape:
#   src/collect_tests.rs:920 (17 entries accepted, f17 refuses with Plan=4).
# Product interfaces: discover --secrets encrypt --include-secret
#   --secret-purpose --recipient --secrets-output (src/main.rs:204-235);
#   secrets inspect FILE --identity (vm-06-inspect.sh).
os_supported || { echo "ABORT: unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"; exit 3; }
A1=/srv/${P}2e-a1; O=$W/a1
T=900   # bounded: per sinter call (seconds)
cleanup() { rm -rf -- "$A1" "$O"; echo "   (trap) removed $A1 $O: left $(ls -d $A1 $O 2>/dev/null | wc -l)"; }
[ -e $A1 ] && { echo "ABORT: $A1 exists before the test"; exit 3; }
[ -e $O ] && { echo "ABORT: $O exists before the test"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $O
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")
# tcol NAME [discover args...]: col() of lib.sh with a bounded run time.
tcol() { local name=$1; shift
  local cmd="$S discover $(printf '%q ' "${CONN[@]}" "$@"); echo SINTER_EXIT=\$?"
  printf 'yes\n%s\n' "$TAILC" | timeout -k 10 $T script -qc "$cmd" /dev/null > $W/out-$name.txt 2>&1; local trc=$?
  local rc=$(tr -d '\r' < $W/out-$name.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
  echo "-- case $name: rc=${rc:-none} (timeout wrapper rc=$trc; 124 = timed out)"
  tr -d '\r' < $W/out-$name.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -v '^$' | sed 's/^/   | /' | head -${LINES_MAX:-30}; }
expect() { echo "   EXPECT $1: $2 [$3]"; }

echo "== A1 trees (synthetic; depth = find %d below the root)"
mk() { # mk ROOT MAXDIR FILEDEPTHS...: dirs d1..dMAXDIR, a file f<n>.txt at each listed depth n
  local r=$1 n=$2; shift 2; local p=$r i
  mkdir -p $r
  for i in $(seq 1 $n); do p=$p/d$i; mkdir $p; done
  for i in "$@"; do p=$r; local j; for j in $(seq 1 $((i - 1))); do p=$p/d$j; done; printf 'snmige-a1 synthetic depth %s\n' $i > $p/f$i.txt; done; }
mk $A1/deep16 16 16           # d1..d16 (d16 at depth 16), d1/../d15/f16.txt at depth 16
mk $A1/deep17 16 16 17        # same + d1/../d16/f17.txt at depth 17
chown -R root:root $A1; chmod -R go-w $A1
for r in deep16 deep17; do
  echo "   $r: entries $(find $A1/$r | wc -l), max depth $(find $A1/$r -printf '%d\n' | sort -n | tail -1)"
done

echo "== A1-D16 depth 16 accepted"
expect A1-D16 "exit 0 (depth 16 accepted); artifact published; inspect table lists every entry of the tree" "ADDENDUM-MIG :19; design :1023, :1162"
LINES_MAX=20 tcol a1-d16 "${PRE[@]}" --include-secret $A1/deep16 --secrets-output $O/d16.age
echo "   artifact present: $(ls $O/d16.age 2>/dev/null | wc -l); temp files in $O: $(ls -a $O | grep -c '^\.sinter-tmp-')"
if [ -f $O/d16.age ]; then
  timeout -k 10 $T $S secrets inspect $O/d16.age --identity $W/col.key > $W/out-a1-inspect.txt 2>&1; echo "   inspect rc=$?"
  sed 's/^/   | /' $W/out-a1-inspect.txt | head -60
  echo "-- inspect table vs the tree (each path of find must appear in the inspect output)"
  miss=0; n=0
  while IFS= read -r p; do n=$((n+1)); grep -qF -- "$p" $W/out-a1-inspect.txt || { miss=$((miss+1)); echo "   not in inspect: $p"; }; done < <(find $A1/deep16 | sort)
  echo "   OBS A1-D16 tree entries=$n missing-from-inspect=$miss (expected 0 missing; ADDENDUM-MIG :19)"
  timeout -k 10 $T $S secrets inspect $O/d16.age --identity $W/col.key --format json 2>/dev/null | head -c 1200; echo
fi

echo "== A1-D17 depth 17 refuses the root"
expect A1-D17 "exit 4, reason depth_exceeded, the root refused as a whole, nothing published" "design :151, :799-803, :1162; ADDENDUM-MIG :19"
LINES_MAX=20 tcol a1-d17 "${PRE[@]}" --include-secret $A1/deep17 --secrets-output $O/d17.age
echo "   OBS A1-D17 depth_exceeded lines: $(grep -c depth_exceeded $W/out-a1-d17.txt); artifact present: $(ls $O/d17.age* 2>/dev/null | wc -l); temp files: $(ls -a $O | grep -c '^\.sinter-tmp-')"

echo "== A1-D17M depth-17 root together with a valid root (whole-run outcome)"
expect A1-D17M "exit 4 (preflight refusal after contact: nothing read, nothing published); the plan has no explicit rule for a mixed run: reviewer decides" "design :151, :799-803; ADDENDUM-MIG :19"
LINES_MAX=20 tcol a1-d17m "${PRE[@]}" --include-secret $A1/deep16 --include-secret $A1/deep17 --secrets-output $O/d17m.age
echo "   OBS A1-D17M artifact present: $(ls $O/d17m.age* 2>/dev/null | wc -l); temp files: $(ls -a $O | grep -c '^\.sinter-tmp-')"
echo "== A1 artifacts (ciphertext only; removed by the trap)"
ls -la $O | awk 'NR>1{print "   " $1 " " $5 " " $NF}'
echo "A1_DONE"
