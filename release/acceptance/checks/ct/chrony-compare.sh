#!/bin/sh
# Compare two chrony-state.sh records (CT-12: restore must equal the
# before-state). Every key except "volatile.*" must be equal.
#   sh chrony-compare.sh before.state after.state
# Exit 0: equal (RESTORED). 1: differences (listed, values shown as they
# are recorded: digests, modes, states; no file content). 2: usage error.
set -u
[ $# -eq 2 ] && [ -r "$1" ] && [ -r "$2" ] || { echo "usage: chrony-compare.sh BEFORE AFTER" >&2; exit 2; }
LC_ALL=C
export LC_ALL
for f in "$1" "$2"; do
  for k in os.id file.exists unit.active unit.enabled pkg.chrony; do
    grep -q "^$k=." "$f" || { echo "$f: not a complete chrony-state.sh record ($k missing or empty)" >&2; exit 2; }
  done
done
a=$(mktemp) || exit 2
b=$(mktemp) || { rm -f -- "$a"; exit 2; }
trap 'rm -f -- "$a" "$b"' EXIT
grep -v '^volatile\.' "$1" | sort > "$a"
grep -v '^volatile\.' "$2" | sort > "$b"
if diff -u "$a" "$b" >/dev/null; then
  echo "RESTORED: all non-volatile keys equal ($(wc -l < "$a" | tr -d ' ') keys)"
  exit 0
fi
echo "DIFFERENT:"
diff "$a" "$b" | grep '^[<>]'
exit 1
