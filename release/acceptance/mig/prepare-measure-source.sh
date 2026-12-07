#!/bin/sh
# AC-C01: prepare the source of an ISOLATED measure-only build that admits
# exactly ONE unmeasured environment, without touching any branch:
#
#   prepare-measure-source.sh <repo> <base-commit> <id> <major> <arch> <outdir>
#   e.g. prepare-measure-source.sh . 93dfe2c7... rocky 9 x86_64 <CODEX_TMP>/measure/rocky9-x86_64
#
# * exports <base-commit> with `git archive` (no worktree, no branch, no
#   commit: nothing in the repository changes);
# * adds the tuple to the two measured lists (src/collect.rs
#   COLLECT_MEASURED and src/accounts.rs FENCE_MEASURED_OS) and nothing else;
# * writes measure.patch, SOURCE-SHA256SUMS (every exported file after the
#   patch) and MEASURE-SOURCE.txt (base commit, tuple, patch sha256);
# * verifies by content (check-measure-patch.py trees) that each list is
#   the old list plus the tuple at its end and that every other file is
#   byte-identical.
# The build itself runs in the builder guest of the target OS/arch from
# <outdir>/src; name the binary sinter-MEASURE-ONLY-<id><major>-<arch> and
# record its sha256 with acc_record.py --kind measure-only. Such a binary
# never leaves the test guest and is never published or used as release
# evidence. No CLI option, environment variable or configuration key is
# added: users of a release build cannot widen the gate.
set -eu
[ $# -eq 6 ] || { echo "usage: $0 <repo> <base-commit> <id> <major> <arch> <outdir>" >&2; exit 2; }
repo=$1 base=$2 id=$3 major=$4 arch=$5 out=$6
case "$id" in *[!a-z0-9._-]*|"") echo "bad id" >&2; exit 2;; esac
case "$major" in *[!0-9]*|"") echo "bad major" >&2; exit 2;; esac
case "$arch" in x86_64|aarch64) ;; *) echo "bad arch" >&2; exit 2;; esac
[ ! -e "$out" ] || { echo "$out exists: use a new directory" >&2; exit 2; }
full=$(git -C "$repo" rev-parse --verify "$base^{commit}")
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out/src"
git -C "$repo" archive --format=tar "$full" | tar -xf - -C "$out/src"
cp -R "$out/src" "$out/orig"
tuple="(\"$id\", \"$major\", \"$arch\")"
python3 - "$out/src" "$tuple" <<'PY'
import re, sys
root, tuple_ = sys.argv[1], sys.argv[2]
for rel, name in (("src/collect.rs", "COLLECT_MEASURED"), ("src/accounts.rs", "FENCE_MEASURED_OS")):
    p = f"{root}/{rel}"
    s = open(p, encoding="utf-8").read()
    m = re.search(r"(pub(?:\(crate\))? )?const " + name + r": [^=]+= &\[\n?((?:[^\]]|\n)*?)\];", s)
    if not m:
        sys.exit(f"{rel}: {name} not found in the expected form")
    if tuple_ in m.group(0):
        sys.exit(f"{rel}: {tuple_} is already measured")
    body = m.group(0)
    if "\n" in body:
        new = body[:-2].rstrip() + "\n    " + tuple_ + ",\n];"
        new = re.sub(r"\n\s*\n", "\n", new)
    else:
        new = body[:-2].rstrip().rstrip(",") + ", " + tuple_ + "];"
    s = s.replace(body, new, 1)
    open(p, "w", encoding="utf-8").write(s)
PY
( cd "$out" && diff -ruN orig src > measure.patch || true )
python3 "$here/check-measure-patch.py" trees "$out/orig" "$out/src" "$id" "$major" "$arch" || { echo "refused: the change is not minimal" >&2; exit 1; }
rm -rf "$out/orig"
( cd "$out/src" && find . -type f ! -name '*.orig' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done ) > "$out/SOURCE-SHA256SUMS"
{
  echo "base_commit=$full"
  echo "tuple=$id $major $arch"
  echo "patch_sha256=$(shasum -a 256 "$out/measure.patch" | cut -c1-64)"
  echo "source_sums_sha256=$(shasum -a 256 "$out/SOURCE-SHA256SUMS" | cut -c1-64)"
  echo "kind=measure-only (never release evidence)"
} > "$out/MEASURE-SOURCE.txt"
cat "$out/MEASURE-SOURCE.txt"
