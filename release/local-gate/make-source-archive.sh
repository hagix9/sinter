#!/usr/bin/env bash
# Local side of B-4: create `git archive RC_COMMIT` and the values the builder
# compares against (RC tree, SHA-256 of the per-file sums of a local
# extraction, RELEASE.md: sort with LC_ALL=C). Read-only on the repository.
#
# Usage: make-source-archive.sh <repo> <RC_COMMIT> <outdir>
# Writes <outdir>/sinter-<RC>.tar, source-sums-local.txt and identity.txt.
set -euo pipefail
[ $# -eq 3 ] || { echo "usage: make-source-archive.sh <repo> <RC_COMMIT> <outdir>" >&2; exit 64; }
REPO=$1 RC=$2 OUT=$3
case $OUT in /*) ;; *) OUT=$PWD/$OUT ;; esac   # `git -C <repo> archive -o` resolves a relative path below <repo>
printf '%s' "$RC" | grep -Eq '^[0-9a-f]{40}$' || { echo "RC_COMMIT must be a full 40-character hash" >&2; exit 64; }
[ -d "$OUT" ] && [ -z "$(ls -A "$OUT")" ] || { echo "outdir must be an existing empty directory" >&2; exit 64; }
sha() { if command -v sha256sum > /dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

[ "$(git -C "$REPO" cat-file -t "$RC" 2> /dev/null)" = commit ] || { echo "$RC is not a commit in $REPO" >&2; exit 4; }
tree=$(git -C "$REPO" rev-parse "$RC^{tree}")
git -C "$REPO" archive "$RC" -o "$OUT/sinter-$RC.tar"
x=$(mktemp -d)
trap 'rm -rf "$x"' EXIT
tar xf "$OUT/sinter-$RC.tar" -C "$x"
if command -v sha256sum > /dev/null 2>&1; then set -- sha256sum; else set -- shasum -a 256; fi
(cd "$x" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 "$@") > "$OUT/source-sums-local.txt"
rm -rf "$x"
{
  echo "rc_commit=$RC"
  echo "rc_tree=$tree"
  echo "archive_sha256=$(sha "$OUT/sinter-$RC.tar" | cut -d' ' -f1)"
  echo "source_sums_sha256=$(sha "$OUT/source-sums-local.txt" | cut -d' ' -f1)"
  echo "files=$(wc -l < "$OUT/source-sums-local.txt" | tr -d ' ')"
} > "$OUT/identity.txt"
cat "$OUT/identity.txt"
