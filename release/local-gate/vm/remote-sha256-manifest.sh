#!/usr/bin/env bash
# B-10 (VM side): write the SHA-256 manifest of evidence files, computed on
# the VM before collection, so the local side can prove that what it received
# is what the VM produced.
#
# Usage: remote-sha256-manifest.sh <base dir> <relative file>... > manifest
# Output lines: "<sha256>  <relative path>", in argument order. Every path
# must be relative, inside the base directory, a regular file, and free of
# "..", spaces and shell metacharacters.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: remote-sha256-manifest.sh <base> <file>..." >&2; exit 64; }
BASE=$1
shift
cd "$BASE" || exit 64
for f in "$@"; do
  printf '%s' "$f" | grep -Eq '^[A-Za-z0-9._-][A-Za-z0-9._/-]*$' || { echo "refused path: $f" >&2; exit 64; }
  case "/$f/" in */../* | */./*) echo "refused path: $f" >&2; exit 64 ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] || { echo "not a regular file: $f" >&2; exit 4; }
  printf '%s  %s\n' "$(sha256sum -- "$f" | cut -d' ' -f1)" "$f"
done
