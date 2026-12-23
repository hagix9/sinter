#!/usr/bin/env bash
# Runs the integration tests that need a trusted temporary directory
# (tests/plugin_cli.rs, tests/plugin_quickstart_docs.rs) so that they cannot return early (v1.18.0 R0, INFO-6).
#
# Those tests show the positive plugin-root cases only where every ancestor
# of the temporary directory is owned by root or the current user and not
# group/other writable unless sticky (DESIGN §38.5). Under any other TMPDIR
# (for example a directory on an external volume) they print "not trusted
# here; skipped" and pass, so a macOS run there does not detect a regression
# in them. This script makes a fresh directory below a trusted base, checks
# its ancestors, and runs the tests with SINTER_TEST_REQUIRE_TRUSTED_TMPDIR=1,
# which turns any remaining skip into a failure.
#
# Usage (from the repository root):
#   release/test-trusted-tmpdir.sh [BASE]
# BASE defaults to $SINTER_TRUSTED_TMP_BASE, else /private/tmp on macOS and
# /tmp elsewhere. The script removes only the directory it created.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

[ $# -le 1 ] || { echo "usage: release/test-trusted-tmpdir.sh [BASE]" >&2; exit 2; }
base="${1:-${SINTER_TRUSTED_TMP_BASE:-}}"
if [ -z "$base" ]; then
  if [ "$(uname -s)" = Darwin ]; then base=/private/tmp; else base=/tmp; fi
fi
[ -d "$base" ] || { echo "base directory does not exist: $base" >&2; exit 2; }

dir="$(mktemp -d "$base/sinter-trusted.XXXXXX")"
case "$dir" in "$base"/sinter-trusted.*) ;; *) echo "unexpected mktemp result" >&2; exit 2 ;; esac
cleanup() { rm -rf -- "$dir"; }
trap cleanup EXIT
chmod 700 "$dir"

# The same rule as the tests: every ancestor owned by root or by us, and not
# group/other writable unless sticky.
me="$(id -u)"
a="$(cd "$dir" && pwd -P)"
while [ "$a" != "/" ]; do
  a="$(dirname "$a")"
  if [ "$(uname -s)" = Darwin ]; then
    read -r uid mode < <(stat -f '%u %p' "$a")   # %p keeps the sticky bit
  else
    read -r uid mode < <(stat -c '%u %a' "$a")
  fi
  m=$((8#$mode & 8#7777))
  if [ "$uid" != 0 ] && [ "$uid" != "$me" ]; then
    echo "not trusted: $a (owner $uid)" >&2; exit 2
  fi
  if [ $((m & 8#022)) != 0 ] && [ $((m & 8#1000)) = 0 ]; then
    echo "not trusted: $a (mode $mode)" >&2; exit 2
  fi
done

echo "trusted TMPDIR: $dir"
TMPDIR="$dir" SINTER_TEST_REQUIRE_TRUSTED_TMPDIR=1 cargo test --locked --test plugin_cli --test plugin_quickstart_docs
