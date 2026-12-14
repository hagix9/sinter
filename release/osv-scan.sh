#!/usr/bin/env bash
# Dependency advisory scan: the single list of scanned lockfiles, shared by
# .github/workflows/advisories.yml and the `advisories` step of
# release/verify-local.sh, so the hosted and the local check cannot drift
# apart (V19-SEC-03).
#
# Usage (from the repository root):
#   release/osv-scan.sh OSV_SCANNER_BINARY
#   release/osv-scan.sh --list
#
# Each lockfile uses the osv-scanner.toml in its own directory (exceptions
# with an exclusive ignoreUntil date). The scanner's exit status is the only
# verdict: 0 nothing found; 1 an advisory was found or an exception expired;
# anything else a scanner or data error (no security conclusion). The output
# is never parsed: on a network or data failure the summary can still say
# "0 known vulnerabilities".
set -euo pipefail

LOCKFILES=(Cargo.lock gateway/Cargo.lock docs-site/package-lock.json)
WANT_VERSION="2.6.0"

usage() { echo "usage: release/osv-scan.sh OSV_SCANNER_BINARY | --list" >&2; exit 2; }

[ $# -eq 1 ] || usage
if [ "$1" = "--list" ]; then
  printf '%s\n' "${LOCKFILES[@]}"
  exit 0
fi
case "$1" in -*) usage ;; esac
bin="$1"
cd "$(git rev-parse --show-toplevel)"

if [ ! -x "$bin" ]; then
  echo "osv-scanner binary not found or not executable: $bin" >&2
  exit 2
fi
version="$("$bin" --version 2>&1)" || version=""
if ! printf '%s\n' "$version" | grep -qx "osv-scanner version: $WANT_VERSION"; then
  echo "osv-scanner is not version $WANT_VERSION" >&2
  exit 2
fi
args=()
for f in "${LOCKFILES[@]}"; do
  # A missing lockfile is an error, never a silently smaller scan.
  if [ ! -f "$f" ]; then
    echo "lockfile missing: $f" >&2
    exit 2
  fi
  args+=(--lockfile "$f")
done
status=0
"$bin" scan source "${args[@]}" || status=$?
if [ "$status" -ne 0 ]; then
  echo "osv-scanner exited with status $status (1: advisory found or exception expired; other: scanner or data error, no security conclusion)" >&2
  exit 1
fi
echo "osv-scanner $WANT_VERSION: no advisory in ${LOCKFILES[*]}"
