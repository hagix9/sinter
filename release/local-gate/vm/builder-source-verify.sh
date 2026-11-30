#!/usr/bin/env bash
# Steps 5 (source transport): extract `git archive RC_COMMIT` on the builder
# and prove its identity before any build. Derived from the v1.5.0
# builder-source-verify-v150.sh; remediation item B-4 (RC_COMMIT and version
# were hard-coded; the derived tree was printed but not compared).
#
# Usage (builder login user):
#   RELV_HOST_CONFIRM=<short host name> builder-source-verify.sh \
#     <RC_COMMIT> <VERSION> <archive.tar> <RC tree hash> <source-sums sha256>
# The last two come from the local side (make-source-archive.sh):
# `git rev-parse RC_COMMIT^{tree}` and the SHA-256 of its per-file sums list.
# Writes ~/sinter-v<VERSION>[-<RELV_BUILD_LABEL>]-build/{src,source-sums-remote.txt}. Exit 0 only
# when the archive commit id, the derived tree, the per-file sums and the
# version all match; 4 otherwise.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

[ $# -eq 5 ] || relv_die 64 "usage: builder-source-verify.sh <RC_COMMIT> <VERSION> <archive.tar> <tree> <sums-sha256>"
RC=$1 V=$2 TAR=$3 TREE=$4 SUMS=$5
relv_hex40 "$RC" || relv_die 64 "RC_COMMIT must be a full 40-character hash"
relv_semver "$V" || relv_die 64 "VERSION must be X.Y.Z"
relv_abspath "$TAR" && [ -f "$TAR" ] || relv_die 64 "archive must be an existing absolute path"
relv_hex40 "$TREE" || relv_die 64 "tree must be a 40-character hash"
relv_hex64 "$SUMS" || relv_die 64 "sums digest must be a 64-character SHA-256"
relv_require_host build nonroot

# Gate revision 2 (Sinter v1.13.0 Stage 2): the build directory comes from
# relv_build_dir (RELV_BUILD_LABEL names a verification build's own directory).
# shellcheck source=relv-remap.sh
. "$here/relv-remap.sh"
relv_build_dir "$V" || relv_die 64 "RELV_BUILD_LABEL is not usable"
W=$RV_W
[ -e "$W" ] && relv_die 4 "$W already exists: one build directory per candidate (remove it only after review)"
mkdir -p "$W/src"

tar_id=$(git get-tar-commit-id < "$TAR") || relv_die 4 "the archive carries no commit id"
relv_log "tar_commit_id=$tar_id"
[ "$tar_id" = "$RC" ] || relv_die 4 "archive commit $tar_id is not RC_COMMIT $RC"
tar xf "$TAR" -C "$W/src"
cd "$W/src"
files=$(find . -type f | wc -l | tr -d ' ')
links=$(find . -type l | wc -l | tr -d ' ')
gits=$(find . -name .git | wc -l | tr -d ' ')
relv_log "files=$files symlinks=$links dirs_git=$gits"
[ "$gits" = 0 ] || relv_die 4 "the archive contains .git"
[ ! -e target ] || relv_die 4 "the archive contains target/"

find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > ../source-sums-remote.txt
got=$(sha256sum ../source-sums-remote.txt | cut -d' ' -f1)
relv_log "source sums: $(wc -l < ../source-sums-remote.txt | tr -d ' ') files, sha256 $got"
[ "$got" = "$SUMS" ] || relv_die 4 "per-file sums differ from the local extraction ($got != $SUMS)"

chk=$(mktemp -d)
trap 'rm -rf "$chk"' EXIT
cp -a "$W/src/." "$chk/"
derived=$(cd "$chk" && git init -q . && git add -A -f . && git write-tree)
rm -rf "$chk"
relv_log "derived_tree=$derived"
[ "$derived" = "$TREE" ] || relv_die 4 "derived tree $derived is not RC_COMMIT^{tree} $TREE"

cv=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
lv=$(grep -A1 '^name = "sinter"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')
relv_log "Cargo.toml version=$cv Cargo.lock sinter=$lv"
[ "$cv" = "$V" ] && [ "$lv" = "$V" ] || relv_die 4 "version is not $V"
relv_log "source identity confirmed for $RC ($V)"
