#!/bin/bash
# Local gate (release/local-gate): the clean checkout of RC_COMMIT for the
# gate, with the source identity proof of RELEASE.md Steps 5-6 applied to it.
# Run as root after the post-reboot check.
#   gate-checkout.sh <opt dir> <RC_COMMIT> <RC tree> <source-sums sha256> <checkout dir>
# 1 clones <opt>/rc.bundle as the gate user into <checkout dir> and detaches at
#   RC_COMMIT; HEAD, HEAD^{tree}, a clean status and git fsck are checked;
# 2 the per-file SHA-256 list of the checkout (without .git, LC_ALL=C order)
#   and of a fresh extraction of <opt>/sinter-<RC>.tar (`git archive RC`) must
#   both have the SHA-256 the controller computed from its own local
#   extraction (make-source-archive.sh). Exit 0 = identical; 4 = differs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/relv-host-lib.sh"
[ $# -eq 5 ] || relv_die 64 "usage: gate-checkout.sh <opt> <RC> <tree> <sums-sha256> <checkout>"
OPT=$1 RC=$2 TREE=$3 SUMS=$4 WK=$5
relv_abspath "$OPT" && relv_abspath "$WK" || relv_die 64 "plain absolute paths required"
relv_hex40 "$RC" && relv_hex40 "$TREE" && relv_hex64 "$SUMS" || relv_die 64 "hashes required"
relv_require_host gate root
[ ! -e "$WK" ] || relv_die 4 "$WK already exists: one checkout per run"
G() { sudo -n -u sinter -H git "$@"; }
cd /
G clone -q "$OPT/rc.bundle" "$WK"
G -C "$WK" checkout -q --detach "$RC"
head=$(G -C "$WK" rev-parse HEAD); tree=$(G -C "$WK" rev-parse 'HEAD^{tree}')
[ "$head" = "$RC" ] || relv_die 4 "HEAD $head is not RC_COMMIT"
[ "$tree" = "$TREE" ] || relv_die 4 "tree $tree is not the RC tree"
[ -z "$(G -C "$WK" status --short)" ] || relv_die 4 "the checkout is not clean"
G -C "$WK" fsck --full --strict --no-progress
relv_log "CHECKOUT-OK $head tree=$tree parent=$(G -C "$WK" rev-parse 'HEAD^' 2> /dev/null || echo none) fsck=ok"
wsum=$(cd "$WK" && find . -path ./.git -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
x=$(mktemp -d /var/tmp/lg-archive.XXXXXX)
trap 'rm -rf "$x"' EXIT
[ "$(git get-tar-commit-id < "$OPT/sinter-$RC.tar")" = "$RC" ] || relv_die 4 "the archive commit id is not RC_COMMIT"
tar -xf "$OPT/sinter-$RC.tar" -C "$x"
asum=$(cd "$x" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
files=$(cd "$x" && find . -type f | wc -l | tr -d ' ')
relv_log "source sums: expected=$SUMS checkout=$wsum archive=$asum files=$files"
[ "$wsum" = "$SUMS" ] || relv_die 4 "the checkout's per-file sums differ from the local git archive extraction"
[ "$asum" = "$SUMS" ] || relv_die 4 "the archive's per-file sums differ from the local extraction"
relv_log "IDENTITY-OK checkout == git archive $RC (per-file SHA-256, $files files)"
