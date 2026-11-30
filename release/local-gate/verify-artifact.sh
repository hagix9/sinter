#!/bin/bash
# Local builder (release/local-gate): controller-side verification of the
# collected build evidence (RELEASE.md "Archive verification" and "Checksums"),
# after the transfer: SHA256SUMS, the archive listing (expected members only,
# no absolute or `..` path, mode 755 on sinter), a fresh extraction whose
# executable has the frozen SHA-256, the documentation files byte-identical to
# the commit, the recorded version and ABI verdict.
#   verify-artifact.sh <build-evidence dir> <VERSION> <repo> <commit>
# Exit 0 = every check passed; 1 = a check failed; 64 = usage.
set -u
[ $# -eq 4 ] || { echo "usage: verify-artifact.sh <dir> <VERSION> <repo> <commit>"; exit 64; }
D=$1 V=$2 REPO=$(cd "$3" 2> /dev/null && pwd) C=$4
[ -n "$REPO" ] || { echo "repository not found"; exit 64; }
N=sinter-v$V-linux-x86_64
T=$N.tar.gz
fail=0
bad() { echo "FAIL $*"; fail=1; }
cd "$D" || exit 64
sha() { shasum -a 256 "$@"; }
[ "$(cat SHA256SUMS)" = "$(sha "$T" | sed 's/ \*/  /')" ] && echo "SHA256SUMS: exactly one entry, $T" || bad "SHA256SUMS does not hold exactly the tarball"
sha -c SHA256SUMS > /dev/null && echo "SHA256SUMS verified" || bad "SHA256SUMS verification"
frozen=$(sed -n 1p binary.sha256 | cut -d' ' -f1)
fresh_vm=$(sed -n 's/^fresh_extraction_sha256=//p' binary.sha256)
printf '%s' "$frozen" | grep -Eq '^[0-9a-f]{64}$' || bad "no frozen executable SHA-256"
[ -n "$frozen" ] && [ "$frozen" = "$fresh_vm" ] && echo "builder fresh extraction == frozen" || bad "the builder's fresh extraction differs from the frozen executable"
want=$(printf '%s\n' "$N/" "$N/LICENSE-APACHE" "$N/LICENSE-MIT" "$N/README.ja.md" "$N/README.md" "$N/sinter" | LC_ALL=C sort)
got=$(tar tzf "$T" | LC_ALL=C sort)
[ "$got" = "$want" ] && echo "members: exactly the expected 6 entries" || bad "unexpected members: $(printf '%s' "$got" | tr '\n' ' ')"
L=$(tar tzf "$T") && [ -n "$L" ] || bad "the archive cannot be listed"
printf '%s\n' "$L" | grep -Eq '^/|(^|/)\.\.(/|$)' && bad "absolute or .. path" || echo "no absolute or .. path"
tar tzvf "$T" | awk -v n="$N/sinter" '$NF == n {print $1}' | grep -qx -- '-rwxr-xr-x' && echo "sinter mode -rwxr-xr-x" || bad "sinter is not mode 755"
LV=$(tar tzvf "$T") && [ -n "$LV" ] && [ "$(printf '%s\n' "$LV" | grep -cvE '^[-d]')" = 0 ] && echo "only regular files and directories" || bad "non-regular member"
x=$(mktemp -d "${TMPDIR:-/tmp}/lg-verify.XXXXXX") || exit 1
trap 'rm -rf "$x"' EXIT
tar xzf "$T" -C "$x" || bad "extraction"
ex=$(sha "$x/$N/sinter" | cut -d' ' -f1)
echo "extracted executable sha256=$ex"
[ -n "$ex" ] && [ "$ex" = "$frozen" ] && echo "fresh extraction (controller) == frozen executable" || bad "extracted executable differs from the frozen one"
for f in README.md README.ja.md LICENSE-MIT LICENSE-APACHE; do
  git -C "$REPO" show "$C:$f" | cmp -s - "$x/$N/$f" && echo "$f == $C:$f" || bad "$f differs from the commit"
done
echo "file: $(file -b "$x/$N/sinter")"
file -b "$x/$N/sinter" | grep -q 'ELF 64-bit LSB.*x86-64' || bad "not an x86-64 ELF"
[ "$(cat version.txt)" = "sinter $V" ] && echo "version.txt: sinter $V" || bad "version.txt is not 'sinter $V'"
grep -qx 'abi_verdict=OK' abi.txt && echo "abi_verdict=OK" || bad "ABI verdict is not OK"
echo "tarball: $T $(stat -f %z "$T" 2> /dev/null || stat -c %s "$T") bytes sha256=$(sha "$T" | cut -d' ' -f1)"
[ "$fail" = 0 ] && echo "VERIFY-ARTIFACT OK" || echo "VERIFY-ARTIFACT FAIL"
exit "$fail"
