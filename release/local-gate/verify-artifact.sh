#!/bin/bash
# Local builder (release/local-gate): controller-side verification of the
# collected build evidence (RELEASE.md "Archive verification" and "Checksums"),
# after the transfer: SHA256SUMS, the archive listing (expected members only,
# no absolute or `..` path, mode 755 on sinter), a fresh extraction whose
# executable has the frozen SHA-256, the documentation files byte-identical to
# the commit, the recorded version and ABI verdict. #86 L-1: the archive also
# holds the third-party license documents of release/third-party/, equal to the
# commit, generated from the commit's Cargo.lock and policy.json, free of
# secrets; no other member is accepted. #87 M-01: nothing is extracted unless
# the SHA256SUMS, listing, path, type and mode pre-checks have all passed (the
# member table is read without extracting); a failed pre-check ends the run.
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
pre=0
prebad() { bad "$@"; pre=1; }  # a failed archive pre-check: the archive is never extracted
[ "$(cat SHA256SUMS)" = "$(sha "$T" | sed 's/ \*/  /')" ] && echo "SHA256SUMS: exactly one entry, $T" || prebad "SHA256SUMS does not hold exactly the tarball"
sha -c SHA256SUMS > /dev/null && echo "SHA256SUMS verified" || prebad "SHA256SUMS verification"
frozen=$(sed -n 1p binary.sha256 | cut -d' ' -f1)
fresh_vm=$(sed -n 's/^fresh_extraction_sha256=//p' binary.sha256)
printf '%s' "$frozen" | grep -Eq '^[0-9a-f]{64}$' || prebad "no frozen executable SHA-256"
[ -n "$frozen" ] && [ "$frozen" = "$fresh_vm" ] && echo "builder fresh extraction == frozen" || prebad "the builder's fresh extraction differs from the frozen executable"
[ "$(cat version.txt)" = "sinter $V" ] && echo "version.txt: sinter $V" || bad "version.txt is not 'sinter $V'"
grep -qx 'abi_verdict=OK' abi.txt && echo "abi_verdict=OK" || bad "ABI verdict is not OK"
# The member table, read without extracting (#87 M-01): exactly the 8 entries, each once, the top
# directory a directory and every other entry a regular file (no symlink, hard link, device, FIFO,
# sparse or continuation member), no absolute or .. path, sinter mode 755, documents mode 644.
python3 - "$T" "$N" <<'PYCHECK' || prebad "archive member table"
import sys, tarfile
t, n = sys.argv[1], sys.argv[2]
files = ["LICENSE-APACHE", "LICENSE-MIT", "README.ja.md", "README.md", "sinter",
         "THIRD-PARTY-LICENSES", "THIRD-PARTY-LICENSES-rust-std.html"]
want = {n: "dir"}
want.update({n + "/" + f: "file" for f in files})
try:
    with tarfile.open(t, "r:gz") as tf:
        ms = tf.getmembers()
except Exception as e:  # a listing failure is a refusal
    print("FAIL the archive member table cannot be read (%s)" % type(e).__name__)
    sys.exit(1)
ok, seen = True, {}
for m in ms:
    name = m.name[:-1] if m.isdir() and m.name.endswith("/") else m.name
    if m.name.startswith("/") or ".." in m.name.split("/"):
        print("FAIL absolute or .. path: %r" % m.name); ok = False; continue
    seen[name] = seen.get(name, 0) + 1
    if seen[name] > 1:
        print("FAIL duplicate member: %r" % m.name); ok = False
    kind = want.get(name)
    if kind is None:
        print("FAIL unexpected member: %r" % m.name); ok = False
    elif kind == "dir" and m.type != tarfile.DIRTYPE:
        print("FAIL %s is not a directory (type %r)" % (name, m.type)); ok = False
    elif kind == "file" and m.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
        print("FAIL %s is not a regular file (type %r)" % (name, m.type)); ok = False
    elif name == n + "/sinter" and m.mode & 0o7777 != 0o755:
        print("FAIL sinter mode %o, not 755" % (m.mode & 0o7777)); ok = False
    elif kind == "file" and name != n + "/sinter" and m.mode & 0o7777 != 0o644:
        print("FAIL %s mode %o, not 644" % (name, m.mode & 0o7777)); ok = False
for name in sorted(set(want) - set(seen)):
    print("FAIL missing member: %s" % name); ok = False
if ok:
    print("member table: exactly the 8 expected entries, directory + regular files, no link or special member, modes ok")
sys.exit(0 if ok else 1)
PYCHECK
want=$(printf '%s\n' "$N/" "$N/LICENSE-APACHE" "$N/LICENSE-MIT" "$N/README.ja.md" "$N/README.md" "$N/sinter" \
  "$N/THIRD-PARTY-LICENSES" "$N/THIRD-PARTY-LICENSES-rust-std.html" | LC_ALL=C sort)
if L=$(tar tzf "$T") && [ -n "$L" ]; then
  [ "$(printf '%s\n' "$L" | LC_ALL=C sort)" = "$want" ] && echo "members: exactly the expected 8 entries" ||
    prebad "unexpected members: $(printf '%s' "$L" | tr '\n' ' ')"
  printf '%s\n' "$L" | grep -Eq '^/|(^|/)\.\.(/|$)' && prebad "absolute or .. path" || echo "no absolute or .. path"
else
  prebad "the archive cannot be listed"
fi
LV=$(tar tzvf "$T") && [ -n "$LV" ] || prebad "the archive cannot be listed verbosely"
printf '%s\n' "$LV" | awk -v n="$N/sinter" '$NF == n {print $1}' | grep -qx -- '-rwxr-xr-x' && echo "sinter mode -rwxr-xr-x" || prebad "sinter is not mode 755"
[ -n "$LV" ] && [ "$(printf '%s\n' "$LV" | grep -cvE '^[-d]')" = 0 ] && echo "only regular files and directories" || prebad "non-regular member"
if [ "$pre" != 0 ]; then
  echo "EXTRACTION REFUSED: an archive pre-check failed; nothing was extracted"
  echo "VERIFY-ARTIFACT FAIL"
  exit 1
fi
x=$(mktemp -d "${TMPDIR:-/tmp}/lg-verify.XXXXXX") || exit 1
trap 'rm -rf "$x"' EXIT
tar xzf "$T" -C "$x" -- "$N/" "$N/LICENSE-APACHE" "$N/LICENSE-MIT" "$N/README.ja.md" "$N/README.md" "$N/sinter" \
  "$N/THIRD-PARTY-LICENSES" "$N/THIRD-PARTY-LICENSES-rust-std.html" || bad "extraction"
ex=$(sha "$x/$N/sinter" | cut -d' ' -f1)
echo "extracted executable sha256=$ex"
[ -n "$ex" ] && [ "$ex" = "$frozen" ] && echo "fresh extraction (controller) == frozen executable" || bad "extracted executable differs from the frozen one"
for f in README.md README.ja.md LICENSE-MIT LICENSE-APACHE; do
  git -C "$REPO" show "$C:$f" | cmp -s - "$x/$N/$f" && echo "$f == $C:$f" || bad "$f differs from the commit"
done
for f in THIRD-PARTY-LICENSES THIRD-PARTY-LICENSES-rust-std.html; do
  [ -s "$x/$N/$f" ] || bad "$f is empty or missing"
  git -C "$REPO" show "$C:release/third-party/$f" | cmp -s - "$x/$N/$f" && echo "$f == $C:release/third-party/$f" ||
    bad "$f differs from the commit"
done
# The document names the inputs it was generated from; they must be this commit's
# (release/verify-local.sh step third-party regenerates it from them).
h=$(git -C "$REPO" show "$C:Cargo.lock" | python3 "$REPO/release/third-party/gen_third_party.py" --lock-digest -)
grep -qxF "  Cargo.lock sha256 $h (without the sinter version line)" "$x/$N/THIRD-PARTY-LICENSES" &&
  echo "THIRD-PARTY-LICENSES names $C:Cargo.lock" || bad "THIRD-PARTY-LICENSES was not generated from $C:Cargo.lock"
h=$(git -C "$REPO" show "$C:release/third-party/policy.json" | shasum -a 256 | cut -d' ' -f1)
grep -qxF "  policy.json sha256 $h" "$x/$N/THIRD-PARTY-LICENSES" &&
  echo "THIRD-PARTY-LICENSES names $C:release/third-party/policy.json" ||
  bad "THIRD-PARTY-LICENSES was not generated from $C:release/third-party/policy.json"
s=$(grep -l -E 'BEGIN [A-Z ]*PRIVATE KEY|tunnel_[0-9a-f]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}' \
  "$x/$N/README.md" "$x/$N/README.ja.md" "$x/$N/LICENSE-MIT" "$x/$N/LICENSE-APACHE" \
  "$x/$N/THIRD-PARTY-LICENSES" "$x/$N/THIRD-PARTY-LICENSES-rust-std.html" 2> /dev/null | wc -l | tr -d ' ')
[ "$s" = 0 ] && echo "no secret pattern in the documents" || bad "secret pattern in $s document(s)"
echo "file: $(file -b "$x/$N/sinter")"
file -b "$x/$N/sinter" | grep -q 'ELF 64-bit LSB.*x86-64' || bad "not an x86-64 ELF"
echo "tarball: $T $(stat -f %z "$T" 2> /dev/null || stat -c %s "$T") bytes sha256=$(sha "$T" | cut -d' ' -f1)"
[ "$fail" = 0 ] && echo "VERIFY-ARTIFACT OK" || echo "VERIFY-ARTIFACT FAIL"
exit "$fail"
