#!/usr/bin/env bash
# Read-only inspection of the frozen v<VERSION> build on the builder: source
# unchanged by the build, binary and archive properties. Derived from the
# v1.5.0 builder-inspect-v150.sh; remediation item B-9 (the embedded-home
# check searched for one hard-coded personal user name). The version is now an
# argument. v1.13.0 (B-9 Option 2): the B-9 check is replaced by the stricter
# one below (remap record, exact 0 for the builder paths, every pattern match
# proven by b9-inspect.py to be the product constant /root, fail closed).
# Gate revision 2 (Stage 2, audit NB-2): the real HOME, RUSTUP_HOME, CARGO_HOME
# and build directory are determined here (physical paths, wherever they are)
# and the value-free record of build-remote.sh must match them exactly under
# the per-build key (relv_remap_check_record); with RELV_BUILD_LABEL the build
# directory is $HOME/sinter-v<VERSION>-<label>-build (relv_build_dir).
#
# Usage (builder login user): RELV_HOST_CONFIRM=<short host name> builder-inspect.sh <VERSION>
# Exit 0 = every judged check passed; 4 = a check failed. The output is the
# evidence; nothing is changed except the scratch directory `inspect/`.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

[ $# -eq 1 ] || relv_die 64 "usage: builder-inspect.sh <VERSION>"
V=$1
relv_semver "$V" || relv_die 64 "VERSION must be X.Y.Z"
relv_require_host build nonroot
# shellcheck source=relv-remap.sh
. "$here/relv-remap.sh"
relv_build_dir "$V" || relv_die 64 "RELV_BUILD_LABEL is not usable"
cd "$RV_W" 2> /dev/null || relv_die 4 "no build directory for $V"
B=src/target/release/sinter
N=sinter-v$V-linux-x86_64
T=pkg/$N.tar.gz
fail=""

echo "## source integrity after build (excluding target/)"
(cd src && find . -path ./target -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > source-sums-after.txt
wc -l < source-sums-after.txt
if diff source-sums-remote.txt source-sums-after.txt > /dev/null; then echo "SOURCE_UNCHANGED=yes"; else echo "SOURCE_UNCHANGED=NO"; fail="$fail source-changed"; fi
sha256sum src/Cargo.lock src/Cargo.toml
echo "## build log"
grep -c -E "^\s+(Compiling|Downloaded)" build.log
grep -n -i -E "updating|warning|error|--locked|lock" build.log | head -5
tail -1 build.log
echo "## binary"
ls -l "$B" | awk '{print $5, $1}'
sha256sum "$B"
file "$B" | cut -c1-260
readelf -n "$B" | grep -i "build id"
echo "dynamic:"
readelf -d "$B" | grep -E "NEEDED|RPATH|RUNPATH|FLAGS|SONAME"
echo "max GLIBC (readelf -V): $(readelf -V "$B" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1)"
echo "max GLIBC (objdump -T): $(objdump -T "$B" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1)"
echo "GLIBCXX/CXXABI: $(readelf -V "$B" | grep -cE 'GLIBCXX|CXXABI')"
echo "GCC versions: $(readelf -V "$B" | grep -oE 'GCC_[0-9.]+' | sort -uV | tr '\n' ' ')"
echo "symbols GLIBC>=2.35 (should be empty):"
objdump -T "$B" | grep -oE 'GLIBC_2\.(3[5-9]|[4-9][0-9])' | sort -u
echo "weak undefined pidfd:"
nm -D --undefined-only "$B" | grep -i pidfd || echo none
echo "ldd unresolved: $(ldd "$B" | grep -c 'not found')"
echo "version: $("$B" --version)"

# B-9 (v1.13.0, Option 2; gate revision 2): builder paths embedded in the
# binary. Rust records the source paths of dependencies (e.g. ~/.cargo/registry);
# build-remote.sh remaps HOME, RUSTUP_HOME, CARGO_HOME and the build directory
# (relv-remap.sh), so there is no "own home" allowance:
#  1. the real values are determined now (physical, anywhere: not only under
#     /home), and builder.txt must hold exactly the value-free record recomputed
#     from them (rule kinds and order, redacted flags, keyed digests under the
#     per-build key b9-remap.key); missing, duplicated, malformed or different
#     lines fail (a build made under another HOME cannot pass: NB-2);
#  2. the real values must each occur 0 times in `strings -a` (and in the raw
#     bytes, b9-inspect.py); a bare value is counted (no boundary), so a longer
#     unrelated path that starts with a value fails, never passes;
#  3. the broad pattern below is kept; every match must be proven by
#     b9-inspect.py to be the product constant /root (class B, at most one
#     site, structural proof from .symtab); /home/<x> (FakeTarget's /home/fake
#     included), /Users/ or anything unexplained fails;
#  4. a missing or failing tool, interpreter, classifier or .symtab fails.
# Only counts are printed: a value could itself be a personal user name.
echo "## B-9 builder paths"
b9=""
b9_count() { # b9_count FIXED : occurrences of FIXED in $S, or "X" when grep fails
  local o r
  o=$(grep -oF -- "$1" <<< "$S")
  r=$?
  [ "$r" -le 1 ] || { echo X; return; }
  if [ -z "$o" ]; then echo 0; else printf '%s\n' "$o" | wc -l | tr -d ' '; fi
}
relv_remap_py
if ! relv_remap_values "$RV_W"; then
  echo "remap values: UNUSABLE"
  b9="$b9 remap-values"
elif [ -z "$RV_PY" ]; then
  echo "classifier interpreter: NONE (/usr/bin/python3 and /usr/libexec/platform-python absent)"
  b9="$b9 b9-no-interpreter"
else
  relv_remap_check_record builder.txt "$RV_W/$RV_KEYNAME" || b9="$b9 remap-record"
  echo "expected rustflags_rules=$RV_RULES_LINE"
  S=$(strings -a "$B")
  r=$?
  if [ "$r" != 0 ] || [ -z "$S" ]; then
    echo "strings -a: FAILED (rc=$r)"
    b9="$b9 b9-tool"
  else
    names=(HOME RUSTUP_HOME CARGO_HOME BUILD_DIR)
    vals=("$RV_HOME" "$RV_RUSTUP_HOME" "$RV_CARGO_HOME" "$RV_BUILD_DIR")
    line=""
    for i in 0 1 2 3; do
      c=$(b9_count "${vals[$i]}")
      line="$line ${names[$i]}=$c"
      case $c in
        0) ;;
        X) b9="$b9 b9-tool" ;;
        *) b9="$b9 build-env-path" ;;
      esac
    done
    echo "exact (strings -a):$line"
    # Remap evidence: the dependency panic locations must read /cargo/registry/src/.
    # None means the remap did not take effect (or nothing could be checked): STOP.
    c=$(b9_count /cargo/registry/src/)
    echo "remapped /cargo/registry/src/ (strings -a, must be >0): $c"
    case $c in
      0) b9="$b9 remap-not-effective" ;;
      X) b9="$b9 b9-tool" ;;
    esac
    M=$(grep -oE '(/home/[A-Za-z0-9._-]+|/root/|/Users/[A-Za-z0-9._-]+)' <<< "$S")
    r=$?
    if [ "$r" -gt 1 ]; then
      echo "pattern scan: FAILED (grep rc=$r)"
      b9="$b9 b9-tool"
      total=X
    else
      if [ -z "$M" ]; then total=0 distinct=0; else
        total=$(printf '%s\n' "$M" | wc -l | tr -d ' ')
        distinct=$(printf '%s\n' "$M" | LC_ALL=C sort -u | wc -l | tr -d ' ')
      fi
      echo "pattern matches (strings -a): total=$total distinct=$distinct (values withheld)"
    fi
    PY=$RV_PY
    CL="$here/b9-inspect.py"
    if [ ! -f "$CL" ] || [ -L "$CL" ]; then
      echo "classifier: b9-inspect.py MISSING"
      b9="$b9 b9-no-classifier"
    else
      echo "classifier: b9-inspect.py sha256=$(sha256sum "$CL" | cut -d' ' -f1) interpreter=${PY#"$RELV_ROOT"}"
      out=$(B9_EXACT_HOME="$RV_HOME" B9_EXACT_RUSTUP_HOME="$RV_RUSTUP_HOME" B9_EXACT_CARGO_HOME="$RV_CARGO_HOME" \
        B9_EXACT_BUILD_DIR="$RV_BUILD_DIR" "$PY" -I "$CL" "$B" 2>&1)
      r=$?
      printf '%s\n' "$out" | grep -E '^B9-' || true
      echo "classifier rc=$r, other output lines withheld: $(printf '%s\n' "$out" | grep -cvE '^B9-|^$' || true)"
      last=$(printf '%s\n' "$out" | grep -E '^B9-INSPECT ' | tail -n 1)
      if [ "$r" = 0 ] && [[ "$last" =~ ^B9-INSPECT\ PASS\ B=[01]\ matches=([0-9]+)$ ]]; then
        [ "${BASH_REMATCH[1]}" = "$total" ] || { echo "classifier matches ${BASH_REMATCH[1]} != strings -a matches $total"; b9="$b9 b9-count-mismatch"; }
      elif [ "$r" = 1 ]; then
        b9="$b9 embedded-home"
      else
        b9="$b9 b9-classifier"
      fi
    fi
  fi
fi
if [ -z "$b9" ]; then echo "B9_VERDICT=OK"; else echo "B9_VERDICT=FAIL:$b9"; fail="$fail$b9"; fi

echo "## archive"
tar tzvf "$T"
echo "members=$(tar tzf "$T" | wc -l)"
echo "abs_or_dotdot=$(tar tzf "$T" | grep -c -E '^/|(^|/)\.\.(/|$)')"
echo "non-regular/non-dir: $(tar tzvf "$T" | grep -v -E '^[-d]' | wc -l)"
echo "forbidden: $(tar tzf "$T" | grep -c -i -E '\.git|target/|\.rs$|\.log$|opencode|id_rsa|id_ed25519|\.pem|token|AUDIT|REPORT|REMEDIATION|\._')"
echo "dup members: $(tar tzf "$T" | sort | uniq -d | wc -l)"
echo "gzip header: $(head -c 10 "$T" | od -An -tx1 | tr -d ' ')"
echo "gzip mtime bytes(4-7): $(head -c 8 "$T" | tail -c 4 | od -An -tx1 | tr -d ' ')"
rm -rf inspect
mkdir inspect
tar xzf "$T" -C inspect
echo "extracted exe sha: $(sha256sum "inspect/$N/sinter" | cut -d' ' -f1)"
for f in README.md README.ja.md LICENSE-MIT LICENSE-APACHE; do cmp "inspect/$N/$f" "src/$f" && echo "$f == source"; done
for f in THIRD-PARTY-LICENSES THIRD-PARTY-LICENSES-rust-std.html; do cmp "inspect/$N/$f" "src/release/third-party/$f" && echo "$f == source"; done
echo "extracted version: $("inspect/$N/sinter" --version)"
echo "tarball: $(sha256sum "$T" | cut -d' ' -f1) $(stat -c %s "$T")"
(cd pkg && sha256sum -c SHA256SUMS) || fail="$fail sums"
echo "tar version: $(tar --version | head -1)"
gzip --version | head -1
[ -z "$fail" ] || relv_die 4 "inspection failed:$fail"
relv_log "inspection ok"
