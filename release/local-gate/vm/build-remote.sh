#!/usr/bin/env bash
# Steps 5-6 on the Rocky Linux 9 x86_64 builder: build once, record the build
# environment and ABI, STOP on an unexpected ABI, package, checksum, and prove
# that a fresh extraction reproduces the frozen executable hash. Derived from
# the v1.5.0 build-remote-v150.sh; remediation items B-6 (the ABI was only
# recorded) and B-7 (the fresh-extraction hash was only printed).
#
# Usage (builder login user, after builder-source-verify.sh):
#   RELV_HOST_CONFIRM=<short host name> build-remote.sh <VERSION> <JOBS>
#   JOBS  "1"       -> cargo build --locked --release -j1   (v1.5.0 pinning)
#         "default" -> cargo build --locked --release
#   There is no default: the choice is the Owner's (O-6 OD-3) and is recorded.
# Exit 0 = built and frozen; 5 = build failed; 7 = ABI or freeze STOP;
# 64 = usage, or a builder path that cannot be remapped (relv-remap.sh).
# Nothing is stripped, patched or rebuilt; a STOP keeps every record.
# v1.13.0 (B-9 Option 2): the build runs with CARGO_ENCODED_RUSTFLAGS remapping
# HOME, RUSTUP_HOME, CARGO_HOME and the build directory (computed at run time
# by relv-remap.sh, least specific first); RUSTFLAGS is unset.
# Gate revision 2 (Stage 2, NB-2): builder.txt records no path value at all:
# the rule kinds and targets, the redacted flags, and HMAC-SHA256 digests of
# the exact CARGO_ENCODED_RUSTFLAGS bytes and of each value under a new
# per-build key (b9-remap.key, mode 0600, kept in the build directory and never
# copied to the evidence); builder-inspect.sh recomputes them from the real
# environment. With RELV_BUILD_LABEL set the build directory is
# $HOME/sinter-v<VERSION>-<label>-build (relv_build_dir).
# Gate revision 3.1 (Sinter v1.15.0, 2026-11-22, Owner decisions D-A1 / D-A8): the exact DT_NEEDED list adds
# libm.so.6 (part of glibc; v1.15.0 calls f64::log2 in src/discover.rs) and is otherwise unchanged: exactly
# libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3, nothing else, nothing missing (the v1.14.x list
# without libm.so.6 is a STOP). Every other check is unchanged. abi.txt also records which undefined dynamic
# symbols of the executable libm.so.6 defines (evidence only; "unavailable" when nm cannot tell; never a pass).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

[ $# -eq 2 ] || relv_die 64 "usage: build-remote.sh <VERSION> <1|default>"
V=$1 JOBS=$2
relv_semver "$V" || relv_die 64 "VERSION must be X.Y.Z"
case $JOBS in
  1) BUILD=(cargo build --locked --release -j1) ;;
  default) BUILD=(cargo build --locked --release) ;;
  *) relv_die 64 "JOBS must be 1 or default" ;;
esac
relv_require_host build nonroot
# shellcheck disable=SC1091
. "$HOME/.cargo/env"

# shellcheck source=relv-remap.sh
. "$here/relv-remap.sh"
relv_build_dir "$V" || relv_die 64 "B-9 remap: RELV_BUILD_LABEL is not usable (nothing was built)"
W=$RV_W
[ -f "$W/source-sums-remote.txt" ] || relv_die 4 "run builder-source-verify.sh first"
[ -e "$W/binary.sha256" ] && relv_die 4 "a build already exists in $W: build exactly once (RELEASE.md)"
cd "$W/src"
B=target/release/sinter
relv_remap_values "$W" || relv_die 64 "B-9 remap: the builder paths cannot be remapped (nothing was built)"
relv_remap_py || relv_die 64 "B-9 remap: no interpreter (/usr/bin/python3, /usr/libexec/platform-python) for the record (nothing was built)"
[ ! -e "$W/$RV_KEYNAME" ] && [ ! -L "$W/$RV_KEYNAME" ] || relv_die 64 "B-9 remap: a remap key already exists in the build directory: build exactly once (nothing was built)"
relv_remap_newkey "$W/$RV_KEYNAME" || relv_die 64 "B-9 remap: the per-build key cannot be created (nothing was built)"
relv_remap_macs "$W/$RV_KEYNAME" || relv_die 64 "B-9 remap: the keyed record cannot be computed (nothing was built)"
export CARGO_ENCODED_RUSTFLAGS="$RV_ENCODED"
unset RUSTFLAGS
{
  echo "## builder"
  grep -E "^(NAME|PRETTY_NAME|VERSION_ID)=" "$RELV_ROOT/etc/os-release"
  uname -m
  rustc --version
  cargo --version
  ldd --version | sed -n 1p
  openssl version
  rpm -q openssl-libs openssl-devel
  nproc
  free -m | sed -n 2p
  echo "build_command=${BUILD[*]}"
  relv_remap_record_lines
  echo "build_start=$(relv_ts)"
} > ../builder.txt
t=$(date +%s)
rc=0
"${BUILD[@]}" > ../build.log 2>&1 || rc=$?
echo "build_end=$(relv_ts) build_exit=$rc dur=$(($(date +%s) - t))s" >> ../builder.txt
[ "$rc" = 0 ] || relv_die 5 "build failed (exit $rc), see build.log"

# Freeze the executable hash immediately, before any other step reads it.
sha256sum "$B" > ../binary.sha256
frozen=$(cut -d' ' -f1 ../binary.sha256)

# B-6: record, then judge (RELEASE.md "Build, freeze, and package"). The
# tool outputs are captured first and searched as here-strings: a pipeline
# into `grep -q` could end with SIGPIPE under pipefail and be misread.
H=$(readelf -h "$B")
L=$(readelf -l "$B")
DY=$(readelf -d "$B")
VS=$(readelf -V "$B")
LD=$(ldd "$B")
{
  echo "## ABI"
  file "$B"
  grep -E "Class|Machine|Type" <<< "$H"
  grep -o "interpreter: [^]]*" <<< "$L"
  grep -E "NEEDED|RPATH|RUNPATH" <<< "$DY" || true
  echo "all GLIBC: $(grep -oE 'GLIBC_[0-9.]+' <<< "$VS" | sort -uV | tr '\n' ' ')"
  echo "OPENSSL: $(grep -oE 'OPENSSL_[0-9.]+' <<< "$VS" | sort -uV | tr '\n' ' ')"
  echo "$LD"
} > ../abi.txt
# revision 3.1: evidence only (the judgement below is the exact NEEDED list): the executable's undefined dynamic
# symbols that the libm.so.6 ldd resolved defines
LIBM=$(sed -n 's/^[[:space:]]*libm\.so\.6 => \(\/[^ ]*\) .*/\1/p' <<< "$LD" | head -n 1)
if [ -n "$LIBM" ] && UND=$(nm -D --undefined-only "$B" 2> /dev/null) && DEF=$(nm -D --defined-only "$LIBM" 2> /dev/null); then
  syms=$(LC_ALL=C comm -12 <(awk 'NF {print $NF}' <<< "$UND" | sed 's/@.*//' | LC_ALL=C sort -u) \
    <(awk 'NF {print $NF}' <<< "$DEF" | sed 's/@.*//' | LC_ALL=C sort -u) | tr '\n' ' ')
  echo "libm symbols (undefined in the executable, defined by $LIBM): ${syms:-none}" >> ../abi.txt
else
  echo "libm symbols: unavailable" >> ../abi.txt
fi
stop=""
grep -Eq 'Class:[[:space:]]+ELF64' <<< "$H" || stop="$stop not-ELF64"
grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64' <<< "$H" || stop="$stop not-x86-64"
grep -q 'interpreter: /lib64/ld-linux-x86-64.so.2' <<< "$L" || stop="$stop interpreter"
max=$(grep -oE 'GLIBC_[0-9.]+' <<< "$VS" | sed 's/^GLIBC_//' | sort -uV | tail -n 1 || true)
if [ -z "$max" ]; then stop="$stop no-GLIBC-version"; elif relv_ver_gt "$max" 2.34; then stop="$stop GLIBC_$max>2.34"; fi
needed=$(sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p' <<< "$DY" | grep -vx 'ld-linux-x86-64.so.2' | LC_ALL=C sort | tr '\n' ' ' || true)
[ "$needed" = "libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3 " ] || stop="$stop NEEDED[$needed]"   # revision 3.1
if grep -Eq '\((RPATH|RUNPATH)\)' <<< "$DY"; then stop="$stop RPATH/RUNPATH"; fi
grep -q 'OPENSSL_3\.0\.0' <<< "$VS" || stop="$stop no-OPENSSL_3.0.0"
if grep -q 'not found' <<< "$LD"; then stop="$stop unresolved-linkage"; fi
"$B" --version > ../version.txt || stop="$stop version-failed"
[ "$(cat ../version.txt)" = "sinter $V" ] || stop="$stop version[$(cat ../version.txt)]"
{
  echo "max GLIBC: GLIBC_$max"
  echo "NEEDED (excluding ld-linux): $needed"
  if [ -z "$stop" ]; then echo "abi_verdict=OK"; else echo "abi_verdict=STOP:$stop"; fi
} >> ../abi.txt
[ -z "$stop" ] || relv_die 7 "ABI check failed:$stop (records kept in $W)"
relv_log "ABI ok: GLIBC_$max, NEEDED $needed, OPENSSL_3.0.0, no RPATH/RUNPATH"

N=sinter-v$V-linux-x86_64
rm -rf ../pkg
mkdir -p "../pkg/$N"
install -m 755 "$B" "../pkg/$N/sinter"
cp README.md README.ja.md LICENSE-MIT LICENSE-APACHE "../pkg/$N/"
# #86 L-1: the third-party license documents of the executable (release/third-party/README.md);
# verify-artifact.sh compares them with the commit.
for f in THIRD-PARTY-LICENSES THIRD-PARTY-LICENSES-rust-std.html; do
  [ -s "release/third-party/$f" ] && [ ! -L "release/third-party/$f" ] || relv_die 7 "release/third-party/$f is missing or empty"
  cp "release/third-party/$f" "../pkg/$N/$f"
done
(cd ../pkg && tar --owner=0 --group=0 --numeric-owner -czf "$N.tar.gz" "$N" && sha256sum "$N.tar.gz" > SHA256SUMS && sha256sum -c SHA256SUMS) ||
  relv_die 7 "packaging or SHA256SUMS verification failed"

# B-7: a fresh extraction must reproduce the frozen executable hash.
rm -rf ../freeze-check
mkdir ../freeze-check
tar xzf "../pkg/$N.tar.gz" -C ../freeze-check
fresh=$(sha256sum "../freeze-check/$N/sinter" | cut -d' ' -f1)
echo "fresh_extraction_sha256=$fresh" >> ../binary.sha256
[ "$fresh" = "$frozen" ] || relv_die 7 "fresh extraction $fresh differs from the frozen executable $frozen"
relv_log "frozen: executable $frozen, tarball $(cut -d' ' -f1 ../pkg/SHA256SUMS) ($(stat -c %s "../pkg/$N.tar.gz") bytes)"
cat ../builder.txt ../version.txt ../binary.sha256 ../pkg/SHA256SUMS
