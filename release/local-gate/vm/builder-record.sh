#!/bin/bash
# Local builder (release/local-gate): the RELEASE.md Steps 5-6 build record,
# command by command as the runbook lists them, on the frozen executable of
# build-remote.sh (read-only). Builder login user, after build-remote.sh.
#   builder-record.sh <VERSION> [<compare ELF>]
# The optional second file (for example a cross build of another commit) gets
# the same ELF commands, labelled informational; it is never a pass criterion.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/relv-host-lib.sh"
[ $# -ge 1 ] && [ $# -le 2 ] || relv_die 64 "usage: builder-record.sh <VERSION> [compare-elf]"
V=$1
relv_semver "$V" || relv_die 64 "VERSION must be X.Y.Z"
relv_require_host build nonroot
. "$here/relv-remap.sh"
relv_build_dir "$V" || relv_die 64 "RELV_BUILD_LABEL is not usable"
cd "$RV_W/src" || relv_die 4 "no build directory"
. "$HOME/.cargo/env"
B=target/release/sinter
c() { echo "\$ $*"; "$@"; echo "(rc=$?)"; }
echo "## RELEASE.md build record (frozen executable)"
c cat /etc/os-release
c uname -m
c rustc --version
c cargo --version
c file "$B"
echo "\$ readelf -d $B | grep -E 'NEEDED|RPATH|RUNPATH'"; readelf -d "$B" | grep -E 'NEEDED|RPATH|RUNPATH'
echo "\$ readelf -V $B | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1"; readelf -V "$B" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1
c ldd "$B"
c "$B" --version
c sha256sum "$B"
c ldd --version
c openssl version
if [ $# -eq 2 ]; then
  X=$2
  echo "## informational comparison (not a pass criterion): $(basename "$X")"
  c sha256sum "$X"
  c file "$X"
  echo "\$ readelf -h (Class/Machine/Type)"; readelf -h "$X" | grep -E 'Class|Machine|Type'
  echo "\$ interpreter"; readelf -l "$X" | grep -o 'interpreter: [^]]*'
  echo "\$ readelf -d | NEEDED/RPATH/RUNPATH"; readelf -d "$X" | grep -E 'NEEDED|RPATH|RUNPATH'
  echo "all GLIBC: $(readelf -V "$X" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tr '\n' ' ')"
  echo "OPENSSL: $(readelf -V "$X" | grep -oE 'OPENSSL_[0-9.]+' | sort -uV | tr '\n' ' ')"
  echo "GCC: $(readelf -V "$X" | grep -oE 'GCC_[0-9.]+' | sort -uV | tr '\n' ' ')"
  c ldd "$X"
  echo "\$ $X --version"; "$X" --version; echo "(rc=$?)"
  echo "## the frozen executable, same view"
  echo "all GLIBC: $(readelf -V "$B" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tr '\n' ' ')"
  echo "OPENSSL: $(readelf -V "$B" | grep -oE 'OPENSSL_[0-9.]+' | sort -uV | tr '\n' ' ')"
  echo "GCC: $(readelf -V "$B" | grep -oE 'GCC_[0-9.]+' | sort -uV | tr '\n' ' ')"
fi
relv_log "build record written"
