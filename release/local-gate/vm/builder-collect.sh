#!/bin/bash
# Local builder (release/local-gate): copy the build evidence into
# <build dir>/relv-evidence with the builder home redacted in build.log, and
# write its SHA-256 manifest on the VM (the kit's manifest-build stage).
#   builder-collect.sh <VERSION>      (builder login user)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/relv-host-lib.sh"
[ $# -eq 1 ] || relv_die 64 "usage: builder-collect.sh <VERSION>"
V=$1
relv_semver "$V" || relv_die 64 "VERSION must be X.Y.Z"
relv_require_host build nonroot
. "$here/relv-remap.sh"
relv_build_dir "$V" || relv_die 64 "RELV_BUILD_LABEL is not usable"
B=$RV_W
[ -d "$B" ] || relv_die 4 "no build directory"
E="$B/relv-evidence"
[ ! -e "$E" ] || relv_die 4 "$E already exists"
mkdir -m 700 "$E"
L=""
for f in builder.txt abi.txt version.txt binary.sha256 source-sums-remote.txt source-sums-after.txt "pkg/sinter-v$V-linux-x86_64.tar.gz" pkg/SHA256SUMS; do
  if [ -f "$B/$f" ]; then n=$(basename "$f"); cp -p "$B/$f" "$E/$n"; L="$L $n"; else relv_log "absent: $f"; fi
done
H0=$(cd -P "$HOME" && pwd -P)
for h in "$HOME" "$H0"; do [ -n "$h" ] && [ "$h" != / ] || relv_die 4 "the builder home cannot be redacted"; done
if [ -f "$B/build.log" ]; then
  awk -v h1="$HOME" -v h2="$H0" '{ for (k = 1; k <= 2; k++) { h = (k == 1) ? h1 : h2; while ((i = index($0, h)) > 0) $0 = substr($0, 1, i - 1) "<BUILDER_HOME>" substr($0, i + length(h)) } print }' "$B/build.log" > "$E/build.log"
  L="$L build.log"
  relv_log "build.log copied with the builder home redacted"
fi
[ -n "$L" ] || relv_die 4 "nothing to collect"
# shellcheck disable=SC2086
(cd "$E" && bash "$here/remote-sha256-manifest.sh" . $L > MANIFEST.sha256)
cat "$E/MANIFEST.sha256"
relv_log "COLLECT-OK"
