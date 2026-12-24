#!/usr/bin/env bash
# Compares the draft Release on GitHub with the staged files (RELEASE.md steps
# 13b and 14-16). Read-only on GitHub. The set of assets must be exactly the
# expected one and every asset byte-identical; any missing, extra or different
# asset and any failed command ends the check with a non-zero status. Only the
# last line "DRAFT-CHECK OK" with exit status 0 is a pass.
#
# Usage: release/check_draft.sh STAGING_DIR VERSION RC_COMMIT absent|present REMOTE
#   absent   the tag is not on the remote yet (step 13b, and before step 14)
#   present  the tag is on the remote and points at RC_COMMIT (before step 16)
# Run it from the repository; it downloads into a new temporary directory.
set -euo pipefail
die() { echo "DRAFT-CHECK FAILED: $1" >&2; exit 1; }
[ $# -eq 5 ] || { echo "usage: release/check_draft.sh STAGING_DIR VERSION RC_COMMIT absent|present REMOTE" >&2; exit 2; }
stage=$1 version=$2 rc=$3 tag_state=$4 remote=$5
tag="v$version"
[[ $rc =~ ^[0-9a-f]{40}$ ]] || die "RC_COMMIT is not a full commit id"
[ -d "$stage" ] || die "no staging directory"
if command -v sha256sum > /dev/null; then sums=(sha256sum -c); else sums=(shasum -a 256 -c); fi

assets=("sinter-v$version-linux-x86_64.tar.gz" "sinter-v$version-linux-x86_64.cdx.json" SHA256SUMS
  "sinter-v$version-acceptance-manifest.json" "sinter-v$version-acceptance-evidence.tar.gz"
  "sinter-v$version-acceptance-SHA256SUMS")
want=$(printf '%s\n' "${assets[@]}" | LC_ALL=C sort)
for f in "${assets[@]}" RELEASE_NOTES.md; do [ -f "$stage/$f" ] || die "not staged: $f"; done

refs=$(git ls-remote --tags "$remote" "refs/tags/$tag" "refs/tags/$tag^{}") || die "the remote tags could not be read"
case $tag_state in
  absent) [ -z "$refs" ] || die "the tag is already on the remote" ;;
  present) printf '%s\n' "$refs" | grep -qxF "$rc	refs/tags/$tag^{}" || die "the remote tag is not an annotated tag of RC_COMMIT" ;;
  *) die "the tag state must be absent or present" ;;
esac

head=$(gh release view "$tag" --json isDraft,tagName --jq '"\(.isDraft) \(.tagName)"') || die "the draft could not be read"
[ "$head" = "true $tag" ] || die "not a draft for $tag"
have=$(gh release view "$tag" --json assets --jq '.assets[].name') || die "the assets could not be listed"
[ "$(printf '%s\n' "$have" | LC_ALL=C sort)" = "$want" ] || die "the draft does not hold exactly the expected assets"
body=$(gh release view "$tag" --json body --jq .body) || die "the notes could not be read"
[ "${body//$'\r'/}" = "$(cat "$stage/RELEASE_NOTES.md")" ] || die "the body differs from RELEASE_NOTES.md"

copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
gh release download "$tag" -D "$copy" || die "the download failed"
got=$(cd "$copy" && find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort)
[ "$got" = "$want" ] || die "the download does not hold exactly the expected assets"
for f in "${assets[@]}"; do cmp "$copy/$f" "$stage/$f" || die "different: $f"; done
(cd "$copy" && "${sums[@]}" SHA256SUMS && "${sums[@]}" "sinter-v$version-acceptance-SHA256SUMS") || die "a checksum file does not verify"
python3 -I - "$copy" "$version" "$rc" <<'PY' || die "the manifest does not name this candidate"
import hashlib, json, sys
d, version, rc = sys.argv[1:]
c = json.load(open(f"{d}/sinter-v{version}-acceptance-manifest.json", encoding="utf-8"))["candidate"]
sha = hashlib.sha256(open(f"{d}/sinter-v{version}-linux-x86_64.tar.gz", "rb").read()).hexdigest()
sys.exit((c["version"], c["source_commit"], c["artifact"]["sha256"]) != (version, rc, sha))
PY
echo "DRAFT-CHECK OK"
