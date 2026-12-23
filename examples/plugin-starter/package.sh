#!/bin/sh
# Package any plugin source directory as <id>-<version>.tar.gz.
#
# Usage: package.sh SOURCE_DIR OUT_DIR [--key PRIVATE_KEY]
#
#   SOURCE_DIR  holds sinter-plugin.toml and the files its [[file]] tables name
#   OUT_DIR     existing directory; an existing archive is not overwritten
#   --key       OpenSSH private key (Ed25519 or ECDSA). Without it the package
#               is unsigned: development store only.
#
# The sha256 values are computed into the packaged copy; SOURCE_DIR is not
# changed. The archive is plain ustar, as Sinter requires.
set -eu
die() { echo "package.sh: $*" >&2; exit 2; }

[ $# -eq 2 ] || { [ $# -eq 4 ] && [ "$3" = --key ]; } ||
  die "usage: package.sh SOURCE_DIR OUT_DIR [--key PRIVATE_KEY]"
src=$1
out=$2
key=${4:-}
manifest="$src/sinter-plugin.toml"
[ -f "$manifest" ] || die "no sinter-plugin.toml in $src"
[ -d "$out" ] || die "no such directory: $out"
[ -z "$key" ] || [ -f "$key" ] || die "--key: no such file"

value() { sed -n "s/^$1 = \"\\([^\"]*\\)\".*/\\1/p" "$manifest" | head -n 1; }
id=$(value id)
version=$(value version)
case "$id" in ""|[!a-z]*|*[!a-z0-9_]*) die "bad id in the manifest" ;; esac
case "$version" in ""|*[!0-9.]*) die "bad version in the manifest" ;; esac
archive="$out/$id-$version.tar.gz"
[ ! -e "$archive" ] || die "$archive exists; remove it or raise the version"

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

stage=$(mktemp -d "${TMPDIR:-/tmp}/sinter-package.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 130' INT TERM
pkg="$stage/$id-$version"
mkdir -p "$pkg/catalogs" "$pkg/plugins"

# Copy the files of the [[file]] tables and write their digests.
sum=""
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    'path = "'*)
      path=${line#path = \"}
      path=${path%%\"*}
      case "$path" in
        *..*) die "bad path in the manifest: $path" ;;
        catalogs/*|plugins/*) ;;
        *) die "bad path in the manifest: $path" ;;
      esac
      [ -f "$src/$path" ] || die "missing file: $path"
      cp "$src/$path" "$pkg/$path"
      sum=$(sha "$pkg/$path")
      ;;
    'sha256 = '*)
      [ -n "$sum" ] || die "sha256 before path in a [[file]] table"
      line="sha256 = \"$sum\""
      sum=""
      ;;
  esac
  printf '%s\n' "$line"
done < "$manifest" > "$pkg/sinter-plugin.toml"

signed=unsigned
if [ -n "$key" ]; then
  ssh-keygen -q -Y sign -f "$key" -n sinter-plugin@v1 "$pkg/sinter-plugin.toml" ||
    die "ssh-keygen could not sign"
  signed=signed
fi
find "$pkg" -type f -exec chmod 0644 {} +
COPYFILE_DISABLE=1 tar --format ustar -czf "$archive" -C "$stage" "$id-$version"
echo "$archive ($signed)"
