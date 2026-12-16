#!/bin/sh
# Build (and optionally sign) the sample third-party plugin package
# example_marker as a .tar.gz (v1.19.0 G-1, local acceptance only).
#
# Usage:
#   build-package.sh --out FILE.tar.gz [--version V] [--publisher ID]
#                    [--marker-dir DIR] [--marker-name NAME] [--key PRIVATE_KEY]
#
#   --version      package version (default 0.1.0)
#   --publisher    publisher id written into the manifest (default example-dev)
#   --marker-dir   absolute directory of the marker file; replaces the literal
#                  /var/tmp/sinter-example-marker of the sample catalog
#                  (no spaces; default: unchanged)
#   --marker-name  marker file name (default ready); another name is another
#                  operation definition, so mutate permissions are not carried
#   --key          OpenSSH private key: sign sinter-plugin.toml with
#                  `ssh-keygen -Y sign -n sinter-plugin@v1`. Without it the
#                  package is unsigned (development store only).
#
# The archive is a plain ustar archive (Sinter refuses PAX headers, links and
# AppleDouble files): on macOS it is built with COPYFILE_DISABLE=1.
# The script prints nothing about the key; it writes only the --out file and
# a temporary staging directory that it removes.
set -eu

here=$(cd "$(dirname "$0")" && pwd -P)
src="$here/example_marker"
out=""
version="0.1.0"
publisher="example-dev"
marker_dir=""
marker_name="ready"
key=""

die() { echo "build-package.sh: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="${2:?}"; shift 2 ;;
    --version) version="${2:?}"; shift 2 ;;
    --publisher) publisher="${2:?}"; shift 2 ;;
    --marker-dir) marker_dir="${2:?}"; shift 2 ;;
    --marker-name) marker_name="${2:?}"; shift 2 ;;
    --key) key="${2:?}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$out" ] || die "--out is required"
case "$out" in *.tar.gz|*.tgz) ;; *) die "--out must end in .tar.gz or .tgz" ;; esac
case "$version" in *[!0-9.]*|"") die "--version: digits and dots only" ;; esac
case "$publisher" in *[!a-z0-9_.-]*|"") die "--publisher: a-z, 0-9, _ . - only" ;; esac
case "$marker_name" in *[!A-Za-z0-9_.-]*|""|.*) die "--marker-name: a plain file name" ;; esac
if [ -n "$marker_dir" ]; then
  case "$marker_dir" in /*) ;; *) die "--marker-dir must be absolute" ;; esac
  case "$marker_dir" in *[!A-Za-z0-9/_.-]*) die "--marker-dir: A-Z a-z 0-9 / _ . - only (no spaces)" ;; esac
  [ ${#marker_dir} -le 100 ] || die "--marker-dir is longer than 100 bytes"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

stage=$(mktemp -d "${TMPDIR:-/tmp}/sinter-tp-build.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT INT TERM
pkg="$stage/example_marker-$version"
mkdir -p "$pkg/catalogs" "$pkg/plugins"

cat_out="$pkg/catalogs/example_marker-$version.catalog.toml"
plg_out="$pkg/plugins/example_marker-$version.plugin.toml"
sed -e "s|^version = \"0.1.0\"|version = \"$version\"|" \
    -e "s|/var/tmp/sinter-example-marker/ready|${marker_dir:-/var/tmp/sinter-example-marker}/$marker_name|" \
    "$src/catalogs/example_marker-0.1.0.catalog.toml" > "$cat_out"
sed -e "s|\"0.1.0\"|\"$version\"|g" \
    "$src/plugins/example_marker-0.1.0.plugin.toml" > "$plg_out"
sed -e "s|@VERSION@|$version|g" \
    -e "s|@PUBLISHER@|$publisher|g" \
    -e "s|@CATALOG_SHA256@|$(sha "$cat_out")|" \
    -e "s|@PLUGIN_SHA256@|$(sha "$plg_out")|" \
    "$src/sinter-plugin.toml.in" > "$pkg/sinter-plugin.toml"

if [ -n "$key" ]; then
  [ -f "$key" ] || die "--key: no such file"
  ssh-keygen -q -Y sign -f "$key" -n sinter-plugin@v1 "$pkg/sinter-plugin.toml" >/dev/null 2>&1 \
    || die "ssh-keygen -Y sign failed"
fi

chmod 0644 "$pkg"/sinter-plugin.toml* "$cat_out" "$plg_out"
outdir=$(cd "$(dirname "$out")" && pwd -P)
COPYFILE_DISABLE=1 tar --format ustar -czf "$outdir/$(basename "$out")" -C "$stage" "example_marker-$version"
echo "built $(basename "$out") (example_marker@$version, $( [ -n "$key" ] && echo signed || echo unsigned))"
