#!/bin/sh
# Give a plugin source directory another id, version or publisher, in every
# place at once: the directory name, the two file names, the three files and
# the recipe.
#
# Usage: rename.sh DIR NEW_ID NEW_VERSION [--publisher NAME]
#
#   a plugin of your own:  ./rename.sh hello_marker my_marker 0.1.0 --publisher my-name
#   the next version:      ./rename.sh my_marker my_marker 0.2.0
#
# DIR is changed in place and is renamed when its name is the old id. The
# recipe is `recipe.yml` beside DIR, if there is one. Operations, fields,
# paths on the target and the compat range are not touched. Everything is
# checked before the first change.
set -eu
die() { echo "rename.sh: $*" >&2; exit 2; }

[ $# -eq 3 ] || { [ $# -eq 5 ] && [ "$4" = --publisher ]; } ||
  die "usage: rename.sh DIR NEW_ID NEW_VERSION [--publisher NAME]"
dir=${1%/}
new_id=$2
new_version=$3
[ -f "$dir/sinter-plugin.toml" ] || die "no sinter-plugin.toml in $dir"
value() { sed -n "s/^$1 = \"\\([^\"]*\\)\".*/\\1/p" "$dir/sinter-plugin.toml" | head -n 1; }
old_id=$(value id)
old_version=$(value version)
old_publisher=$(value publisher)
new_publisher=${5:-$old_publisher}
case "$new_id" in [!a-z]*|*[!a-z0-9_]*|"") die "an id is a-z first, then a-z, 0-9 or _: $new_id" ;; esac
[ "${#new_id}" -le 32 ] || die "an id has at most 32 characters"
echo "$new_version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
  die "a version is MAJOR.MINOR.PATCH: $new_version"
case "$new_publisher" in -*|*[!A-Za-z0-9._@-]*|"") die "bad publisher name: $new_publisher" ;; esac

old=$old_id-$old_version
new=$new_id-$new_version
catalog=$dir/catalogs/$old.catalog.toml
plugin=$dir/plugins/$old.plugin.toml
[ -f "$catalog" ] || die "missing file: $catalog"
[ -f "$plugin" ] || die "missing file: $plugin"
parent=$(cd "$(dirname "$dir")" && pwd -P)
recipe=$parent/recipe.yml
target=$dir
name=$(basename "$dir")
if [ "$name" = "$old_id" ] && [ "$name" != "$new_id" ]; then target=$(dirname "$dir")/$new_id; fi
[ "$target" = "$dir" ] || [ ! -e "$target" ] || die "$target exists"
[ "$old" = "$new" ] || { [ ! -e "$dir/catalogs/$new.catalog.toml" ] && [ ! -e "$dir/plugins/$new.plugin.toml" ]; } ||
  die "files of $new exist already"

# Whole-line forms only, compared as text (no patterns from the old values).
edit() { # edit FILE
  awk -v oi="$old_id" -v ni="$new_id" -v ov="$old_version" -v nv="$new_version" \
    -v op="$old_publisher" -v np="$new_publisher" '
    function swap(a, b,  i) { i = index($0, a); if (i) $0 = substr($0, 1, i - 1) b substr($0, i + length(a)) }
    /^\[\[/ { inner = 1 }
    !inner && index($0, "id = \"" oi "\"") == 1 { swap("\"" oi "\"", "\"" ni "\"") }
    !inner && index($0, "version = \"" ov "\"") == 1 { swap("\"" ov "\"", "\"" nv "\"") }
    !inner && index($0, "publisher = \"" op "\"") == 1 { swap("\"" op "\"", "\"" np "\"") }
    /^catalog = / { swap("id = \"" oi "\"", "id = \"" ni "\""); swap("version = \"" ov "\"", "version = \"" nv "\"") }
    /^path = / { swap("/" oi "-" ov ".", "/" ni "-" nv ".") }
    index($0, "name = \"" oi ".") == 1 { swap("\"" oi ".", "\"" ni ".") }
    /^ *- *[{] *id: / { if (index($0, "id: " oi ",")) { swap("id: " oi ",", "id: " ni ","); swap("version: " ov " ", "version: " nv " ") } }
    /^ *type: / { swap("type: " oi ".", "type: " ni ".") }
    { print }' "$1" > "$1.new"
  cat "$1.new" > "$1"
  rm -f -- "$1.new"
}
edit "$dir/sinter-plugin.toml"
edit "$catalog"
edit "$plugin"
if [ -f "$recipe" ]; then edit "$recipe"; fi
if [ "$old" != "$new" ]; then
  mv "$catalog" "$dir/catalogs/$new.catalog.toml"
  mv "$plugin" "$dir/plugins/$new.plugin.toml"
fi
[ "$target" = "$dir" ] || mv "$dir" "$target"
echo "$old ($old_publisher) is now $new ($new_publisher) in $target"
