#!/bin/sh
# Check a plugin on this machine without any target host: package it, let
# Sinter check it, install it, validate a recipe and remove it, first unsigned
# (development store), then signed with a throw-away key.
#
# Usage: check.sh SINTER [SOURCE_DIR RECIPE]
#        (default: the one plugin directory beside this script, and recipe.yml)
#
# Nothing runs on a target: no plan, apply or audit. HOME, plugin roots, keys
# and packages are in a temporary directory that is removed at the end.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
[ $# -eq 1 ] || [ $# -eq 3 ] || { echo "usage: check.sh SINTER [SOURCE_DIR RECIPE]" >&2; exit 2; }
sinter=$1
recipe=${3:-"$here/recipe.yml"}
if [ $# -eq 3 ]; then
  src=$2
else
  set -- "$here"/*/sinter-plugin.toml
  [ $# -eq 1 ] && [ -f "$1" ] || { echo "check.sh: name SOURCE_DIR and RECIPE" >&2; exit 2; }
  src=$(dirname "$1")
fi
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/sinter-check.XXXXXX")
work=$(cd "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM
export HOME="$work/home"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME" "$work/unsigned" "$work/signed"

step() { echo "== $*"; }
refused() { # the command must be refused (exit 2)
  rc=0
  "$@" >"$work/out" 2>&1 || rc=$?
  [ "$rc" = 2 ] || { cat "$work/out" >&2; echo "expected a refusal, got exit $rc" >&2; exit 1; }
}
value() { sed -n "s/^$1 = \"\\([^\"]*\\)\".*/\\1/p" "$src/sinter-plugin.toml" | head -n 1; }
ref="$(value id)@$(value version)"
file="$(value id)-$(value version).tar.gz"
publisher=$(value publisher)

step "package and describe"
"$here/package.sh" "$src" "$work/unsigned"
"$sinter" plugin describe "$work/unsigned/$file"
catalog=$("$sinter" plugin describe "$work/unsigned/$file" --json |
  sed -n 's/.*"catalog": "\([0-9a-f]\{64\}\)".*/\1/p' | head -n 1)

step "development store (unsigned)"
dev="$work/dev-root"
"$sinter" plugin install "$work/unsigned/$file" --unsigned --yes --catalog-sha256 "$catalog" --plugin-root "$dev" >/dev/null 2>"$work/err" || {
  cat "$work/err" >&2
  if grep -q "ancestor of the plugin root" "$work/err"; then
    echo "check.sh: this is about the temporary directory, not about your plugin. Name one below directories" >&2
    echo "that only you or root can change, for example: TMPDIR=/tmp $0 ..." >&2
  fi
  exit 1
}
"$sinter" validate "$recipe" --no-config --plugin-root "$dev" --dev-plugins
refused "$sinter" validate "$recipe" --no-config --plugin-root "$dev"
"$sinter" plugin remove "$ref" --dev --yes --plugin-root "$dev" >/dev/null

step "signed store (throw-away key)"
root="$work/root"
ssh-keygen -q -t ed25519 -N '' -C "$publisher" -f "$work/key" </dev/null
print=$(ssh-keygen -l -E sha256 -f "$work/key.pub" | cut -d' ' -f2)
"$here/package.sh" "$src" "$work/signed" --key "$work/key"
refused "$sinter" plugin install "$work/signed/$file" --yes --catalog-sha256 "$catalog" --plugin-root "$root"
"$sinter" plugin publisher add "$publisher" "$work/key.pub" --yes --fingerprint "$print" --plugin-root "$root" >/dev/null
"$sinter" plugin install "$work/signed/$file" --yes --catalog-sha256 "$catalog" --plugin-root "$root" >/dev/null
"$sinter" plugin verify --plugin-root "$root" >/dev/null
"$sinter" validate "$recipe" --no-config --plugin-root "$root"
"$sinter" plugin remove "$ref" --yes --plugin-root "$root" >/dev/null
refused "$sinter" validate "$recipe" --no-config --plugin-root "$root"

echo "OK: $ref passed every check that needs no target host"
echo "Not checked: plan, apply and audit (use a disposable Linux host)."
