#!/bin/sh
# Local end-to-end acceptance of third-party plugins (v1.19.0 G-1 S7).
#
# Usage:
#   e2e-local-acceptance.sh [--work-base DIR] [--keep-work] [--log FILE] SINTER_BINARY
#
# Everything happens in a new directory below --work-base (default /tmp):
# HOME, the plugin root, the packages, the recipes and the marker files of
# the target. The signing keys are made with ssh-keygen in their own 0700
# directory there and removed when the script ends, whatever the outcome
# (KEY-1); no key material is printed or logged. Nothing is sent anywhere.
#
# The target is this host (localhost, no --host, no sudo): plan, apply and
# audit run the sample's operations (/usr/bin/stat and /usr/bin/touch on a
# marker file in the work directory). Sinter's local target needs Linux; on
# another system those steps are reported as SKIP (not verified there).
#
# The log names the work directory <WORK>. Exit 0 when no step failed.
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
base=/tmp
keep=0
log=""
while [ $# -gt 1 ]; do
  case "$1" in
    --work-base) base="${2:?}"; shift 2 ;;
    --keep-work) keep=1; shift ;;
    --log) log="${2:?}"; shift 2 ;;
    *) echo "usage: $0 [--work-base DIR] [--keep-work] [--log FILE] SINTER_BINARY" >&2; exit 2 ;;
  esac
done
[ $# -eq 1 ] || { echo "usage: $0 [--work-base DIR] [--keep-work] [--log FILE] SINTER_BINARY" >&2; exit 2; }
case "$1" in /*) bin="$1" ;; *) bin="$(pwd -P)/$1" ;; esac
[ -x "$bin" ] || { echo "not an executable: $1" >&2; exit 2; }
for t in ssh-keygen tar gzip sed awk head mktemp; do
  command -v "$t" >/dev/null 2>&1 || { echo "missing tool: $t" >&2; exit 2; }
done

umask 077
WORK=$(mktemp -d "$base/sinter-tp-e2e.XXXXXX") || exit 2
WORK=$(cd "$WORK" && pwd -P)
KEYS="$WORK/keys"
mkdir -m 700 "$KEYS"
cleanup() {
  rm -rf -- "$KEYS"
  if [ "$keep" = 0 ]; then rm -rf -- "$WORK"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
[ -n "$log" ] || log="$WORK/e2e.log"
: > "$log"

pass=0; fail=0; skip=0
say() { printf '%s\n' "$*" | sed "s|$WORK|<WORK>|g" | tee -a "$log"; }
ok() { pass=$((pass + 1)); say "PASS  $*"; }
bad() { fail=$((fail + 1)); say "FAIL  $*"; }
skipped() { skip=$((skip + 1)); say "SKIP  $*"; }

# run EXPECTED_EXIT NAME CMD...: run CMD, keep its output in $out, log it.
out=""
run() {
  want=$1; name=$2; shift 2
  out=$("$@" 2>&1)
  rc=$?
  printf '%s\n' "$out" | sed -e "s|$WORK|<WORK>|g" -e 's/^/      | /' >> "$log"
  if [ "$rc" = "$want" ]; then ok "$name (exit $rc)"; else bad "$name (exit $rc, expected $want)"; fi
}
# has TEXT NAME: the last output contains TEXT.
has() {
  case "$out" in *"$1"*) ok "$2" ;; *) bad "$2 (output lacks: $1)" ;; esac
}
lacks() {
  case "$out" in *"$1"*) bad "$2 (output has: $1)" ;; *) ok "$2" ;; esac
}
catalog_sha() {
  "$S" plugin describe "$1" --json 2>/dev/null |
    sed -n 's/.*"catalog": "\([0-9a-f]\{64\}\)".*/\1/p' | head -n 1
}

export HOME="$WORK/home"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME" "$WORK/pkg" "$WORK/target"
cd "$WORK" || exit 2
S="$bin"
ROOT="$XDG_CONFIG_HOME/sinter/plugins"
TARGET="$WORK/target"
linux=0; [ "$(uname -s)" = Linux ] && linux=1

say "sinter third-party plugin local acceptance"
say "binary: $("$S" --version 2>&1 | head -n 1)"
say "host: $(uname -s) $(uname -m)"
say "work: <WORK>"

# --- keys and packages ------------------------------------------------------
ssh-keygen -q -t ed25519 -N '' -C sinter-e2e-publisher -f "$KEYS/publisher" </dev/null >/dev/null 2>&1 &&
  ssh-keygen -q -t ed25519 -N '' -C sinter-e2e-other -f "$KEYS/other" </dev/null >/dev/null 2>&1
if [ $? = 0 ]; then ok "temporary signing keys in a 0700 directory"; else bad "ssh-keygen"; exit 1; fi
FP=$(ssh-keygen -l -E sha256 -f "$KEYS/publisher.pub" | awk '{print $2}')

build() { "$here/build-package.sh" --marker-dir "$TARGET" "$@" >>"$log" 2>&1; }
build --out pkg/v1.tar.gz --key "$KEYS/publisher" &&
  build --out pkg/v2.tar.gz --version 0.2.0 --marker-name ready2 --key "$KEYS/publisher" &&
  build --out pkg/v009.tar.gz --version 0.0.9 --key "$KEYS/publisher" &&
  build --out pkg/wrongkey.tar.gz --key "$KEYS/other" &&
  build --out pkg/unsigned.tar.gz
if [ $? = 0 ]; then ok "built and signed the sample packages (ssh-keygen -Y sign -n sinter-plugin@v1)"; else bad "build-package.sh"; exit 1; fi
head -c 300 pkg/v1.tar.gz > pkg/corrupt.tar.gz
mkdir pkg/t && tar -xzf pkg/v1.tar.gz -C pkg/t &&
  printf '# tampered after signing\n' >> pkg/t/example_marker-0.1.0/catalogs/example_marker-0.1.0.catalog.toml &&
  (cd pkg/t && COPYFILE_DISABLE=1 tar --format ustar -czf ../tampered.tar.gz example_marker-0.1.0)
C1=$(catalog_sha pkg/v1.tar.gz); C2=$(catalog_sha pkg/v2.tar.gz); C9=$(catalog_sha pkg/v009.tar.gz)

cat > r1.yml <<'EOF'
version: 1
plugins:
  - { id: example_marker, version: 0.1.0 }
resources:
  - id: marker
    type: example_marker.marker
    with: { state: present }
EOF
sed 's/0.1.0/0.2.0/' r1.yml > r2.yml

# --- describe -----------------------------------------------------------------
run 0 "describe the package before installing it" "$S" plugin describe pkg/v1.tar.gz
has "Core rules: ok" "describe: Core rules ok"
case "$out" in *"/usr/bin/touch -- $TARGET/ready"*) ok "describe: shows the mutate program and arguments" ;; *) bad "describe: mutate program" ;; esac
[ -n "$C1" ] && [ -n "$C2" ] && [ -n "$C9" ] && ok "catalog digests from describe --json" || bad "catalog digests from describe --json"

# --- publisher key ------------------------------------------------------------
run 2 "install before any publisher key is registered is refused" "$S" plugin install pkg/v1.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
run 2 "publisher add --yes without --fingerprint is refused" "$S" plugin publisher add example-dev "$KEYS/publisher.pub" --yes --plugin-root "$ROOT"
run 0 "publisher add with the fingerprint" "$S" plugin publisher add example-dev "$KEYS/publisher.pub" --fingerprint "$FP" --yes --plugin-root "$ROOT"

# --- refused packages -----------------------------------------------------------
run 2 "a corrupt (truncated) archive is refused" "$S" plugin install pkg/corrupt.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
run 2 "an archive changed after signing is refused" "$S" plugin install pkg/tampered.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
run 2 "a package signed by an unregistered key is refused" "$S" plugin install pkg/wrongkey.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
run 2 "an unsigned package is refused in the signed store" "$S" plugin install pkg/unsigned.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
run 2 "install --yes without --catalog-sha256 is refused" "$S" plugin install pkg/v1.tar.gz --yes --plugin-root "$ROOT"
run 2 "install --yes with another catalog digest is refused" "$S" plugin install pkg/v1.tar.gz --yes --catalog-sha256 "$C2" --plugin-root "$ROOT"
run 2 "a download source is refused (offline install)" "$S" plugin install "https://example.invalid/p.tar.gz" --plugin-root "$ROOT"
[ ! -e "$ROOT/third-party" ] && ok "nothing was installed by the refused commands" || bad "the refused commands wrote package data"

# --- install, permit, plan, apply, audit -------------------------------------------
run 0 "install 0.1.0 (--yes --catalog-sha256)" "$S" plugin install pkg/v1.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$ROOT"
has "Mutate operations allowed: none" "install allows no mutate operation by itself"
run 0 "list" "$S" plugin list --plugin-root "$ROOT" --json
has '"status": "installed"' "list shows the package installed"
run 0 "validate a recipe that uses the plugin" "$S" validate r1.yml --no-config --plugin-root "$ROOT"
run 2 "plan without a mutate permission is refused before contacting the target" "$S" plan r1.yml --no-config --plugin-root "$ROOT"
has "create_marker" "the refusal names the operation"
run 0 "permit create_marker" "$S" plugin permit example_marker@0.1.0 --allow-mutate create_marker --yes --plugin-root "$ROOT"
if [ "$linux" = 1 ]; then
  run 0 "plan (would change)" "$S" plan r1.yml --no-config --plugin-root "$ROOT"
  [ ! -e "$TARGET/ready" ] && ok "plan did not create the marker" || bad "plan created the marker"
  run 7 "audit before apply reports drift" "$S" audit r1.yml --no-config --plugin-root "$ROOT"
  run 0 "apply runs the third-party mutate operation" "$S" apply r1.yml --no-config --plugin-root "$ROOT"
  [ -e "$TARGET/ready" ] && ok "the marker file exists after apply" || bad "the marker file is missing after apply"
  run 0 "audit after apply: no drift" "$S" audit r1.yml --no-config --plugin-root "$ROOT"
  run 0 "a second apply" "$S" apply r1.yml --format json --no-config --plugin-root "$ROOT"
  has '"change": "none"' "the second apply changes nothing"
else
  skipped "plan / audit / apply on the local target (Sinter's local target needs Linux; run this script on Linux)"
fi

# --- update -----------------------------------------------------------------------
run 0 "update to 0.2.0 with --keep-mutate" "$S" plugin update pkg/v2.tar.gz --keep-mutate --yes --catalog-sha256 "$C2" --plugin-root "$ROOT" --json
has '"carried_mutate": []' "the changed operation's permission is not carried"
has '~ op create_marker (definition changed)' "update shows the changed definition"
run 2 "plan with 0.2.0 is refused until its operation is permitted" "$S" plan r2.yml --no-config --plugin-root "$ROOT"
run 0 "permit create_marker for 0.2.0" "$S" plugin permit example_marker@0.2.0 --allow-mutate create_marker --yes --plugin-root "$ROOT"
if [ "$linux" = 1 ]; then
  run 0 "apply with 0.2.0" "$S" apply r2.yml --no-config --plugin-root "$ROOT"
  [ -e "$TARGET/ready2" ] && ok "the 0.2.0 marker exists after apply" || bad "the 0.2.0 marker is missing"
  run 0 "audit with 0.2.0: no drift" "$S" audit r2.yml --no-config --plugin-root "$ROOT"
else
  skipped "apply / audit with 0.2.0 (needs Linux)"
fi
run 2 "a lower version is refused without --allow-downgrade" "$S" plugin update pkg/v009.tar.gz --yes --catalog-sha256 "$C9" --plugin-root "$ROOT"
run 0 "verify" "$S" plugin verify --plugin-root "$ROOT"
has "Result (first-party and stores): OK" "verify: the stores are OK"

# --- revoke and remove ------------------------------------------------------------
run 0 "revoke the publisher key" "$S" plugin publisher revoke example-dev --yes --plugin-root "$ROOT"
run 2 "a recipe using a plugin signed by the revoked key is refused" "$S" validate r2.yml --no-config --plugin-root "$ROOT"
has "revoked" "the refusal says the key is revoked"
run 0 "list after revoke" "$S" plugin list --plugin-root "$ROOT" --json
has '"status": "revoked-key"' "list shows revoked-key"
run 2 "a new install signed by the revoked key is refused" "$S" plugin install pkg/v009.tar.gz --yes --catalog-sha256 "$C9" --plugin-root "$ROOT"
run 0 "remove 0.2.0" "$S" plugin remove example_marker@0.2.0 --yes --plugin-root "$ROOT"
run 0 "remove 0.1.0" "$S" plugin remove example_marker@0.1.0 --yes --plugin-root "$ROOT"
run 0 "list after remove" "$S" plugin list --plugin-root "$ROOT" --json
lacks '"plugin": "example_marker@' "no package is left"
run 2 "verify after remove: nothing is left to verify" "$S" plugin verify --plugin-root "$ROOT"
has "no plugin verified" "verify says there is nothing to verify"

# --- the development store is separate ------------------------------------------------
DEV="$WORK/dev-root"
run 0 "an unsigned package goes to a development root of its own" "$S" plugin install pkg/unsigned.tar.gz --unsigned --yes --catalog-sha256 "$C1" --plugin-root "$DEV"
has "not an OS sandbox" "the development store warning is shown"
run 2 "the development plugin is refused without --dev-plugins" "$S" validate r1.yml --no-config --plugin-root "$DEV"
run 0 "it loads with --dev-plugins, with the warning" "$S" validate r1.yml --no-config --plugin-root "$DEV" --dev-plugins
has "not an OS sandbox" "validate --dev-plugins warns"
run 2 "a signed install into the development root is refused" "$S" plugin install pkg/v1.tar.gz --yes --catalog-sha256 "$C1" --plugin-root "$DEV"

say "RESULT: $pass passed, $fail failed, $skip skipped"
[ "$fail" = 0 ]
