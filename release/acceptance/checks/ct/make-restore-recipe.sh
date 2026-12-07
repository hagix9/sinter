#!/bin/sh
# Generate the CT restore recipe from the CURRENT (before-change) state of
# THIS host. Run once, on the isolated test VM, by the operator, BEFORE the
# accept recipe is applied (CT-4), together with chrony-state.sh:
#
#   sudo sh make-restore-recipe.sh > chrony-restore.yaml
#
# The recipe writes the original /etc/chrony.conf back byte for byte (as a
# literal block; refused if the file is not plain UTF-8 text without a
# "{{" template marker, or if it is not a regular file), with its original
# owner, group and mode, and returns chronyd to its original run state and
# enablement. Refused (restore by hand, recorded as a manual repair):
# a masked unit (masking is not a Sinter resource) and an absent
# /etc/chrony.conf (a `state: absent` file resource is high risk and would
# need a hardware-key (UV) approval that the CT test key cannot give).
# Review the output before publishing it: it contains the original file.
set -eu
LC_ALL=C
export LC_ALL
conf=/etc/chrony.conf
unit=chronyd
fail() { echo "make-restore-recipe: $*" >&2; exit 2; }

enabled=$(systemctl is-enabled "$unit".service 2>/dev/null || true)
active=$(systemctl is-active "$unit".service 2>/dev/null || true)
case "$enabled" in
  enabled) en=true ;;
  disabled) en=false ;;
  masked|masked-runtime) fail "unit is masked: restore it by hand" ;;
  *) fail "unexpected enablement '$enabled'" ;;
esac
case "$active" in
  active) st=running ;;
  inactive|failed) st=stopped ;;
  *) fail "unexpected run state '$active'" ;;
esac

echo "# CT restore recipe generated $(date -u +%FT%TZ) from the before-change state."
echo "# Review before publishing. Original sha256 of $conf:"
if [ -e "$conf" ] || [ -L "$conf" ]; then
  [ -f "$conf" ] && [ ! -L "$conf" ] || fail "$conf is not a regular file"
  echo "#   $(sha256sum "$conf" | cut -d' ' -f1)"
  if grep -q '{{' "$conf"; then fail "$conf contains '{{' (template marker)"; fi
  if ! iconv -f UTF-8 -t UTF-8 "$conf" >/dev/null 2>&1; then fail "$conf is not UTF-8"; fi
  if LC_ALL=C grep -q "$(printf '[\001-\010\013-\037\177]')" "$conf"; then fail "$conf has control characters"; fi
  [ -z "$(tail -c 1 "$conf")" ] || fail "$conf does not end with a newline (a literal block would add one)"
  owner=$(stat -c %U "$conf"); group=$(stat -c %G "$conf"); mode=$(stat -c %04a "$conf")
  echo "version: 1"
  echo "handlers:"
  echo "  - id: restart_chronyd"
  echo "    service: chronyd"
  echo "    action: restart"
  echo "resources:"
  echo "  - id: chrony_conf"
  echo "    type: file"
  [ "$st" = running ] && echo "    notify: [restart_chronyd]"
  echo "    with:"
  echo "      path: $conf"
  echo "      owner: $owner"
  echo "      group: $group"
  echo "      mode: \"$mode\""
  echo "      content: |2+"
  sed 's/^/        /' "$conf"
else
  fail "$conf does not exist: restore by hand (state: absent is high risk)"
fi
echo "  - id: chronyd_state"
echo "    type: service"
echo "    depends_on: [chrony_conf]"
echo "    with:"
echo "      name: $unit"
echo "      state: $st"
echo "      enabled: $en"
