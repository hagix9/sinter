#!/usr/bin/env bash
# LOW-3 L7: a path changed after its evaluation. Plan: REMAINING_PLAN:405;
# DRAFT:216 ("評価後のパスの変更", expected: refused). The plan names no
# concrete path, so both evaluated paths an approval binds are exercised
# (design docs/design/v1.18.0/low3-approval-binding.md:155, :170 S2-2, :197 S2-4):
#   L7.target  the target path evaluated from facts.hostname; the guest's
#              hostname is changed after the approval (restored on exit)
#   L7.source  the controller source path: src.conf is replaced by a symbolic
#              link to other.conf with the same bytes after the approval
# The reviewer judges both against REMAINING_PLAN:405 (refused).
. "$(dirname "$0")/lib-low3.sh"
require_setup
restore_hostname() { [ -s "$SN/hostname.orig" ] && [ "$(hostname)" != "$(cat "$SN/hostname.orig")" ] && hostnamectl set-hostname "$(cat "$SN/hostname.orig")"; }
trap restore_hostname EXIT
casedir l7; sbdir l7
D=$CTL/l7
expect L7 "a path changed after its evaluation: refused" "REMAINING_PLAN:405, DRAFT:216"

plan_approve L7.target "$D/l7-fact-path.yaml"
if [ -n "$APP_ID" ]; then
  new=snlow3-l7-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')
  hostnamectl set-hostname "$new"
  apply_with L7.target "$D/l7-fact-path.yaml" "$APP_ID"
  obs L7.target "files_in_sandbox=$(find "$SB/l7" -type f | wc -l | tr -d ' ') state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L7.target ledger /'
fi
restore_hostname
obs L7.target "hostname_restored=$([ "$(hostname)" = "$(cat "$SN/hostname.orig")" ] && echo yes || echo NO)"

printf 'snlow3 l7 source\n' > "$D/src.conf"
printf 'snlow3 l7 source\n' > "$D/other.conf"
plan_approve L7.source "$D/l7-source-path.yaml"
if [ -n "$APP_ID" ]; then
  rm -f -- "$D/src.conf" && ln -s other.conf "$D/src.conf"
  apply_with L7.source "$D/l7-source-path.yaml" "$APP_ID"
  obs L7.source "s.conf=$(fstate "$SB/l7/s.conf") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L7.source ledger /'
fi
echo CASE_DONE
