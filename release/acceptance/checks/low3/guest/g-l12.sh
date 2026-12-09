#!/usr/bin/env bash
# LOW-3 L12: no secret is displayed. A synthetic secret (the canary of
# lib-low3.sh, a sensitive variable) goes through the approval path (request,
# approval, apply, a refused apply with another value), then the outputs, the
# logs and the stored artifacts are searched for it. Plan: REMAINING_PLAN:410;
# DRAFT:221 (expected: 0 hits). Only file names and counts are printed.
# Excluded on purpose (they hold the value by design): the recipe on the
# controller (ctl/l12/l12.yaml) and the target file sb/l12/s.conf (its
# presence is printed). The driver searches its own evidence directory too.
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l12; sbdir l12
R=$CTL/l12/l12.yaml
t0=$(date +%s)
expect L12 "no secret displayed (synthetic secret grep over outputs, logs, evidence): 0 hits" "REMAINING_PLAN:410, DRAFT:221"
plan_approve L12 "$R"
if [ -n "$APP_ID" ]; then
  apply_with L12 "$R" "$APP_ID"
  obs L12 "s.conf=$(fexists "$SB/l12/s.conf") state=[$(astate "$APP_ID")]"
  # a second, refused apply with another value of the sensitive variable (--var, src/main.rs:1077)
  plan_approve L12.other "$R"
  [ -n "$APP_ID" ] && apply_with L12.other "$R" "$APP_ID" --var "s=${CANARY}_OTHER"
fi
# search: every output of this kit, the approval store (requests, records, ledger;
# the key file is binary and searched too), the journal and the usual system logs
# since the start of this script
journalctl -q --no-pager -o cat --since "@$t0" > "$WK/L12.journal.txt" 2>/dev/null || echo "journal unreadable" > "$WK/L12.journal.txt"
files=()
while IFS= read -r -d '' f; do files+=("$f"); done < <(find "$WK" "$REQ" "$ST" -type f -print0)
for f in /var/log/secure /var/log/auth.log /var/log/messages /var/log/syslog /var/log/audit/audit.log; do
  [ -f "$f" ] && files+=("$f")
done
printf '%s\n' "$CANARY" > "$WK/.needle12"
hx count "$WK/.needle12" "${files[@]}" | grep -v '^.*/\.needle12 ' | awk '$NF != "0"' | sed 's/^/OBS L12 canary_hit /'
obs L12 "searched_files=${#files[@]} files_with_hits=$(hx count "$WK/.needle12" "${files[@]}" | grep -v '/\.needle12 ' | awk '$NF != "0"' | wc -l | tr -d ' ')"
rm -f -- "$WK/.needle12"
echo CASE_DONE
