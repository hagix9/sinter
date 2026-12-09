#!/usr/bin/env bash
# LOW-3 L13 (a command on the approval path: refused, reason shown) and L14
# (the ordinary CLI apply of a command: unchanged behaviour).
# Plan: REMAINING_PLAN:411 (L13), :412 (L14); DRAFT:222, :223.
# L13 here is the local request path on this host (`plan --approval-request`,
# the first of the four paths named in src/approved_plan.rs:309-317; the rule
# is `unusable`, :318-350, reason code approval_unusable :307). The tunnel
# request, approver and runner paths are run on a disposable guest by
# low3_tunnel.py (part l13); the local `sinter approve` and the record load
# of `apply --approval` cannot be reached without a request or record that
# the product refuses to write (see README.md, "Not covered").
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l13; sbdir l13
R=$CTL/l13/l13-command.yaml

expect L13 "command on the approval path (four paths): approval_unusable, reason shown" "REMAINING_PLAN:411, DRAFT:222"
plan_req L13.local-request "$R"
errs L13.local-request "$WK/L13.local-request.plan.err" 8
obs L13.local-request "ran=$(fexists "$SB/l13/ran") ledger_lines=$(wc -l < "$ST/sinter/approval-ledger.jsonl" 2>/dev/null | tr -d ' ' || echo 0)"

expect L14 "the ordinary CLI apply of a command: unchanged behaviour (as before)" "REMAINING_PLAN:412, DRAFT:223"
rm -f -- "$SB/l13/ran"
( cd "$CTL/l13" && sx plan "$R" "${TGT[@]}" ) > "$WK/L14.plan.json" 2> "$WK/L14.plan.err"
obs L14.plan "rc=$? ran_after_plan=$(fexists "$SB/l13/ran")"
hx report "$WK/L14.plan.json" | sed 's/^/OBS L14.plan /'
for n in 1 2; do
  ( cd "$CTL/l13" && sx apply "$R" "${TGT[@]}" ) > "$WK/L14.apply$n.json" 2> "$WK/L14.apply$n.err"
  obs "L14.apply$n" "rc=$? ran=$(fexists "$SB/l13/ran")"
  errs "L14.apply$n" "$WK/L14.apply$n.err" 3
  hx report "$WK/L14.apply$n.json" | sed "s/^/OBS L14.apply$n /"
  rm -f -- "$SB/l13/ran"
done
echo CASE_DONE
