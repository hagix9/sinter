#!/usr/bin/env bash
# LOW-3 L3: variables changed after the approval (--var and a variables file).
# Plan: REMAINING_PLAN:401; DRAFT:212. Options: --var src/main.rs:1077-1078,
# --vars-file :1060. Both runs are approved with one value and applied with another.
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l3; sbdir l3
R=$CTL/l3/l3.yaml

expect L3 "exit 5, approved_plan_mismatch" "REMAINING_PLAN:401, DRAFT:212"
# L3.var: approved with --var q=one, applied with --var q=two
plan_approve L3.var "$R" --var q=one
if [ -n "$APP_ID" ]; then
  apply_with L3.var "$R" "$APP_ID" --var q=two
  obs L3.var "q.conf=$(fstate "$SB/l3/q.conf") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L3.var ledger /'
fi
# L3.file: approved with a variables file holding q: one; the same file then holds q: two
cp "$CTL/l3/l3-vars-one.yaml" "$CTL/l3/vars.yaml"
plan_approve L3.file "$R" --vars-file "$CTL/l3/vars.yaml"
if [ -n "$APP_ID" ]; then
  cp "$CTL/l3/l3-vars-two.yaml" "$CTL/l3/vars.yaml"
  apply_with L3.file "$R" "$APP_ID" --vars-file "$CTL/l3/vars.yaml"
  obs L3.file "q.conf=$(fstate "$SB/l3/q.conf") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L3.file ledger /'
fi
echo CASE_DONE
