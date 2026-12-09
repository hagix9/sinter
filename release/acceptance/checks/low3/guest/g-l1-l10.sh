#!/usr/bin/env bash
# LOW-3 L1 (local approval apply on a real host) and L10 (approval reuse).
# Plan: SINTER_V1180_REMAINING_PLAN_2026-12-06.md:399 (L1), :408 (L10);
# DRAFT V1180-FORMAL-ACCEPTANCE-PLAN-DRAFT.md:210, :219.
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l1; sbdir l1
R=$CTL/l1/l1.yaml

expect L1 "plan --approval-request -> approve -> apply --approval: succeeds; the record is /2 + plan_schema" "REMAINING_PLAN:399, DRAFT:210"
plan_approve L1 "$R"
if [ -n "$REQF" ]; then
  # request schema strings (risk/approval.rs:35 REQUEST_SCHEMA; approved_plan.rs:51 PLAN_SCHEMA)
  hx record "$REQF" | sed 's/^/OBS L1 request /'
fi
if [ -n "$APP_ID" ]; then
  hx record "$ST/sinter/approvals/$APP_ID.json" | sed 's/^/OBS L1 record /'
  obs L1 "state_before_apply=[$(astate "$APP_ID")]"
  apply_with L1 "$R" "$APP_ID"
  obs L1 "a.conf=$(fstate "$SB/l1/a.conf") b.conf=$(fstate "$SB/l1/b.conf") expected_a=$(printf 'snlow3 l1 a\n' | sha256sum | cut -c1-16) expected_b=$(printf 'snlow3 l1 b\n' | sha256sum | cut -c1-16)"
  obs L1 "mode_a=$(stat -c %a "$SB/l1/a.conf" 2>/dev/null || echo absent) state_after_apply=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L1 ledger /'
fi

expect L10 "reuse of an approval: refused" "REMAINING_PLAN:408, DRAFT:219"
if [ -n "$APP_ID" ]; then
  # an external change first, so that a reused approval would have something to change
  preset "$SB/l1/a.conf" "changed outside Sinter
"
  before=$(fstate "$SB/l1/a.conf")
  apply_with L10 "$R" "$APP_ID"
  obs L10 "a.conf_before=$before a.conf_after=$(fstate "$SB/l1/a.conf") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L10 ledger /'
else
  obs L10 "not-run: L1 produced no approval"
fi
echo CASE_DONE
