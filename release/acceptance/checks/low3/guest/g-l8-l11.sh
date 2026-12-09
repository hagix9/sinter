#!/usr/bin/env bash
# LOW-3 L8 (a mismatch in the middle of the resources) and L11 (a handler
# that was not approved). Plan: REMAINING_PLAN:406 (L8), :409 (L11);
# DRAFT:217, :220. The AB1 summary (src/approved_plan.rs:455-510: changed,
# unchanged, not_run, handlers_pending) is read from the approval ledger and
# the stderr line (src/main.rs:5440-5470, :5492-5517).
#
# The change in the middle is external (design: an external change, Owner
# §6.4; unit test src/main.rs:11758-11823): a bounded background watcher
# replaces b.conf as soon as the apply has written a.conf. This is a race
# with the next resource's observation; if the watcher fires too late (its
# file <case>.watch says "timeout", or the apply succeeded with b unchanged)
# the run is not a product result: the reviewer records INFRA_FAILURE and
# reruns this script only.
. "$(dirname "$0")/lib-low3.sh"
require_setup
trap stop_watch EXIT
casedir l8; sbdir l8; casedir l11; sbdir l11

expect L8 "a mismatch in the middle of the resources: changed / unchanged / not_run / handlers_pending reported apart" "REMAINING_PLAN:406, DRAFT:217"
preset "$SB/l8/u.conf" "u
"
preset "$SB/l8/a.conf" "a-old
"
preset "$SB/l8/b.conf" "b
"
preset "$SB/l8/c.conf" "c-old
"
plan_approve L8 "$CTL/l8/l8.yaml"
hx report "$WK/L8.plan.json" | sed 's/^/OBS L8 plan /'
if [ -n "$APP_ID" ]; then
  watch_write L8 "$SB/l8/a.conf" "a-new" "$SB/l8/b.conf" "changed elsewhere
" 300
  apply_with L8 "$CTL/l8/l8.yaml" "$APP_ID"
  stop_watch
  obs L8 "watcher=[$(cat "$WK/L8.watch" 2>/dev/null || echo none)]"
  obs L8 "u=$(fstate "$SB/l8/u.conf") a=$(fstate "$SB/l8/a.conf") b=$(fstate "$SB/l8/b.conf") c=$(fstate "$SB/l8/c.conf") handler_ran=$(fexists "$SB/l8/handler-ran")"
  obs L8 "expected_if_applied: a=$(printf 'a-new\n' | sha256sum | cut -c1-16) c=$(printf 'c-new\n' | sha256sum | cut -c1-16) b_external=$(printf 'changed elsewhere\n' | sha256sum | cut -c1-16)"
  obs L8 "state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L8 ledger /'
fi

expect L11 "a handler that was not approved: not run" "REMAINING_PLAN:409, DRAFT:220"
# L11.early: n.conf changed outside Sinter between the approval and the apply
preset "$SB/l11/a.conf" "a-old
"
preset "$SB/l11/n.conf" "n
"
plan_approve L11.early "$CTL/l11/l11.yaml"
hx report "$WK/L11.early.plan.json" | sed 's/^/OBS L11.early plan /'
if [ -n "$APP_ID" ]; then
  preset "$SB/l11/n.conf" "changed elsewhere
"
  apply_with L11.early "$CTL/l11/l11.yaml" "$APP_ID"
  obs L11.early "handler_ran=$(fexists "$SB/l11/handler-ran") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L11.early ledger /'
fi
# L11.mid: n.conf changed outside Sinter during the apply, after a.conf was written
rm -f -- "$SB/l11/handler-ran"
preset "$SB/l11/a.conf" "a-old
"
preset "$SB/l11/n.conf" "n
"
plan_approve L11.mid "$CTL/l11/l11.yaml"
if [ -n "$APP_ID" ]; then
  watch_write L11.mid "$SB/l11/a.conf" "a-new" "$SB/l11/n.conf" "changed elsewhere
" 300
  apply_with L11.mid "$CTL/l11/l11.yaml" "$APP_ID"
  stop_watch
  obs L11.mid "watcher=[$(cat "$WK/L11.mid.watch" 2>/dev/null || echo none)] handler_ran=$(fexists "$SB/l11/handler-ran") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L11.mid ledger /'
fi
echo CASE_DONE
