#!/usr/bin/env bash
# LOW-3 L6: facts that change (stale through a hostname resource) and the
# refusal of volatile facts. Plan: REMAINING_PLAN:404; DRAFT:215.
# Reason codes: fact_stale (src/expressions.rs:43, src/facts.rs:21),
# refused_volatile_fact (src/facts.rs:713-716, :863-875; volatile facts
# uptime_seconds and swap.free_bytes, :168-172).
# L6.stale may change the guest's hostname (an approved hostname resource);
# the harness restores the original name (saved by g-setup.sh) on exit.
. "$(dirname "$0")/lib-low3.sh"
require_setup
restore_hostname() { [ -s "$SN/hostname.orig" ] && [ "$(hostname)" != "$(cat "$SN/hostname.orig")" ] && hostnamectl set-hostname "$(cat "$SN/hostname.orig")"; }
trap restore_hostname EXIT
casedir l6; sbdir l6
D=$CTL/l6

expect L6 "facts change (stale through a hostname resource, volatile refused): fact_stale / refused_volatile_fact" "REMAINING_PLAN:404, DRAFT:215"
# L6.stale
name=snlow3-l6-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')
sed -i "s/SNLOW3_L6_NAME/$name/g" "$D/l6-stale.yaml"
plan_approve L6.stale "$D/l6-stale.yaml"
hx report "$WK/L6.stale.plan.json" | sed 's/^/OBS L6.stale plan /'
errs L6.stale.plan "$WK/L6.stale.plan.err"
if [ -n "$APP_ID" ]; then
  apply_with L6.stale "$D/l6-stale.yaml" "$APP_ID"
  obs L6.stale "hostname_is_new_name=$([ "$(hostname)" = "$name" ] && echo yes || echo no) f.conf=$(fstate "$SB/l6/f.conf") state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L6.stale ledger /'
fi
restore_hostname
obs L6.stale "hostname_restored=$([ "$(hostname)" = "$(cat "$SN/hostname.orig")" ] && echo yes || echo NO)"

# L6.volatile-with: a request for a recipe that binds a volatile fact in with
plan_req L6.volatile-with "$D/l6-volatile-with.yaml"
errs L6.volatile-with "$WK/L6.volatile-with.plan.err"
obs L6.volatile-with "w.conf=$(fstate "$SB/l6/w.conf")"

# L6.volatile-when: approved without the fact, the recipe then reads a volatile fact in when
plan_approve L6.volatile-when "$D/l6-base.yaml"
if [ -n "$APP_ID" ]; then
  cp "$D/l6-volatile-when.yaml" "$D/l6-base.yaml"
  apply_with L6.volatile-when "$D/l6-base.yaml" "$APP_ID"
  obs L6.volatile-when "v.conf=$(fstate "$SB/l6/v.conf") state=[$(astate "$APP_ID")]"
fi
echo CASE_DONE
