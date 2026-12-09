#!/usr/bin/env bash
# LOW-3 L3: variables changed after the approval (--var and a variables file).
# Plan: REMAINING_PLAN:401; DRAFT:212. Options: --var src/main.rs:1077-1078,
# --vars-file :1060. Each sub-case is approved with one value and applied with
# another.
#
# Expected value (OD-PREP-R1; differs from the plan text, see EXPECT below):
# the variables binding is compared before any approval is spent and before
# any host is contacted (src/main.rs:6372-6405; design
# docs/design/v1.18.0/low3-approval-binding.md:88-91, DESIGN.md:3627):
# SinterError::schema (src/main.rs:6384) = exit 2 (src/error.rs:24),
# message `approval_vars_mismatch: host ...: ...; no host was contacted and no
# approval was used`; the approval stays `unused` (the ledger gets no `used`).
# The host-level re-plan comparison (exit 5, src/main.rs:5317-5326) and the
# per-resource `approved_plan_mismatch` (src/approved_plan.rs:54) are not
# reached for a variable change: the re-plan's content binds the same
# variables (src/main.rs:5312), so it can only differ when the early check
# already refused.
# Observed "no contact": sshd's "Accepted publickey for snlow3" lines in the
# journal around each refused apply (sshd_logins, lib-low3.sh), the target
# file, the approval state and the ledger. A restored apply (L3.var.restore)
# shows the refused approval is still usable with the approved values.
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l3; sbdir l3
R=$CTL/l3/l3.yaml
EXP_L3="plan text: exit 5, approved_plan_mismatch; established expectation: exit 2, approval_vars_mismatch, before any host is contacted (no sshd login), target file unchanged, approval stays unused (no ledger used), per docs/design/v1.18.0/low3-approval-binding.md:88-91, DESIGN.md:3627, src/main.rs:6372-6405, src/error.rs:24; plan correction pending coordinator"
expect L3 "$EXP_L3" "REMAINING_PLAN:401, DRAFT:212"

# refused <tag> <recipe> <approval id> [apply args]: the refused apply with the
# observations of "no contact"
refused() {
  local t=$1 r=$2 id=$3; shift 3
  local t0; t0=$(date +%s); sleep 1
  apply_with "$t" "$r" "$id" "$@"
  sleep 1
  obs "$t" "q.conf=$(fstate "$SB/l3/q.conf") state=[$(astate "$id")] sshd_logins_during_apply=$(sshd_logins "$t0")"
  obs "$t" "message_has_approval_vars_mismatch=$(grep -c 'approval_vars_mismatch' "$WK/$t.apply.err") message_says_no_contact=$(grep -c 'no host was contacted and no approval was used' "$WK/$t.apply.err")"
  ledger "$id" | sed "s/^/OBS $t ledger /"
}

# L3.var: approved with --var q=one, applied with --var q=two
expect L3.var "$EXP_L3; message names q" "REMAINING_PLAN:401, DRAFT:212"
plan_approve L3.var "$R" --var q=one
if [ -n "$APP_ID" ]; then
  refused L3.var "$R" "$APP_ID" --var q=two
  # the same approval with the approved value: still usable (design :88-91, test src/main.rs:8325)
  expect L3.var.restore "apply with the approved --var q=one: exit 0, q.conf written, approval used (the refusal did not spend it)" "docs/design/v1.18.0/low3-approval-binding.md:88-91; DESIGN.md:3627"
  apply_with L3.var.restore "$R" "$APP_ID" --var q=one
  obs L3.var.restore "q.conf=$(fstate "$SB/l3/q.conf") expected=$(printf 'q=one\n' | sha256sum | cut -c1-16) state=[$(astate "$APP_ID")]"
  ledger "$APP_ID" | sed 's/^/OBS L3.var.restore ledger /'
fi

# L3.file: approved with a variables file holding q: one; the same path then holds q: two
sbdir l3
expect L3.file "$EXP_L3; message names q and the variables files" "REMAINING_PLAN:401, DRAFT:212"
cp "$CTL/l3/l3-vars-one.yaml" "$CTL/l3/vars.yaml"
plan_approve L3.file "$R" --vars-file "$CTL/l3/vars.yaml"
if [ -n "$APP_ID" ]; then
  cp "$CTL/l3/l3-vars-two.yaml" "$CTL/l3/vars.yaml"
  refused L3.file "$R" "$APP_ID" --vars-file "$CTL/l3/vars.yaml"
fi

# L3.file-other: approved with vars.yaml (q: one), applied with another file (q: two).
# (Only the bytes of a file are bound, not its path: low3-approval-binding.md:78.)
expect L3.file-other "$EXP_L3; message names q and the variables files" "REMAINING_PLAN:401, DRAFT:212"
cp "$CTL/l3/l3-vars-one.yaml" "$CTL/l3/vars.yaml"
plan_approve L3.file-other "$R" --vars-file "$CTL/l3/vars.yaml"
if [ -n "$APP_ID" ]; then
  refused L3.file-other "$R" "$APP_ID" --vars-file "$CTL/l3/l3-vars-two.yaml"
fi
echo CASE_DONE
