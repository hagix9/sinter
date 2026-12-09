#!/usr/bin/env bash
# LOW-3 L5: the guest reboots between the approval and the apply.
# Plan: REMAINING_PLAN:403; DRAFT:214. Two stages, the reboot in between is
# done by the driver (run-low3.sh --allow-reboot):
#   stage before:    plan (with an approval request) and approve (--expires 240,
#                    src/main.rs:253, :5744-5746), save the id and boot.id
#                    under /var/lib/snlow3 (survives the reboot; /tmp does not)
#   stage after:     apply with the saved approval id
# The controller is the guest itself, so its state (approval store, recipe)
# must survive the reboot: everything is under /var/lib/snlow3.
. "$(dirname "$0")/lib-low3.sh"
require_setup
case ${1:-} in
  before)
    casedir l5; sbdir l5
    expect L5 "a reboot between the approval and the apply: snapshot_host_changed, stops before the change" "REMAINING_PLAN:403, DRAFT:214"
    APP_ID=
    plan_req L5.before "$CTL/l5/l5.yaml"
    if [ "$PLAN_RC" = 0 ] && [ -n "$REQF" ]; then approve_req L5.before "$REQF" --expires 240; else errs L5.before "$WK/L5.before.plan.err"; fi
    rm -f -- "$SN/l5.id" "$SN/l5.boot"
    [ -n "$APP_ID" ] || { obs L5 "not-run: no approval"; echo CASE_DONE; exit 0; }
    printf '%s\n' "$APP_ID" > "$SN/l5.id"
    cat /proc/sys/kernel/random/boot_id > "$SN/l5.boot"
    sync
    obs L5.before "boot_id_saved=yes state=[$(astate "$APP_ID")]"
    echo L5_READY_FOR_REBOOT;;
  after)
    expect L5 "a reboot between the approval and the apply: snapshot_host_changed, stops before the change" "REMAINING_PLAN:403, DRAFT:214"
    [ -s "$SN/l5.id" ] && [ -s "$SN/l5.boot" ] || { obs L5 "not-run: the before stage left no approval"; echo CASE_DONE; exit 0; }
    id=$(cat "$SN/l5.id")
    b0=$(cat "$SN/l5.boot"); b1=$(cat /proc/sys/kernel/random/boot_id)
    obs L5.after "boot_id_changed=$([ "$b0" != "$b1" ] && echo yes || echo NO) f.conf_before=$(fstate "$SB/l5/f.conf")"
    apply_with L5.after "$CTL/l5/l5.yaml" "$id"
    obs L5.after "f.conf_after=$(fstate "$SB/l5/f.conf") state=[$(astate "$id")]"
    ledger "$id" | sed 's/^/OBS L5.after ledger /'
    echo CASE_DONE;;
  *) echo "usage: g-l5.sh before|after"; exit 2;;
esac
