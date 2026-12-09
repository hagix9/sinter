#!/usr/bin/env bash
# LOW-3 L5: the guest reboots between the approval and the apply.
# Plan: REMAINING_PLAN:403; DRAFT:214. Two stages, the reboot in between is
# done by the driver (run-low3.sh --allow-reboot):
#   stage before:  two approvals (--expires 240, src/main.rs:253, :5744-5746),
#                  ids and boot.id saved under /var/lib/snlow3 (survives the
#                  reboot; /tmp does not)
#     L5.a  l5.yaml: one sandbox file to create; nothing the reboot changes
#     L5.b  l5-run.yaml: a sandbox file to create plus /run/snlow3-l5b.conf,
#           preset to the recipe's content (unchanged at approval); /run is a
#           tmpfs, so the reboot removes it
#   stage after:   apply each approval once
#
# Established contract (OD-PREP-R1), two different moments of a reboot:
#  (1) reboot after the approval, before `apply --approval` starts (this
#      script). The approval binds the re-observed content (target state,
#      host key, user, variables; src/risk/engine.rs:1223-1330), not boot.id;
#      boot.id is bound to the re-plan's snapshot inside one apply
#      (design docs/design/v1.18.0/vars-facts-when-register-template.md:1390-1392
#      "再起動を挟んだスナップショットを使わない", :1499-1502; DESIGN.md:1045). The apply's
#      re-plan runs after the reboot, reads the new boot.id
#      (Engine::new_approval_replan) and is compared with the approval
#      (src/main.rs:5266-5327):
#        L5.a  same content: exit 0, g/f written, ledger approved, used, applied
#        L5.b  the reboot changed bound state: exit 5 (SinterError::apply,
#              src/error.rs:27) "the re-observed plan differs from the
#              approved plan ...; nothing was changed", ledger used, mismatch,
#              approval spent (src/main.rs:6405 before execute)
#  (2) boot.id or hostname changes between the in-apply re-plan and the
#      change start: `snapshot_host_changed`, exit 5, nothing changed, ledger
#      mismatch, approval spent (src/approval_snapshot.rs:182-203,
#      src/engine.rs:649-650, src/main.rs:5387-5397). No release-build
#      mechanism makes that window reachable on a host (the hook
#      BETWEEN_REPLAN_AND_APPLY is #[cfg(test)], src/main.rs:5355-5360;
#      RunOptions.fault is None on this path): covered by the unit tests
#      sr1_cli_another_boot_or_hostname_stops_the_apply (src/main.rs:11539)
#      and sr1_runner_apply_stops_on_another_boot_or_hostname_before_any_change
#      (src/operate/tests.rs:6758); on a real host NOT VERIFIED.
. "$(dirname "$0")/lib-low3.sh"
require_setup
RUNF=/run/snlow3-l5b.conf
EXP_PLAN="plan text: snapshot_host_changed, stops before the change"
EXP_REF="REMAINING_PLAN:403, DRAFT:214; established per vars-facts-when-register-template.md:1390-1392, :1499-1502, DESIGN.md:1045, src/main.rs:5266-5327; plan correction pending coordinator"
EXP_A="$EXP_PLAN; established expectation for a reboot before the apply starts (case 1), nothing bound changed: exit 0, f.conf written, approval used, ledger approved/used/applied (the in-apply re-plan proves the new boot)"
EXP_B="$EXP_PLAN; established expectation for a reboot before the apply starts (case 1) that changed bound state: exit 5, 'the re-observed plan differs from the approved plan', g.conf and $RUNF not written, approval used, ledger used/mismatch"
EXP_2="snapshot_host_changed (boot.id/hostname change between the in-apply re-plan and the change, case 2): exit 5, nothing changed, ledger mismatch; real host NOT VERIFIED (no release-build mechanism), unit tests src/main.rs:11539, src/operate/tests.rs:6758"
case ${1:-} in
  before)
    casedir l5; sbdir l5
    rm -f -- "$SN/l5.id" "$SN/l5b.id" "$SN/l5.boot" "$RUNF"
    expect L5.a "$EXP_A" "$EXP_REF"
    expect L5.b "$EXP_B" "$EXP_REF"
    approve240() { APP_ID=; plan_req "$1" "$2"; if [ "$PLAN_RC" = 0 ] && [ -n "$REQF" ]; then approve_req "$1" "$REQF" --expires 240; else errs "$1" "$WK/$1.plan.err"; fi; }
    approve240 L5.a "$CTL/l5/l5.yaml"; ida=$APP_ID
    preset "$RUNF" "snlow3 l5 run
"
    approve240 L5.b "$CTL/l5/l5-run.yaml"; idb=$APP_ID
    hx report "$WK/L5.b.plan.json" | sed 's/^/OBS L5.b plan /'
    [ -n "$ida" ] || [ -n "$idb" ] || { obs L5 "not-run: no approval"; echo CASE_DONE; exit 0; }
    [ -z "$ida" ] || printf '%s\n' "$ida" > "$SN/l5.id"
    [ -z "$idb" ] || printf '%s\n' "$idb" > "$SN/l5b.id"
    b=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    [ -n "$b" ] || { obs L5 "not-run: boot_id unreadable"; rm -f -- "$SN/l5.id" "$SN/l5b.id"; echo CASE_DONE; exit 0; }
    printf '%s\n' "$b" > "$SN/l5.boot"
    sync
    obs L5.before "boot_id_saved=yes a=[${ida:+$(astate "$ida")}] b=[${idb:+$(astate "$idb")}] run_file=$(fstate "$RUNF")"
    echo L5_READY_FOR_REBOOT;;
  after)
    expect L5.a "$EXP_A" "$EXP_REF"
    expect L5.b "$EXP_B" "$EXP_REF"
    expect L5.case2 "$EXP_2" "src/approval_snapshot.rs:182-203"
    [ -s "$SN/l5.boot" ] || { obs L5 "not-run: the before stage left no boot_id"; echo CASE_DONE; exit 0; }
    b0=$(cat "$SN/l5.boot"); b1=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    changed=NO; [ -n "$b1" ] && [ "$b0" != "$b1" ] && changed=yes
    obs L5.after "boot_id_changed=$changed run_file_after_reboot=$(fstate "$RUNF")"
    [ "$changed" = yes ] || obs L5.after "not a new boot: L5.a / L5.b are not a reboot observation"
    if [ -s "$SN/l5.id" ]; then
      id=$(cat "$SN/l5.id")
      obs L5.a "f.conf_before=$(fstate "$SB/l5/f.conf") state_before=[$(astate "$id")]"
      apply_with L5.a "$CTL/l5/l5.yaml" "$id"
      obs L5.a "f.conf_after=$(fstate "$SB/l5/f.conf") expected=$(printf 'snlow3 l5\n' | sha256sum | cut -c1-16) state=[$(astate "$id")]"
      ledger "$id" | sed 's/^/OBS L5.a ledger /'
    else obs L5.a "not-run: no approval"; fi
    if [ -s "$SN/l5b.id" ]; then
      id=$(cat "$SN/l5b.id")
      obs L5.b "g.conf_before=$(fstate "$SB/l5/g.conf") run_file_before=$(fstate "$RUNF") state_before=[$(astate "$id")]"
      apply_with L5.b "$CTL/l5/l5-run.yaml" "$id"
      obs L5.b "g.conf_after=$(fstate "$SB/l5/g.conf") run_file_after=$(fstate "$RUNF") state=[$(astate "$id")] message_has_reobserved_differs=$(grep -c 'the re-observed plan differs from the approved plan' "$WK/L5.b.apply.err")"
      ledger "$id" | sed 's/^/OBS L5.b ledger /'
    else obs L5.b "not-run: no approval"; fi
    obs L5.case2 "NOT VERIFIED on a real host (no release-build mechanism; unit tests only)"
    rm -f -- "$RUNF"
    echo CASE_DONE;;
  *) echo "usage: g-l5.sh before|after"; exit 2;;
esac
