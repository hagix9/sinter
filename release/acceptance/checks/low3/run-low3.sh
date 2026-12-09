#!/usr/bin/env bash
# LOW-3 stage 2, L1..L14 real-host driver (v1.18.0 formal acceptance).
# Plan: SINTER_V1180_REMAINING_PLAN_2026-12-06.md §12.1 (:395-413), DRAFT
# §5.4 (:206-224) and §5.6 (:241), ADDENDUM-ACCPREP §3 (:90-97) for L2.
#
#   run-low3.sh --guest lima:<vm> | ssh:<alias>  --label rocky10|ubuntu2404|aarch64
#               --binary <guest path of sinter>  --evidence <new dir>
#               --binary-sha256 <64-hex>  --binary-version 'sinter X.Y.Z'
#               --kind formal|pre-rc|measure-only  --source-commit <40-hex>
#               [--cases L1,L3,...] [--v1171-tarball <controller path>]
#               [--allow-reboot] [--disposable-guest]
#
# * Cases per label (DRAFT :210-223, :241): rocky10 L1-L14; ubuntu2404 L1,
#   L3-L14; aarch64 (Lima, native, separate build; not release evidence) L1,
#   L3-L8, L10-L14. --cases narrows that set; a case outside it is refused.
# * L5 reboots the guest: only with --allow-reboot (ssh: `systemctl reboot`
#   in the guest; lima: `limactl stop` + `limactl start`, a new boot either
#   way), and only when the old boot_id was read. Without it L5 is NOT RUN.
#   L5 is the reboot before `apply --approval` starts (case 1; see
#   guest/g-l5.sh); snapshot_host_changed between the in-apply re-plan and
#   the change (case 2) has no release-build mechanism: unit tests only,
#   real host NOT VERIFIED.
# * L9 needs --v1171-tarball: the staging copy of the published
#   sinter-v1.17.1-linux-x86_64.tar.gz; its SHA-256 must be
#   f1b0e64e81d9491ab6b89deb259b73371b6ec036e7f93311fef7ba48516955af
#   (SINTER_V1171_ACCEPTANCE_REPORT_2026-12-05.md:35; DRAFT:218). Checked here
#   and again in the guest. No download.
# * The tunnel step (low3_tunnel.py: L2 local MCP, the tunnel paths of L13,
#   the tunnel part of L9) reconfigures the guest's operate setup: only with
#   --disposable-guest, never for the aarch64 label (DRAFT §5.6).
# * Transport and evidence as release/acceptance/mig/run-mig-e2e.sh
#   (lib/guest-transport.sh, one contract for ssh:<alias> and lima:<vm>):
#   --guest-known-hosts FILE holds the console-verified host key
#   ("<alias> <type> <base64>"); strict checking, no other known_hosts, no
#   KnownHostsCommand, UpdateHostKeys=no and no connection multiplexing are
#   forced on the command line and checked with ssh -G before connecting
#   (never limactl shell / copy). After the L5 reboot a changed guest host key fails the strict
#   check, so no new boot is shown and L5 after is not run (never accepted
#   silently). Never no / accept-new; the evidence directory must not
#   exist (never overwritten); <dir>/<step>.txt with STEP_RC, timing.txt,
#   binary.txt, scripts.sha256, scripts-in-guest.txt.
# * No verdict here: the guest scripts print EXPECT/OBS/ERR lines; the
#   reviewer records each case with release/acceptance/lib/acc_record.py.
# * Safety: after every step a generic scan (private-key header, age secret
#   key, crypt hash) stops the run with exit 3, printing file:line only; the
#   synthetic canary is counted over the whole evidence at the end
#   (L12-driver-scan.txt, file names and counts only), never a stop.
# * Preparation and steps (Owner #66, lib/e2e-common.sh, as run-mig-e2e.sh):
#   --binary is the master copy, outside /var/lib/snlow3 and the other
#   directories a step or cleanup removes (refused otherwise); its file,
#   executable bit, --binary-sha256 and --binary-version are checked, the test
#   copy /var/lib/snlow3/bin/sinter is installed from it and checked before
#   every step. Connection, payload (sha256 compared in the guest, every file
#   compared after unpacking) and the v1.17.1 tarball copy are checked; any
#   failure stops before the first step. Every step runs under a wrapper that
#   prints its exit code as an end marker: a non-zero exit, a timeout or lost
#   session, "command not found", rc 126/127 inside the step or a missing
#   step end marker (SETUP_DONE, CASE_DONE, L5_READY_FOR_REBOOT,
#   TUNNEL_DONE, CLEANUP_DONE) is a failure; no later case starts and the
#   failure is never cleared. The cleanup step runs unless a safety stop is
#   recorded.
# * Exit: 0 every check passed and every selected step completed (not a
#   PASS), 1 HARNESS_FAILURE (also a failed reboot), 2 usage, 3 SAFETY-STOP,
#   4 ENVIRONMENT_FAILURE; last line DRIVER_RESULT=<class> (driver-result.txt).
set -u
here=$(cd "$(dirname "$0")" && pwd)
V1171_TARBALL_SHA256=f1b0e64e81d9491ab6b89deb259b73371b6ec036e7f93311fef7ba48516955af
CANARY=SNLOW3_CANARY_NOT_A_SECRET_7f3c
guest= label= bin= bsha= bver= ev= kind= commit= cases= tarball= reboot=no disposable=no
while [ $# -gt 0 ]; do
  case $1 in
    --guest) guest=$2; shift 2;;
    --label) label=$2; shift 2;;
    --binary) bin=$2; shift 2;;
    --binary-sha256) bsha=$2; shift 2;;
    --binary-version) bver=$2; shift 2;;
    --evidence) ev=$2; shift 2;;
    --kind) kind=$2; shift 2;;
    --source-commit) commit=$2; shift 2;;
    --cases) cases=$2; shift 2;;
    --v1171-tarball) tarball=$2; shift 2;;
    --allow-reboot) reboot=yes; shift;;
    --disposable-guest) disposable=yes; shift;;
    --guest-known-hosts) gkh=$2; shift 2;;
    *) echo "unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$guest" ] && [ -n "$label" ] && [ -n "$bin" ] && [ -n "$bsha" ] && [ -n "$bver" ] && [ -n "$ev" ] && [ -n "$kind" ] && [ -n "$commit" ] || { sed -n 6,11p "$0" >&2; exit 2; }
printf '%s' "$bsha" | grep -Eq '^[0-9a-f]{64}$' || { echo "--binary-sha256 must be 64 lowercase hex" >&2; exit 2; }
printf '%s' "$bver" | grep -Eq '^sinter [0-9A-Za-z.+-]+$' || { echo "--binary-version must be the exact first line of --version (sinter X.Y.Z)" >&2; exit 2; }
[ ! -e "$ev" ] || { echo "$ev exists: evidence is never overwritten" >&2; exit 2; }
case $kind in formal|pre-rc|measure-only) ;; *) echo "--kind must be formal, pre-rc or measure-only" >&2; exit 2;; esac
printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$' || { echo "--source-commit must be a full 40-hex commit" >&2; exit 2; }
case $label in
  rocky10)    plan_set="L1 L2 L3 L4 L5 L6 L7 L8 L9 L10 L11 L12 L13 L14";;
  ubuntu2404) plan_set="L1 L3 L4 L5 L6 L7 L8 L9 L10 L11 L12 L13 L14";;
  aarch64)    plan_set="L1 L3 L4 L5 L6 L7 L8 L10 L11 L12 L13 L14"
              [ "$disposable" = no ] || { echo "--disposable-guest is refused for aarch64: the tunnel step is not run on the long-lived Lima VM (DRAFT §5.6)" >&2; exit 2; };;
  *) echo "--label must be rocky10, ubuntu2404 or aarch64" >&2; exit 2;;
esac
sel=$plan_set
if [ -n "$cases" ]; then
  sel=
  for c in $(printf '%s' "$cases" | tr ',' ' '); do
    case " $plan_set " in *" $c "*) sel="$sel $c";; *) echo "$c is not in the plan for label $label (DRAFT :210-223, :241)" >&2; exit 2;; esac
  done
fi
has() { case " $sel " in *" $1 "*) return 0;; esac; return 1; }
if has L9; then
  [ -n "$tarball" ] && [ -f "$tarball" ] || { echo "L9 needs --v1171-tarball (or leave L9 out with --cases)" >&2; exit 2; }
  got=$(shasum -a 256 "$tarball" 2>/dev/null | cut -c1-64)
  [ "$got" = "$V1171_TARBALL_SHA256" ] || { echo "--v1171-tarball: SHA-256 is not the published v1.17.1 artifact" >&2; exit 2; }
fi
# OD-PREP-R1: strict host-key transport for ssh: and lima: (lib/guest-transport.sh;
# limactl shell / copy are not used because Lima's ssh.config disables the check)
. "$(cd "$(dirname "$0")/../../lib" && pwd -P)/e2e-common.sh" || exit 2
COPY=/var/lib/snlow3/bin/sinter
ec_bin_path_ok "$bin" /var/lib/snlow3 /root/snlow3 /tmp/snlow3 /run/snlow3 /var/lib/sinter-apply /etc/sinter-smoke \
  /var/tmp/snmige2e /tmp/snmige /root/snmige /srv/snmige /var/lib/sinter /etc/sinter || exit 2
. "$(cd "$(dirname "$0")/../../lib" && pwd -P)/guest-transport.sh" || exit 2
gt_setup "$guest" "${gkh:-}" 300 || exit 2
case $guest in lima:*) vm=${guest#lima:};; esac
ec_evidence_init "$ev" || exit 1
SD=/root/snlow3-scripts
ts() { date -u +%FT%TZ; }
leak_scan() { local hits
  hits=$(grep -nE -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY|AGE-SECRET-KEY-1|\$(1|2[abxy]|5|6|y|gy|7)\$(rounds=[0-9]+\$)?[./A-Za-z0-9$]{8,}' "$1" | cut -d: -f1 | tr '\n' ' ')
  [ -z "$hits" ] && return 0
  echo "SAFETY: secret-like text in $2 output (lines: $hits); stopping" | tee -a "$ev/timing.txt"; return 3; }
# step NAME TIMEOUT ARGV: the test copy is checked first (not before the
# cleanup, which removes it); ec_step runs ARGV and records the class
step() { local name=$1 t=$2; shift 2
  case $name in 99-cleanup) ;;
    *) ec_bin_check "$COPY" "$bsha" "$bver" "$ev/binary.txt" || { EC_LAST_RAN=no; echo "$(ts) step $name NOT started: the test copy check failed" >> "$ev/timing.txt"; return 1; };; esac
  ec_step "$name" "$t" "$@"; }
notrun() { printf 'NOT RUN %s: %s\n' "$1" "$2" | tee -a "$ev/not-run.txt" >> "$ev/timing.txt"; }
{ echo "$(ts) low3 start kind=$kind label=$label commit=$commit"; echo "selected:$sel"; } > "$ev/timing.txt" || { echo "HARNESS_FAILURE: timing.txt cannot be written" >&2; exit 1; }
rc_all=0

# payload: guest scripts, fixtures, and (tunnel) tunnel_smoke.py + the CT recipe
stage=$(mktemp -d) || exit 1
tarf=$(mktemp) || { rmdir -- "$stage"; exit 1; }
trap 'rm -rf -- "$stage"; rm -f -- "$tarf"' EXIT
# ---- preparation (HIGH-01): each check must pass; no step runs otherwise ----
prep() { local r got
  ec_connect || return 1
  cp "$here"/guest/*.sh "$here"/guest/*.py "$stage/" && mkdir "$stage/fixtures" && cp "$here"/fixtures/*.yaml "$stage/fixtures/" \
    && cp "$here/../../../tunnel-smoke/tunnel_smoke.py" "$stage/" && cp "$here/../ct/chrony-accept.yaml" "$stage/ct-chrony.yaml" \
    || { ec_note 1 "the payload could not be staged"; return 1; }
  ec_push_tree "$stage" /tmp/snlow3-scripts.tar "$SD" || return 1
  ec_prep_binary "$bin" "$bsha" "$bver" "$COPY" "$ev/binary.txt" || return 1
  if has L9; then
    gcopy "$tarball" /tmp/snlow3-v1171.tar.gz; r=$?
    [ $r = 0 ] || { ec_note 1 "the v1.17.1 tarball copy failed (rc $r)"; return 1; }
    got=$(g 120 sha256sum -- /tmp/snlow3-v1171.tar.gz 2>/dev/null | cut -c1-64)
    [ "$got" = "$V1171_TARBALL_SHA256" ] || { ec_note 1 "the v1.17.1 tarball in the guest has sha256 '${got:-none}'"; return 1; }
    echo "v1.17.1 tarball in the guest: sha256 $got (published value)" >> "$ev/binary.txt"
  fi
  return 0; }
if ! prep; then echo "$(ts) preparation failed: no step was started" >> "$ev/timing.txt"; ec_finish; exit $rc_all; fi
# interrupted: run the guest cleanup once, keep the evidence, exit 1
on_signal() { trap - INT TERM; echo "$(ts) interrupted: guest cleanup" >> "$ev/timing.txt"
  g 600 sudo bash "$SD/g-cleanup.sh" > "$ev/99-cleanup-after-interrupt.txt" 2>&1; exit 1; }
trap on_signal INT TERM
step 00-setup 600 bash "$SD/g-setup.sh" || :
[ $rc_all = 0 ] && { ec_need 'SETUP_DONE$' 00-setup || :; }
run_case() { # run_case <step name> <timeout> <script> [args]; skipped after a failure
  [ $rc_all = 0 ] || return 0
  local mk='CASE_DONE$'
  case $1 in 20-tunnel) mk='TUNNEL_DONE rc=0$';; 05-L5-before) mk='(L5_READY_FOR_REBOOT|CASE_DONE)$';; esac
  step "$@" && { ec_need "$mk" "$1" || :; }; }
if has L1 || has L10; then run_case 01-L1-L10 900 bash "$SD/g-l1-l10.sh"; fi
if has L3; then run_case 03-L3 900 bash "$SD/g-l3.sh"; fi
if has L4; then run_case 04-L4 1200 bash "$SD/g-l4.sh"; fi
if has L6; then run_case 06-L6 900 bash "$SD/g-l6.sh"; fi
if has L7; then run_case 07-L7 900 bash "$SD/g-l7.sh"; fi
if has L8 || has L11; then run_case 08-L8-L11 1200 bash "$SD/g-l8-l11.sh"; fi
if has L9; then run_case 09-L9-local 900 bash "$SD/g-l9-local.sh" /tmp/snlow3-v1171.tar.gz; fi
if has L12; then run_case 12-L12 900 bash "$SD/g-l12.sh"; fi
if has L13 || has L14; then run_case 13-L13-L14 900 bash "$SD/g-l13-l14.sh"; fi
parts=
has L2 && parts="$parts,l2"
has L13 && [ "$label" != aarch64 ] && parts="$parts,l13"
has L9 && parts="$parts,l9"
parts=${parts#,}
if [ -n "$parts" ]; then
  if [ "$disposable" = yes ]; then
    run_case 20-tunnel 3600 env SNLOW3_DISPOSABLE=yes python3 -s -E "$SD/low3_tunnel.py" --sinter /var/lib/snlow3/bin/sinter \
      --old-sinter /var/lib/snlow3/bin/sinter-1.17.1 --parts "$parts" --recipe-dir "$SD" --work /var/lib/snlow3/work/tunnel
  else
    notrun "tunnel step ($parts)" "needs --disposable-guest (it reconfigures the guest's operate setup)"
  fi
fi
if has L5; then
  if [ "$reboot" != yes ]; then notrun L5 "needs --allow-reboot"
  elif [ $rc_all = 0 ]; then
    run_case 05-L5-before 900 bash "$SD/g-l5.sh" before
    if [ $rc_all = 0 ] && grep -q '^L5_READY_FOR_REBOOT$' "$ev/05-L5-before.txt"; then
      b0=$(g 30 cat /proc/sys/kernel/random/boot_id 2>/dev/null)
      # a new boot can only be shown against a known old one: no reboot without it
      if ! printf '%s' "$b0" | grep -Eq '^[0-9a-f-]{36}$'; then
        notrun L5 "the guest's boot_id could not be read before the reboot (no reboot done)"
      else
      echo "$(ts) reboot start" >> "$ev/timing.txt"
      case $guest in
        ssh:*) g 30 sudo systemctl reboot > "$ev/05-L5-reboot.txt" 2>&1; sleep 20;;
        lima:*) { timeout 600 limactl stop "$vm" && timeout 900 limactl start "$vm"; } < /dev/null > "$ev/05-L5-reboot.txt" 2>&1;;
      esac
      up=no
      for _ in $(seq 1 90); do
        b1=$(g 20 cat /proc/sys/kernel/random/boot_id 2>/dev/null)
        if printf '%s' "$b1" | grep -Eq '^[0-9a-f-]{36}$' && [ "$b1" != "$b0" ]; then up=yes; break; fi
        sleep 10
      done
      echo "REBOOT new_boot=$up" >> "$ev/05-L5-reboot.txt"
      echo "$(ts) reboot end new_boot=$up" >> "$ev/timing.txt"
      if [ $up = yes ]; then run_case 05-L5-after 900 bash "$SD/g-l5.sh" after
      else ec_note 1 "the guest did not come back with a new boot: L5 after-stage and cleanup not run"; fi
      fi
    fi
  fi
fi
# cleanup runs unless a safety stop is recorded or the guest is unreachable after a failed reboot
if [ "${up:-yes}" = yes ] && [ "$rc_all" != 3 ]; then step 99-cleanup 600 bash "$SD/g-cleanup.sh" && { ec_need 'CLEANUP_DONE$' 99-cleanup || :; }
else echo "$(ts) cleanup step NOT run (safety stop recorded or guest unreachable): the guest state is kept for review" >> "$ev/timing.txt"; fi
# the synthetic canary over the whole evidence (L12, file names and counts only)
grep -rc -- "$CANARY" "$ev" 2>/dev/null | awk -F: '$NF != "0"' > "$ev/L12-driver-scan.txt"
echo "files_with_canary=$(grep -c . "$ev/L12-driver-scan.txt")" >> "$ev/L12-driver-scan.txt"
echo "$(ts) low3 end rc_all=$rc_all" >> "$ev/timing.txt"
echo "evidence: $ev (record each case with acc_record.py; see checks/low3/README.md)"
ec_finish
exit $rc_all
