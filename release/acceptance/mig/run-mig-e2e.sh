#!/usr/bin/env bash
# MIG real-host E2E driver (generalised from the MIG-R1 e2e-run.sh). Runs the
# vm/*.sh steps as root inside ONE disposable guest and keeps every log.
#
#   run-mig-e2e.sh --guest lima:<vm> | ssh:<alias>  --binary <guest path of sinter>
#                  --binary-sha256 <64-hex> --binary-version 'sinter X.Y.Z'
#                  --evidence <new dir> --kind formal|pre-rc|measure-only
#                  --source-commit <40-hex>
#                  [--steps default|bs|a0|relabel|sigkill|a11-a|a11-b|a11-c|a1|a4|a7|sudors|a01]
#                  [--a11-transfer <dir>] [--a11-console-fp SHA256:<43>]
#                  [--a11-console-ready]   (required by --steps a11-b)
#
# Modes (OD-PREP, 2026-12-09, added; default and bs are unchanged):
#   a0       setup -> vm-a0-refusal.sh -> cleanup (MIG-A0, release build on an
#            unmeasured environment; ADDENDUM-MIG-R1 :10, :21, :26, :44)
#   relabel  setup -> vm-relabel.sh -> cleanup (--selinux-relabel, MIGCLOSE :58)
#   sigkill  setup -> vm-sigkill.sh -> cleanup (SIGKILL residue, MIGCLOSE :59)
#   a11-a / a11-b / a11-c  MIG-A11 on three guest states run serially
#            (MIGCLOSE :36-46): (a) original, (b) rebuilt from the same base
#            image (new host key), (c) rebuilt again (another key). The
#            operator rebuilds the guest between stages, reads the new
#            ed25519 fingerprint on the guest console
#            (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) and registers
#            it in the acceptance known_hosts before the stage (MIGCLOSE :42).
#            Each stage: setup -> step -> cleanup.
#     --a11-transfer DIR  carries the stage exports between guests: a11-a.tar
#            (artifact, synthetic test identity, records) and a11-b.tar
#            (recipe pinned to b's key, its synthetic re-encryption identity).
#            DIR must be owned by the operator, mode 0700, outside the
#            evidence directory; a11-a creates it when absent. It holds
#            synthetic test keys and artifacts only and is NOT evidence: only
#            the tar SHA-256s go to <evidence>/a11-transfer.txt. The operator
#            removes DIR after stage (c).
#     --a11-console-fp SHA256:...  (a11-b, a11-c) the guest key as read on
#            the console; the step refuses if the guest's key differs, and
#            a11-b gives it to --rebuilt-host-recovery.
#     --a11-console-ready  (a11-b only, mandatory; OD-PREP-R1) the operator
#            asserts that an independent root login on the guest CONSOLE
#            (Hyper-V serial / VM console, not ssh) works now. a11-b
#            overwrites the guest's ssh host key and restarts the ssh unit;
#            if its verified recovery fails, only the console can repair the
#            guest. Without the flag the driver refuses a11-b (exit 2) and
#            vm-a11-b.sh refuses too. a11-b runs the cleanup step only when its
#            log carries A11_HOSTKEY_STATE=clean (own key set verified back,
#            or never touched); otherwise (RECOVERY REQUIRED, step timeout,
#            lost session) it stops with exit 3, skips the transfer removal
#            and the cleanup step, and the operator follows
#            mig/A11-RECOVERY.md on the console.
# Modes (OD-R2-1, Owner #63, 2026-12-09, added; existing modes unchanged; the
# procedure, expected values and decision rules are in mig/REQUIRED-FIVE.md):
#   a1       setup -> vm-a1-depth.sh -> cleanup (MIG-A1 depth 16/17, ADDENDUM-MIG :19)
#   a4       setup -> vm-a4-accounts.sh -> vm-a4h-hashes.sh (Owner #70: hash and expiry
#            cases, apply on synthetic accounts only) -> cleanup (MIG-A4 fence refusals for the
#            connection account, the --sudo invoker and uid 0; plan only, ADDENDUM-MIG :22)
#   a7       setup -> vm-a7-diskfull.sh -> cleanup (MIG-A7 disk full on a tmpfs the
#            step mounts and removes itself, ADDENDUM-MIG :25)
#   sudors   setup -> vm-sudors.sh -> cleanup (Ubuntu only: sudo / sudo-rs record and
#            recording checks, MIGCLOSE :23-24, ADDENDUM-MIG-R1 :24, :36)
#   a01      vm-a01-register.sh only, like bs (backup refusal, register / result
#            case A-01, ADDENDUM-MIG-R1 :103); the step cleans up after itself
# * Transport (lib/guest-transport.sh; one contract since OD-PREP-R2) for
#   ssh:<alias> and lima:<vm>, every command, copy and fetch:
#   --guest-known-hosts FILE holds only the console-verified host key
#   ("<alias> <type> <base64>"); strict checking, that file only, no
#   KnownHostsCommand, UpdateHostKeys=no and no connection multiplexing are
#   forced on the command line (Lima's config, which turns the check off, is
#   overridden; limactl shell / copy are not used). The effective options are
#   re-read with ssh -G and the run is refused before connecting unless all
#   hold. Never -o StrictHostKeyChecking=no /
#   accept-new.
# * Binary (MEDIUM-01, Owner #66): --binary is the MASTER copy, already in the
#   guest (built there or copied after a sha256 check), outside every
#   directory a step or cleanup removes (refused otherwise, exit 2). The
#   driver checks the master (file, executable, --binary-sha256,
#   --binary-version), installs the TEST COPY /var/tmp/snmige2e-build/target/
#   debug/sinter from it (vm-r3-13-cleanup.sh removes that directory) and
#   checks the copy again before every step. Any mismatch: no step runs.
# * Preparation (HIGH-01): guest connection and sudo -n, evidence directory
#   writable, payload copied (sha256 compared in the guest), unpacked, every
#   file compared against the local list, environment record with its
#   required keys, master and copy checks. Each failure stops before the
#   first step with a non-zero exit and the reason (lib/e2e-common.sh).
# * Evidence: <dir>/env.txt (env-record-mig.sh), <dir>/<step>.txt with
#   STEP_RC, timing.txt, scripts-in-guest.txt. This script does NOT call
#   acc_record.py: the operator runs `acc_record.py start` (with env.txt
#   and the binary sha256 from binary.txt), then records step verdicts with
#   `acc_record.py step` (expected values: ADDENDUM-MIG §2, MIG-R1 §2.3,
#   #8 §7), never by this script: a step's exit code alone is not a PASS.
# * Steps (HIGH-02): every step runs under a wrapper that prints its exit code
#   as an end marker (lib/e2e-common.sh ec_step). A step exiting non-zero, a
#   timeout or lost session (no end marker), a secret-like text, "YES-LEAK",
#   "command not found" or a command returning 126/127 inside the step is a
#   failure; no later normal step starts after it, and a failure is never
#   cleared by a later step or the cleanup. Expected product refusals are
#   observed INSIDE the step scripts (EXPECT/OBS lines; the step exits 0) and
#   judged by the reviewer. Only the file name and line number of a
#   secret-like match are printed, never the match itself. Leaks that a step
#   reports only as a count or a file name (canary counts) are judged from
#   the log when the step is recorded.
# * The cleanup step runs when no safety stop is recorded (a harness or
#   environment failure after which the step scripts have returned still
#   cleans up); after a safety stop it is skipped and the state is kept for
#   the console review. Synthetic data only (prefixes snmige, snmigbs).
# * Exit status (lib/e2e-common.sh): 0 every check passed and every selected
#   step completed (not a PASS), 1 HARNESS_FAILURE, 2 usage, 3 SAFETY-STOP,
#   4 ENVIRONMENT_FAILURE; the last line is DRIVER_RESULT=<class> with the
#   reasons (also in driver-result.txt).
set -u
here=$(cd "$(dirname "$0")" && pwd)
guest= bin= bsha= bver= ev= kind= commit= steps=default xfer= cfp= cready=0
while [ $# -gt 0 ]; do
  case $1 in
    --guest) guest=$2; shift 2;;
    --binary) bin=$2; shift 2;;
    --binary-sha256) bsha=$2; shift 2;;
    --binary-version) bver=$2; shift 2;;
    --evidence) ev=$2; shift 2;;
    --kind) kind=$2; shift 2;;
    --source-commit) commit=$2; shift 2;;
    --steps) steps=$2; shift 2;;
    --a11-transfer) xfer=$2; shift 2;;
    --a11-console-fp) cfp=$2; shift 2;;
    --a11-console-ready) cready=1; shift;;
    --guest-known-hosts) gkh=$2; shift 2;;
    *) echo "unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$guest" ] && [ -n "$bin" ] && [ -n "$ev" ] && [ -n "$kind" ] && [ -n "$commit" ] || { sed -n 2,12p "$0" >&2; exit 2; }
case $steps in default|bs|a0|relabel|sigkill|a11-a|a11-b|a11-c|a1|a4|a7|sudors|a01) ;; *) echo "unknown --steps $steps" >&2; exit 2;; esac
case $steps in
  a11-*) [ -n "$xfer" ] || { echo "--steps $steps needs --a11-transfer <dir>" >&2; exit 2; }
         if [ "$steps" != a11-a ]; then printf '%s' "$cfp" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' || { echo "--steps $steps needs --a11-console-fp SHA256:<43 chars> (read on the guest console)" >&2; exit 2; }; fi
         if [ "$steps" = a11-b ]; then [ $cready = 1 ] || { echo "--steps a11-b needs --a11-console-ready: confirm a root login on the guest console first (mig/A11-RECOVERY.md)" >&2; exit 2; }
         else [ $cready = 0 ] || { echo "--a11-console-ready is for --steps a11-b only" >&2; exit 2; }; fi
         [ "$steps" = a11-a ] && [ ! -e "$xfer" ] && { mkdir -m 0700 "$xfer" || exit 2; }
         [ -d "$xfer" ] && [ -O "$xfer" ] && [ "$(ls -ld "$xfer" | cut -c1-10)" = drwx------ ] || { echo "--a11-transfer $xfer must be a directory owned by you with mode 0700" >&2; exit 2; }
         case $steps in
           a11-a) [ ! -e "$xfer/a11-a.tar" ] || { echo "$xfer/a11-a.tar exists: start stage (a) with a new transfer directory" >&2; exit 2; };;
           a11-b) [ -f "$xfer/a11-a.tar" ] && [ ! -e "$xfer/a11-b.tar" ] || { echo "$xfer must hold a11-a.tar and no a11-b.tar" >&2; exit 2; };;
           a11-c) [ -f "$xfer/a11-b.tar" ] || { echo "$xfer must hold a11-b.tar" >&2; exit 2; };;
         esac;;
  *) [ -z "$xfer$cfp" ] && [ $cready = 0 ] || { echo "--a11-transfer / --a11-console-fp / --a11-console-ready are for --steps a11-a|a11-b|a11-c only" >&2; exit 2; };;
esac
[ ! -e "$ev" ] || { echo "$ev exists: evidence is never overwritten" >&2; exit 2; }
case $kind in formal|pre-rc|measure-only) ;; *) echo "--kind must be formal, pre-rc or measure-only" >&2; exit 2;; esac
printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$' || { echo "--source-commit must be a full 40-hex commit" >&2; exit 2; }
printf '%s' "$bsha" | grep -Eq '^[0-9a-f]{64}$' || { echo "--binary-sha256 <64 lowercase hex> is required (the expected sha256 of --binary)" >&2; exit 2; }
printf '%s' "$bver" | grep -Eq '^sinter [0-9A-Za-z.+-]+$' || { echo "--binary-version 'sinter X.Y.Z' is required (the exact first line of --version)" >&2; exit 2; }
COPY=/var/tmp/snmige2e-build/target/debug/sinter
SD=/tmp/snmige-e2e-scripts
# the master binary must survive every step and cleanup of this kit (MEDIUM-01)
. "$(cd "$(dirname "$0")/../lib" && pwd -P)/e2e-common.sh" || exit 2
ec_bin_path_ok "$bin" /var/tmp/snmige2e /var/tmp/snmige- /tmp/snmige /root/snmige /root/snmigbs /root/.sinter \
  /srv/snmige /srv/snmigbs /home/snmige /var/lib/sinter /etc/sinter /var/log/sudo-io /var/lib/snlow3 /root/snlow3 /tmp/snlow3 || exit 2
# OD-PREP-R1: strict host-key transport for ssh: and lima: (lib/guest-transport.sh;
# limactl shell / copy are not used because Lima's ssh.config disables the check)
. "$(cd "$(dirname "$0")/../lib" && pwd -P)/guest-transport.sh" || exit 2
gt_setup "$guest" "${gkh:-}" 120 || exit 2
ec_evidence_init "$ev" || exit 1
if [ -n "$xfer" ]; then
  xa=$(cd "$xfer" && pwd -P) && ea=$(cd "$ev" && pwd -P) || exit 2
  case "$xa/" in "$ea/"*) echo "--a11-transfer must be outside the evidence directory" >&2; rmdir "$ev" 2>/dev/null; exit 2;; esac
  case "$ea/" in "$xa/"*) echo "the evidence directory must be outside --a11-transfer" >&2; rmdir "$ev" 2>/dev/null; exit 2;; esac
fi
ts() { date -u +%FT%TZ; }
# step NAME TIMEOUT SCRIPT [ARGS]: the test copy is checked first (not before
# the cleanup steps, which remove it), then ec_step runs the script and
# records the class; the caller only decides what may follow.
step() { local name=$1 t=$2 f=$3; shift 3
  case $f in vm-r3-13-cleanup.sh|vm-bs-cleanup.sh) ;;
    *) ec_bin_check "$COPY" "$bsha" "$bver" "$ev/binary.txt" || { EC_LAST_RAN=no; echo "$(ts) step $name NOT started: the test copy check failed" >> "$ev/timing.txt"; return 1; };; esac
  ec_step "$name" "$t" bash "$SD/$f" "$@"; }
# the cleanup step's own residue lines must be 0 (a cleanup that ran is not a clean guest)
cleanup_check() { grep -q '^   leftovers: 0$' "$ev/13-cleanup.txt" && grep -q '^   prefix users: 0 groups: 0 shadow: 0 gshadow: 0 ' "$ev/13-cleanup.txt" \
    || ec_note 1 "13-cleanup: test data left (leftovers or prefix accounts not 0)"; }
# cleanup is allowed unless a safety stop is recorded (HIGH-02 §4.3)
may_cleanup() { [ "$hk_stop" = 0 ] && [ "$rc_all" != 3 ]; }
# Generic leak scan: report file:line only, never the matched text.
leak_scan() { local hits
  hits=$(grep -nE -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY|AGE-SECRET-KEY-1|\$(1|2[abxy]|5|6|y|gy|7)\$(rounds=[0-9]+\$)?[./A-Za-z0-9$]{8,}' "$1" | cut -d: -f1 | tr '\n' ' ')
  [ -z "$hits" ] && return 0
  echo "SAFETY: secret-like text in $2 output (lines: $hits); stopping" | tee -a "$ev/timing.txt"; return 3; }
echo "$(ts) e2e start kind=$kind steps=$steps" > "$ev/timing.txt" || { echo "HARNESS_FAILURE: timing.txt cannot be written" >&2; exit 1; }
rc_all=0 hk_stop=0
# ---- preparation (HIGH-01): each check must pass; no step runs otherwise ----
prep() { local stage r k miss=
  ec_connect || return 1
  stage=$(mktemp -d) || { ec_note 1 "mktemp failed"; return 1; }
  cp "$here"/vm/*.sh "$here/env-record-mig.sh" "$stage/" || { rm -rf -- "$stage"; ec_note 1 "the step scripts could not be staged"; return 1; }
  ec_push_tree "$stage" /tmp/snmige-e2e-scripts.tar "$SD"; r=$?
  rm -f -- "$stage"/*.sh && rmdir -- "$stage"
  [ $r = 0 ] || return 1
  g 120 sudo sh "$SD/env-record-mig.sh" > "$ev/env.txt" 2>&1; r=$?
  [ $r = 0 ] || { ec_note 1 "the environment record failed (rc $r)"; return 1; }
  for k in os.id os.version_id os.arch kernel selinux sudo.impl; do
    grep -Eq "^$k=.+" "$ev/env.txt" && ! grep -Eq "^$k=unknown$" "$ev/env.txt" || miss="$miss $k"; done
  [ -z "$miss" ] || { ec_note 1 "the environment record lacks:$miss"; return 1; }
  ec_prep_binary "$bin" "$bsha" "$bver" "$COPY" "$ev/binary.txt" || return 1
  return 0; }
if ! prep; then echo "$(ts) preparation failed: no step was started" >> "$ev/timing.txt"; ec_finish; exit $rc_all; fi
case $steps in
  default)
    step 01-setup 900 vm-setup.sh || :
    if [ $rc_all = 0 ] && ! grep -q '^SETUP_DONE$' "$ev/01-setup.txt"; then
      ec_note 1 "setup did not finish (no SETUP_DONE): later steps skipped"
    fi
    if [ $rc_all = 0 ]; then
      g 60 sudo install -m 0600 -o root -g root "$SD/lib.sh" /root/snmige/lib.sh >> "$ev/01-setup.txt" 2>&1 || ec_note 1 "lib.sh could not be installed in /root/snmige"
    fi
    if [ $rc_all = 0 ]; then
      for s in "02-recording 1800 vm-r3-01-recording.sh" "04-collect 2400 vm-r3-02-collect.sh" \
               "06-inspect 900 vm-06-inspect.sh" "07-rr 900 vm-07-rr.sh" "08-plan 900 vm-08-apply.sh" \
               "09-apply 1800 vm-09-apply.sh" "10-conflict 1800 vm-10-conflict.sh" \
               "05b-hostkey-refusals 900 vm-r3-03b-hostkey-unmapped.sh" "05c-hostkey-before 300 vm-hk-before.sh" \
               "05d-hostkey-same-host 1800 vm-hk-run.sh" "05e-r1-cases 1800 vm-r1-cases.sh" \
               "11-residue 1800 vm-r3-11-residue.sh" "12-sudoio 600 vm-sudoio-scan.sh"; do
        # shellcheck disable=SC2086
        step $s || break
      done
    fi
    if may_cleanup; then { step 13-cleanup 900 vm-r3-13-cleanup.sh && cleanup_check; } || :
    else echo "$(ts) cleanup step NOT run: a safety stop is recorded; the guest state is kept for the console review" >> "$ev/timing.txt"; fi;;
  bs)
    step bs-e2e 1800 vm-bs-e2e.sh /var/tmp/snmige2e-build/target/debug/sinter || :
    [ $rc_all = 0 ] && { ec_need E2E_DONE bs-e2e || :; }
    if [ "$EC_LAST_RAN" = yes ] && may_cleanup; then step bs-cleanup 600 vm-bs-cleanup.sh && { ec_need CLEANUP_DONE bs-cleanup || :; }
    else echo "$(ts) bs-cleanup NOT run (safety stop recorded, or bs-e2e never started)" >> "$ev/timing.txt"; fi;;
  a01)
    step a01-register 8400 vm-a01-register.sh /var/tmp/snmige2e-build/target/debug/sinter || :
    # a missing end marker (timeout, lost session, abort) is a safety stop, never completion (#64 §8)
    [ "$EC_LAST_RAN" != yes ] || grep -q '^A01_DONE' "$ev/a01-register.txt" || { echo "$(ts) SAFETY: a01-register did not finish (no A01_DONE): the guest script may still run; reviewer records NOT VERIFIED" | tee -a "$ev/timing.txt" >&2; rc_all=3; ec_reason 3 "a01-register: no A01_DONE"; };;
  a0|relabel|sigkill|a11-*|a1|a4|a7|sudors)
    # setup, then lib.sh into /root/snmige, then the one step; cleanup always
    step 01-setup 900 vm-setup.sh || :
    if [ $rc_all = 0 ] && ! grep -q '^SETUP_DONE$' "$ev/01-setup.txt"; then
      ec_note 1 "setup did not finish (no SETUP_DONE): later steps skipped"
    fi
    if [ $rc_all = 0 ]; then g 60 sudo install -m 0600 -o root -g root "$SD/lib.sh" /root/snmige/lib.sh >> "$ev/01-setup.txt" 2>&1 || ec_note 1 "lib.sh could not be installed in /root/snmige"; fi
    XG=/tmp/snmige-a11-xfer; XIN=/tmp/snmige-a11-in.tar
    # fetch NAME: stage export from the guest into --a11-transfer, sha256 checked against the step log
    fetch() { local f=$1 want got
      want=$(sed -n 's/^   export tar sha256: \([0-9a-f]\{64\}\).*/\1/p' "$ev/$2.txt" | tail -1)
      gfetch "$XG/$f" "$xfer/$f" && chmod 0600 "$xfer/$f" || { echo "$(ts) fetch $f failed" >> "$ev/timing.txt"; return 1; }
      got=$(shasum -a 256 "$xfer/$f" | cut -c1-64)
      echo "$f fetched sha256=$got guest=$want match=$([ "$got" = "$want" ] && echo yes || echo NO)" >> "$ev/a11-transfer.txt"
      [ "$got" = "$want" ] || { echo "$(ts) fetch $f: sha256 differs from the step log" >> "$ev/timing.txt"; return 1; }; }
    push() { echo "$1 pushed sha256=$(shasum -a 256 "$xfer/$1" | cut -c1-64)" >> "$ev/a11-transfer.txt"
      gcopy "$xfer/$1" $XIN && g 30 chmod 0600 $XIN; }
    # a step that never started (test copy check failed) has no end marker to miss
    need_done() { [ "$EC_LAST_RAN" = yes ] || return 0; grep -q "^$1" "$ev/$2.txt" && return 0
      echo "$(ts) SAFETY: $2 did not finish (no $1: timeout, lost session or abort): cleanup skipped; the guest script may still run; reviewer records NOT VERIFIED" | tee -a "$ev/timing.txt" >&2
      rc_all=3; ec_reason 3 "$2: no $1"; hk_stop=1; }
    if [ $rc_all = 0 ]; then
      case $steps in
        a0) step a0-refusal 1800 vm-a0-refusal.sh || :; need_done A0_DONE a0-refusal;;
        relabel) step relabel 1800 vm-relabel.sh || :; grep -q '^RELABEL_NA$' "$ev/relabel.txt" || need_done RELABEL_DONE relabel;;
        sigkill) step sigkill 1800 vm-sigkill.sh || :
                 if [ "$EC_LAST_RAN" = yes ] && ! grep -q '^SIGKILL_PROC_STATE=clean$' "$ev/sigkill.txt"; then
                   echo "$(ts) SAFETY: sigkill test-owned process state not recorded clean (SIGKILL_SAFETY_STOP, timeout or lost session): cleanup skipped; remaining processes may still use the fixtures" | tee -a "$ev/timing.txt" >&2
                   rc_all=3; hk_stop=1; ec_reason 3 "see timing.txt (end marker or clean-state record missing)"
                 fi
                 need_done SIGKILL_DONE sigkill;;
        # step timeouts exceed the sum of the inner sinter timeouts; a missing end
        # marker (timeout, lost session, abort) is a safety stop: the guest script
        # may still run, so the driver's cleanup step is skipped (#64 §8)
        a1) step a1-depth 4900 vm-a1-depth.sh || :; need_done A1_DONE a1-depth;;
        a4) step a4-accounts 4000 vm-a4-accounts.sh || :; need_done A4_DONE a4-accounts
            if grep -q '^A4_DONE' "$ev/a4-accounts.txt" 2>/dev/null; then step a4h-hashes 3000 vm-a4h-hashes.sh || :; need_done A4H_DONE a4h-hashes; fi;;
        a7) step a7-diskfull 3600 vm-a7-diskfull.sh || :
            # only a positive record of a verified cleanup lets the driver clean up (M-01, Owner #64)
            if [ "$EC_LAST_RAN" = yes ] && ! grep -q '^A7_CLEANUP_STATE=clean$' "$ev/a7-diskfull.txt"; then
              echo "$(ts) SAFETY: a7 cleanup not recorded clean (A7_SAFETY_STOP, timeout or lost session): cleanup skipped; the test tmpfs mounts and fixtures may remain; recover on the guest console (mig/REQUIRED-FIVE.md §3)" | tee -a "$ev/timing.txt" >&2
              rc_all=3; hk_stop=1; ec_reason 3 "see timing.txt (end marker or clean-state record missing)"
            fi
            need_done A7_DONE a7-diskfull;;
        sudors) step sudors 2900 vm-sudors.sh || :; need_done SUDORS_DONE sudors;;
        a11-a) step a11-a 1800 vm-a11-a.sh || :
               if [ $rc_all = 0 ]; then grep -q '^A11_A_DONE$' "$ev/a11-a.txt" && fetch a11-a.tar a11-a || ec_note 1 "a11-a: no A11_A_DONE or the export fetch failed"; fi;;
        a11-b) if push a11-a.tar; then
                 step a11-b 2400 vm-a11-b.sh "$cfp" --console-ready || :
                 # host key state: only a positive record lets the run go on
                 if [ "$EC_LAST_RAN" = yes ] && ! grep -q '^A11_HOSTKEY_STATE=clean$' "$ev/a11-b.txt"; then
                   echo "$(ts) SAFETY: a11-b host key state not recorded clean (RECOVERY REQUIRED, timeout or lost session): transfer removal and cleanup skipped; follow mig/A11-RECOVERY.md on the guest console" | tee -a "$ev/timing.txt" >&2
                   rc_all=3; hk_stop=1; ec_reason 3 "see timing.txt (end marker or clean-state record missing)"
                 fi
                 if [ $rc_all = 0 ]; then grep -q '^A11_B_DONE$' "$ev/a11-b.txt" && fetch a11-b.tar a11-b || ec_note 1 "a11-b: no A11_B_DONE or the export fetch failed"; fi
               else ec_note 1 "push a11-a.tar failed"; fi;;
        a11-c) if push a11-b.tar; then step a11-c 1200 vm-a11-c.sh "$cfp" || :; need_done A11_C_DONE a11-c
               else ec_note 1 "push a11-b.tar failed"; fi;;
      esac
    fi
    [ "$rc_all" = 3 ] && hk_stop=1   # any safety stop keeps the guest state (HIGH-02 §4.3)
    if [ $hk_stop = 1 ]; then
      echo "$(ts) cleanup step NOT run (a11-b, sigkill, a7, missing end marker or other safety stop); for a11-b run it on the console after the recovery (mig/A11-RECOVERY.md), for sigkill after the remaining test-owned processes listed in sigkill.txt are gone, for a7 after the console recovery of mig/REQUIRED-FIVE.md §3" >> "$ev/timing.txt"
    else
      case $steps in a11-*) g 60 sudo rm -rf $XG $XIN >> "$ev/timing.txt" 2>&1;; esac
      { step 13-cleanup 900 vm-r3-13-cleanup.sh && cleanup_check; } || :
    fi;;
esac
[ -n "$xfer" ] && echo "transfer directory (synthetic test material, not evidence; remove after stage c): $xfer"
echo "$(ts) e2e end rc_all=$rc_all" >> "$ev/timing.txt"
echo "evidence: $ev (record the step verdicts with acc_record.py; see README)"
ec_finish
exit $rc_all
