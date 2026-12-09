# Shared failure handling of the real-host drivers (Owner #66, 2026-12-09):
# release/acceptance/mig/run-mig-e2e.sh and checks/low3/run-low3.sh.
# Sourced after lib/guest-transport.sh (needs g, gcopy) and after the driver
# has set ev (evidence directory) and defined ts. It keeps the driver result in
# the driver's own variable rc_all.
#
# Result classes = driver exit codes (a run never prints a verdict: exit 0
# only says every preparation check passed and every selected step completed;
# the reviewer still judges each case from the logs):
#   0  OK
#   1  HARNESS_FAILURE      the kit could not prepare or run a step (payload,
#                           binary, evidence write, a step exiting non-zero,
#                           a command that could not be run: rc 126/127)
#   3  SAFETY-STOP          a step stopped itself (exit 3), a secret-like text,
#                           a timeout or a lost session (no end marker: the
#                           guest script may still run), a missing required
#                           end marker
#   4  ENVIRONMENT_FAILURE  the guest is not usable as is (no connection or
#                           no sudo -n, a step exiting 4 such as a missing
#                           required command, "command not found")
# A failure is never cleared: 3 overrides everything, otherwise the first
# failure stays. Later steps are not started after a failure; the drivers run
# their cleanup step only when no safety stop is recorded.
rc_all=${rc_all:-0}
EC_REASONS=
EC_LAST_RAN=no
ec_class() { case $1 in 0) echo OK;; 3) echo SAFETY-STOP;; 4) echo ENVIRONMENT_FAILURE;; *) echo HARNESS_FAILURE;; esac; }
# ec_note CODE TEXT: record a failure (1, 3 or 4; any other non-zero counts as 1)
ec_note() { local c=$1; shift; [ "$c" = 0 ] && return 0
  case $c in 1|3|4) ;; *) c=1;; esac
  if [ "$c" = 3 ] || [ "$rc_all" = 0 ]; then rc_all=$c; fi
  EC_REASONS="${EC_REASONS:+$EC_REASONS | }$(ec_class "$c"): $*"
  echo "$(ts) $(ec_class "$c"): $*" >> "$ev/timing.txt" 2>/dev/null || echo "$(ts) $(ec_class "$c"): $*" >&2; }
# ec_reason CODE TEXT: add a reason for a class the driver set itself (already in timing.txt)
ec_reason() { EC_REASONS="${EC_REASONS:+$EC_REASONS | }$(ec_class "$1"): $2"; }
# ec_evidence_init DIR: create the (new) evidence directory and prove it can be written
ec_evidence_init() { mkdir -p -- "$1" 2>/dev/null && printf 'probe\n' > "$1/.write-probe" 2>/dev/null && [ -s "$1/.write-probe" ] && rm -f -- "$1/.write-probe" && return 0
  echo "HARNESS_FAILURE: the evidence directory $1 cannot be created or written; nothing was run" >&2; return 1; }
# ec_bin_path_ok PATH PREFIX...: the master binary is an absolute guest path
# outside every directory that a step or a cleanup removes (MEDIUM-01)
ec_bin_path_ok() { local b=$1 p; shift
  case $b in /*) ;; *) echo "--binary must be an absolute guest path" >&2; return 1;; esac
  case "$b/" in */../*|*/./*|*//*) echo "--binary must be a normalised path (no '.', '..' or '//')" >&2; return 1;; esac
  case $b in *[!A-Za-z0-9._/+-]*) echo "--binary may contain only A-Z a-z 0-9 . _ / + -" >&2; return 1;; esac
  for p in "$@"; do case $b in "$p"*) echo "--binary $b is inside $p, which a step or cleanup removes: keep the master binary outside it (the driver installs the test copy itself)" >&2; return 1;; esac; done
  return 0; }
# ec_connect: the guest answers and sudo -n works
ec_connect() { local r; g 60 sudo -n true > "$ev/connect.txt" 2>&1; r=$?
  echo "connect rc=$r" >> "$ev/connect.txt"
  [ $r = 0 ] && return 0; ec_note 4 "the guest connection or sudo -n failed (rc $r); nothing was run"; return 1; }
# ec_push_tree STAGE GUEST_TAR GUEST_DIR: copy the payload, check it arrived
# unchanged, unpack it as root and check every file against the local list
ec_push_tree() { local stage=$1 gt=$2 sd=$3 tarf r tsha got
  ( cd "$stage" && find . -type f | LC_ALL=C sort | xargs shasum -a 256 ) > "$ev/scripts.sha256" 2>/dev/null && [ -s "$ev/scripts.sha256" ] \
    || { ec_note 1 "the payload list could not be made or saved"; return 1; }
  tarf=$(mktemp) || { ec_note 1 "mktemp failed"; return 1; }
  ( cd "$stage" && tar cf "$tarf" . ) || { rm -f -- "$tarf"; ec_note 1 "the payload tar could not be made"; return 1; }
  tsha=$(shasum -a 256 "$tarf" | cut -c1-64)
  printf '%s\n' "$tsha" > "$ev/scripts.tar.sha256" || { rm -f -- "$tarf"; ec_note 1 "the evidence could not be written"; return 1; }
  gcopy "$tarf" "$gt"; r=$?; rm -f -- "$tarf"
  [ $r = 0 ] || { ec_note 1 "the payload copy to the guest failed (rc $r)"; return 1; }
  got=$(g 120 sha256sum -- "$gt" 2>/dev/null | cut -c1-64)
  [ "$got" = "$tsha" ] || { ec_note 1 "the payload in the guest differs from the one sent (guest '${got:-none}', sent $tsha)"; return 1; }
  g 300 sudo bash -c 'set -e; rm -rf -- "$2"; install -d -m 0700 -o root -g root "$2"; tar -xf "$1" -C "$2" --no-same-owner; rm -f -- "$1"; chown -R root:root "$2"; cd "$2"; find . -type f | LC_ALL=C sort | xargs sha256sum' \
    snmige-unpack "$gt" "$sd" > "$ev/scripts-in-guest.txt" 2>&1; r=$?
  [ $r = 0 ] || { ec_note 1 "unpacking the payload in the guest failed (rc $r)"; return 1; }
  cmp -s "$ev/scripts.sha256" "$ev/scripts-in-guest.txt" || { ec_note 1 "the files in the guest ($sd) differ from the payload (scripts.sha256 vs scripts-in-guest.txt)"; return 1; }
  return 0; }
# ec_bin_check COPY SHA256 VERSION OUT: the file exists, is executable, has the
# expected SHA-256 and prints the expected --version
ec_bin_check() { local c=$1 want=$2 ver=$3 out=$4 o r got v
  o=$(g 60 sudo bash -c 'test -f "$1" && test -x "$1" || { echo "MISSING-OR-NOT-EXECUTABLE"; exit 10; }; sha256sum -- "$1" | cut -c1-64; "$1" --version' snmige-bin "$c" 2>&1); r=$?
  printf '%s\n' "$o" | sed "s#^#  check $c: #" >> "$out" 2>/dev/null || { ec_note 1 "the evidence could not be written ($out)"; return 1; }
  case $r in 0) ;; 10) ec_note 1 "$c is missing or not executable"; return 1;; *) ec_note 1 "$c could not be checked or run (rc $r)"; return 1;; esac
  got=$(printf '%s\n' "$o" | sed -n 1p); v=$(printf '%s\n' "$o" | sed -n 2p)
  [ "$got" = "$want" ] || { ec_note 1 "$c has sha256 $got, expected $want"; return 1; }
  [ "$v" = "$ver" ] || { ec_note 1 "$c prints --version '$v', expected '$ver'"; return 1; }
  return 0; }
# ec_prep_binary MASTER SHA256 VERSION COPY OUT: check the master, install the
# test copy from it and check the copy (the copy may be removed by a cleanup;
# the master never is: ec_bin_path_ok)
ec_prep_binary() { local m=$1 want=$2 ver=$3 copy=$4 out=$5 r
  { echo "master $m (expected sha256 $want, --version '$ver')"; } > "$out" 2>/dev/null || { ec_note 1 "the evidence could not be written ($out)"; return 1; }
  ec_bin_check "$m" "$want" "$ver" "$out" || return 1
  g 60 sudo install -D -m 0755 -o root -g root "$m" "$copy" >> "$out" 2>&1; r=$?
  [ $r = 0 ] || { ec_note 1 "the test copy $copy could not be installed from $m (rc $r)"; return 1; }
  ec_bin_check "$copy" "$want" "$ver" "$out" || return 1
  echo "test copy $copy installed from the master and verified" >> "$out"; }
# ec_step NAME TIMEOUT ARGV...: run ARGV as root in the guest; the wrapper
# prints an end marker with the step's own exit code, so a timeout or a lost
# session (no marker) is told apart from the step's exit. Returns the class.
EC_END=SNMIGE_STEP_END
ec_step() { local name=$1 t=$2 log rc mrc lines; shift 2; log="$ev/$name.txt"; EC_LAST_RAN=no
  echo "$(ts) step $name start" >> "$ev/timing.txt" 2>/dev/null
  : > "$log" 2>/dev/null || { ec_note 1 "$name: its log cannot be written; the step was not run"; return 1; }
  EC_LAST_RAN=yes
  g "$t" sudo bash -c 'r=0; "$@" || r=$?; echo "SNMIGE_STEP_END rc=$r"; exit $r' snmige-step "$@" >> "$log" 2>&1; rc=$?
  printf 'STEP_RC=%s\n' "$rc" >> "$log" 2>/dev/null || { ec_note 1 "$name: its log cannot be written"; return 1; }
  echo "$(ts) step $name rc=$rc" >> "$ev/timing.txt" 2>/dev/null
  if grep -q 'YES-LEAK' "$log"; then ec_note 3 "$name: a leak was reported (YES-LEAK); stopping"; return 3; fi
  leak_scan "$log" "$name" || { ec_note 3 "$name: secret-like text in the output; stopping"; return 3; }
  mrc=$(sed -n "s/^$EC_END rc=\([0-9]\{1,3\}\)\$/\1/p" "$log" | tail -1)
  if [ -z "$mrc" ]; then
    case $rc in 124|137) ec_note 3 "$name: timeout after ${t}s (no end marker): the guest script may still run";;
                255) ec_note 3 "$name: the ssh session was lost (no end marker): the guest script may still run";;
                *) ec_note 3 "$name: no end marker (transport rc $rc): the step's end is unknown";; esac
    return 3; fi
  [ "$mrc" = "$rc" ] || { ec_note 1 "$name: transport rc $rc differs from the step's exit $mrc"; return 1; }
  case $mrc in
    0) ;;
    3) ec_note 3 "$name: the step stopped itself (exit 3: abort or safety stop)"; return 3;;
    4) ec_note 4 "$name: the guest environment is not usable (exit 4)"; return 4;;
    *) ec_note 1 "$name: the step failed (exit $mrc)"; return 1;;
  esac
  lines=$(grep -n -- ': command not found$' "$log" | cut -d: -f1 | tr '\n' ' ')
  [ -z "$lines" ] || { ec_note 4 "$name: a command was not found (log lines $lines)"; return 4; }
  lines=$(grep -nE -- '(^|[^0-9A-Za-z_])(rc|SINTER_EXIT)=12[67]([^0-9]|$)' "$log" | cut -d: -f1 | tr '\n' ' ')
  [ -z "$lines" ] || { ec_note 1 "$name: a command could not be run (rc 126/127 at log lines $lines)"; return 1; }
  return 0; }
# ec_need ERE STEP: a step that exited 0 must also show its own end marker (ERE anchored at ^)
ec_need() { grep -Eq "^$1" "$ev/$2.txt" && return 0; ec_note 1 "$2: exited 0 without its end marker $1"; return 1; }
# ec_finish: the result line (stdout, timing.txt, driver-result.txt); returns rc_all
ec_finish() { local line
  line="DRIVER_RESULT=$(ec_class "$rc_all") rc=$rc_all${EC_REASONS:+ reasons: $EC_REASONS}"
  echo "$line"
  { echo "$(ts) $line" >> "$ev/timing.txt" && printf '%s\n' "$line" > "$ev/driver-result.txt"; } 2>/dev/null \
    || { echo "HARNESS_FAILURE: the driver result could not be written to the evidence" >&2; [ "$rc_all" = 0 ] && rc_all=1; }
  return "$rc_all"; }
