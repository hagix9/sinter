# shellcheck shell=bash
# Common part of the LOW-3 L1..L14 guest scripts (sourced, root, inside one
# disposable guest; the aarch64 Lima VM only for the cases of DRAFT §5.6).
#
# Topology (as kit 14, release/acceptance-harness/acceptance-target.sh:2390-2391):
# the guest is its own controller; sinter runs as root and reaches the guest
# over SSH on 127.0.0.1 as the test account snlow3 (key auth, sudo), with a
# known_hosts file built from the guest's own host key file (strict checking,
# never accept-new) and the declared loopback management path.
# Everything lives under /var/lib/snlow3 (survives the L5 reboot, unlike /tmp):
#   state/  XDG_STATE_HOME of the controller (approval store, 0700)
#   ctl/    recipes and controller files, one directory per case (0700)
#   req/    approval request directories (0700)
#   sb/     the sandbox every recipe writes to (0755)
#   work/   outputs of the steps (0700)
#   ssh/    the test account's key and the known_hosts file (0700)
#   bin/    the sinter under test (and the frozen v1.17.1 for L9)
# Output lines:
#   EXPECT <case> <plan text> [<doc:line>]   the plan's expected text, verbatim intent
#   OBS <case> <key=value ...>               an observation (never a verdict)
#   ERR <case>: <line>                       first lines of stderr, 64-hex redacted
# No line is a verdict: the reviewer compares OBS/ERR with EXPECT and records
# the case with release/acceptance/lib/acc_record.py.
set -u
umask 077
SD=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SN=/var/lib/snlow3
ST=$SN/state; CTL=$SN/ctl; REQ=$SN/req; SB=$SN/sb; WK=$SN/work; KD=$SN/ssh
EXE=$SN/bin/sinter
TUSER=snlow3
# Synthetic canary (not a secret). The same literal is in fixtures/l4-sensitive.yaml and l12.yaml.
CANARY=SNLOW3_CANARY_NOT_A_SECRET_7f3c
hx() { python3 -s -E "$SD/low3_helpers.py" "$@"; }
# Target options, each verified in src/main.rs: --host :1026, --port :1034,
# --user :1037, --known-hosts :1041, --identity :1045, --no-ssh-config :1048,
# --sudo :1052, --no-config :1089, --management-path loopback :1779 (needs --host,
# :6312-6316), --format json :1766.
TGT=(--host 127.0.0.1 --port 22 --user "$TUSER" --identity "$KD/id_ed25519" --known-hosts "$KD/known_hosts"
     --no-ssh-config --sudo --no-config --management-path loopback --format json)

# sinter with the controller's own approval store (XDG_STATE_HOME, src/risk/approval.rs:209-224).
# Bounded: a sinter run that hangs is stopped after SX_TIMEOUT seconds (exit
# 124 from timeout(1), 137 after the KILL grace; recorded as such, never as a
# product exit code), so no guest process outlives its step.
SX_TIMEOUT=${SX_TIMEOUT:-600}
sx() { XDG_STATE_HOME="$ST" NO_COLOR=1 timeout -k 10 "$SX_TIMEOUT" "$EXE" "$@"; }
# sshd_logins <epoch>: how many "Accepted publickey for snlow3" lines the journal
# holds since <epoch> (the test account's SSH logins; "unavailable" without journalctl)
sshd_logins() {
  command -v journalctl > /dev/null 2>&1 || { echo unavailable; return 0; }
  journalctl -q --no-pager -o cat --since "@$1" 2>/dev/null | grep -c "Accepted publickey for $TUSER from" || true
}
expect() { printf 'EXPECT %s %s [%s]\n' "$1" "$2" "$3"; }
obs() { local c=$1; shift; printf 'OBS %s %s\n' "$c" "$*"; }
errs() { hx head "$2" "${3:-6}" | sed "s/^/ERR $1: /"; }
# fstate <file>: absent, or the first 16 hex digits of the file's SHA-256 (a
# synthetic sandbox file; the digest of a sensitive file is never printed: use fexists)
fstate() { if [ -e "$1" ] || [ -L "$1" ]; then sha256sum < "$1" | cut -c1-16; else echo absent; fi; }
fexists() { if [ -e "$1" ]; then echo present; else echo absent; fi; }
# approval state from `sinter approvals list` (src/main.rs:6153-6180): "<id> host=<h> <state>"
astate() { sx approvals list 2>/dev/null | awk -v id="$1" '$1 == id {sub(/^[^ ]+ /, ""); print; f=1} END {if (!f) print "not-listed"}'; }
# ledger <id>: events of one approval (ids and categories only)
ledger() { hx ledger "$ST/sinter/approval-ledger.jsonl" "$1"; }

# casedir <case>: a fresh controller directory with the fixtures copied in
casedir() { rm -rf -- "${CTL:?}/$1"; install -d -m 0700 "$CTL/$1"; cp "$SD"/fixtures/*.yaml "$CTL/$1/"; }

# plan_req <tag> <recipe> [args]: plan --approval-request (src/main.rs:1770) into a
# fresh request directory. Sets PLAN_RC and REQF (the one request file, or empty).
plan_req() {
  local t=$1 r=$2; shift 2
  rm -rf -- "${REQ:?}/$t"; install -d -m 0700 "$REQ/$t"
  ( cd "$(dirname "$r")" && sx plan "$r" "${TGT[@]}" --approval-request "$REQ/$t" "$@" ) \
    > "$WK/$t.plan.json" 2> "$WK/$t.plan.err"; PLAN_RC=$?
  REQF=$(find "$REQ/$t" -maxdepth 1 -type f -name '*.request.json' 2>/dev/null)
  [ "$(printf '%s\n' "$REQF" | grep -c .)" = 1 ] || REQF=
  obs "$t" "plan_rc=$PLAN_RC request_files=$(find "$REQ/$t" -maxdepth 1 -type f | wc -l | tr -d ' ')"
}
# approve_req <tag> <request> [--expires N]: sinter approve on a pseudo-terminal
# (src/main.rs:113-119, :5727-5822; --expires :253, 1..1440 :5744-5746). Sets APP_RC, APP_ID.
approve_req() {
  local t=$1 q=$2; shift 2
  XDG_STATE_HOME="$ST" NO_COLOR=1 python3 -s -E "$SD/pty_approve.py" "$EXE" approve --mode strict "$q" "$@" > "$WK/$t.approve.out" 2>&1; APP_RC=$?
  APP_ID=$(tr -d '\r' < "$WK/$t.approve.out" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p')
  obs "$t" "approve_rc=$APP_RC approval_id=${APP_ID:-none}"
}
# apply_with <tag> <recipe> <approval id> [args]: apply --approval (src/main.rs:1774-1775). Sets APPLY_RC.
apply_with() {
  local t=$1 r=$2 id=$3; shift 3
  ( cd "$(dirname "$r")" && sx apply "$r" "${TGT[@]}" --approval "$id" "$@" ) \
    > "$WK/$t.apply.json" 2> "$WK/$t.apply.err"; APPLY_RC=$?
  obs "$t" "apply_rc=$APPLY_RC"
  errs "$t" "$WK/$t.apply.err"
  hx report "$WK/$t.apply.json" | sed "s/^/OBS $t /"
}
# plan_approve <tag> <recipe> [plan args]: plan_req, then approve_req when exactly one request was written
plan_approve() {
  local t=$1 r=$2; shift 2
  APP_ID=; APP_RC=none
  plan_req "$t" "$r" "$@"
  [ "$PLAN_RC" = 0 ] && [ -n "$REQF" ] || { errs "$t" "$WK/$t.plan.err"; return 0; }
  approve_req "$t" "$REQF"
}
# leak_counts <tag> <file...>: how often the canary and 64-hex runs occur (counts only)
leak_counts() {
  local t=$1; shift
  printf '%s\n' "$CANARY" > "$WK/.needle"
  hx count "$WK/.needle" "$@" | sed "s/^/OBS $t canary_count /"
  hx hex64 "$@" | sed "s/^/OBS $t hex64_count /"
  rm -f -- "$WK/.needle"
}
require_setup() {
  [ -x "$EXE" ] && [ -f "$KD/known_hosts" ] && [ -d "$ST" ] || { echo "SETUP-MISSING: run g-setup.sh first"; exit 1; }
}
# sbdir <case>: a fresh sandbox directory (root, 0755) for one case
sbdir() { rm -rf -- "${SB:?}/$1"; install -d -m 0755 -o root -g root "$SB/$1"; }
# preset <file> <text>: a sandbox file as a recipe of this kit declares it (root, 0644)
preset() { printf '%s' "$2" > "$1.snlow3tmp" && chmod 0644 "$1.snlow3tmp" && mv -f -- "$1.snlow3tmp" "$1"; }
# watch_write <tag> <trigger file> <trigger text> <victim file> <text> <seconds>: in the
# background, as soon as the trigger file holds the trigger text (written by the
# apply), replace the victim file (an external change in the middle of the apply).
# Bounded: the watcher exits after <seconds>; WATCH_PID is killed by the caller.
watch_write() {
  local t=$1 trig=$2 want=$3 vic=$4 text=$5 secs=$6
  ( end=$((SECONDS + secs)); cur=
    while [ "$SECONDS" -lt "$end" ]; do
      cur=$(cat -- "$trig" 2>/dev/null) || cur=
      if [ "$cur" = "$want" ]; then preset "$vic" "$text"; echo "fired $(date -u +%FT%T.%NZ)" > "$WK/$t.watch"; exit 0; fi
      sleep 0.005
    done; echo "timeout" > "$WK/$t.watch" ) &
  WATCH_PID=$!
}
stop_watch() { [ -n "${WATCH_PID:-}" ] && { kill "$WATCH_PID" 2>/dev/null; wait "$WATCH_PID" 2>/dev/null; }; WATCH_PID=; }
