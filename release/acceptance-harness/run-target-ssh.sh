#!/bin/bash
# ============================================================================
# Sinter acceptance — one-target driver for an ALREADY RUNNING host reached by
# plain ssh (v1.17.0, docs/design/v1.17.0/acceptance-model.md §5.6).
#
# The same on-target steps as run-target.sh (the GCE driver), without any VM
# lifecycle: creating, starting, stopping and deleting the host is the caller's
# job (for example run-lima-target.sh). Steps (numbers as in README "Flow"):
#   1  the local tarball against SINTER_EXP_ART (refuses to start on a mismatch)
#   3  upload of the harness, the tarball (re-hashed on the target) and, with a
#      profile, compat-profiles.json (re-hashed on the target)
#   4  target-prep.sh (a stale, missing or non-zero result -> ERROR)
#   5  optional dnf makecache (non-zero -> ERROR)
#   6  the frozen acceptance-target.sh in a private per-run directory through
#      run-acceptance-wrapper.sh; the raw log hashed on the target, fetched, and
#      RAW_SHA_MISMATCH unless the fetched bytes have that hash
#   7  raw-verdict.py, then remote-cleanup.sh of only this run's directory
# Step 2 (image provenance) belongs to the lifecycle driver; it may pass the
# base image name and SHA-256 in SINTER_SOURCE_IMAGE / SINTER_SOURCE_IMAGE_SHA256
# to be recorded in run.json.
#
# Transport: plain OpenSSH with `-F /dev/null` (no user or generated ssh
# config), a pinned known_hosts file (SINTER_SSH_KNOWN_HOSTS, which must
# already hold the target's key), StrictHostKeyChecking=yes, no global known
# hosts, no host key updates, one identity (IdentitiesOnly). An optional jump
# host (SINTER_SSH_JUMP) is reached by `ssh -W` with StrictHostKeyChecking=yes
# against the controller's own known_hosts for that host. Nothing here runs
# `limactl shell` or reads a Lima-generated ssh config. Files are moved through
# the ssh channel (`cat`), not scp.
#
# Configuration (environment only; a missing or malformed value stops with
# exit 64 before any connection):
#   SINTER_SSH_HOST SINTER_SSH_PORT SINTER_SSH_USER SINTER_SSH_IDENTITY
#   SINTER_SSH_KNOWN_HOSTS [SINTER_SSH_JUMP]
#   SINTER_ARTIFACT  sinter-v<version>-linux-<x86_64|aarch64>.tar.gz
#   SINTER_RC_COMMIT SINTER_EXP_ART SINTER_EXP_EXE SINTER_EXP_VER
#   [SINTER_PROFILE] a profile name of compat-profiles.json (absent: full)
#   [SINTER_SOURCE_IMAGE SINTER_SOURCE_IMAGE_SHA256] recorded only
# Usage: run-target-ssh.sh <label> <out> <make_cache yes|no> [run_id]
#
# Exit 0 only for a verified PASS (no profile) or PASS_PROFILE (a profile run:
# every executed check passed and the NOT_RUN set is exactly the profile's; it
# is never recorded as PASS). Every other path is non-zero and recorded.
# A used run directory is never reused (created exclusively).
# ============================================================================
set -u

LABEL=${1:-}; OUT=${2:-}; MAKE_CACHE=${3:-no}
RUN_ID=${4:-${LABEL}-$(date -u +%Y%m%dT%H%M%SZ)-$$-${RANDOM}}
[ -n "$LABEL" ] && [ -n "$OUT" ] || { echo "usage: run-target-ssh.sh <label> <out> <make_cache yes|no> [run_id]" >&2; exit 64; }
if ! printf '%s' "$RUN_ID" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'; then
  echo "INVALID RUN_ID (charset/length): $RUN_ID" >&2; exit 65
fi
printf '%s' "$LABEL" | grep -qE '^[a-z0-9]{1,32}$' || { echo "invalid target label" >&2; exit 64; }
case "$MAKE_CACHE" in yes|no) : ;; *) echo "make_cache must be yes or no" >&2; exit 64 ;; esac

missing=""
for v in SINTER_SSH_HOST SINTER_SSH_PORT SINTER_SSH_USER SINTER_SSH_IDENTITY SINTER_SSH_KNOWN_HOSTS \
         SINTER_ARTIFACT SINTER_RC_COMMIT SINTER_EXP_ART SINTER_EXP_EXE SINTER_EXP_VER; do
  [ -n "${!v:-}" ] || missing="$missing $v"
done
if [ -n "$missing" ]; then echo "MISSING REQUIRED CONFIGURATION:$missing" >&2; exit 64; fi
HERE=$(cd "$(dirname "$0")" && pwd)
H=${SINTER_HARNESS_DIR:-$HERE}
ART=$SINTER_ARTIFACT; RC_COMMIT=$SINTER_RC_COMMIT
EXP_ART=$SINTER_EXP_ART; EXP_EXE=$SINTER_EXP_EXE; EXP_VER=$SINTER_EXP_VER
SHOST=$SINTER_SSH_HOST; SPORT=$SINTER_SSH_PORT; SUSER=$SINTER_SSH_USER
SID=$SINTER_SSH_IDENTITY; SKH=$SINTER_SSH_KNOWN_HOSTS; SJUMP=${SINTER_SSH_JUMP:-}
PROFILE=${SINTER_PROFILE:-}
TARNAME=$(basename "$ART")
printf '%s' "$TARNAME" | grep -qE '^sinter-v[0-9]+\.[0-9]+\.[0-9]+-linux-(x86_64|aarch64)\.tar\.gz$' \
  || { echo "SINTER_ARTIFACT is not a release-style tarball name: $TARNAME" >&2; exit 64; }
for v in "$EXP_ART" "$EXP_EXE"; do
  printf '%s' "$v" | grep -qE '^[0-9a-f]{64}$' || { echo "expected SHA-256 values must be 64 lowercase hex digits" >&2; exit 64; }
done
printf '%s' "$RC_COMMIT" | grep -qE '^[0-9a-f]{40}$' || { echo "SINTER_RC_COMMIT must be a full 40-hex commit id" >&2; exit 64; }
printf '%s' "$EXP_VER" | grep -qE '^sinter [0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' \
  || { echo "SINTER_EXP_VER must look like 'sinter X.Y.Z'" >&2; exit 64; }
printf '%s' "$SHOST" | grep -qE '^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$' || { echo "invalid SINTER_SSH_HOST" >&2; exit 64; }
printf '%s' "$SPORT" | grep -qE '^[0-9]{1,5}$' && [ "$SPORT" -ge 1 ] && [ "$SPORT" -le 65535 ] || { echo "invalid SINTER_SSH_PORT" >&2; exit 64; }
printf '%s' "$SUSER" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$' || { echo "invalid SINTER_SSH_USER" >&2; exit 64; }
[ -z "$SJUMP" ] || printf '%s' "$SJUMP" | grep -qE '^([a-z_][a-z0-9_-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' || { echo "invalid SINTER_SSH_JUMP" >&2; exit 64; }
[ -z "$PROFILE" ] || printf '%s' "$PROFILE" | grep -qE '^[a-z0-9-]{1,40}$' || { echo "invalid SINTER_PROFILE" >&2; exit 64; }
case "$SID$SKH" in *\"*|*$'\n'*) echo "SINTER_SSH_IDENTITY and SINTER_SSH_KNOWN_HOSTS must not contain a double quote or newline" >&2; exit 64 ;; esac
[ -f "$SID" ] || { echo "SINTER_SSH_IDENTITY does not exist" >&2; exit 64; }
[ -s "$SKH" ] || { echo "SINTER_SSH_KNOWN_HOSTS is missing or empty (the target key must be pinned before the run)" >&2; exit 64; }
[ -f "$ART" ] || { echo "SINTER_ARTIFACT does not exist: $ART" >&2; exit 64; }
LOCAL_ART=$(shasum -a 256 "$ART" | cut -d' ' -f1)
if [ "$LOCAL_ART" != "$EXP_ART" ]; then
  echo "LOCAL ARTIFACT SHA-256 MISMATCH: $LOCAL_ART != SINTER_EXP_ART; refusing to start" >&2; exit 64
fi
PROFILES="$H/compat-profiles.json"
PROFILE_SHA=""
if [ -n "$PROFILE" ]; then
  [ -s "$PROFILES" ] || { echo "compat-profiles.json missing" >&2; exit 64; }
  PROFILE_SHA=$(shasum -a 256 "$PROFILES" | cut -d' ' -f1)
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); p=d["profiles"][sys.argv[2]]; sys.exit(0 if sys.argv[3] in p["labels"] else 1)' \
    "$PROFILES" "$PROFILE" "$LABEL" 2>/dev/null || { echo "profile $PROFILE does not exist or does not list $LABEL" >&2; exit 64; }
fi
EXPECTED_IDS="$H/expected-check-ids.txt"
RAW_VERDICT="$HERE/raw-verdict.py"
REMOTE_WORK="/var/tmp/sinter-acceptance-$RUN_ID"
WRAPPER=/tmp/run-acceptance-wrapper.sh

SSH_TMO=${SINTER_SSH_TIMEOUT:-120}
PREP_TMO=${SINTER_PREP_TIMEOUT:-1200}
PUSH_TMO=${SINTER_SCP_TIMEOUT:-240}
SSH_WAIT_TRIES=${SINTER_SSH_WAIT_TRIES:-60}
UP_TRIES=${SINTER_UPLOAD_TRIES:-5}
POLL_TRIES=${SINTER_ACCEPT_POLL_TRIES:-480}
POLL_INT=${SINTER_ACCEPT_POLL_INTERVAL:-15}
for v in "$SSH_TMO" "$PREP_TMO" "$PUSH_TMO" "$SSH_WAIT_TRIES" "$UP_TRIES" "$POLL_TRIES" "$POLL_INT"; do
  printf '%s' "$v" | grep -qE '^[0-9]{1,6}$' || { echo "timeouts and counts must be whole numbers" >&2; exit 64; }
done

# ---- exclusive run directory (a used run id is never started again) --------
mkdir -p "$OUT/runs" || { echo "cannot create $OUT/runs" >&2; exit 64; }
RUN_DIR="$OUT/runs/$RUN_ID"
mkdir -m 700 "$RUN_DIR" 2>/dev/null || { echo "REFUSING to reuse a run directory (exists or cannot be created): $RUN_DIR" >&2; exit 65; }

RESULT_FILE="$RUN_DIR/result"
FAULT=${SINTER_TEST_FAULT_SAVE:-}
RAW_FETCHED=0; RUN_START=""; SAVE_FAILED=0; CLEANUP_DONE=0; CLEANUP_OK=0
FINALIZED=0; IN_FINALIZE=0; REMOTE_MKDIR=0; CLEANUP_NOTE=""
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
if ! : > "$RUN_DIR/driver.log"; then echo "cannot create driver.log" >&2; exit 70; fi
exec > "$RUN_DIR/driver.log" 2>&1

save_fail() { SAVE_FAILED=1; echo "SAVE_FAILURE: $1"; printf 'SAVE_FAILURE: %s\n' "$1" >> "$RUN_DIR/SAVE_FAILURE" 2>/dev/null || true; }
require_file() { [ -s "$1" ] || save_fail "missing/empty $2 ($1)"; }
atomic_write() {
  local dest="$1" tmp="$1.tmp.$$"
  if ! printf '%s\n' "$2" > "$tmp"; then save_fail "cannot write $dest"; rm -f "$tmp"; return 1; fi
  if ! mv "$tmp" "$dest"; then save_fail "cannot rename into $dest"; rm -f "$tmp"; return 1; fi
  require_file "$dest" "$dest"; return 0
}
tmo() { local t=$1; shift; perl -e 'alarm shift; exec @ARGV' "$t" "$@"; }

# The only ssh invocation of this driver: strict host key checking against the pinned file.
SSH_OPTS=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=\"$SKH\""
          -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no -o IdentitiesOnly=yes
          -i "$SID" -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
          -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o LogLevel=ERROR -p "$SPORT")
[ -n "$SJUMP" ] && SSH_OPTS+=(-o "ProxyCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -W %h:%p $SJUMP")
SSH=${SINTER_SSH_BIN:-ssh}
xssh()      { tmo "$SSH_TMO" "$SSH" "${SSH_OPTS[@]}" "$SUSER@$SHOST" "$1" </dev/null 2>/dev/null; }
xssh_long() { tmo "$PREP_TMO" "$SSH" "${SSH_OPTS[@]}" "$SUSER@$SHOST" "$1" </dev/null 2>/dev/null; }
xssh_err()  { tmo "$SSH_TMO" "$SSH" "${SSH_OPTS[@]}" "$SUSER@$SHOST" "$1" </dev/null 2>"$2"; }
xpush()     { tmo "$PUSH_TMO" "$SSH" "${SSH_OPTS[@]}" "$SUSER@$SHOST" "cat > '$2'" < "$1" 2>/dev/null; }

fetch_raw() {
  if [ "$FAULT" = raw ]; then rm -f "$RUN_DIR/raw.log"; RAW_FETCHED=0; return 1; fi
  rm -f "$RUN_DIR/raw.log"
  if xssh "sudo cat '$REMOTE_WORK/raw.log' 2>/dev/null" > "$RUN_DIR/raw.log" && [ -s "$RUN_DIR/raw.log" ]; then RAW_FETCHED=1; return 0; fi
  rm -f "$RUN_DIR/raw.log"; return 1
}

record_scripts() {
  mkdir -p "$RUN_DIR/scripts" || { save_fail "cannot create scripts dir"; return 1; }
  local f b
  # The post-acceptance collector and its helpers are recorded too (as by
  # run-target.sh): the approval set requires the collector to be the one in
  # this runtime record (release/verify_approval_set.py, MAY_BE_NOT_INCLUDED).
  for f in "$HERE/run-target-ssh.sh" "$HERE/raw-verdict.py" "$HERE/run-acceptance-wrapper.sh" "$HERE/remote-cleanup.sh" \
           "$HERE/classify-results.py" "$HERE/collect-evidence.py" "$HERE/finalize-verdict.sh" \
           "$HERE/derive-expected-checks.sh" "$H/acceptance-target.sh" "$H/target-prep.sh" "$EXPECTED_IDS" \
           "$H/applicability.json" "$PROFILES"; do
    [ -f "$f" ] || continue
    b=$(basename "$f")
    cp "$f" "$RUN_DIR/scripts/$b" || { save_fail "cannot copy script $f"; return 1; }
    require_file "$RUN_DIR/scripts/$b" "script copy $b"
  done
  ( cd "$RUN_DIR/scripts" && shasum -a 256 ./* > SHA256SUMS ) || save_fail "cannot write scripts SHA256SUMS"
  require_file "$RUN_DIR/scripts/SHA256SUMS" "scripts SHA256SUMS"; cat "$RUN_DIR/scripts/SHA256SUMS"; [ "$SAVE_FAILED" = 0 ]
}

write_meta() { # write_meta <verdict> <acc_rc> <remote_sha> <remote_stat>
  local verdict="$1" acc_rc="$2" remote_sha="$3" remote_stat="$4" end_line raw_sha json
  end_line=$(grep -E '^== acceptance end ' "$RUN_DIR/raw.log" 2>/dev/null | tail -1)
  if [ -s "$RUN_DIR/raw.log" ]; then raw_sha=$(shasum -a 256 "$RUN_DIR/raw.log" | cut -d' ' -f1); else raw_sha=""; fi
  if json=$(RUN_ID="$RUN_ID" SLABEL="$LABEL" SVERDICT="$verdict" SACC="$acc_rc" SSTART="$RUN_START" SFINISH="$(ts)" \
      SRAWSHA="$raw_sha" SEND="$end_line" SRC="$RC_COMMIT" SART="$EXP_ART" SRWP="$REMOTE_WORK/raw.log" \
      SCLEAN="$CLEANUP_OK" SRMSHA="$remote_sha" SRMSTAT="$remote_stat" SPROF="$PROFILE" SPROFSHA="$PROFILE_SHA" \
      STAR="$TARNAME" SIMG="${SINTER_SOURCE_IMAGE:-}" SIMGSHA="${SINTER_SOURCE_IMAGE_SHA256:-}" \
      python3 -I - <<'PY'
import json, os
e = os.environ
print(json.dumps({
  "run_id": e["RUN_ID"], "label": e["SLABEL"], "driver": "ssh",
  "verdict": e["SVERDICT"], "acceptance_rc": e["SACC"],
  "started_at": e["SSTART"], "finished_at": e["SFINISH"],
  "raw_log_sha256": e["SRAWSHA"], "remote_raw_sha256": e["SRMSHA"],
  "remote_raw_stat": e["SRMSTAT"], "acceptance_end": e["SEND"],
  "rc_commit": e["SRC"], "artifact": e["STAR"], "artifact_sha256": e["SART"],
  "remote_raw_path": e["SRWP"], "cleanup_ok": e["SCLEAN"] == "1",
  "profile": e["SPROF"], "profile_sha256": e["SPROFSHA"],
  "source_image": e["SIMG"], "source_image_sha256": e["SIMGSHA"],
}, indent=2))
PY
  ); then atomic_write "$RUN_DIR/run.json" "$json" || return 1
  else save_fail "cannot serialise run.json"; return 1; fi
  local line; line=$(printf '%s\t%s\t%s\t%s\t%s\t%s' "$(ts)" "$RUN_ID" "$LABEL" "$verdict" "$acc_rc" "$raw_sha")
  printf '%s\n' "$line" >> "$OUT/INDEX.tsv" || { save_fail "cannot append INDEX.tsv"; return 1; }
  return 0
}

do_cleanup() {
  [ "$CLEANUP_DONE" = 1 ] && return
  CLEANUP_DONE=1
  local ok=1
  if [ "$REMOTE_MKDIR" = 1 ]; then
    local allow=0 out rc state tmp_rc dir_rc exists ef
    [ "$RAW_FETCHED" = 1 ] && allow=1
    ef=$(mktemp "${TMPDIR:-/tmp}/sinter-cleanup-err.XXXXXX") || ef=/dev/null
    out=$(xssh_err "sudo bash /tmp/remote-cleanup.sh '$REMOTE_WORK' '$RUN_ID' $allow" "$ef"); rc=$?
    [ "$ef" = /dev/null ] || rm -f "$ef"
    if [ "$rc" -ne 0 ] || [ -z "$out" ]; then ok=0; CLEANUP_NOTE="remote cleanup ssh failed (rc=$rc)"
    else
      state=$(printf '%s\n' "$out" | sed -n 's/^STATE=//p' | tail -1)
      tmp_rc=$(printf '%s\n' "$out" | sed -n 's/^TMP_RC=//p' | tail -1)
      dir_rc=$(printf '%s\n' "$out" | sed -n 's/^DIR_RC=//p' | tail -1)
      exists=$(printf '%s\n' "$out" | sed -n 's/^EXISTS=//p' | tail -1)
      echo "cleanup remote: STATE=$state TMP_RC=$tmp_rc DIR_RC=$dir_rc EXISTS=$exists allow=$allow"
      case "$state" in
        ABSENT) : ;;
        OKDIR)
          if [ "$allow" = 0 ]; then CLEANUP_NOTE="remote per-run dir kept (evidence not fetched)"; echo "WARN: $CLEANUP_NOTE"
          elif [ "$tmp_rc" != 0 ] || [ "$dir_rc" != 0 ] || [ "$exists" != no ]; then
            ok=0; CLEANUP_NOTE="remote cleanup failed (TMP_RC=$tmp_rc DIR_RC=$dir_rc EXISTS=$exists)"; fi ;;
        SYMLINK|BADPATH|OTHERTYPE) ok=0; CLEANUP_NOTE="unsafe cleanup target STATE=$state; not deleted" ;;
        *) ok=0; CLEANUP_NOTE="unknown cleanup state '$state'" ;;
      esac
    fi
  fi
  [ "$ok" = 1 ] && CLEANUP_OK=1 || { CLEANUP_OK=0; save_fail "cleanup did not fully succeed${CLEANUP_NOTE:+ ($CLEANUP_NOTE)}"; }
}

finalize() { # finalize <verdict> <acc_rc> [remote_sha] [remote_stat] <reason>
  [ "$FINALIZED" = 1 ] && { echo "finalize: already finalized"; return 1; }
  if [ "$IN_FINALIZE" = 1 ]; then echo "finalize: re-entry blocked; best-effort cleanup only"; do_cleanup; FINALIZED=1; return 1; fi
  IN_FINALIZE=1
  local verdict="$1" acc_rc="$2" rsha="${3:-}" rstat="${4:-}" reason="${5:-}"
  [ -n "$reason" ] && echo "finalize reason: $reason"
  [ "$RAW_FETCHED" != 1 ] && [ "$REMOTE_MKDIR" = 1 ] && { fetch_raw || true; }
  do_cleanup
  case "$verdict" in PASS|PASS_PROFILE) [ "$CLEANUP_OK" = 1 ] || verdict="CLEANUP_FAILED" ;; esac
  # result keeps the verifier's own token (for example CHECK_SET_MISMATCH ...); run.json gets the normalised one
  if [ "$FAULT" = result ]; then save_fail "injected result failure"; else atomic_write "$RESULT_FILE" "$verdict" || true; fi
  case "$verdict" in PASS|PASS_PROFILE|FAIL|TIMEOUT|NO_RAW_LOG|STALE_RAW_LOG|RAW_SHA_MISMATCH|INCOMPLETE|ERROR|CLEANUP_FAILED|PRECONDITION_MISSING) : ;;
    *) verdict="ERROR" ;; esac
  write_meta "$verdict" "$acc_rc" "$rsha" "$rstat" || true
  FINALIZED=1; IN_FINALIZE=0
  case "$verdict" in PASS|PASS_PROFILE)
    if [ "$SAVE_FAILED" = 0 ] && [ -s "$RUN_DIR/run.json" ] && [ -s "$RESULT_FILE" ]; then echo "finalized OK verdict=$verdict"; return 0; fi ;;
  esac
  echo "finalized NON-PASS verdict=$verdict save_failed=$SAVE_FAILED cleanup_ok=$CLEANUP_OK"; return 1
}

on_signal() { echo "signal received $(ts)" >&2; exit 130; }
on_exit() {
  local rc=$?
  if [ "$FINALIZED" = 1 ]; then return "$rc"; fi
  echo "UNEXPECTED EXIT rc=$rc at $(ts): recording INCOMPLETE (raw_fetched=$RAW_FETCHED)"
  finalize "INCOMPLETE" "aborted" "" "" "trap rc=$rc" || true
  [ "$rc" -eq 0 ] && rc=1
  exit "$rc"
}
trap on_exit EXIT
trap on_signal INT TERM HUP

# ============================================================================
echo "### ssh target $LABEL start $(ts) run_id=$RUN_ID rc_commit=$RC_COMMIT artifact=$TARNAME profile=${PROFILE:-full}"
[ -s "$EXPECTED_IDS" ] || save_fail "expected check ids missing"
[ -f "$RAW_VERDICT" ] || save_fail "raw-verdict.py missing"
[ -s "$H/applicability.json" ] || save_fail "applicability.json missing"
echo "expected_checks=$(wc -l < "$EXPECTED_IDS" | tr -d ' ') profile_sha256=${PROFILE_SHA:-none}"
echo "== script provenance =="
record_scripts || true
echo "local_artifact_sha256=$LOCAL_ART"
[ "$SAVE_FAILED" = 0 ] || { finalize "ERROR" "provenance" "" "" "script provenance not saved"; exit 70; }

READY=0
for i in $(seq 1 "$SSH_WAIT_TRIES"); do
  if [ "$(xssh 'echo SSH_READY')" = SSH_READY ]; then READY=1; echo "ssh ready after attempt $i"; break; fi
  sleep 5
done
if [ "$READY" != 1 ]; then finalize "ERROR" "ssh-not-ready" "" "" "ssh not ready (or the pinned host key did not match)"; exit 3; fi
RUN_START=$(ts); echo "target_started_at=$RUN_START"

UPLOADS="target-prep.sh acceptance-target.sh run-acceptance-wrapper.sh remote-cleanup.sh applicability.json"
[ -n "$PROFILE" ] && UPLOADS="$UPLOADS compat-profiles.json"
for f in $UPLOADS; do
  ok=0; want=$(shasum -a 256 "$H/$f" | cut -d' ' -f1)
  for i in $(seq 1 "$UP_TRIES"); do
    xpush "$H/$f" "/tmp/$f" && [ "$(xssh "sha256sum /tmp/$f | cut -d' ' -f1")" = "$want" ] && { ok=1; break; }
    echo "upload $f attempt $i failed"; sleep 3
  done
  echo "harness $f uploaded=$ok sha256=$want"
  if [ "$ok" != 1 ]; then finalize "ERROR" "harness-upload" "" "" "harness-upload $f"; exit 6; fi
done
UP=0
for i in $(seq 1 "$UP_TRIES"); do
  xpush "$ART" "/tmp/$TARNAME" && [ "$(xssh "sha256sum /tmp/$TARNAME | cut -d' ' -f1")" = "$EXP_ART" ] && { UP=1; break; }
  echo "artifact upload attempt $i failed"; sleep 3
done
echo "artifact_on_target=$(xssh "sha256sum /tmp/$TARNAME | cut -d' ' -f1") upload_ok=$UP"
if [ "$UP" != 1 ]; then finalize "ERROR" "artifact-upload" "" "" "artifact-upload"; exit 6; fi

xssh_long 'sudo rm -f /tmp/prep.rc; if [ -e /tmp/prep.rc ]; then echo stale; else sudo bash /tmp/target-prep.sh >/dev/null 2>&1; cat /tmp/prep.rc 2>/dev/null || echo missing; fi' > "$RUN_DIR/prep_rc.txt"
PREP_RC=$(cat "$RUN_DIR/prep_rc.txt" 2>/dev/null); echo "PREP_RC=$PREP_RC"
xssh 'sudo cat /tmp/target-prep.log 2>/dev/null' > "$RUN_DIR/target-prep.log" || true   # evidence for every run (the GCE driver keeps it on the target)
if [ "$PREP_RC" != 0 ]; then finalize "ERROR" "prep" "" "" "prep"; exit 7; fi

if [ "$MAKE_CACHE" = yes ]; then
  echo "warming dnf metadata cache (environment normalisation; metadata only)"
  MC=$(xssh_long 'sudo timeout 900 dnf -y makecache >/tmp/makecache.log 2>&1; echo "MAKECACHE_RC=$?"')
  echo "$MC"
  if [ "$MC" != "MAKECACHE_RC=0" ]; then finalize "ERROR" "makecache" "" "" "dnf makecache failed ($MC)"; exit 15; fi
fi

CAP=$(xssh 'sudo unshare -m true >/dev/null 2>&1 && echo UNSHARE_OK || echo UNSHARE_FAIL')
echo "unshare_capability=$CAP"
if [ "$CAP" != UNSHARE_OK ]; then finalize "ERROR" "no-mount-namespace" "" "" "unshare unavailable"; exit 11; fi

OP=$(xssh 'if [ -L /var/tmp/sinter-acceptance ]; then echo SYMLINK; elif [ -d /var/tmp/sinter-acceptance ]; then echo DIR; elif [ -e /var/tmp/sinter-acceptance ]; then echo OTHER; else echo ABSENT; fi')
echo "official_path_state=$OP"
case "$OP" in
  DIR) : ;;
  ABSENT) xssh 'sudo mkdir -m 755 /var/tmp/sinter-acceptance && sudo chown sinter:sinter /var/tmp/sinter-acceptance && echo MKDIR_OK || echo MKDIR_FAIL' | grep -q MKDIR_OK \
            || { finalize "ERROR" "official-path-create" "" "" "cannot create official path"; exit 12; } ;;
  *) finalize "ERROR" "official-path-unsafe" "" "" "official path is ${OP:-unknown}"; exit 12 ;;
esac

MKD=$(xssh "sudo mkdir -m 700 '$REMOTE_WORK' 2>/dev/null && sudo chown sinter:sinter '$REMOTE_WORK' && echo MKDIR_OK || echo MKDIR_EXISTS_OR_FAIL")
echo "remote_mkdir=$MKD"
if [ "$MKD" != MKDIR_OK ]; then finalize "ERROR" "run-dir-collision" "" "" "per-run dir exists or mkdir failed"; exit 13; fi
REMOTE_MKDIR=1

BUSY=$(xssh 'sudo pgrep -af "[a]cceptance-target[.]sh" >/dev/null 2>&1 && echo BUSY || echo CLEAR')
if [ "$BUSY" != CLEAR ]; then finalize "ERROR" "stale-remote-process" "" "" "stale process"; exit 8; fi
xssh 'sudo rm -f /tmp/acceptance.rc 2>/dev/null; true' >/dev/null 2>&1
if [ "$(xssh 'test -f /tmp/acceptance.rc && echo PRESENT || echo CLEAR')" != CLEAR ]; then finalize "ERROR" "stale-acceptance-rc" "" "" "stale rc"; exit 9; fi

RUN_START=$(ts); echo "run_start=$RUN_START"
PARGS=""; [ -n "$PROFILE" ] && PARGS=" '/tmp/compat-profiles.json' '$PROFILE'"
LAUNCH="sudo setsid bash $WRAPPER '$REMOTE_WORK' '$LABEL' '/tmp/$TARNAME' '$EXP_ART' '$EXP_EXE' '$EXP_VER'$PARGS > /tmp/acceptance.nohup 2>&1 < /dev/null & echo launched"
LCHK=$(xssh "$LAUNCH"); echo "launch_response=$LCHK"
if [ "$LCHK" != launched ]; then finalize "ERROR" "launch" "" "" "launch not confirmed"; exit 10; fi
DONE=0; T0=$(date +%s)
for i in $(seq 1 "$POLL_TRIES"); do
  if xssh 'test -f /tmp/acceptance.rc'; then DONE=1; break; fi
  sleep "$POLL_INT"
done
if [ "$DONE" = 1 ]; then ACC_RC=$(xssh 'cat /tmp/acceptance.rc 2>/dev/null'); else ACC_RC=timeout; fi
echo "acceptance_rc=$ACC_RC done=$DONE after $(( $(date +%s) - T0 ))s"

RMT_SHA=$(xssh "sudo sha256sum '$REMOTE_WORK/raw.log' 2>/dev/null | cut -d' ' -f1")
RMT_STAT=$(xssh "sudo stat -c '%s %Y %i' '$REMOTE_WORK/raw.log' 2>/dev/null")
echo "remote_raw_sha=$RMT_SHA remote_raw_stat=$RMT_STAT"
echo "target_finished_at=$(ts)"

fetch_raw && echo "raw_log_fetched=yes" || echo "raw_log_fetched=no"
if [ "$RAW_FETCHED" = 1 ]; then
  LOCAL_SHA=$(shasum -a 256 "$RUN_DIR/raw.log" | cut -d' ' -f1)
  if [ -z "$RMT_SHA" ] || [ "$LOCAL_SHA" != "$RMT_SHA" ]; then
    echo "RAW SHA MISMATCH local=$LOCAL_SHA remote=${RMT_SHA:-unavailable}"
    finalize "RAW_SHA_MISMATCH" "$ACC_RC" "$RMT_SHA" "$RMT_STAT" "raw log hash mismatch"; exit 1
  fi
fi
if [ -n "$PROFILE" ]; then
  VERDICT=$(python3 "$RAW_VERDICT" "$RUN_DIR/raw.log" "$EXPECTED_IDS" "$RUN_START" "$ACC_RC" "$H/applicability.json" "$LABEL" "$PROFILES" "$PROFILE" 2>/dev/null || true)
else
  VERDICT=$(python3 "$RAW_VERDICT" "$RUN_DIR/raw.log" "$EXPECTED_IDS" "$RUN_START" "$ACC_RC" "$H/applicability.json" "$LABEL" 2>/dev/null || true)
fi
[ -n "$VERDICT" ] || VERDICT="VERIFIER_ERROR"
echo "verdict=$VERDICT"
if finalize "$VERDICT" "$ACC_RC" "$RMT_SHA" "$RMT_STAT" ""; then echo "### $LABEL done $(cat "$RESULT_FILE")"; exit 0; fi
echo "### $LABEL done $(cat "$RESULT_FILE" 2>/dev/null || echo "$VERDICT")"; exit 1
