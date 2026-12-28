#!/bin/bash
# ============================================================================
# Sinter local release gate and builder — controller (release/local-gate).
#
# RELEASE.md Step 4 (strict Linux validation gate, Ubuntu 24.04 x86_64) and
# Steps 5-6 (build once on Rocky Linux 9 x86_64, freeze, package, checksums),
# each on a fresh, disposable, per-run Lima instance on a VM host reached by
# ssh. On an Apple silicon VM host the x86_64 guest is FULL-SYSTEM EMULATION
# (QEMU TCG): every result is recorded as emulated, never as native x86_64,
# and its timings are never product performance.
#
# The VM lifecycle (fresh instance from a digest-pinned base image, per-run
# client key, host keys pinned out of band from the serial console, host and
# per-instance locks, at most one x86_64 VM) is the acceptance driver's
# (release/acceptance-harness/run-lima-target.sh `up` / `down`); this script
# drives the gate or the build over that pinned connection. The VM-side
# scripts are the kit-14 pinned gate and builder scripts with the local
# changes listed in vm/ and README.md.
#
# Usage:
#   run-local-gate.sh gate   <out-dir> <commit> [--label L]
#   run-local-gate.sh build  <out-dir> <commit> <version> [--label L]
#   run-local-gate.sh preflight gate|build <the same arguments>   everything before the VM (launch
#                                          conditions, source, payload), then stop: minutes, not hours
#   run-local-gate.sh resume <run-dir>     continue a run whose controller stopped
#   run-local-gate.sh down   <run-dir>     collect what exists, delete the VM
# Exit: 0 = PASS; 1 = FAIL (a gate step, an ABI/identity STOP, a verification);
#       2 = refused before any VM; 3 = INFRA failure; 75 = DETACHED (the
#       controller lost the VM or was interrupted: the VM is kept and nothing
#       was judged; run `resume` or `down`); 64 = usage.
#
# Configuration (environment; nothing environment-specific has a default):
#   SINTER_LIMA_SSH SINTER_LIMA_HOME SINTER_LIMA_WS SINTER_LIMA_VOLUME
#   SINTER_LIMA_VOLUME_UUID SINTER_LIMA_LIMACTL SINTER_LIMA_BASE_DIR
#                         as for run-lima-target.sh
#   SINTER_LG_GATE_IMAGE / SINTER_LG_GATE_IMAGE_SHA256     Ubuntu 24.04 x86_64 base image
#   SINTER_LG_BUILD_IMAGE / SINTER_LG_BUILD_IMAGE_SHA256   Rocky Linux 9 x86_64 base image
#   SINTER_LG_RUSTUP_INIT_SHA256  expected rustup-init digest (default: fetched
#                         by the controller from static.rust-lang.org; the VM
#                         checks the binary against it and the published file)
#   SINTER_LG_COMPARE_ELF optional local ELF compared (informational) by the build record
#   SINTER_LG_TIER_RECORD / SINTER_LG_TIER_APPROVAL  (build, required; v1.22.0, V117-L21) the step-2
#                         TIER_ASSESSMENT.json and the Owner's approval of it: release/tier_order.py pre-build
#                         must accept them before anything else of the build runs (RELEASE.md step 2); it
#                         writes <run>/BUILD-START.json, which the approval set needs (make_approval_set.py)
#   Sizes:    SINTER_LG_GATE_CPUS (4) SINTER_LG_GATE_MEM_GIB (6) SINTER_LG_GATE_DISK_GIB (60)
#             SINTER_LG_BUILD_CPUS (4) SINTER_LG_BUILD_MEM_GIB (4) SINTER_LG_BUILD_DISK_GIB (30)
#   SINTER_LG_GATE_SWAP_GIB (0)  a swap file of that size on the gate VM before the preparation
#   SINTER_LG_GATE_STEPS  optional comma-separated gate steps: only those run (verdict PASS-SELECTED; the
#                         others need a step_inputs.py reuse decision, release/local-gate/GATE-REUSE.md)
#             (for a gate VM smaller than 6 GiB; recorded; the builder makes its own 4 GiB swap)
#   Timeouts (seconds): SINTER_LG_TMO_PREPARE (5400) SINTER_LG_TMO_GATE (43200)
#             SINTER_LG_TMO_BPREPARE (5400) SINTER_LG_TMO_BUILD (10800) SINTER_LG_TMO_SHORT (3600)
#   SINTER_LG_FACTOR (4)  emulation factor for the VM scripts' own waits (never a pass criterion)
#   SINTER_LG_POLL (60)   seconds between observations of a running step
#   SINTER_LG_STALL (1800) seconds without new output before a STALL warning (not a kill)
#   SINTER_LG_LOST (1800) seconds of failed observations before the run is DETACHED
# ============================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS_REPO=$(git -C "$HERE" rev-parse --show-toplevel 2> /dev/null) || TOOLS_REPO=""
DRIVER="$HERE/../acceptance-harness/run-lima-target.sh"
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
die() { echo "run-local-gate: $1" >&2; exit "${2:-64}"; }
sha() { shasum -a 256 "$@"; }

# v1.20.0 (E1): what the caller's shell hands over. The payload is read by the VM's users, so an inherited
# umask 077 must not reach it (private directories are made with -m 700); tools compare real paths, and on
# macOS both /tmp and the default TMPDIR are behind a symbolic link.
umask 022
TMPDIR=$(cd "${TMPDIR:-/tmp}" 2> /dev/null && pwd -P) || die "TMPDIR does not exist" 2
export TMPDIR

# Keep a laptop controller awake for the whole run (a sleeping controller
# would only DETACH the run, but it would also stop its observation).
if [ -z "${SINTER_LG_CAFFEINATED:-}" ] && command -v caffeinate > /dev/null 2>&1; then
  SINTER_LG_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi

PREFLIGHT_ONLY=0
if [ "${1:-}" = preflight ]; then   # preflight gate|build ...: everything before the VM, then stop
  PREFLIGHT_ONLY=1; shift
  case "${1:-}" in gate | build) ;; *) die "usage: preflight gate <out> <commit> | preflight build <out> <commit> <version>" ;; esac
fi
MODE=${1:-}
HSSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4)

num() { printf '%s' "$1" | grep -Eq '^[0-9]{1,6}$'; }
load_settings() {
  local v
  for v in SINTER_LIMA_SSH SINTER_LIMA_HOME SINTER_LIMA_WS SINTER_LIMA_VOLUME SINTER_LIMA_VOLUME_UUID SINTER_LIMA_LIMACTL SINTER_LIMA_BASE_DIR; do
    [ -n "${!v:-}" ] || die "MISSING REQUIRED CONFIGURATION: $v" 2
  done
  TMO_PREPARE=${SINTER_LG_TMO_PREPARE:-5400}; TMO_GATE=${SINTER_LG_TMO_GATE:-43200}
  TMO_BPREPARE=${SINTER_LG_TMO_BPREPARE:-5400}; TMO_BUILD=${SINTER_LG_TMO_BUILD:-10800}; TMO_SHORT=${SINTER_LG_TMO_SHORT:-3600}
  FACTOR=${SINTER_LG_FACTOR:-4}; POLL=${SINTER_LG_POLL:-60}; STALL=${SINTER_LG_STALL:-1800}; LOST=${SINTER_LG_LOST:-1800}
  for v in "$TMO_PREPARE" "$TMO_GATE" "$TMO_BPREPARE" "$TMO_BUILD" "$TMO_SHORT" "$POLL" "$STALL" "$LOST"; do num "$v" || die "timeouts must be whole seconds"; done
  printf '%s' "$FACTOR" | grep -Eq '^([1-9]|1[0-9]|20)$' || die "SINTER_LG_FACTOR must be 1-20"
}

# ---- run state ---------------------------------------------------------------
state_set() { printf '%s=%s\n' "$1" "$2" >> "$RUN/state.env"; }
state_get() { sed -n "s/^$1=//p" "$RUN/state.env" 2> /dev/null | tail -1; }
done_p() { [ "$(state_get "DONE_$1")" = 1 ]; }
mark_done() { state_set "DONE_$1" 1; }
phase() { printf '%s\t%s\t%s\n' "$(ts)" "$(date +%s)" "$1" >> "$RUN/timing.tsv"; echo "== phase $1 $(ts)"; }
note() { echo "$(ts) $*"; }

# ---- connections ---------------------------------------------------------------
hsh() { perl -e 'alarm shift; exec @ARGV' "${2:-120}" ssh "${HSSH_OPTS[@]}" "$SINTER_LIMA_SSH" "$1" < /dev/null; }
guest_conn() { # from the driver's up run: port, user, key, pinned known_hosts
  LRUN=$(state_get LRUN)
  [ -n "$LRUN" ] && [ -s "$LRUN/state.env" ] || return 1
  PORT=$(sed -n 's/^PORT=//p' "$LRUN/state.env" | tail -1)
  GUSER=$(sed -n 's/^GUSER=//p' "$LRUN/state.env" | tail -1)
  INST=$(sed -n 's/^INST=//p' "$LRUN/state.env" | tail -1)
  printf '%s' "$PORT" | grep -Eq '^[0-9]{2,5}$' && [ -n "$GUSER" ] && [ -s "$LRUN/key/id" ] && [ -s "$LRUN/known_hosts" ] || return 1
  GSSH_OPTS=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=\"$LRUN/known_hosts\""
    -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no -o IdentitiesOnly=yes
    -i "$LRUN/key/id" -o PasswordAuthentication=no -o ConnectTimeout=30 -o ServerAliveInterval=30 -o ServerAliveCountMax=6
    -o LogLevel=ERROR -p "$PORT"
    -o "ProxyCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=20 -W %h:%p $SINTER_LIMA_SSH")
}
gssh() { perl -e 'alarm shift; exec @ARGV' "${2:-300}" ssh "${GSSH_OPTS[@]}" "$GUSER@127.0.0.1" "$1" < /dev/null; }
gput() { perl -e 'alarm shift; exec @ARGV' "${3:-1800}" ssh "${GSSH_OPTS[@]}" "$GUSER@127.0.0.1" "umask 077; cat > '$2'" < "$1"; }   # gput <local> <guest path>
gget() { perl -e 'alarm shift; exec @ARGV' "${3:-1800}" ssh "${GSSH_OPTS[@]}" "$GUSER@127.0.0.1" "cat '$1'" < /dev/null > "$2"; }   # gget <guest path> <local>

# ---- detached VM steps ---------------------------------------------------------
# step <name> <timeout> <root|user> <command...>: start (once) and observe until
# it ends. Returns the step's exit status; 75 when the VM cannot be observed for
# SINTER_LG_LOST seconds (the run is then DETACHED, nothing judged).
step() {
  local name=$1 tmo=$2 user=$3 a q="" out st rc bytes last_bytes=-1 last_change now lost_since=0 deadline poll stalled=0 t0 obs0
  shift 3
  for a in "$@"; do q="$q '$a'"; done   # every argument is a validated word, hash or plain path
  echo "== step $name start $(ts) (timeout ${tmo}s, as $user)"
  out=$(gssh "sudo -n bash '$OPT/lg-step.sh' start '$name' '$tmo' '$user'$q" 120) || { echo "step $name: start failed"; return 3; }
  echo "$out"
  t0=$(state_get "T0_$name")   # a resumed controller keeps the step's original deadline
  [ -n "$t0" ] || { t0=$(date +%s); state_set "T0_$name" "$t0"; }
  deadline=$(( t0 + tmo + 900 )); last_change=$(date +%s); obs0=$last_change
  while :; do
    now=$(date +%s)
    if [ $(( now - obs0 )) -lt 120 ]; then poll=10; else poll=$POLL; fi
    if st=$(gssh "sudo -n bash '$OPT/lg-step.sh' status '$name' '${WATCH:-}'" 120); then
      lost_since=0
      printf '%s\t%s\t%s\n' "$(ts)" "$name" "$(printf '%s' "$st" | tr '\n' '|')" >> "$RUN/progress.log"
      rc=$(printf '%s\n' "$st" | sed -n 's/^RC=//p')
      if [ -n "$rc" ]; then echo "== step $name rc=$rc end $(ts)"; return "$rc"; fi
      bytes=$(printf '%s\n' "$st" | sed -n 's/^OUT_BYTES=//p'); bytes=${bytes:-0}
      if [ "$bytes" != "$last_bytes" ]; then last_bytes=$bytes; last_change=$now; stalled=0
      elif [ $(( now - last_change )) -ge "$STALL" ] && [ "$stalled" = 0 ]; then
        stalled=1; echo "$(ts) STALL step $name: no new output for $(( now - last_change ))s (investigate; not killed)"
        printf '%s\n' "$st"
      fi
      if printf '%s\n' "$st" | grep -q '^RUNNING unit=\(inactive\|failed\)$'; then
        # the unit is gone without an exit status (VM rebooted or the unit was killed): confirm once more
        sleep 10
        st=$(gssh "sudo -n bash '$OPT/lg-step.sh' status '$name'" 120) || st=""
        rc=$(printf '%s\n' "$st" | sed -n 's/^RC=//p')
        if [ -n "$rc" ]; then echo "== step $name rc=$rc end $(ts)"; return "$rc"; fi
        printf '%s\n' "$st" | grep -q '^RUNNING unit=\(inactive\|failed\)$' && { echo "step $name: ended without an exit status"; return 125; }
      fi
    else
      [ "$lost_since" = 0 ] && lost_since=$now
      echo "$(ts) WARN step $name: observation failed (since $(( now - lost_since ))s)"
      [ $(( now - lost_since )) -ge "$LOST" ] && { echo "step $name: VM not observable for ${LOST}s"; return 75; }
    fi
    if [ "$now" -ge "$deadline" ]; then
      echo "step $name: controller deadline reached; stopping the unit"
      gssh "sudo -n bash '$OPT/lg-step.sh' stop '$name'" 120 || true
      return 124
    fi
    sleep "$poll"
  done
}

# ---- local preparation ---------------------------------------------------------
make_source() { # git archive, local per-file sums, identity, and (gate) a bundle holding exactly the commit
  local d="$RUN/src"
  mkdir -m 700 "$d" "$d/archive" || return 1
  bash "$HERE/make-source-archive.sh" "$REPO" "$COMMIT" "$d/archive" > "$d/identity.out" 2>&1 || { cat "$d/identity.out"; return 1; }
  TREE=$(sed -n 's/^rc_tree=//p' "$d/archive/identity.txt"); SUMS=$(sed -n 's/^source_sums_sha256=//p' "$d/archive/identity.txt")
  printf '%s' "$TREE" | grep -Eq '^[0-9a-f]{40}$' && printf '%s' "$SUMS" | grep -Eq '^[0-9a-f]{64}$' || return 1
  state_set TREE "$TREE"; state_set SUMS "$SUMS"
  if [ "$KIND" = gate ]; then
    git init -q --bare "$d/b.git" && git -C "$d/b.git" fetch -q --no-tags "$REPO" "$COMMIT:refs/heads/rc" &&
      git -C "$d/b.git" bundle create -q "$d/rc.bundle" rc > /dev/null 2>&1 || { echo "bundle failed"; return 1; }
    [ "$(git -C "$d/b.git" bundle list-heads "$d/rc.bundle" | awk '{print $1}')" = "$COMMIT" ] || { echo "the bundle head is not the commit"; return 1; }
    git -C "$d/b.git" bundle verify -q "$d/rc.bundle" > /dev/null 2>&1 || { echo "bundle verify failed"; return 1; }
    rm -rf "$d/b.git"
  fi
  cat "$d/archive/identity.txt"
}

make_payload() { # VM scripts + source, one tar with PAYLOAD.sha256 (the kit's payload stage)
  local p="$RUN/payload" f list
  mkdir -m 700 "$p" "$p/root" || return 1
  if [ "$KIND" = gate ]; then
    list="relv-host-lib.sh lg-step.sh lg-exec.sh remote-sha256-manifest.sh gate-host-prepare.sh gate-host-postreboot-check.sh gate-checkout.sh linux-gate.sh"
  else
    list="relv-host-lib.sh lg-step.sh lg-exec.sh remote-sha256-manifest.sh relv-remap.sh b9-inspect.py builder-prepare.sh builder-source-verify.sh build-remote.sh builder-inspect.sh builder-record.sh builder-collect.sh"
  fi
  for f in $list; do cp "$HERE/vm/$f" "$p/root/$f" || return 1; done
  cp "$RUN/src/archive/sinter-$COMMIT.tar" "$p/root/" || return 1
  [ "$KIND" = gate ] && { cp "$RUN/src/rc.bundle" "$p/root/" || return 1; }
  if [ "$KIND" = build ] && [ -n "${SINTER_LG_COMPARE_ELF:-}" ]; then
    [ -f "$SINTER_LG_COMPARE_ELF" ] && [ ! -L "$SINTER_LG_COMPARE_ELF" ] || { echo "SINTER_LG_COMPARE_ELF is not a regular file"; return 1; }
    cp "$SINTER_LG_COMPARE_ELF" "$p/root/compare-elf.bin" || return 1
    echo "compare_elf_source=$(basename "$SINTER_LG_COMPARE_ELF")" > "$p/compare-elf.txt"
  fi
  (cd "$p/root" && find . -type f ! -name PAYLOAD.sha256 | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do printf '%s  %s\n' "$(sha "$f" | cut -d' ' -f1)" "$f"; done > PAYLOAD.sha256) || return 1
  local own=(--uid 0 --gid 0)   # bsdtar of a macOS controller; GNU tar of a Linux one
  if tar --version 2> /dev/null | grep -q "GNU tar"; then own=(--owner=0 --group=0 --numeric-owner); fi
  # plain file members only (no "./" directory member: its mode would become the mode of the unpack directory)
  (cd "$p/root" && { echo PAYLOAD.sha256; awk '{print $2}' PAYLOAD.sha256; } > ../members.txt &&
    COPYFILE_DISABLE=1 tar --no-xattrs "${own[@]}" -cf ../payload.tar -T ../members.txt) || return 1
  [ "$(tar tf "$p/payload.tar" | LC_ALL=C sort)" = "$(LC_ALL=C sort "$p/members.txt")" ] || { echo "payload members differ"; return 1; }
  # every member is readable by the VM's users after the unpack
  [ -z "$(find "$p/root" -type f ! -perm -0044)" ] || { echo "payload files are not readable by all (umask)"; return 1; }
  PSHA=$(sha "$p/payload.tar" | cut -d' ' -f1); state_set PSHA "$PSHA"
  cat "$p/root/PAYLOAD.sha256"; echo "PAYLOAD sha256=$PSHA"
}

# ---- collection ------------------------------------------------------------------
fetch_manifest_dir() { # fetch_manifest_dir <guest dir with MANIFEST.sha256> <local dir>: every file, verified
  local gd=$1 ld=$2 h f bad=0
  mkdir -p "$ld" || return 1
  gget "$gd/MANIFEST.sha256" "$ld/MANIFEST.sha256" 120 || return 1
  while read -r h f; do
    printf '%s' "$f" | grep -Eq '^[A-Za-z0-9._-][A-Za-z0-9._/-]*$' || { echo "refused path in manifest: $f"; bad=1; continue; }
    case "/$f/" in */../*) bad=1; continue ;; esac
    mkdir -p "$ld/$(dirname "$f")"
    gget "$gd/$f" "$ld/$f" 1800 || { echo "fetch failed: $f"; bad=1; continue; }
    [ "$(sha "$ld/$f" | cut -d' ' -f1)" = "$h" ] || { echo "SHA-256 differs after transfer: $f"; bad=1; }
  done < "$ld/MANIFEST.sha256"
  [ "$bad" = 0 ] && echo "fetched and verified: $(wc -l < "$ld/MANIFEST.sha256" | tr -d ' ') files from $gd"
  return "$bad"
}

collect_steps() { # step outputs (+ the gate log) into one VM directory with a manifest, then fetch
  local extra=""
  [ "$KIND" = gate ] && extra="[ -f $GLOG ] && sudo -n cp $GLOG /var/lib/relv/out/linux-gate.log;"
  gssh "set -e; [ -d /var/lib/relv/out ] || exit 0; $extra cd /var/lib/relv/out; sudo -n chmod a+r ./*; sudo -n bash -c 'ls | grep -E \"^[A-Za-z0-9._-]+\$\" | grep -v \"^MANIFEST\" | xargs bash $OPT/remote-sha256-manifest.sh . > MANIFEST.sha256'; sudo -n chmod a+r MANIFEST.sha256" 600 ||
    { echo "WARN: the step outputs could not be gathered on the VM"; return 1; }
  fetch_manifest_dir /var/lib/relv/out "$RUN/vm-out"
}

collect_quarantine() { # a build that finished but whose later step failed: keep what it made, marked as not released
  local q="$RUN/quarantine" bd
  [ "$(state_get QUARANTINE)" = OK ] && return 0
  phase quarantine
  rm -rf "$q"; mkdir -m 700 "$q" || return 1
  bd=$(gssh "echo \$HOME" 60) || return 1
  bd="$bd/sinter-v$VERSION${LABEL:+-$LABEL}-build"
  gget "$bd/src/target/release/sinter" "$q/sinter" 1800 || return 1
  [ "$(gssh "sha256sum '$bd/src/target/release/sinter'" 600 | cut -d' ' -f1)" = "$(sha "$q/sinter" | cut -d' ' -f1)" ] || return 1
  if ! gssh "test -f '$bd/relv-evidence/MANIFEST.sha256'" 60; then   # the collection step did not run yet
    step bcollect "$TMO_SHORT" "$GUSER" bash "$OPT/builder-collect.sh" "$VERSION" || echo "WARN: builder-collect did not pass"
  fi
  fetch_manifest_dir "$bd/relv-evidence" "$q/build-evidence" || echo "WARN: the build evidence is incomplete"
  { echo "NOT a release artifact: the run failed after the build"; echo "REASON=$(state_get REASON)"; echo "UTC=$(ts)"; } > "$q/QUARANTINE.txt"
  state_set QUARANTINE OK
}

# ---- teardown ----------------------------------------------------------------------
teardown() {
  local l
  done_p down && return 0
  phase down
  LRUN=$(state_get LRUN)
  if [ -n "$LRUN" ] && [ -s "$LRUN/state.env" ]; then
    if grep -qx 'FINAL=UP' "$LRUN/state.env"; then
      bash "$DRIVER" down "$LRUN"; l=$(cat "$LRUN/lima-result" 2> /dev/null)
      echo "driver down: lima-result=$l"
      [ -e "$LRUN/TEARDOWN_FAILED" ] && { echo "TEARDOWN INCOMPLETE (see $LRUN/driver.log)"; return 1; }
    fi
  fi
  mark_done down
}

finish() { # finish <RESULT> <exit>: record, evidence sums, teardown already done by the caller
  printf '%s\n' "$1" > "$RUN/RESULT"
  state_set RESULT "$1"
  phase "result-$1"
  # #86: the last controller.log line comes first, then nothing writes to the run directory but the sums,
  # which are read back; a sums failure is exit 9, never the RESULT's exit code.
  echo "RESULT=$1 run=$RUN"
  exec > /dev/null 2>&1
  (cd "$RUN" && find . -type f ! -name SHA256SUMS ! -path './lima/lima-runs/*/key/*' ! -name '*.tar' ! -name '*.bundle' ! -path './payload/root/*' -print0 |
    LC_ALL=C sort -z | xargs -0 shasum -a 256 > SHA256SUMS && shasum -a 256 -c SHA256SUMS > /dev/null) || exit 9
  exit "$2"
}

fail() { # fail <RESULT> <exit> <reason>: evidence first, then the VM is deleted
  echo "$(ts) $1: $3"
  state_set REASON "$3"
  if [ "$2" = 75 ]; then
    printf 'DETACHED: %s\n' "$3" > "$RUN/DETACHED"
    echo "DETACHED: the VM is kept. Continue with: $0 resume $RUN   (or delete it with: $0 down $RUN)"
    exit 75
  fi
  if [ "$KIND" = build ] && done_p build && ! { guest_conn && collect_quarantine; }; then
    # the binary exists only on the VM: nothing is deleted, `resume` tries the collection again
    printf 'DETACHED: %s; the build output could not be collected\n' "$3" > "$RUN/DETACHED"
    echo "DETACHED: $1 ($3), build output not collected: the VM is kept. Use $0 resume $RUN, or $0 down $RUN"
    exit 75
  fi
  if guest_conn; then collect_steps || echo "WARN: evidence collection incomplete"; fi
  teardown || { finish "$1-TEARDOWN-INCOMPLETE" 3; }
  finish "$1" "$2"
}

# ============================================================================
# phases
# ============================================================================
p_up() {
  local label=$1 image=$2 isha=$3 cpus=$4 mem=$5 disk=$6 rc
  mkdir -p "$RUN/lima"
  SINTER_LIMA_ARCH=x86_64 SINTER_LIMA_CPUS=$cpus SINTER_LIMA_MEM_GIB=$mem SINTER_LIMA_DISK_GIB=$disk \
    SINTER_LIMA_MIN_FREE_GIB=$(( disk + 20 )) SINTER_LIMA_TIMEOUT_FACTOR=$FACTOR \
    bash "$DRIVER" up "$RUN/lima" "$label" "$image" "$isha"
  rc=$?
  LRUN=$(ls -d "$RUN/lima/lima-runs/"*/ 2> /dev/null | head -1); LRUN=${LRUN%/}
  [ -n "$LRUN" ] && state_set LRUN "$LRUN"
  sed -n '/precheck/,$p' "$LRUN/driver.log" 2> /dev/null | grep -E '^(PRECHECK|REFUSED|MEM_|FREE_GIB|PROJECT_|RUNNING_VM|OTHER_QEMU|START_|lima-result|== phase)' || true
  [ "$rc" = 0 ] && [ "$(cat "$LRUN/lima-result" 2> /dev/null)" = UP ] || return 1
  guest_conn
}

p_mark() { # per-run identity marker and the allow-listed step environment, as root on the VM
  local host re
  host=$(gssh 'hostname -s' 120) || return 1
  printf '%s' "$host" | grep -Eq '^[a-z0-9][a-z0-9-]{0,62}$' || { echo "unusable guest host name"; return 1; }
  [ "$host" = "lima-$INST" ] || { echo "the guest host name is not lima-<instance>"; return 1; }
  re="^$host\$"
  NONCE=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n'); state_set NONCE "$NONCE"
  {
    echo "RELV_HOST_CONFIRM=$host"
    if [ "$KIND" = gate ]; then echo "RELV_HOST_REGEX_GATE=$re"; else echo "RELV_HOST_REGEX_BUILD=$re"; fi
    echo "RELV_HOST_RUN=$NONCE"
    echo "RELV_RUSTUP_INIT_SHA256=$RUSTUP_SHA"
    echo "RELV_TIMEOUT_FACTOR=$FACTOR"
    if [ "$KIND" = build ] && [ -n "$LABEL" ]; then echo "RELV_BUILD_LABEL=$LABEL"; fi
  } > "$RUN/run.env.local"
  gput "$RUN/run.env.local" /tmp/lg-run.env 120 || return 1
  gssh "set -e; sudo -n install -d -m 755 -o root -g root /var/lib/relv; printf '%s\n' '$NONCE' | sudo -n tee /var/lib/relv/local-run-id > /dev/null; sudo -n chmod 644 /var/lib/relv/local-run-id; sudo -n install -m 600 -o root -g root /tmp/lg-run.env /var/lib/relv/run.env; rm -f /tmp/lg-run.env; echo MARK-OK" 120 | grep -qx MARK-OK || return 1
  # what is recorded: names and the regex shape only (the host name is the per-run instance name)
  sed 's/^\(RELV_HOST_RUN\)=.*/\1=<withheld>/' "$RUN/run.env.local" > "$RUN/run.env.recorded"; rm -f "$RUN/run.env.local"
}

p_space() {
  local min=$1 fsmin=$2 fsmax=$3
  gssh "set -eu; o=\$(df -B1 --output=fstype,size,avail,target / | sed -n 2p); set -- \$o; echo \"root_fs fstype=\$1 size_bytes=\$2 avail_bytes=\$3 target=\$4\"
case \$1 in ext4|xfs) ;; *) echo SPACE-CONFIG; exit 6 ;; esac
[ \"\$2\" -ge $fsmin ] && [ \"\$2\" -le $fsmax ] || { echo SPACE-CONFIG size; exit 6; }
[ \"\$3\" -ge $min ] || { echo SPACE-LOW; exit 4; }; for p in $OPT /var/lib/relv/out; do [ ! -e \"\$p\" ] || { echo \"PATH-EXISTS \$p\"; exit 3; }; done
echo \"nproc=\$(nproc) mem_kb=\$(awk '/MemTotal/ {print \$2}' /proc/meminfo) kernel=\$(uname -r) arch=\$(uname -m)\"; grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release; echo SPACE-OK" 300 | tee "$RUN/space.txt"
  grep -qx SPACE-OK "$RUN/space.txt"
}

p_put() {
  gput "$RUN/payload/payload.tar" /tmp/lg-payload.tar 3600 || return 1
  gssh "set -eu; P=/tmp/lg-payload.tar; [ \"\$(sha256sum \$P | cut -d' ' -f1)\" = $PSHA ] || { echo PAYLOAD-HASH; exit 4; }
sudo -n install -d -m 755 -o root -g root $OPT; sudo -n tar -xf \$P -C $OPT --no-same-owner --no-same-permissions
sudo -n chmod 755 $OPT/*.sh; cd $OPT; sha256sum -c --strict --quiet PAYLOAD.sha256 && echo UNPACK-OK; rm -f \$P" 900 | tee "$RUN/unpack.txt"
  grep -qx UNPACK-OK "$RUN/unpack.txt"
}

p_reboot() { # reboot the gate host after the preparation (RELEASE.md); a qemu instance that powers off is started again
  local before after i
  before=$(gssh 'cat /proc/sys/kernel/random/boot_id' 120) || return 1
  state_set BOOT_BEFORE "$before"
  gssh "sudo -n systemd-run --quiet --on-active=15 /bin/systemctl reboot && echo REBOOT-SCHEDULED" 120 || return 1
  sleep 60
  for i in $(seq 1 $(( 60 * FACTOR ))); do
    after=$(gssh 'cat /proc/sys/kernel/random/boot_id' 60 2> /dev/null) || after=""
    if [ -n "$after" ] && [ "$after" != "$before" ]; then echo "rebooted: boot id changed after $(( 60 + i * 10 ))s"; state_set BOOT_AFTER "$after"; return 0; fi
    if [ $(( i % 30 )) = 0 ]; then
      st=$(hsh "LIMA_HOME='$SINTER_LIMA_HOME' '$SINTER_LIMA_LIMACTL' list --format '{{.Status}}' '$INST'" 60 || true)
      echo "$(ts) waiting for the reboot; instance status: $st"
      if [ "$st" = Stopped ]; then
        echo "the instance powered off at reboot: starting it again (same disk, same host keys)"
        hsh "LIMA_HOME='$SINTER_LIMA_HOME' PATH='$(dirname "$SINTER_LIMA_LIMACTL")':/usr/bin:/bin '$SINTER_LIMA_LIMACTL' start --tty=false --timeout 40m '$INST'" $(( 2700 )) || return 1
        state_set REBOOT_RESTARTED 1
      fi
    fi
    sleep 10
  done
  return 1
}

p_preflight() { # launch conditions of this shell and of the VM host connection (preflight.sh), before any VM
  local a x=()
  for a in "${HSSH_OPTS[@]}"; do x+=(--ssh-arg "$a"); done
  bash "$HERE/preflight.sh" --out "$OUT" --min-free-gib "${SINTER_LG_MIN_FREE_GIB:-5}" --need git --need perl --need python3 \
    --need shasum --need tar --need curl --ssh "$SINTER_LIMA_SSH" "${x[@]}" --timeout 30 | tee "$RUN/preflight.txt"
  return "${PIPESTATUS[0]}"
}
p_guestcheck() { # the same for the new guest, with a unit started the way the steps are
  local a x=()
  for a in "${GSSH_OPTS[@]}"; do x+=(--ssh-arg "$a"); done
  bash "$HERE/preflight.sh" --out "$RUN" --min-free-gib "${SINTER_LG_MIN_FREE_GIB:-5}" --ssh "$GUSER@127.0.0.1" "${x[@]}" --timeout $(( 60 * FACTOR )) \
    --remote-dir / --remote-free-gib 10 --unit-output /var/lib/relv | tee "$RUN/guest-preflight.txt"
  return "${PIPESTATUS[0]}"
}

gate_disk() { # the gate disk and swap, checked before any VM ("Gate disk" in release/local-gate/README.md)
  GDISK=${SINTER_LG_GATE_DISK_GIB:-80}; SWAPG=${SINTER_LG_GATE_SWAP_GIB:-0}
  printf '%s %s' "$GDISK" "$SWAPG" | grep -Eq '^[1-9][0-9] ([0-9]|1[0-6])$' && [ "$GDISK" -le 80 ] && [ $(( GDISK - SWAPG )) -ge 70 ]
}
GDISK_RULE="SINTER_LG_GATE_DISK_GIB must be at most 80 and at least 70 plus SINTER_LG_GATE_SWAP_GIB"

# ============================================================================
# main
# ============================================================================
case "$MODE" in
gate | build)
  OUT=${2:-}; COMMIT=${3:-}
  [ -n "$OUT" ] && [ -n "$COMMIT" ] || die "usage: run-local-gate.sh gate <out> <commit> | build <out> <commit> <version>"
  KIND=$MODE; VERSION=""; LABEL=""
  if [ "$KIND" = build ]; then VERSION=${4:-}; shift 4 2> /dev/null || die "version required"; else shift 3; fi
  while [ $# -gt 0 ]; do case $1 in --label) LABEL=${2:-}; shift 2 ;; *) die "unknown option $1" ;; esac; done
  [ -z "$LABEL" ] || printf '%s' "$LABEL" | grep -Eq '^[a-z0-9][a-z0-9-]{0,39}$' || die "label must be [a-z0-9][a-z0-9-]{0,39}"
  [ "$KIND" = gate ] || printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "version must be X.Y.Z"
  [ "$KIND" = build ] || gate_disk || die "$GDISK_RULE" 2
  load_settings
  REPO=${SINTER_LG_REPO:-$TOOLS_REPO}
  [ -n "$REPO" ] || die "no repository (set SINTER_LG_REPO)" 2
  COMMIT=$(git -C "$REPO" rev-parse --verify -q "$COMMIT^{commit}") || die "$3 is not a commit in $REPO" 2
  if [ "$KIND" = gate ]; then IMG=${SINTER_LG_GATE_IMAGE:-}; ISHA=${SINTER_LG_GATE_IMAGE_SHA256:-}; else IMG=${SINTER_LG_BUILD_IMAGE:-}; ISHA=${SINTER_LG_BUILD_IMAGE_SHA256:-}; fi
  [ -n "$IMG" ] && printf '%s' "$ISHA" | grep -Eq '^[0-9a-f]{64}$' || die "MISSING REQUIRED CONFIGURATION: the $KIND base image and its SHA-256" 2
  RUSTUP_SHA=${SINTER_LG_RUSTUP_INIT_SHA256:-}
  if [ -z "$RUSTUP_SHA" ]; then
    RUSTUP_SHA=$(curl --proto =https --tlsv1.2 -fsS --max-time 60 https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init.sha256 | cut -d' ' -f1)
  fi
  printf '%s' "$RUSTUP_SHA" | grep -Eq '^[0-9a-f]{64}$' || die "no usable rustup-init SHA-256" 2
  mkdir -p "$OUT" || die "cannot create $OUT" 2
  OUT=$(cd "$OUT" && pwd -P) || die "cannot use $OUT" 2   # absolute: git -C resolves a relative path elsewhere
  RID="$KIND-${COMMIT:0:12}-$(date -u +%Y%m%dT%H%M%SZ)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
  RUN="$OUT/$RID"
  mkdir -m 700 "$RUN" 2> /dev/null || die "REFUSING to reuse a run directory: $RUN" 2
  {
    echo "RID=$RID"; echo "KIND=$KIND"; echo "COMMIT=$COMMIT"; echo "VERSION=$VERSION"; echo "LABEL=$LABEL"; echo "REPO=$REPO"
    echo "IMG=$IMG"; echo "ISHA=$ISHA"; echo "RUSTUP_SHA=$RUSTUP_SHA"; echo "FACTOR=$FACTOR"; echo "PREFLIGHT_ONLY=$PREFLIGHT_ONLY"
    echo "TOOLS_HEAD=$(git -C "$HERE" rev-parse HEAD 2> /dev/null)"
    echo "TOOLS_DIRTY=$(git -C "$HERE" status --porcelain -- . ../acceptance-harness 2> /dev/null | grep -c . || true)"
  } > "$RUN/state.env"
  if [ "$KIND" = build ]; then   # RELEASE.md step 2 before steps 5-6: the Owner-approved tier record, or no build
    [ -n "${SINTER_LG_TIER_RECORD:-}" ] && [ -n "${SINTER_LG_TIER_APPROVAL:-}" ] ||
      die "MISSING REQUIRED CONFIGURATION: SINTER_LG_TIER_RECORD and SINTER_LG_TIER_APPROVAL (the tier decision comes before the build)" 2
    python3 -I "$HERE/../tier_order.py" pre-build --tier-record "$SINTER_LG_TIER_RECORD" --tier-approval "$SINTER_LG_TIER_APPROVAL" \
      --rc-commit "$COMMIT" --out "$RUN/BUILD-START.json" > "$RUN/tier-order.txt" 2>&1 ||
      die "REFUSED: the tier decision does not come before this build ($RUN/tier-order.txt)" 2
    state_set TIER_RECORD_SHA256 "$(sed -n 's/^TIER_RECORD_SHA256=//p' "$RUN/tier-order.txt")"
  fi
  ;;
resume | down)
  RUN=${2:-}
  [ -d "$RUN" ] && [ -s "$RUN/state.env" ] || die "usage: run-local-gate.sh resume|down <run-dir>"
  RUN=$(cd "$RUN" && pwd)
  OUT=$(dirname "$RUN")
  [ -z "$(state_get RESULT)" ] || die "the run already has a result: $(state_get RESULT)"
  load_settings
  KIND=$(state_get KIND); COMMIT=$(state_get COMMIT); VERSION=$(state_get VERSION); LABEL=$(state_get LABEL); REPO=$(state_get REPO)
  IMG=$(state_get IMG); ISHA=$(state_get ISHA); RUSTUP_SHA=$(state_get RUSTUP_SHA); FACTOR=$(state_get FACTOR)
  TREE=$(state_get TREE); SUMS=$(state_get SUMS); PSHA=$(state_get PSHA); NONCE=$(state_get NONCE)
  [ "$KIND" != build ] || [ "$MODE" = down ] || [ -s "$RUN/BUILD-START.json" ] || die "REFUSED: the build run has no BUILD-START.json (tier decision)" 2
  rm -f "$RUN/DETACHED"
  ;;
*) die "usage: run-local-gate.sh gate <out> <commit> [--label L] | build <out> <commit> <version> [--label L] | resume <run-dir> | down <run-dir>" ;;
esac

exec >> "$RUN/controller.log" 2>&1
trap 'echo "signal $(ts)"; printf "DETACHED: signal\n" > "$RUN/DETACHED"; exit 75' INT TERM HUP
echo "### run-local-gate $MODE kind=$KIND commit=$COMMIT run=$RUN start $(ts)"
OPT=/opt/sinter-local-$KIND
WK=/work/sinter
GLOG=/work/linux-gate.log
guest_conn > /dev/null 2>&1 || true

if [ "$MODE" = down ]; then
  phase down-requested
  guest_conn && collect_steps
  teardown || finish "DOWN-TEARDOWN-INCOMPLETE" 3
  finish "ABORTED" 3
fi

run_phase() { # run_phase <name> <function> [args...]: once per run
  local n=$1
  shift
  done_p "$n" && return 0
  phase "$n"
  "$@"
}

# ---- common: source, payload, VM, marker, space, payload -------------------------
if ! done_p preflight; then phase preflight; p_preflight || fail INFRA_FAILURE 3 "preflight (see preflight.txt)"; mark_done preflight; fi
if ! done_p source; then phase source; make_source || fail INFRA_FAILURE 3 "source archive"; mark_done source; fi
if ! done_p payload; then phase payload; make_payload || fail INFRA_FAILURE 3 "payload"; mark_done payload; fi
if [ "$(state_get PREFLIGHT_ONLY)" = 1 ]; then finish PREFLIGHT-PASS 0; fi   # no VM was made
if [ "$KIND" = gate ]; then
  gate_disk || fail INFRA_FAILURE 3 "$GDISK_RULE"
  UPARGS=(gate "$IMG" "$ISHA" "${SINTER_LG_GATE_CPUS:-4}" "${SINTER_LG_GATE_MEM_GIB:-6}" "$GDISK")
  # >= 64 GiB free (and the swap file) on a 66-80 GiB root: a whole gate writes up to 51 GiB and its own tests want 10 GiB left
  SPACE=($(( (64 + SWAPG) * 1073741824 )) 70866960384 85899345920)
else
  UPARGS=(build "$IMG" "$ISHA" "${SINTER_LG_BUILD_CPUS:-4}" "${SINTER_LG_BUILD_MEM_GIB:-4}" "${SINTER_LG_BUILD_DISK_GIB:-30}")
  SPACE=(10737418240 21474836480 42949672960)   # >= 10 GiB free on a 20-40 GiB root
fi
if ! done_p up; then
  phase up
  [ -z "$(state_get LRUN)" ] || fail INFRA_FAILURE 3 "an earlier up attempt exists: use down"
  p_up "${UPARGS[@]}" || fail INFRA_FAILURE 3 "VM up (precheck, lock, create, boot or host-key pin)"
  mark_done up
fi
guest_conn || fail INFRA_FAILURE 3 "no pinned guest connection"
if ! done_p mark; then phase mark; p_mark || fail INFRA_FAILURE 3 "run marker"; mark_done mark; fi
if ! done_p space; then phase space; p_space "${SPACE[@]}" || fail INFRA_FAILURE 3 "space check"; mark_done space; fi
if ! done_p put; then phase put; p_put || fail INFRA_FAILURE 3 "payload transfer"; mark_done put; fi
if ! done_p guestcheck; then phase guestcheck; p_guestcheck || fail INFRA_FAILURE 3 "guest preflight (see guest-preflight.txt)"; mark_done guestcheck; fi

judge() { # judge <phase> <rc>: 0 ok; 75 detached; else FAIL (gate/build result) or INFRA
  case $2 in
    0) mark_done "$1" ;;
    75) fail DETACHED 75 "$1: VM not observable" ;;
    *) fail "${3:-FAIL}" "${4:-1}" "$1 rc=$2" ;;
  esac
}

if [ "$KIND" = gate ]; then
  # ---- Step 4: prepare, reboot, post-reboot check, checkout, strict gate ----------
  SWAPG=${SINTER_LG_GATE_SWAP_GIB:-0}
  printf '%s' "$SWAPG" | grep -Eq '^([0-9]|1[0-6])$' || fail INFRA_FAILURE 3 "SINTER_LG_GATE_SWAP_GIB must be 0-16"
  if [ "$SWAPG" != 0 ] && ! done_p swap; then
    phase swap
    gssh "set -eu; [ ! -e /swapfile ]; sudo -n fallocate -l ${SWAPG}G /swapfile; sudo -n chmod 600 /swapfile; sudo -n mkswap /swapfile > /dev/null
echo '/swapfile none swap sw 0 0' | sudo -n tee -a /etc/fstab > /dev/null; sudo -n swapon /swapfile; swapon --show; echo SWAP-OK" 600 | tee "$RUN/swap.txt"
    grep -qx SWAP-OK "$RUN/swap.txt" || fail INFRA_FAILURE 3 "swap file"
    state_set SWAP_GIB "$SWAPG"; mark_done swap
  fi
  if ! done_p prepare; then phase prepare; step prepare "$TMO_PREPARE" root bash "$OPT/gate-host-prepare.sh"; judge prepare $? INFRA_FAILURE 3; fi
  if ! done_p reboot; then phase reboot; p_reboot || fail INFRA_FAILURE 3 "reboot"; mark_done reboot; fi
  if ! done_p postboot; then phase postboot; step postboot "$TMO_SHORT" root bash "$OPT/gate-host-postreboot-check.sh"; judge postboot $? INFRA_FAILURE 3; fi
  if ! done_p checkout; then phase checkout; step checkout "$TMO_SHORT" root bash "$OPT/gate-checkout.sh" "$OPT" "$COMMIT" "$TREE" "$SUMS" "$WK"; judge checkout $? INFRA_FAILURE 3; fi
  GSEL=()
  if [ -n "${SINTER_LG_GATE_STEPS:-}" ]; then
    printf '%s' "$SINTER_LG_GATE_STEPS" | grep -Eq '^[a-z-]+(,[a-z-]+)*$' || fail INFRA_FAILURE 3 "SINTER_LG_GATE_STEPS must be a comma-separated list of step names"
    GSEL=("$SINTER_LG_GATE_STEPS")
  fi
  if ! done_p gate; then phase gate; WATCH=$GLOG step linux-gate "$TMO_GATE" sinter bash "$OPT/linux-gate.sh" "$WK" "$COMMIT" "$GLOG" ${GSEL[@]+"${GSEL[@]}"}; GRC=$?; state_set GATE_RC "$GRC"
    [ "$GRC" = 75 ] && fail DETACHED 75 "gate: VM not observable"
    mark_done gate; fi
  GRC=$(state_get GATE_RC)
  phase collect
  collect_steps || fail INFRA_FAILURE 3 "evidence collection"
  phase record
  python3 -I "$HERE/gate-record.py" "$RUN/vm-out/linux-gate.log" "$REPO" "$COMMIT" "$RUN/linux_validation.json" > "$RUN/gate-record.txt" 2>&1; RREC=$?
  cat "$RUN/gate-record.txt"
  teardown || finish "GATE-TEARDOWN-INCOMPLETE" 3
  if [ "$GRC" = 0 ] && [ "$RREC" = 0 ]; then finish PASS-EMULATED 0; fi
  finish FAIL 1
else
  # ---- Steps 5-6: prepare, source identity, build once, inspect, record ------------
  BU=$GUSER
  if ! done_p bprepare; then phase bprepare; step bprepare "$TMO_BPREPARE" "$BU" bash "$OPT/builder-prepare.sh"; judge bprepare $? INFRA_FAILURE 3; fi
  if ! done_p bsource; then phase bsource; step bsource "$TMO_SHORT" "$BU" bash "$OPT/builder-source-verify.sh" "$COMMIT" "$VERSION" "$OPT/sinter-$COMMIT.tar" "$TREE" "$SUMS"; judge bsource $?; fi
  if ! done_p build; then phase build; step build "$TMO_BUILD" "$BU" bash "$OPT/build-remote.sh" "$VERSION" default; judge build $?; fi
  if ! done_p inspect; then phase inspect; step inspect "$TMO_SHORT" "$BU" bash "$OPT/builder-inspect.sh" "$VERSION"; judge inspect $?; fi
  if ! done_p brecord; then phase brecord
    if [ -f "$RUN/payload/root/compare-elf.bin" ]; then step brecord "$TMO_SHORT" "$BU" bash "$OPT/builder-record.sh" "$VERSION" "$OPT/compare-elf.bin"
    else step brecord "$TMO_SHORT" "$BU" bash "$OPT/builder-record.sh" "$VERSION"; fi
    judge brecord $?; fi
  if ! done_p bcollect; then phase bcollect; step bcollect "$TMO_SHORT" "$BU" bash "$OPT/builder-collect.sh" "$VERSION"; judge bcollect $? INFRA_FAILURE 3; fi
  phase collect
  BD=$(gssh "echo \$HOME" 60)/sinter-v$VERSION${LABEL:+-$LABEL}-build
  fetch_manifest_dir "$BD/relv-evidence" "$RUN/build-evidence" || fail INFRA_FAILURE 3 "build evidence collection"
  collect_steps || fail INFRA_FAILURE 3 "step output collection"
  phase verify-local
  bash "$HERE/verify-artifact.sh" "$RUN/build-evidence" "$VERSION" "$REPO" "$COMMIT" > "$RUN/verify-local.txt" 2>&1; VRC=$?
  cat "$RUN/verify-local.txt"
  teardown || finish "BUILD-TEARDOWN-INCOMPLETE" 3
  [ "$VRC" = 0 ] && finish BUILT-EMULATED 0
  finish FAIL 1
fi
