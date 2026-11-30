#!/bin/bash
# ============================================================================
# Sinter local acceptance — Lima driver, controller side (v1.17.0,
# docs/design/v1.17.0/acceptance-model.md §4.2, §5.4–§5.6).
#
# One fresh, per-run Lima instance on a VM host reached by ssh (the host's own
# key checked by the controller's known_hosts, StrictHostKeyChecking=yes):
#   1  run id and run directory (created exclusively; a run id never runs twice)
#   2  per-run client key pair and console nonce (controller only, removed after)
#   3  lima-host.sh copied to the host and checked by SHA-256
#   4  host precheck: volume mounted with the recorded UUID, free space, memory,
#      project VM limits; then the per-instance lock
#   5  instance from the digest-pinned local base image: mounts: [], no port
#      forwards, the per-run public key and a console host-key print; start
#   6  host keys from the serial console log (cloud-init's block and/or the
#      nonce block) against ssh-keyscan -> pinned known_hosts, else HOLD
#   7  environment record from inside the guest (pinned ssh); a host share
#      mount -> not eligible (HOLD); native (vz) or emulated (qemu) recorded
#   8  run-target-ssh.sh (the shared harness) through the host as jump host
#   9  post record (repository metadata), results.json (classify-results.py)
#  10  host evidence fetched with SHA-256, instance stopped and deleted, lock
#      released, host per-run directory removed, SHA256SUMS of the run
# An interrupted run (signal, lost host, any step failing after the start) is
# INFRA_FAILURE unless a HOLD was recorded; it is never re-run automatically.
#
# Modes:
#   run  <out> <label> <image-file> <image-sha256> [make_cache yes|no]
#   up   <out> <label> <image-file> <image-sha256>    steps 1-7, instance kept
#   down <run-dir>                                    step 10 for an `up` run
# Configuration (environment; no defaults for anything environment-specific):
#   SINTER_LIMA_SSH          ssh destination of the VM host
#   SINTER_LIMA_HOME         LIMA_HOME on the host (inside the workspace)
#   SINTER_LIMA_WS           project workspace on the dedicated volume
#   SINTER_LIMA_VOLUME       mount point of that volume
#   SINTER_LIMA_VOLUME_UUID  its recorded volume UUID
#   SINTER_LIMA_LIMACTL      path of limactl on the host
#   SINTER_LIMA_BASE_DIR     directory of the read-only base images on the host
#   SINTER_LIMA_ARCH (aarch64|x86_64, default aarch64), SINTER_LIMA_CPUS (2; 4 for x86_64),
#   SINTER_LIMA_MEM_GIB (3; 4 for x86_64), SINTER_LIMA_DISK_GIB (20), SINTER_LIMA_MAX_VMS (2),
#   SINTER_LIMA_MAX_X86 (1), SINTER_LIMA_MIN_FREE_GIB (40), SINTER_LIMA_START_TIMEOUT (15m; 40m for x86_64)
#   SINTER_LIMA_TIMEOUT_FACTOR (1 native; 4 for x86_64 under TCG): multiplies the
#   driver's own waits (instance start, prep, ssh, acceptance poll); never a pass criterion,
#   and the caps inside acceptance-target.sh are not scaled (recorded in eligibility.txt)
#   run mode also: the run-target-ssh.sh settings SINTER_ARTIFACT SINTER_RC_COMMIT
#   SINTER_EXP_ART SINTER_EXP_EXE SINTER_EXP_VER [SINTER_PROFILE]
# ============================================================================
set -u
MODE=${1:-}
HERE=$(cd "$(dirname "$0")" && pwd)
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
die() { echo "$1" >&2; exit "${2:-64}"; }

HSSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4)
SSH=${SINTER_SSH_BIN:-ssh}

load_config() {
  local v missing=""
  for v in SINTER_LIMA_SSH SINTER_LIMA_HOME SINTER_LIMA_WS SINTER_LIMA_VOLUME SINTER_LIMA_VOLUME_UUID SINTER_LIMA_LIMACTL SINTER_LIMA_BASE_DIR; do
    [ -n "${!v:-}" ] || missing="$missing $v"
  done
  [ -z "$missing" ] || die "MISSING REQUIRED CONFIGURATION:$missing"
  printf '%s' "$SINTER_LIMA_SSH" | grep -qE '^([a-z_][a-z0-9_-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' || die "invalid SINTER_LIMA_SSH"
  printf '%s' "$SINTER_LIMA_VOLUME_UUID" | grep -qE '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$' || die "invalid SINTER_LIMA_VOLUME_UUID"
  for v in SINTER_LIMA_HOME SINTER_LIMA_WS SINTER_LIMA_VOLUME SINTER_LIMA_LIMACTL SINTER_LIMA_BASE_DIR; do
    # absolute; no quote, backslash, dollar, backtick or newline (the values are single-quoted in host commands)
    case "${!v}" in /*) : ;; *) die "$v must be an absolute path" ;; esac
    case "${!v}" in *[\'\"\\\$\`]*|*$'\n'*) die "$v contains a character that is not allowed" ;; esac
  done
  ARCH=${SINTER_LIMA_ARCH:-aarch64}
  # aarch64: Lima vz (native). x86_64: Lima qemu with TCG full-system emulation, cpuType max (x86-64-v3 for EL10)
  case "$ARCH" in aarch64) VMTYPE=vz; EXECUTION=native; d_cpu=2; d_mem=3; d_stmo=15m; d_fac=1 ;;
    x86_64) VMTYPE=qemu; EXECUTION=emulated; d_cpu=4; d_mem=4; d_stmo=40m; d_fac=4 ;;
    *) die "SINTER_LIMA_ARCH must be aarch64 or x86_64" ;; esac
  CPUS=${SINTER_LIMA_CPUS:-$d_cpu}; MEM=${SINTER_LIMA_MEM_GIB:-$d_mem}; DISK=${SINTER_LIMA_DISK_GIB:-20}
  MAXV=${SINTER_LIMA_MAX_VMS:-2}; MAXX=${SINTER_LIMA_MAX_X86:-1}; MINFREE=${SINTER_LIMA_MIN_FREE_GIB:-40}; STMO=${SINTER_LIMA_START_TIMEOUT:-$d_stmo}
  FACTOR=${SINTER_LIMA_TIMEOUT_FACTOR:-$d_fac}
  for v in "$CPUS" "$MEM" "$DISK" "$MAXV" "$MAXX" "$MINFREE"; do printf '%s' "$v" | grep -qE '^[0-9]{1,4}$' || die "sizes and limits must be whole numbers"; done
  printf '%s' "$FACTOR" | grep -qE '^[1-9][0-9]?$' || die "SINTER_LIMA_TIMEOUT_FACTOR must be a whole number 1-99"
  printf '%s' "$STMO" | grep -qE '^[0-9]{1,3}m$' || die "SINTER_LIMA_START_TIMEOUT must look like 15m"
  HOSTENV="LIMA_HOME='$SINTER_LIMA_HOME' SINTER_LIMA_VOLUME='$SINTER_LIMA_VOLUME' SINTER_LIMA_VOLUME_UUID='$SINTER_LIMA_VOLUME_UUID' SINTER_LIMA_WS='$SINTER_LIMA_WS' LIMACTL='$SINTER_LIMA_LIMACTL' PATH='$(dirname "$SINTER_LIMA_LIMACTL")':/usr/bin:/bin:/usr/sbin:/sbin"
}

hsh() { perl -e 'alarm shift; exec @ARGV' "${2:-120}" "$SSH" "${HSSH_OPTS[@]}" "$SINTER_LIMA_SSH" "$1" </dev/null; }
hpush() { perl -e 'alarm shift; exec @ARGV' 120 "$SSH" "${HSSH_OPTS[@]}" "$SINTER_LIMA_SSH" "cat > '$2'" < "$1"; }   # hpush <local> <host path>
hctl() { # hctl <timeout> <action> [args...]: lima-host.sh on the host
  local t=$1; shift
  local a q=""
  for a in "$@"; do q="$q '$a'"; done   # every argument is a validated plain word or path (no single quote)
  hsh "$HOSTENV bash '$HOSTDIR/lima-host.sh'$q" "$t"
}
gssh_opts() {
  GSSH_OPTS=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=\"$RUN_DIR/known_hosts\""
    -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no -o IdentitiesOnly=yes
    -i "$KEYDIR/id" -o PasswordAuthentication=no -o ConnectTimeout=20 -o LogLevel=ERROR -p "$PORT"
    -o "ProxyCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -W %h:%p $SINTER_LIMA_SSH")
}
gssh() { perl -e 'alarm shift; exec @ARGV' "${2:-120}" "$SSH" "${GSSH_OPTS[@]}" "$GUSER@127.0.0.1" "$1"; }

state_set() { printf '%s=%s\n' "$1" "$2" >> "$RUN_DIR/state.env"; }
state_get() { sed -n "s/^$1=//p" "$RUN_DIR/state.env" 2>/dev/null | tail -1; }
phase() { printf '%s\t%s\t%s\n' "$(ts)" "$(date +%s)" "$1" >> "$RUN_DIR/timing.tsv"; echo "== phase $1 $(ts)"; }

FINAL=""; HOLD_REASON=""; CREATED=0; LOCKED=0; X86LOCKED=0; HOSTDIR_MADE=0; CLEANED=0
record_final() { [ -n "$FINAL" ] || { FINAL=$1; printf '%s\n' "$1" > "$RUN_DIR/lima-result"; echo "lima-result=$1${2:+ ($2)}"; }; }
hold() { HOLD_REASON=$1; printf 'HOLD: %s\n' "$1" >> "$RUN_DIR/HOLD"; record_final HOLD "$1"; }

teardown() { # step 10: host evidence, instance, lock, host per-run dir, client key, sums
  [ "$CLEANED" = 1 ] && return; CLEANED=1
  local ok=1 f out
  phase teardown
  if [ "$CREATED" = 1 ]; then
    mkdir -p "$RUN_DIR/host"
    hctl 60 serial "$INST" > "$RUN_DIR/host/serial-console.log" 2>/dev/null || echo "WARN: serial log not fetched"
    hctl 60 info "$INST" > "$RUN_DIR/host/info-at-teardown.txt" 2>/dev/null || true
    out=$(hctl 300 delete "$INST"); echo "$out"
    printf '%s\n' "$out" | grep -qx 'DELETE=ok\|DELETE=absent' || { ok=0; echo "INSTANCE DELETE FAILED: $INST"; }
  fi
  if [ "$LOCKED" = 1 ]; then
    out=$(hctl 60 unlock "$INST" "$RUN_ID"); echo "$out"
    printf '%s\n' "$out" | grep -qx 'LOCK=released' || { ok=0; echo "LOCK RELEASE FAILED: $INST"; }
  fi
  if [ "$X86LOCKED" = 1 ]; then
    out=$(hctl 60 unlock x86 "$RUN_ID"); echo "$out"
    printf '%s\n' "$out" | grep -qx 'LOCK=released' || { ok=0; echo "X86 LOCK RELEASE FAILED"; }
  fi
  if [ "$HOSTDIR_MADE" = 1 ]; then
    case "$HOSTDIR" in "$SINTER_LIMA_WS"/logs/acc-runs/"$RUN_ID") hsh "rm -rf '$HOSTDIR'" 60 || ok=0 ;; *) ok=0 ;; esac
  fi
  rm -rf "$KEYDIR"
  [ "$ok" = 1 ] || { echo "TEARDOWN INCOMPLETE"; printf 'teardown incomplete\n' >> "$RUN_DIR/TEARDOWN_FAILED"; }
  phase done
  ( cd "$RUN_DIR" && find . -type f ! -name SHA256SUMS ! -path './key/*' -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS )
  return 0
}

on_exit() {
  local rc=$?
  if [ -z "$FINAL" ]; then record_final INFRA_FAILURE "interrupted or failed before a result (rc=$rc)"; fi
  if [ "$MODE" != up ] || [ "$FINAL" != UP ]; then teardown; fi
  [ "$FINAL" = UP ] && exit 0
  case "$FINAL" in PASS-NATIVE|PASS-EMULATED) exit 0 ;; esac
  [ "$rc" -eq 0 ] && rc=1; exit "$rc"
}

# ============================================================================
if [ "$MODE" = down ]; then
  RUN_DIR=${2:-}; [ -d "$RUN_DIR" ] && [ -s "$RUN_DIR/state.env" ] || die "usage: run-lima-target.sh down <run-dir of an up run>"
  load_config
  RUN_ID=$(state_get RUN_ID); INST=$(state_get INST); HOSTDIR=$(state_get HOSTDIR); KEYDIR="$RUN_DIR/key"
  [ "$(state_get FINAL)" = UP ] || die "not an up run"
  CREATED=1; LOCKED=1; HOSTDIR_MADE=1; FINAL=DOWN; X86LOCKED=$(state_get X86LOCKED); X86LOCKED=${X86LOCKED:-0}
  exec >> "$RUN_DIR/driver.log" 2>&1
  teardown; printf 'DOWN\n' > "$RUN_DIR/lima-result"; exit 0
fi
case "$MODE" in run|up) : ;; *) die "usage: run-lima-target.sh run|up <out> <label> <image-file> <image-sha256> [make_cache] | down <run-dir>" ;; esac
OUT=${2:-}; LABEL=${3:-}; IMAGE=${4:-}; IMAGE_SHA=${5:-}; MAKE_CACHE=${6:-no}
[ -n "$OUT" ] || die "out directory required"
printf '%s' "$LABEL" | grep -qE '^[a-z0-9]{1,32}$' || die "invalid label"
printf '%s' "$IMAGE" | grep -qE '^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$' || die "image must be a plain file name in SINTER_LIMA_BASE_DIR"
printf '%s' "$IMAGE_SHA" | grep -qE '^[0-9a-f]{64}$' || die "image SHA-256 must be 64 lowercase hex digits"
case "$MAKE_CACHE" in yes|no) : ;; *) die "make_cache must be yes or no" ;; esac
load_config
if [ "$MODE" = run ]; then
  for v in SINTER_ARTIFACT SINTER_RC_COMMIT SINTER_EXP_ART SINTER_EXP_EXE SINTER_EXP_VER; do [ -n "${!v:-}" ] || die "MISSING REQUIRED CONFIGURATION: $v"; done
fi

# ---- 1: run id and exclusive run directory ---------------------------------
RAND=$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n')
RUN_ID="${LABEL}-$(date -u +%Y%m%dT%H%M%SZ)-$RAND"
INST="sacc-${LABEL}-${RAND}"
mkdir -p "$OUT/lima-runs" || die "cannot create $OUT/lima-runs"
RUN_DIR="$OUT/lima-runs/$RUN_ID"
mkdir -m 700 "$RUN_DIR" 2>/dev/null || die "REFUSING to reuse a run directory: $RUN_DIR" 65
KEYDIR="$RUN_DIR/key"; HOSTDIR="$SINTER_LIMA_WS/logs/acc-runs/$RUN_ID"; GUSER=accdrv; PORT=""
exec > "$RUN_DIR/driver.log" 2>&1
trap on_exit EXIT
trap 'echo "signal $(ts)"; exit 130' INT TERM HUP
printf 'RUN_ID=%s\nINST=%s\nHOSTDIR=%s\nLABEL=%s\nIMAGE=%s\nIMAGE_SHA256=%s\nARCH=%s\nVMTYPE=%s\nEXECUTION=%s\n' \
  "$RUN_ID" "$INST" "$HOSTDIR" "$LABEL" "$IMAGE" "$IMAGE_SHA" "$ARCH" "$VMTYPE" "$EXECUTION" > "$RUN_DIR/state.env"
echo "### lima $MODE $LABEL run_id=$RUN_ID instance=$INST image=$IMAGE arch=$ARCH vmtype=$VMTYPE start $(ts)"
phase start

# ---- 2: client key pair and nonce (controller only) ------------------------
mkdir -m 700 "$KEYDIR" && ssh-keygen -q -t ed25519 -N '' -C "sinter-acc-$RUN_ID" -f "$KEYDIR/id" || { record_final INFRA_FAILURE "keygen"; exit 70; }
NONCE=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
PUB=$(cat "$KEYDIR/id.pub")

# ---- 3: host script --------------------------------------------------------
hsh "mkdir -p '$SINTER_LIMA_WS/logs/acc-runs' && mkdir -m 700 '$HOSTDIR'" 60 || { record_final INFRA_FAILURE "host per-run directory"; exit 70; }
HOSTDIR_MADE=1
WANT=$(shasum -a 256 "$HERE/lima-host.sh" | cut -d' ' -f1)
hpush "$HERE/lima-host.sh" "$HOSTDIR/lima-host.sh"
GOT=$(hsh "shasum -a 256 '$HOSTDIR/lima-host.sh' | cut -d' ' -f1" 60)
[ "$GOT" = "$WANT" ] || { record_final INFRA_FAILURE "host script hash ($GOT)"; exit 70; }

# ---- 4: precheck and lock --------------------------------------------------
phase precheck
hctl 120 precheck "$ARCH" "$MEM" "$MINFREE" "$MAXV" "$MAXX" > "$RUN_DIR/precheck.txt"; PRC=$?
cat "$RUN_DIR/precheck.txt"
[ "$PRC" = 0 ] && grep -qx 'PRECHECK=ok' "$RUN_DIR/precheck.txt" || { record_final INFRA_FAILURE "host precheck refused (rc=$PRC)"; exit 2; }
if [ "$ARCH" = x86_64 ]; then   # one x86_64 VM on the host at a time: the shared locks/x86.lock
  hctl 60 lock x86 "$RUN_ID" | grep -qx 'LOCK=held' || { record_final INFRA_FAILURE "host x86_64 lock held by another user"; exit 2; }
  X86LOCKED=1; state_set X86LOCKED 1
fi
hctl 60 lock "$INST" "$RUN_ID" | grep -qx 'LOCK=held' || { record_final INFRA_FAILURE "instance lock"; exit 2; }
LOCKED=1

# ---- 5: instance -----------------------------------------------------------
BASE_PATH="$SINTER_LIMA_BASE_DIR/$IMAGE"
# The read-only (0444) base image is never handed to Lima: Lima keeps the file mode when it copies a local
# qcow2, so the qemu instance disk would be read-only. A per-run copy-on-write clone (APFS clonefile, cp -c)
# in the host's per-run directory, made writable and checked against the pinned digest, is used instead; it is
# removed with the per-run directory.
IMG_PATH="$HOSTDIR/base-$IMAGE"
hsh "cp -c '$BASE_PATH' '$IMG_PATH' && chmod 0644 '$IMG_PATH'" 600 || { record_final INFRA_FAILURE "per-run clone of the base image"; exit 3; }
HSHA=$(hsh "shasum -a 256 '$IMG_PATH' | cut -d' ' -f1" 600)
[ "$HSHA" = "$IMAGE_SHA" ] || { record_final INFRA_FAILURE "base image digest on the host differs ($HSHA)"; exit 3; }
CPUTYPE=""; [ "$ARCH" = x86_64 ] && CPUTYPE=$'vmOpts:\n  qemu:\n    cpuType:\n      x86_64: max'
cat > "$RUN_DIR/instance.yaml" <<YAML
# generated by run-lima-target.sh for run $RUN_ID
minimumLimaVersion: 2.0.0
vmType: $VMTYPE
arch: $ARCH
$CPUTYPE
images:
- location: "$IMG_PATH"
  arch: $ARCH
  digest: "sha256:$IMAGE_SHA"
cpus: $CPUS
memory: ${MEM}GiB
disk: ${DISK}GiB
mounts: []
containerd:
  system: false
  user: false
user:
  name: $GUSER
ssh:
  loadDotSSHPubKeys: false
portForwards:
- guestIP: "0.0.0.0"
  guestPortRange: [1, 65535]
  ignore: true
- guestIP: "127.0.0.1"
  guestPortRange: [1, 65535]
  ignore: true
provision:
- mode: system
  script: |
    #!/bin/sh
    # per-run: the controller's public key for $GUSER, and the host keys on the console (out of band)
    set -u
    h=\$(getent passwd $GUSER | cut -d: -f6)
    install -d -m 700 -o $GUSER -g \$(id -gn $GUSER) "\$h/.ssh"
    grep -qxF '$PUB' "\$h/.ssh/authorized_keys" 2>/dev/null || echo '$PUB' >> "\$h/.ssh/authorized_keys"
    chown $GUSER "\$h/.ssh/authorized_keys"; chmod 600 "\$h/.ssh/authorized_keys"
    # Lima gives its user the whole subordinate id space (count 1073741824), so useradd of any later account
    # fails on EL10 ("Can't get unique subordinate UID range"); give it the distribution's default count instead
    for f in /etc/subuid /etc/subgid; do [ -f "\$f" ] && sed -i 's/^$GUSER:\([0-9]*\):1073741824\$/$GUSER:\1:65536/' "\$f"; done
    i=0; while [ ! -s /etc/ssh/ssh_host_ed25519_key.pub ] && [ \$i -lt 120 ]; do sleep 1; i=\$((i+1)); done
    # every serial console the guest has (vz: hvc0; qemu: ttyS0 and hvc0); the host collects all serial logs
    for c in /dev/hvc0 /dev/ttyS0; do
      [ -w "\$c" ] || continue
      { printf '\\r\\n'; echo "SINTER-HOSTKEYS-BEGIN $NONCE"; for k in /etc/ssh/ssh_host_*_key.pub; do awk '{print \$1, \$2}' "\$k"; done; echo "SINTER-HOSTKEYS-END $NONCE"; } > "\$c" 2>/dev/null
    done
    exit 0
YAML
YSHA=$(shasum -a 256 "$RUN_DIR/instance.yaml" | cut -d' ' -f1)
hpush "$RUN_DIR/instance.yaml" "$HOSTDIR/instance.yaml"
[ "$(hsh "shasum -a 256 '$HOSTDIR/instance.yaml' | cut -d' ' -f1" 60)" = "$YSHA" ] || { record_final INFRA_FAILURE "yaml upload"; exit 3; }
phase create
hctl 900 create "$INST" "$HOSTDIR/instance.yaml" | tee "$RUN_DIR/create.txt"
grep -qx 'CREATE=ok' "$RUN_DIR/create.txt" || { grep -q '^CREATE=' "$RUN_DIR/create.txt" && CREATED=1; record_final INFRA_FAILURE "create"; exit 3; }
CREATED=1
phase boot
hctl $(( 1200 * FACTOR )) start "$INST" "$STMO" | tee "$RUN_DIR/start.txt"
grep -q '^START_RC=0 ' "$RUN_DIR/start.txt" || { record_final INFRA_FAILURE "start"; exit 3; }
hctl 60 info "$INST" > "$RUN_DIR/info.txt"
PORT=$(sed -n 's/^SSH_PORT=//p' "$RUN_DIR/info.txt")
[ "$(sed -n 's/^VM_TYPE=//p' "$RUN_DIR/info.txt")" = "$VMTYPE" ] && [ "$(sed -n 's/^ARCH=//p' "$RUN_DIR/info.txt")" = "$ARCH" ] \
  && printf '%s' "$PORT" | grep -qE '^[0-9]{2,5}$' || { record_final INFRA_FAILURE "instance info"; exit 3; }
state_set PORT "$PORT"

# ---- 6: host key from the serial console, checked against ssh-keyscan -------
phase hostkey
KOK=0
for i in $(seq 1 $(( 24 * FACTOR ))); do
  hctl 60 serial "$INST" > "$RUN_DIR/serial-at-pin.log" 2>/dev/null
  grep -q "SINTER-HOSTKEYS-END $NONCE\|END SSH HOST KEY KEYS" "$RUN_DIR/serial-at-pin.log" && { KOK=1; break; }
  sleep 5
done
hctl $(( 120 * FACTOR )) keyscan "$PORT" $(( 10 * FACTOR )) > "$RUN_DIR/keyscan.txt"
PIN=$(python3 -I "$HERE/hostkey-pin.py" "$RUN_DIR/serial-at-pin.log" "$RUN_DIR/keyscan.txt" "$NONCE" "$RUN_DIR/known_hosts" "[127.0.0.1]:$PORT"); PRC=$?
echo "$PIN" | tee "$RUN_DIR/hostkey-pin.txt"
if [ "$PRC" != 0 ]; then hold "host key: $(printf '%s' "$PIN" | sed -n 's/^HOLD=//p') (console block seen=$KOK)"; exit 2; fi
gssh_opts
[ "$(gssh 'echo GUEST_READY' $(( 60 * FACTOR )))" = GUEST_READY ] || { record_final INFRA_FAILURE "pinned ssh to the guest failed"; exit 3; }

# ---- 7: environment record and eligibility ---------------------------------
phase env-pre
gssh 'bash -s pre' $(( 120 * FACTOR )) < "$HERE/env-record.sh" > "$RUN_DIR/env-pre.txt"
grep -qx 'env_record=done' "$RUN_DIR/env-pre.txt" || { record_final INFRA_FAILURE "environment record"; exit 3; }
SHARES=$(grep '^mount=' "$RUN_DIR/env-pre.txt" | awk '{print $3, $1}' | grep -E '^(9p|virtiofs|fuse\.sshfs|sshfs|nfs|nfs4|cifs|smb3|smbfs|vboxsf|fuse\.lima[a-z-]*|davfs|fuse\.rclone) ' || true)
GARCH=$(sed -n 's/^arch=//p' "$RUN_DIR/env-pre.txt")
{
  echo "execution=$EXECUTION"
  echo "timeout_factor=$FACTOR (driver waits only; acceptance-target.sh caps and every pass criterion unchanged)"
  echo "vm_type=$VMTYPE"
  echo "guest_arch=$GARCH"
  echo "image=$IMAGE"
  echo "image_sha256=$IMAGE_SHA"
  echo "fresh_instance=yes (new instance from the base image; deleted after the run)"
  echo "host_shares=${SHARES:-none}"
  echo "network=user-mode (Lima default), guest port forwards ignored"
  echo "host_loopback_services=NOT VERIFIED"
  if [ -n "$SHARES" ]; then echo "eligible=no"; echo "hold=host share mounted in the guest"
  elif [ "$GARCH" != "$ARCH" ]; then echo "eligible=no"; echo "hold=guest architecture $GARCH differs from $ARCH"
  else echo "eligible=yes"; fi
} > "$RUN_DIR/eligibility.txt"
cat "$RUN_DIR/eligibility.txt"
if ! grep -qx 'eligible=yes' "$RUN_DIR/eligibility.txt"; then hold "not eligible: $(sed -n 's/^hold=//p' "$RUN_DIR/eligibility.txt")"; exit 2; fi

if [ "$MODE" = up ]; then
  state_set GUSER "$GUSER"; state_set FINAL UP
  record_final UP; phase up
  echo "up: guest reachable with: ssh -F /dev/null -o UserKnownHostsFile=$RUN_DIR/known_hosts -o StrictHostKeyChecking=yes -i $KEYDIR/id -p $PORT -J <host> $GUSER@127.0.0.1"
  exit 0
fi

# ---- 8: the shared harness over the pinned connection ----------------------
phase harness
SINTER_SSH_HOST=127.0.0.1 SINTER_SSH_PORT="$PORT" SINTER_SSH_USER="$GUSER" SINTER_SSH_IDENTITY="$KEYDIR/id" \
SINTER_SSH_KNOWN_HOSTS="$RUN_DIR/known_hosts" SINTER_SSH_JUMP="$SINTER_LIMA_SSH" \
SINTER_SOURCE_IMAGE="$IMAGE" SINTER_SOURCE_IMAGE_SHA256="$IMAGE_SHA" \
SINTER_SSH_TIMEOUT=$(( 120 * FACTOR )) SINTER_PREP_TIMEOUT=$(( 1200 * FACTOR )) SINTER_SCP_TIMEOUT=$(( 240 * FACTOR )) \
SINTER_ACCEPT_POLL_TRIES=$(( 280 * FACTOR )) \
  bash "$HERE/run-target-ssh.sh" "$LABEL" "$RUN_DIR/harness" "$MAKE_CACHE" "$RUN_ID"
HRC=$?
echo "run-target-ssh rc=$HRC"
HRUN="$RUN_DIR/harness/runs/$RUN_ID"
VERDICT=$(cat "$HRUN/result" 2>/dev/null || echo ERROR)

# ---- 9: post record and per-check classes ----------------------------------
phase env-post
gssh 'bash -s post' $(( 300 * FACTOR )) < "$HERE/env-record.sh" > "$RUN_DIR/env-post.txt" || echo "WARN: post record failed"
RAW="$HRUN/raw.log"; [ -s "$RAW" ] || RAW=-
python3 -I "$HERE/classify-results.py" "$RAW" "$HERE/expected-check-ids.txt" "$VERDICT" "$RUN_DIR/eligibility.txt" "$RUN_DIR/results.json" | tee "$RUN_DIR/results.txt"
RCLASS=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["run_class"])' "$RUN_DIR/results.json" 2>/dev/null || echo INFRA_FAILURE)
record_final "$RCLASS" "verdict $VERDICT"
exit 0
