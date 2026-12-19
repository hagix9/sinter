#!/bin/bash
# ============================================================================
# Checks of the launch conditions of a gate, build or acceptance run, in the
# shell that will start it and over the connection it will use (v1.20.0, E1).
#
# The v1.19.0 rounds lost whole runs to conditions a minute of checking shows:
# a relative output path, an inherited `umask 077`, a quoting error, a TMPDIR
# behind a symbolic link, a tool unpacked into another directory, a systemd
# unit whose output file SELinux refused, a mangled refspec.
#
# Each check prints one line, `PREFLIGHT <id> OK|FAIL|SKIP <detail>`; the last
# line is `PREFLIGHT-RESULT PASS|FAIL ok=N fail=N skip=N`. A check that was not
# asked for is SKIP with the option that enables it, never OK.
# Exit: 0 = no FAIL; 2 = at least one FAIL; 64 = usage.
#
# It changes nothing but files in a new directory below --out, which it
# removes. Over --ssh it only reads, and starts one `sleep` that ends a few
# seconds after --timeout. --unit-output
# starts a systemd unit that writes one file in a new private directory, which
# is removed: only for a disposable guest, never for a shared host.
#
#   --out DIR             output directory of the run (created when missing)
#   --min-free-gib N      free space wanted at --out (default 5)
#   --ssh DEST            destination of the run's SSH connection
#   --ssh-arg ARG         one argument of ssh before DEST (repeat)
#   --max-skew S          clock difference allowed, in seconds (default 60)
#   --remote-dir DIR      with --ssh: directory there that needs --remote-free-gib
#   --remote-free-gib N   (default 20)
#   --unit-output DIR     with --ssh: a systemd unit there writes a file below DIR,
#                         a directory that only root can change
#   --need CMD            a command that must be found in PATH (repeat)
#   --node-dir DIR        unpacked Node.js: DIR/bin/node must run
#   --refspec SPEC        <40 hex>:refs/heads/<name> or refs/tags/<name> (repeat)
#   --timeout S           limit of each SSH command (default 20)
# ============================================================================
set -u
usage() { echo "preflight: $1" >&2; exit 64; }
OUT="" FREE=5 DEST="" SKEW=60 RDIR="" RFREE=20 UNITD="" NODE="" TMO=20
SSHA=() NEED=() REFS=()
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage "$1 needs a value"
  case $1 in
    --out) OUT=$2 ;; --min-free-gib) FREE=$2 ;; --ssh) DEST=$2 ;; --ssh-arg) SSHA+=("$2") ;;
    --max-skew) SKEW=$2 ;; --remote-dir) RDIR=$2 ;; --remote-free-gib) RFREE=$2 ;; --unit-output) UNITD=$2 ;;
    --need) NEED+=("$2") ;; --node-dir) NODE=$2 ;; --refspec) REFS+=("$2") ;; --timeout) TMO=$2 ;;
    *) usage "unknown option $1" ;;
  esac
  shift 2
done
[ -n "$OUT" ] || usage "--out is required"
for n in "$FREE" "$SKEW" "$RFREE" "$TMO"; do printf '%s' "$n" | grep -Eq '^[0-9]{1,6}$' || usage "sizes and times are whole numbers"; done
[ "$TMO" -ge 1 ] || usage "--timeout must be at least 1"
for d in "$RDIR" "$UNITD"; do
  [ -z "$d" ] || printf '%s' "$d" | grep -Eq '^/[A-Za-z0-9._/-]*$' || usage "a remote directory is a plain absolute path"
done
[ -n "$DEST" ] || [ -z "$RDIR$UNITD" ] || usage "--remote-dir and --unit-output need --ssh"

NOK=0 NFAIL=0 NSKIP=0
say() { # say <id> <OK|FAIL|SKIP> <detail>
  case $2 in OK) NOK=$((NOK + 1)) ;; FAIL) NFAIL=$((NFAIL + 1)) ;; SKIP) NSKIP=$((NSKIP + 1)) ;; esac
  printf 'PREFLIGHT %s %s %s\n' "$1" "$2" "$3"
}
free_kb() { df -Pk "$1" 2> /dev/null | awk 'NR == 2 {print $4}'; }

# ---- this machine, this shell ----------------------------------------------------
case $OUT in
  /*) say out-absolute OK "absolute" ;;
  *) say out-absolute FAIL "the output path is relative: a command that changes directory (git -C) writes elsewhere" ;;
esac
um=$(umask)
if [ $(( 8#$um & 8#0044 )) = 0 ]; then say umask OK "$um"
else say umask FAIL "$um: files packed for the VM are not readable by its users; use 0022 and make private files in a subshell"; fi
# the run's key and known_hosts files are below it, and ssh reads the paths in its options: a double quote ends
# them, %x and ${x} are replaced
case $OUT in
  *[[:cntrl:]]* | *'"'* | *%* | *\\* | *'$'*) say out-ssh-option FAIL "the path holds a character that ssh options change (one of \" % \\ \$ or a control character)" ;;
  *) say out-ssh-option OK "ssh options keep the path" ;;
esac
P=""
if mkdir -p "$OUT" 2> /dev/null && P=$(mktemp -d "$OUT/preflight it's.XXXXXX" 2> /dev/null); then
  say out-writable OK "a directory was made"
  # the same kind of file the kits pack: made here, archived and read back from another directory
  if printf 'x\n' > "$P/a b" && (cd / && tar -cf "$P/t.tar" -C "$P" "a b") 2> /dev/null &&
    [ "$(tar -xOf "$P/t.tar" "a b" 2> /dev/null)" = x ]; then say out-quoting OK "space and quote in a path"
  else say out-quoting FAIL "a path with a space and a quote does not survive"; fi
  kb=$(free_kb "$P")
  if [ -n "$kb" ] && [ "$kb" -ge $(( FREE * 1048576 )) ]; then say out-space OK "$(( kb / 1048576 )) GiB free"
  else say out-space FAIL "less than $FREE GiB free"; fi
  rm -rf -- "$P"
else
  say out-writable FAIL "cannot make a directory below the output path"
  say out-quoting SKIP "no output directory"; say out-space SKIP "no output directory"
fi
td=${TMPDIR:-/tmp}
if ! real=$(cd "$td" 2> /dev/null && pwd -P); then say tmpdir FAIL "the temporary directory does not exist"
elif [ "$real" != "${td%/}" ]; then say tmpdir FAIL "the temporary directory is reached through a symbolic link or is relative: set TMPDIR to its real path"
elif ! t=$(mktemp -d "$td/preflight.XXXXXX" 2> /dev/null); then say tmpdir FAIL "the temporary directory is not writable"
else rmdir "$t"; say tmpdir OK "real path, writable"; fi
if [ "${#NEED[@]}" = 0 ]; then say commands SKIP "--need"
else
  miss=""
  for c in "${NEED[@]}"; do command -v "$c" > /dev/null 2>&1 || miss="$miss $c"; done
  if [ -z "$miss" ]; then say commands OK "${NEED[*]}"; else say commands FAIL "not found in PATH:$miss"; fi
fi
if [ -z "$NODE" ]; then say node-dir SKIP "--node-dir"
elif v=$("$NODE/bin/node" --version 2> /dev/null) && printf '%s' "$v" | grep -Eq '^v[0-9]+\.'; then say node-dir OK "$v"
else say node-dir FAIL "bin/node below that directory does not run (unpacked elsewhere?)"; fi
if [ "${#REFS[@]}" = 0 ]; then say refspec SKIP "--refspec"
else
  bad=0
  for r in "${REFS[@]}"; do
    ref=${r#*:}
    printf '%s' "$r" | grep -Eq '^[0-9a-f]{40}:refs/(heads|tags)/[A-Za-z0-9._/-]+$' && git check-ref-format "$ref" 2> /dev/null || bad=$((bad + 1))
  done
  if [ "$bad" = 0 ]; then say refspec OK "${#REFS[@]} refspec(s)"
  else say refspec FAIL "$bad refspec(s) are not <40 hex>:refs/(heads|tags)/<name> (zsh expands \$X:r; write \${X}:refs/...)"; fi
fi

# ---- the connection ----------------------------------------------------------------
REMOTE="ssh-exit ssh-quoting ssh-end clock remote-selinux remote-space unit-output"
# --unit-output, run by root on the guest: sh -c '<this>' sh <directory> <seconds>. Root writes, reads and removes
# only in a directory it makes there itself (0700, a name nobody can predict), so no existing file and no symbolic
# link of another user is ever followed. The directory given, and each one above it, must belong to root and not be
# writable by others, or a user could exchange the new directory. The traps and the limit also clean up when the unit
# hangs or the connection is lost: the remote shell then still ends by itself. Exit: 0 written; 1 not; 3 refused;
# 4 something is left. No single quote may appear in it.
# shellcheck disable=SC2016
UNIT_PROBE='umask 077; d=; u=
clean() { r=$?; trap - EXIT; [ -z "$u" ] || { systemctl stop "$u"; systemctl reset-failed "$u"; } > /dev/null 2>&1
  [ -z "$d" ] || { rm -f -- "$d/out"; rmdir -- "$d" || r=4; }; exit $r; }
trap clean EXIT; trap "exit 1" HUP INT TERM PIPE
p=$(cd -P -- "$1" && pwd -P) || exit 3
q=$p
while :; do
  set -- "$1" "$2" $(stat -c "%u %a" -- "$q")
  [ "$#" = 4 ] && [ "$3" = 0 ] && [ $(( 0$4 & 022 )) = 0 ] || exit 3
  [ "$q" = / ] && break
  q=$(dirname -- "$q")
done
d=$(mktemp -d "$p/preflight-unit.XXXXXXXXXX") || { d=; exit 1; }
u=preflight-${d##*.}.service
timeout -k 2 "$2" systemd-run --quiet --wait --collect --unit="$u" -p StandardOutput=append:"$d/out" /bin/echo unit-ok || exit 1
[ "$(cat -- "$d/out")" = unit-ok ]'
rsh() { perl -e 'alarm shift; exec @ARGV' "$TMO" ssh ${SSHA[@]+"${SSHA[@]}"} "$DEST" "$1" < /dev/null 2> /dev/null; }
if [ -z "$DEST" ]; then for i in $REMOTE; do say "$i" SKIP "--ssh"; done
else
  rsh 'exit 7'; rc=$?
  if [ "$rc" != 7 ]; then
    say ssh-exit FAIL "a remote command that ends with 7 gave $rc (255: no connection, 142: no answer in ${TMO}s)"
    for i in $REMOTE; do [ "$i" = ssh-exit ] || say "$i" SKIP "no usable connection"; done
  else
    say ssh-exit OK "exit statuses arrive"
    if [ "$(rsh "printf '%s' 'a  b\"c\$d'")" = 'a  b"c$d' ]; then say ssh-quoting OK "spaces, quote and dollar arrive"
    else say ssh-quoting FAIL "a quoted argument is changed on the way"; fi
    # a session that waits for the child is ended by the limit, so its status is not 0
    if x=$(rsh "sleep $(( TMO + 5 )) > /dev/null 2>&1 < /dev/null & echo END") && [ "$x" = END ]; then
      say ssh-end OK "the session ends while a background child runs"
    else say ssh-end FAIL "the session waits for a background child"; fi
    b=$(date +%s); r=$(rsh 'date +%s'); a=$(date +%s)
    if ! printf '%s' "$r" | grep -Eq '^[0-9]{9,12}$'; then say clock FAIL "no remote time"
    elif [ "$r" -ge $(( b - SKEW )) ] && [ "$r" -le $(( a + SKEW )) ]; then say clock OK "within ${SKEW}s"
    else say clock FAIL "the clocks differ by about $(( r - b ))s"; fi
    se=$(rsh 'getenforce 2> /dev/null || echo none')
    case $se in Enforcing | Permissive | Disabled | none) say remote-selinux OK "$se" ;; *) say remote-selinux FAIL "state unknown" ;; esac
    if [ -z "$RDIR" ]; then say remote-space SKIP "--remote-dir"
    else
      kb=$(rsh "df -Pk '$RDIR' 2> /dev/null | awk 'NR == 2 {print \$4}'")
      if printf '%s' "$kb" | grep -Eq '^[0-9]+$' && [ "$kb" -ge $(( RFREE * 1048576 )) ]; then say remote-space OK "$(( kb / 1048576 )) GiB free"
      else say remote-space FAIL "less than $RFREE GiB free, or no such directory"; fi
    fi
    if [ -z "$UNITD" ]; then say unit-output SKIP "--unit-output"
    else
      rsh "sudo -n sh -c '$UNIT_PROBE' sh '$UNITD' $(( TMO > 6 ? TMO - 5 : 1 ))"; rc=$?
      case $rc in
        0) say unit-output OK "a unit can write there (SELinux: $se)" ;;
        3) say unit-output FAIL "not a directory that only root can change, with every directory above it; nothing was written" ;;
        4) say unit-output FAIL "the private directory or the unit could not be removed: look at preflight-unit.* there" ;;
        *) say unit-output FAIL "a systemd unit cannot write there (status $rc, SELinux: $se); use a directory below /var or /run, do not change the policy" ;;
      esac
    fi
  fi
fi
if [ "$NFAIL" = 0 ]; then r=PASS; else r=FAIL; fi
echo "PREFLIGHT-RESULT $r ok=$NOK fail=$NFAIL skip=$NSKIP"
[ "$NFAIL" = 0 ] || exit 2
