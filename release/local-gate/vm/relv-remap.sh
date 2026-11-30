# shellcheck shell=bash
# B-9 Option 2 (Sinter v1.13.0), gate revision 2 (Stage 2, audit finding NB-2): the builder-specific paths that rustc
# must remap out of the release executable, computed at run time from the physical directories, and the value-free
# record that binds builder.txt to those exact values. Sourced by build-remote.sh, builder-inspect.sh and
# builder-source-verify.sh; never executed on its own. Needs relv-host-lib.sh (relv_log, RELV_ROOT) sourced first.
#
# relv_build_dir VERSION
#   RV_W = $HOME/sinter-v<VERSION>-build, or $HOME/sinter-v<VERSION>-<RELV_BUILD_LABEL>-build when RELV_BUILD_LABEL is
#   set (a verification build that must not meet a release's build directory). A label that is set but empty or not
#   [a-z0-9][a-z0-9-]{0,39}: return 1.
# relv_remap_values BUILD_DIR
#   HOME, RUSTUP_HOME (or $HOME/.rustup), CARGO_HOME (or $HOME/.cargo) and BUILD_DIR, each checked by
#   relv_remap_lexical and relv_remap_physical, then relv_remap_compose. Return 1 (reason logged, no value printed)
#   when any value cannot be used.
# relv_remap_lexical LABEL VALUE (no filesystem access) refuses: not absolute; "=" or a control character (0x1f is
#   the separator, a newline would break the one-line record); not in the physical form (a "//", a trailing "/", a
#   "." or ".." component); fewer than 2 components ("/", "/opt", "/home" ... would remap every path below them);
#   /root or anything under /root/ (the product's legitimate "/root" constant would collide with an exact count, and
#   the builder is a non-root user); equal to or under a system tree (/bin /boot /dev /etc /lib /lib64 /proc /run
#   /sbin /sys /usr /var/empty: FakeTarget's /var/empty/fake lives there); equal to or under a remap target
#   (/builder-home /rustup /cargo /build: a remapped path would count as the value).
# relv_remap_physical LABEL VALUE: the directory exists and `cd -P VALUE && pwd -P` is VALUE itself (a symlinked
#   component anywhere in the path, the last one included, makes them differ and is refused).
# relv_remap_compose HOME RUSTUP_HOME CARGO_HOME BUILD_DIR (pure; the lexical checks are repeated): two values that are
#   the same directory are refused (fail closed: one remap target per directory, no silent deduplication). The rules
#   are ordered by component depth, least specific first (ties in the fixed order home rustup cargo build); rustc
#   applies the LAST matching --remap-path-prefix, so a nested directory (CARGO_HOME inside HOME or inside
#   RUSTUP_HOME, the build directory inside HOME) always wins over its parent. Sets RV_ORDER (kinds in rule order),
#   RV_ENCODED (CARGO_ENCODED_RUSTFLAGS, 0x1f-separated), RV_RULES_LINE and RV_REDACTED (value-free text).
# relv_remap_py: RV_PY = $RELV_ROOT/usr/bin/python3 or $RELV_ROOT/usr/libexec/platform-python (regular, executable),
#   else empty. The same interpreter search as the classifier.
# relv_remap_newkey FILE: a new per-build random 256-bit key, written with O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600.
# relv_remap_macs FILE: RV_HMAC and RV_VHMAC_LINE, HMAC-SHA256 under the key of FILE (a regular file of the user,
#   not a link, not readable by group or others, exactly 64 lowercase hex digits and a newline) over the exact
#   CARGO_ENCODED_RUSTFLAGS bytes and over each kind and value. Return 1 when the key or the interpreter fails.
# relv_remap_record_lines: the 6 builder.txt lines. They hold no value: rule kinds and targets, the redacted flags,
#   the keyed digests. Privacy: an unsalted sha256 of a home path is guessable (dictionary of user names), so the
#   digests are keyed; the key never leaves the builder (b9-remap.key in the build directory is not in the evidence
#   list of manifest-build), so the evidence cannot be used to confirm a guessed path.
# relv_remap_check_record BUILDER_TXT KEYFILE: the record lines are exactly those recomputed now from the real
#   environment (each line once, no other rustflags_ line, the digests equal under the key). Prints
#   "remap record (builder.txt): OK" or "... MISSING-OR-DIFFERENT (<reasons>)" (reasons name lines, never values).

RV_KINDS="home rustup cargo build"
RV_KEYNAME=b9-remap.key
RV_KEYLINE="rustflags_key=$RV_KEYNAME (builder-local, mode 0600, one per build, never copied to the evidence)"
RV_ENVLINE="rustflags_env=CARGO_ENCODED_RUSTFLAGS (0x1f-separated, exact bytes bound by rustflags_hmac); RUSTFLAGS unset"
relv_remap_target() { case $1 in home) echo /builder-home ;; rustup) echo /rustup ;; cargo) echo /cargo ;; build) echo /build ;; esac; }
relv_remap_name() { case $1 in home) echo HOME ;; rustup) echo RUSTUP_HOME ;; cargo) echo CARGO_HOME ;; build) echo BUILD_DIR ;; esac; }

relv_build_dir() {
  RV_W=""
  if [ "${RELV_BUILD_LABEL+set}" != set ]; then
    RV_W="$HOME/sinter-v$1-build"
    return 0
  fi
  printf '%s' "$RELV_BUILD_LABEL" | grep -Eq '^[a-z0-9][a-z0-9-]{0,39}$' || {
    relv_log "B-9 remap: RELV_BUILD_LABEL is set but not [a-z0-9][a-z0-9-]{0,39}"
    return 1
  }
  RV_W="$HOME/sinter-v$1-$RELV_BUILD_LABEL-build"
}

relv_remap_lexical() {
  local label=$1 v=$2 s t
  case $v in
    /*) ;;
    *) relv_log "B-9 remap: $label is not an absolute path"; return 1 ;;
  esac
  case $v in
    *=* | *[[:cntrl:]]*) relv_log "B-9 remap: $label contains '=' or a control character (0x1f is the separator)"; return 1 ;;
  esac
  [ "$v" != / ] || { relv_log "B-9 remap: $label is /"; return 1; }
  case "$v/" in
    *//* | */./* | */../*) relv_log "B-9 remap: $label is not in its physical form (a '//', a trailing '/', '.' or '..')"; return 1 ;;
  esac
  case "$v/" in
    /root/*) relv_log "B-9 remap: $label is /root or under /root/ (collides with the product constant /root; the builder is not root)"; return 1 ;;
  esac
  s=${v//[!\/]/}
  [ "${#s}" -ge 2 ] || { relv_log "B-9 remap: $label has fewer than 2 path components (it would remap every path below it)"; return 1; }
  for t in /bin /boot /dev /etc /lib /lib64 /proc /run /sbin /sys /usr /var/empty; do
    case "$v/" in
      "$t"/*) relv_log "B-9 remap: $label is a system directory or under one ($t)"; return 1 ;;
    esac
  done
  for t in /builder-home /rustup /cargo /build; do
    case "$v/" in
      "$t"/*) relv_log "B-9 remap: $label is a remap target or under one ($t)"; return 1 ;;
    esac
  done
  return 0
}

relv_remap_physical() { # RV_P = the physical VALUE; else log why, return 1
  local label=$1 v=$2
  RV_P=$(cd -P -- "$v" 2> /dev/null && pwd -P) || { RV_P=""; relv_log "B-9 remap: $label is not an existing directory"; return 1; }
  [ "$RV_P" = "$v" ] || { RV_P=""; relv_log "B-9 remap: $label is not given as its physical path (pwd -P differs: a symlinked component)"; return 1; }
}

relv_remap_compose() {
  local us=$'\037' k i j v d line
  local -a vals kinds
  RV_ORDER="" RV_ENCODED="" RV_RULES_LINE="" RV_REDACTED=""
  RV_HOME=$1 RV_RUSTUP_HOME=$2 RV_CARGO_HOME=$3 RV_BUILD_DIR=$4
  vals=("$1" "$2" "$3" "$4")
  kinds=(home rustup cargo build)
  for i in 0 1 2 3; do relv_remap_lexical "$(relv_remap_name "${kinds[$i]}")" "${vals[$i]}" || return 1; done
  for i in 0 1 2; do
    for j in 1 2 3; do
      [ "$j" -gt "$i" ] || continue
      [ "${vals[$i]}" != "${vals[$j]}" ] || {
        relv_log "B-9 remap: $(relv_remap_name "${kinds[$i]}") and $(relv_remap_name "${kinds[$j]}") are the same directory (one remap target per directory: refused)"
        return 1
      }
    done
  done
  RV_ORDER=$(for i in 0 1 2 3; do
    d=${vals[$i]//[!\/]/}
    printf '%s %s %s\n' "${#d}" "$i" "${kinds[$i]}"
  done | LC_ALL=C sort -n -k1,1 -k2,2 | cut -d' ' -f3 | tr '\n' ' ')
  RV_ORDER=${RV_ORDER% }
  for k in $RV_ORDER; do
    case $k in home) v=$RV_HOME ;; rustup) v=$RV_RUSTUP_HOME ;; cargo) v=$RV_CARGO_HOME ;; build) v=$RV_BUILD_DIR ;; esac
    line="--remap-path-prefix=$v=$(relv_remap_target "$k")"
    RV_ENCODED="$RV_ENCODED${RV_ENCODED:+$us}$line"
    RV_RULES_LINE="$RV_RULES_LINE${RV_RULES_LINE:+ }$k:$(relv_remap_target "$k")"
    RV_REDACTED="$RV_REDACTED${RV_REDACTED:+ }--remap-path-prefix=<$(relv_remap_name "$k")>=$(relv_remap_target "$k")"
  done
}

relv_remap_values() {
  local h r c b
  RV_HOME="" RV_RUSTUP_HOME="" RV_CARGO_HOME="" RV_BUILD_DIR="" RV_ENCODED="" RV_ORDER=""
  h=${HOME:-}
  relv_remap_lexical HOME "$h" && relv_remap_physical HOME "$h" || return 1
  r=${RUSTUP_HOME:-$h/.rustup}
  relv_remap_lexical RUSTUP_HOME "$r" && relv_remap_physical RUSTUP_HOME "$r" || return 1
  c=${CARGO_HOME:-$h/.cargo}
  relv_remap_lexical CARGO_HOME "$c" && relv_remap_physical CARGO_HOME "$c" || return 1
  b=$1
  relv_remap_lexical BUILD_DIR "$b" && relv_remap_physical BUILD_DIR "$b" || return 1
  relv_remap_compose "$h" "$r" "$c" "$b"
}

relv_remap_py() {
  local c
  RV_PY=""
  for c in "$RELV_ROOT/usr/bin/python3" "$RELV_ROOT/usr/libexec/platform-python"; do
    if [ -f "$c" ] && [ -x "$c" ]; then RV_PY=$c; return 0; fi
  done
  return 1
}

# The interpreter part: "new FILE" writes a key; "mac FILE" reads the key and, from stdin, the encoded flags (line 1)
# and 4 lines kind=value; prints "full <hex>" and "<kind> <hex>" lines. Exit 3 on any key or input problem.
RV_MACPY='import hashlib, hmac, os, re, stat, sys
mode, path = sys.argv[1], sys.argv[2]
def no(msg):
    print("ERROR " + msg); sys.exit(3)
if mode == "new":
    import secrets
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        no("the key file cannot be created (it exists or the directory is not writable)")
    os.write(fd, (secrets.token_hex(32) + "\n").encode("ascii")); os.fsync(fd); os.close(fd); sys.exit(0)
if mode != "mac":
    no("usage")
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
except OSError:
    no("the key file is missing or is a link")
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
    no("the key file is not a private regular file of this user")
k = os.read(fd, 128); os.close(fd)
if not re.fullmatch(rb"[0-9a-f]{64}\n", k):
    no("the key file is not 64 hex digits")
key = bytes.fromhex(k[:64].decode("ascii"))
lines = sys.stdin.buffer.read().split(b"\n")
if len(lines) != 6 or lines[-1] != b"":
    no("the input is not the flags and 4 values")
D = b"sinter-b9-remap-v2\0"
print("full " + hmac.new(key, D + b"rustflags\0" + lines[0], hashlib.sha256).hexdigest())
for kv in lines[1:5]:
    kind, _, v = kv.partition(b"=")
    print(kind.decode("ascii") + " " + hmac.new(key, D + b"value\0" + kind + b"\0" + v, hashlib.sha256).hexdigest())
'

relv_remap_newkey() {
  [ -n "${RV_PY:-}" ] || return 1
  "$RV_PY" -I -c "$RV_MACPY" new "$1" > /dev/null
}

relv_remap_macs() {
  local out k h
  RV_HMAC="" RV_VHMAC_LINE=""
  [ -n "${RV_PY:-}" ] || return 1
  out=$(printf '%s\n' "$RV_ENCODED" "home=$RV_HOME" "rustup=$RV_RUSTUP_HOME" "cargo=$RV_CARGO_HOME" "build=$RV_BUILD_DIR" |
    "$RV_PY" -I -c "$RV_MACPY" mac "$1") || {
    relv_log "B-9 remap: keyed digest failed: $(printf '%s' "$out" | sed -n 's/^ERROR //p' | head -n 1)"
    return 1
  }
  RV_HMAC=$(printf '%s\n' "$out" | sed -n 's/^full \([0-9a-f]\{64\}\)$/\1/p')
  [ -n "$RV_HMAC" ] || return 1
  for k in $RV_KINDS; do
    h=$(printf '%s\n' "$out" | sed -n "s/^$k \\([0-9a-f]\\{64\\}\\)\$/\\1/p")
    [ -n "$h" ] || return 1
    RV_VHMAC_LINE="$RV_VHMAC_LINE${RV_VHMAC_LINE:+ }$k:$h"
  done
}

relv_remap_record_lines() {
  printf '%s\n' "rustflags_rules=$RV_RULES_LINE" "rustflags_redacted=$RV_REDACTED" "rustflags_hmac=hmac-sha256:$RV_HMAC" \
    "rustflags_value_hmac=$RV_VHMAC_LINE" "$RV_KEYLINE" "$RV_ENVLINE"
}

relv_remap_check_record() {
  local f=$1 key=$2 why="" n p w got k
  if [ ! -f "$f" ] || [ -L "$f" ]; then
    echo "remap record (builder.txt): MISSING-OR-DIFFERENT (builder.txt missing)"
    return 1
  fi
  n=$(grep -c '^rustflags_' "$f")
  [ "$n" = 6 ] || why="$why rustflags-lines=$n"
  for p in rules redacted hmac value_hmac key env; do
    n=$(grep -c "^rustflags_$p=" "$f")
    [ "$n" = 1 ] || why="$why $p-lines=$n"
  done
  grep -Fxq -- "rustflags_rules=$RV_RULES_LINE" "$f" || why="$why rules-differ"
  grep -Fxq -- "rustflags_redacted=$RV_REDACTED" "$f" || why="$why redacted-differ"
  grep -Fxq -- "$RV_KEYLINE" "$f" || why="$why key-line-differs"
  grep -Fxq -- "$RV_ENVLINE" "$f" || why="$why env-line-differs"
  if relv_remap_macs "$key"; then
    grep -Fxq -- "rustflags_hmac=hmac-sha256:$RV_HMAC" "$f" || why="$why hmac-differs"
    got=$(sed -n 's/^rustflags_value_hmac=//p' "$f" | head -n 1)
    if [ "$got" != "$RV_VHMAC_LINE" ]; then
      for k in $RV_KINDS; do
        w=$(printf '%s\n' "$RV_VHMAC_LINE" | tr ' ' '\n' | grep "^$k:")
        printf '%s\n' "$got" | tr ' ' '\n' | grep -Fxq -- "$w" || why="$why value-hmac-differs:$(relv_remap_name "$k")"
      done
      case $why in *value-hmac-differs*) ;; *) why="$why value-hmac-line-differs" ;; esac
    fi
  else
    why="$why key-unusable"
  fi
  if [ -z "$why" ]; then
    echo "remap record (builder.txt): OK (rules $RV_RULES_LINE; keyed digests match)"
    return 0
  fi
  echo "remap record (builder.txt): MISSING-OR-DIFFERENT ($(printf '%s' "$why" | sed 's/^ //'))"
  return 1
}
