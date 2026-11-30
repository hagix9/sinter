# shellcheck shell=bash
# Shared checks for the v1.8.0 release-validation hosts (gate host, builder).
# Sourced by the scripts in this directory; never executed on its own.
#
# Gate revision 3 (Sinter v1.13.0 Stage 4): the host check no longer carries
# host-name patterns of its own. The accepted short host name comes from the
# run contract through RELV_HOST_REGEX_BUILD (role build) or
# RELV_HOST_REGEX_GATE (role gate), validated by relv_host_regex_ok, and the
# host name and the pattern are never printed (see relv_require_host).
#
# Local revision 1 (Sinter v1.17.0, release/local-gate): the same library for
# both roles on a disposable local VM (emulated x86_64 under Lima/QEMU) instead
# of GCE. The host check keeps the host-name pattern and RELV_HOST_CONFIRM, and
# adds a per-run identity in place of the GCE instance id of gate revision 4:
# RELV_HOST_RUN (32 lowercase hex digits, a nonce the controller generated for
# this run) must equal /var/lib/relv/local-run-id, a root-owned file the
# controller wrote over the pinned SSH connection right after the host-key pin.
# The nonce is never printed. RELV_TIMEOUT_FACTOR (1-20, default 1) scales the
# package-manager quiet wait of relv_quiesce_packages (emulation is slower);
# it never changes a pass criterion.
#
# Every check here fails closed: when a result cannot be established the
# caller stops. Nothing here kills a process, changes a firewall, or touches a
# resource outside the host it runs on.
#
# Exit codes used by the callers:
#   3   wrong host or missing prerequisite (nothing was changed by the check)
#   4   a verification failed
#   5   a pinned command failed (build, install)
#   6   package managers still busy after the wait limit
#   7   ABI / freeze identity STOP (RELEASE.md Steps 5-6)
#   64  usage error
#
# RELV_TEST_PREFIX exists only for the local mock tests: it prefixes the few
# files read or written under /etc, /var and /work. It is empty on a real host.

RELV_ROOT=${RELV_TEST_PREFIX:-}

relv_ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
relv_log() { printf '%s %s\n' "$(relv_ts)" "$*"; }
relv_die() {
  local rc=$1
  shift
  relv_log "STOP $*"
  exit "$rc"
}

# Values that reach a command line or a path: refuse anything outside a
# conservative character set, so no argument can carry shell syntax.
relv_hex40() { printf '%s' "$1" | grep -Eq '^[0-9a-f]{40}$'; }
relv_hex64() { printf '%s' "$1" | grep -Eq '^[0-9a-f]{64}$'; }
relv_semver() { printf '%s' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; }
relv_username() { printf '%s' "$1" | grep -Eq '^[a-z][a-z0-9-]{0,30}$'; }
relv_abspath() {
  printf '%s' "$1" | grep -Eq '^/[A-Za-z0-9._/-]*$' || return 1
  case "/$1/" in */../* | */./*) return 1 ;; esac
  return 0
}

# One key of /etc/os-release, read as data (the file is never sourced).
relv_osr() {
  sed -n "s/^$1=//p" "$RELV_ROOT/etc/os-release" | head -n 1 | tr -d '"'
}

# relv_ere STRING RE : bash ERE match ([[ =~ ]]) in the C locale, in a subshell
# so the locale of the caller is untouched. rc 0 match, 1 no match, 2 the RE
# does not compile (bash's own status for an invalid regex).
relv_ere() (
  LC_ALL=C
  [[ $1 =~ $2 ]]
)

# relv_host_regex_ok RE : 0 when RE is usable as a host-name pattern, else 1
# with the reason class (never the value) in _relv_hrx_why. Rules:
#   * 10 to 128 characters, "^" first and "$" last, nowhere else;
#   * between them only a-z 0-9 - and the ERE metacharacters [ ] { } , * + ?
#     (no "|", no group, no ".", no backslash, no class name, no upper case);
#   * no unbounded repetition: no "*", no "+", no open interval "{n,}" (a
#     pattern bounds every repetition with "?" or "{m,n}");
#   * a literal prefix of at least 8 characters of [a-z0-9-] right after "^"
#     (a quantifier right after that run makes its last character optional, so
#     that character is not counted);
#   * it compiles ([[ =~ ]] rc 2 is detected) and matches neither the empty
#     string nor a canary name (a, localhost, localhost-localdomain,
#     localdomain, a fixed 43-character random name), nor the literal prefix
#     followed by 64 copies of any one character of [a-z0-9-] (an unbounded
#     tail; a short host name has at most 63 characters).
relv_host_regex_ok() {
  local re=$1 body lit=abcdefghijklmnopqrstuvwxyz0123456789- n=0 c s r canary
  _relv_hrx_why=
  if [ "${#re}" -lt 10 ] || [ "${#re}" -gt 128 ]; then _relv_hrx_why=length; return 1; fi
  case $re in
    ^*\$) ;;
    *) _relv_hrx_why=anchors; return 1 ;;
  esac
  body=${re#^}
  body=${body%\$}
  relv_ere "$body" '^[][a-z0-9{},*+?-]*$' || { _relv_hrx_why=charset; return 1; }
  case $body in
    *'*'* | *+* | *,}*) _relv_hrx_why=unbounded; return 1 ;;
  esac
  while [ "$n" -lt "${#body}" ]; do
    c=${body:n:1}
    case $lit in
      *"$c"*) n=$((n + 1)) ;;
      *) break ;;
    esac
  done
  s=${body:0:n}
  case ${body:n:1} in
    '*' | '+' | '?' | '{') n=$((n - 1)) ;;
  esac
  [ "$n" -ge 8 ] || { _relv_hrx_why=literal-prefix; return 1; }
  relv_ere "" "$re" && r=0 || r=$?
  [ "$r" != 2 ] || { _relv_hrx_why=compile; return 1; }
  [ "$r" = 1 ] || { _relv_hrx_why=over-broad; return 1; }
  for canary in a localhost localhost-localdomain localdomain q7zk2m9x4v8c1n6b3w5r0t-j2h8g4f6d1s9a3p7l5k0; do
    relv_ere "$canary" "$re" && r=0 || r=$?
    [ "$r" = 1 ] || { _relv_hrx_why=over-broad; return 1; }
  done
  n=0
  while [ "$n" -lt "${#lit}" ]; do
    c=${lit:n:1}
    c=$c$c$c$c$c$c$c$c
    c=$c$c$c$c$c$c$c$c
    relv_ere "$s$c" "$re" && r=0 || r=$?
    [ "$r" = 1 ] || { _relv_hrx_why=over-broad; return 1; }
    n=$((n + 1))
  done
  return 0
}

# relv_require_host ROLE UIDMODE
#   ROLE     gate (Ubuntu 24.04) | build (Rocky Linux 9)
#   UIDMODE  root | nonroot
# The short host name must match the pattern of the role (RELV_HOST_REGEX_GATE
# or RELV_HOST_REGEX_BUILD; a role reads only its own variable, so a gate
# pattern can never admit a builder or the reverse) and be repeated in
# RELV_HOST_CONFIRM, so a copy run by mistake on another machine (a
# workstation, the Gateway, an older VM) stops before changing anything.
# Exit codes: 3 the pattern variable is unset or empty, the host name is not
# a plain short name ([a-z0-9][a-z0-9-]{0,62}), it does not match, or
# RELV_HOST_CONFIRM differs; 64 the pattern is malformed (relv_host_regex_ok).
# Messages name only the role, the variable and the reason class: never the
# host name, the pattern, or a digest of either.
relv_require_host() {
  local role=$1 uidmode=$2 id ver arch host re rvar r
  [ -r "$RELV_ROOT/etc/os-release" ] || relv_die 3 "no /etc/os-release"
  id=$(relv_osr ID)
  ver=$(relv_osr VERSION_ID)
  arch=$(uname -m)
  case $role in
    gate)
      [ "$id" = ubuntu ] && [ "$ver" = 24.04 ] || relv_die 3 "gate host must be Ubuntu 24.04 (found ${id:-?} ${ver:-?})"
      rvar=RELV_HOST_REGEX_GATE
      re=${RELV_HOST_REGEX_GATE-}
      ;;
    build)
      [ "$id" = rocky ] && [ "${ver%%.*}" = 9 ] || relv_die 3 "builder must be Rocky Linux 9 (found ${id:-?} ${ver:-?})"
      rvar=RELV_HOST_REGEX_BUILD
      re=${RELV_HOST_REGEX_BUILD-}
      ;;
    *) relv_die 64 "unknown role $role" ;;
  esac
  [ "$arch" = x86_64 ] || relv_die 3 "architecture must be x86_64 (found $arch)"
  [ -n "$re" ] || relv_die 3 "host check (role=$role): $rvar is unset or empty"
  relv_host_regex_ok "$re" || relv_die 64 "host check (role=$role): $rvar is malformed ($_relv_hrx_why)"
  host=$(hostname -s 2> /dev/null) || host=
  relv_ere "$host" '^[a-z0-9][a-z0-9-]{0,62}$' || relv_die 3 "host check (role=$role): the short host name is not usable"
  relv_ere "$host" "$re" && r=0 || r=$?
  [ "$r" = 0 ] || relv_die 3 "host check (role=$role): the short host name does not match $rvar"
  [ "${RELV_HOST_CONFIRM:-}" = "$host" ] || relv_die 3 "host check (role=$role): RELV_HOST_CONFIRM does not equal this host's short name"
  # local revision 1: this run's VM, by the controller's per-run nonce
  relv_ere "${RELV_HOST_RUN-}" '^[0-9a-f]{32}$' || relv_die 3 "host check (role=$role): RELV_HOST_RUN is unset or not a 32-digit run nonce"
  local marker="$RELV_ROOT/var/lib/relv/local-run-id" seen
  [ -f "$marker" ] && [ ! -L "$marker" ] && [ "$(stat -c %u "$marker")" = 0 ] || relv_die 3 "host check (role=$role): no root-owned run marker"
  seen=$(cat "$marker")
  [ "$seen" = "$RELV_HOST_RUN" ] || relv_die 3 "host check (role=$role): the run marker does not equal RELV_HOST_RUN"
  case $uidmode in
    root) [ "$(id -u)" = 0 ] || relv_die 3 "must run as root" ;;
    nonroot) [ "$(id -u)" != 0 ] || relv_die 3 "must not run as root" ;;
    *) relv_die 64 "unknown uid mode $uidmode" ;;
  esac
  relv_log "host ok: role=$role os=$id $ver arch=$arch name=(withheld; matches $rvar and RELV_HOST_CONFIRM) run=(withheld; equals the run marker)"
}

# local revision 1: the timeout factor for emulated hosts (1-20, default 1).
relv_factor() {
  local f=${RELV_TIMEOUT_FACTOR:-1}
  if printf '%s' "$f" | grep -Eq '^([1-9]|1[0-9]|20)$'; then echo "$f"; else echo 1; fi
}

# Privilege prefix for package and unit operations: none as root, sudo -n
# (never prompting) otherwise.
relv_priv() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi
}

# G-13 / B-2: a quiet package-manager window, the same method as the tracked
# acceptance harness (release/acceptance-harness/target-prep.sh). The timers
# are stopped; a transaction that already started is never killed (an update
# stopped halfway can leave the host unbootable); the wait needs three quiet
# checks in a row and stops with exit 6 after RELV_QUIET_LIMIT seconds.
relv_pkg_busy() {
  local units n
  units=$(systemctl list-units --no-legend --state=activating,active,deactivating \
    'dnf-makecache.service' 'dnf-automatic*.service' 'apt-daily*.service' \
    'packagekit.service' 2> /dev/null | grep -c . || true)
  n=$(ps -eo comm= | grep -cE '^(dnf|dnf-automatic|yum|apt|apt-get|dpkg|unattended-upgr|packagekitd)$' || true)
  [ "$units" -gt 0 ] || [ "$n" -gt 0 ]
}
relv_quiesce_packages() {
  local t quiet=0 waited=0 limit=${RELV_QUIET_LIMIT:-$((900 * $(relv_factor)))} step=${RELV_QUIET_INTERVAL:-5}
  # A step below one second would never reach the limit.
  printf '%s' "$step" | grep -Eq '^[1-9][0-9]*$' || step=5
  printf '%s' "$limit" | grep -Eq '^[0-9]+$' || limit=900
  for t in dnf-automatic.timer dnf-makecache.timer apt-daily.timer apt-daily-upgrade.timer; do
    if systemctl list-unit-files "$t" --no-legend 2> /dev/null | grep -q .; then
      relv_priv systemctl disable --now "$t" > /dev/null 2>&1 || relv_die 4 "could not stop $t"
      relv_log "stopped $t"
    fi
  done
  if systemctl list-unit-files unattended-upgrades.service --no-legend 2> /dev/null | grep -q .; then
    relv_priv systemctl stop unattended-upgrades.service > /dev/null 2>&1 || relv_die 4 "could not stop unattended-upgrades.service"
    relv_log "stopped unattended-upgrades.service"
  fi
  while :; do
    if relv_pkg_busy; then quiet=0; else quiet=$((quiet + 1)); fi
    [ "$quiet" -ge 3 ] && break
    [ "$waited" -ge "$limit" ] && relv_die 6 "package manager still busy after ${waited}s (not interrupted)"
    sleep "$step"
    waited=$((waited + step))
  done
  relv_log "package managers quiet (waited ${waited}s)"
}

# G-5: no ACL and no extended attribute on a path or any directory above it.
# getfacl --skip-base prints only paths with entries beyond the base
# owner/group/other; getfattr -m - lists every namespace it can read.
relv_ancestors() {
  local p=$1
  while :; do
    printf '%s\n' "$p"
    [ "$p" = / ] && break
    p=$(dirname "$p")
  done
}
relv_check_no_acl_xattr() {
  local path p out bad=0
  for path in "$@"; do
    while IFS= read -r p; do
      out=$(getfacl --absolute-names -p -s -- "$RELV_ROOT$p" 2>&1) || relv_die 4 "getfacl failed on $p"
      if [ -n "$out" ]; then relv_log "ACL present on $p"; bad=1; fi
      out=$(getfattr -h --absolute-names -d -m - -- "$RELV_ROOT$p" 2>&1) || relv_die 4 "getfattr failed on $p"
      if grep -v '^#' <<< "$out" | grep -q .; then relv_log "extended attribute present on $p"; bad=1; fi
    done < <(relv_ancestors "$path")
  done
  [ "$bad" = 0 ] || relv_die 4 "ACL or extended attribute found (RELEASE.md: the gate user's home and the path above it carry none)"
  relv_log "no ACL or extended attribute on: $*"
}

# G-6: the extended attributes the strict tests use (RELEASE.md, gate host).
# tests/file_safety.rs sets user.* as the gate user on files under its home
# (common::trusted_root = $HOME/.sinter-tests) and security.* through
# `sudo -n setfattr` on a root-owned file under /root/.sinter-tests
# (common::trusted_root_sudo). Both are probed the same way here:
#   relv_xattr_selftest USER DIR...    user.* as USER and security.* through
#                                      USER's sudo -n, on a file USER owns in DIR
#   relv_xattr_selftest_root USER DIR  security.* through USER's sudo -n on a
#                                      root-owned file in DIR (e.g. /root)
# Requirements: user.* needs a filesystem with user xattrs (ext4 default;
# tmpfs since Linux 6.6) and write permission on the file; security.* needs
# CAP_SYS_ADMIN (root through sudo). An LSM can refuse either; on the stock
# Ubuntu 24.04 image AppArmor does not mediate these names [to be confirmed
# on the real gate host, S3]. `-h` acts on the path itself, never on a symlink
# planted in its place. The step that fails is named; the probe file is
# removed in every case and its removal is checked.
relv_xattr_probe() { # relv_xattr_probe FILE NAME AS... : set NAME=1 on FILE and read it back, as AS
  local f=$1 name=$2
  shift 2
  "$@" setfattr -h -n "$name" -v 1 -- "$f" > /dev/null 2>&1 || { echo "$name cannot be set"; return 1; }
  [ "$("$@" getfattr -h --absolute-names --only-values -n "$name" -- "$f" 2> /dev/null)" = 1 ] || { echo "$name cannot be read back"; return 1; }
}
relv_probe_cleanup() { # relv_probe_cleanup FILE : remove the probe file, STOP if it is still there
  rm -f -- "$1" > /dev/null 2>&1 || true
  [ ! -e "$1" ] && [ ! -L "$1" ] || relv_die 4 "probe file $1 could not be removed"
}
relv_require_user_sudo() { # the gate user's passwordless sudo -n, checked first so a failure is classified
  sudo -n -u "$1" -- sudo -n true > /dev/null 2>&1 || relv_die 4 "$1 has no passwordless sudo -n (the strict gate needs it)"
}
relv_xattr_selftest() {
  local user=$1 dir f why
  shift
  relv_require_user_sudo "$user"
  for dir in "$@"; do
    f=$(sudo -n -u "$user" -- mktemp -p "$RELV_ROOT$dir" relv-xattr.XXXXXX) || relv_die 4 "cannot create a probe file in $dir as $user"
    why=$(relv_xattr_probe "$f" user.relv sudo -n -u "$user" --) &&
      why=$(relv_xattr_probe "$f" security.relv sudo -n -u "$user" -- sudo -n) || true
    relv_probe_cleanup "$f"
    [ -z "$why" ] || relv_die 4 "extended attributes in $dir: $why"
    relv_log "xattr self-test ok in $dir (user.* as $user, security.* through sudo -n)"
  done
}
relv_xattr_selftest_root() {
  local user=$1 dir=$2 f why
  relv_require_user_sudo "$user"
  f=$(mktemp -p "$RELV_ROOT$dir" relv-xattr.XXXXXX) || relv_die 4 "cannot create a root-owned probe file in $dir"
  why=$(relv_xattr_probe "$f" security.relv sudo -n -u "$user" -- sudo -n) || true
  relv_probe_cleanup "$f"
  [ -z "$why" ] || relv_die 4 "extended attributes in $dir: $why"
  relv_log "xattr self-test ok in $dir (security.* through $user's sudo -n on a root-owned file)"
}

# B-6: compare dotted versions (GLIBC_2.34 style). True when $1 > $2.
relv_ver_gt() {
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]
}
