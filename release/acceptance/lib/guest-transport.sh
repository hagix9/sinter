# Guest transport shared by the acceptance drivers (sourced).
# OD-PREP-R1 (2026-12-09); unified connection contract OD-PREP-R2 (Owner #63 R2-M03).
# Used by release/acceptance/mig/run-mig-e2e.sh and checks/low3/run-low3.sh.
#
# One contract for every connection, file copy and fetch, for both guest kinds:
#   * the guest's host key comes from an independent channel (its console /
#     serial output) and is pinned in a file the operator passes with
#     --guest-known-hosts FILE: lines "<alias> <type> <base64>", where <alias>
#     is lima-<vm> (lima:) or the ssh alias name (ssh:);
#   * forced on the command line (command-line options take precedence over
#     every config file; the user's ssh config and Lima's files are never
#     edited, WebCodex or other connections are not touched):
#       BatchMode=yes StrictHostKeyChecking=yes UserKnownHostsFile=<pinned>
#       GlobalKnownHostsFile=/dev/null KnownHostsCommand=none HostKeyAlias=<alias>
#       UpdateHostKeys=no CheckHostIP=no VerifyHostKeyDNS=no
#       ControlMaster=no ControlPath=none ControlPersist=no   (no reuse of a
#       multiplexed connection, which would skip the host key check)
#   * before any connection the final options are read back with `ssh -G` and
#     the transport is refused unless every one of them holds;
#   * direct connection only (OD-MEASURE M-02, Owner #64): a resolved
#     ProxyJump or ProxyCommand refuses the run before connecting (no relay
#     support is provided); ssh:<alias> must come from a dedicated ssh config
#     file passed in GT_SSH_CONFIG (the user's own ~/.ssh/config is never
#     read for the guest); lima:<vm> uses Lima's generated ssh.config;
#   * lima:<vm> uses plain ssh over Lima's generated ssh.config (which sets
#     StrictHostKeyChecking no / UserKnownHostsFile /dev/null; overridden here),
#     never `limactl shell` / `limactl copy`.
# Real connections are made only by the drivers at OD-MEASURE; the unit tests
# (lib/test_guest_transport.py) check the resolved options with `ssh -G` and a
# local sshd-free known_hosts lookup (`ssh-keygen -F`).
# Defines g <timeout> <argv...>, gcopy <local> <guest path>, gfetch <guest path>
# <local>. gt_setup returns 2 (refused) on any problem, before connecting.

gt_refuse() { echo "transport refused: $*" >&2; return 2; }

# gt_opt <ssh -G output> <key>: first value of an option (the one ssh uses)
gt_opt() { printf '%s\n' "$1" | awk -v k="$2" '$1==k{$1=""; sub(/^ /,""); print; exit}'; }

# gt_check_effective <expected alias> <expected known_hosts> <ssh args... host>
gt_check_effective() {
  local alias=$1 kh=$2 cfg v; shift 2
  cfg=$(ssh -G "$@" 2>/dev/null) || { gt_refuse "ssh -G failed"; return 2; }
  v=$(gt_opt "$cfg" stricthostkeychecking); [ "$v" = true ] || { gt_refuse "StrictHostKeyChecking is '$v', must be yes"; return 2; }
  v=$(gt_opt "$cfg" batchmode); [ "$v" = yes ] || { gt_refuse "BatchMode is '$v', must be yes"; return 2; }
  v=$(gt_opt "$cfg" userknownhostsfile); [ "$v" = "$kh" ] || { gt_refuse "UserKnownHostsFile is '$v', must be exactly the pinned file"; return 2; }
  v=$(gt_opt "$cfg" globalknownhostsfile); [ "$v" = /dev/null ] || { gt_refuse "GlobalKnownHostsFile is '$v', must be /dev/null (no fallback)"; return 2; }
  v=$(gt_opt "$cfg" knownhostscommand); [ -z "$v" ] || [ "$v" = none ] || { gt_refuse "KnownHostsCommand is set: no fallback key source allowed"; return 2; }
  v=$(gt_opt "$cfg" hostkeyalias); [ "$v" = "$alias" ] || { gt_refuse "HostKeyAlias is '$v', must be '$alias'"; return 2; }
  v=$(gt_opt "$cfg" updatehostkeys); [ "$v" = false ] || { gt_refuse "UpdateHostKeys is '$v', must be no"; return 2; }
  v=$(gt_opt "$cfg" verifyhostkeydns); [ "$v" = false ] || { gt_refuse "VerifyHostKeyDNS is '$v', must be no"; return 2; }
  v=$(gt_opt "$cfg" controlmaster); [ "$v" = false ] || { gt_refuse "ControlMaster is '$v', must be no (no connection reuse)"; return 2; }
  v=$(gt_opt "$cfg" controlpath); [ -z "$v" ] || [ "$v" = none ] || { gt_refuse "ControlPath is '$v', must be none (no connection reuse)"; return 2; }
  v=$(gt_opt "$cfg" controlpersist); [ "$v" = no ] || [ "$v" = false ] || { gt_refuse "ControlPersist is '$v', must be no"; return 2; }
  v=$(gt_opt "$cfg" proxycommand); [ -z "$v" ] || [ "$v" = none ] || { gt_refuse "ProxyCommand is set: only a direct connection to the guest is allowed"; return 2; }
  v=$(gt_opt "$cfg" proxyjump); [ -z "$v" ] || [ "$v" = none ] || { gt_refuse "ProxyJump is set: only a direct connection to the guest is allowed"; return 2; }
  return 0
}

# gt_check_pinned <file> <alias>: a regular, non-empty file whose every line is
# "<alias> <type> <base64>" for this alias (no hashed or wildcard entries, no
# other host); readable by ssh-keygen -F.
gt_check_pinned() {
  local kh=$1 alias=$2 n bad
  [ -n "$kh" ] && [ -f "$kh" ] && [ ! -L "$kh" ] && [ -s "$kh" ] || { gt_refuse "--guest-known-hosts FILE is required (a regular, non-empty file holding the console-verified host key)"; return 2; }
  bad=$(awk -v a="$alias" 'NF && $1 !~ /^#/ && !($1==a && NF>=3 && $2 ~ /^(ssh-|ecdsa-|sk-)/){print NR}' "$kh" | head -3)
  [ -z "$bad" ] || { gt_refuse "--guest-known-hosts has lines that are not '$alias <type> <key>' (lines $(echo $bad))"; return 2; }
  n=$(ssh-keygen -F "$alias" -f "$kh" 2>/dev/null | grep -vc '^#')
  [ "${n:-0}" -ge 1 ] || { gt_refuse "--guest-known-hosts has no key for $alias"; return 2; }
  return 0
}

# gt_setup <guest spec> <pinned known_hosts file> <copy timeout>
gt_setup() {
  local spec=$1 kh=$2 ct=${3:-120} dir
  GT_CT=$ct
  case $spec in
    lima:*)
      GT_VM=${spec#lima:}
      printf '%s' "$GT_VM" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$' || { gt_refuse "bad Lima instance name"; return 2; }
      GT_ALIAS="lima-$GT_VM"
      dir=$(limactl list "$GT_VM" --format '{{.Dir}}' 2>/dev/null) && [ -s "$dir/ssh.config" ] || { gt_refuse "no ssh.config for Lima instance $GT_VM"; return 2; }
      GT_BASE=(-F "$dir/ssh.config");;
    ssh:*)
      GT_ALIAS=${spec#ssh:}
      printf '%s' "$GT_ALIAS" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$' || { gt_refuse "bad ssh alias"; return 2; }
      # GT_SSH_CONFIG (required, M-02): the dedicated ssh config file that defines
      # the alias; the user's own ~/.ssh/config is not used for the guest
      [ -n "${GT_SSH_CONFIG:-}" ] && [ -f "$GT_SSH_CONFIG" ] && [ ! -L "$GT_SSH_CONFIG" ] \
        || { gt_refuse "ssh:<alias> needs GT_SSH_CONFIG=<dedicated ssh config file> (a regular file defining the alias)"; return 2; }
      GT_BASE=(-F "$GT_SSH_CONFIG");;
    *) gt_refuse "--guest must be lima:<vm> or ssh:<alias>"; return 2;;
  esac
  gt_check_pinned "$kh" "$GT_ALIAS" || return 2
  GT_HOST=$GT_ALIAS
  # KnownHostsCommand came with OpenSSH 8.5. A client that refuses the option name (OpenSSH 8.0 of EL 8)
  # has no such key source, so the override is left out for it only; the effective options are still
  # read back below and a KnownHostsCommand other than none still refuses the run (v1.21.1 R1).
  GT_KHC=(-o KnownHostsCommand=none)
  ssh -G -F /dev/null -o KnownHostsCommand=none gt-probe > /dev/null 2>&1 || GT_KHC=()
  GT_SSH=(${GT_BASE[@]+"${GT_BASE[@]}"} -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=\"$kh\""
    -o GlobalKnownHostsFile=/dev/null ${GT_KHC[@]+"${GT_KHC[@]}"} -o "HostKeyAlias=$GT_ALIAS"
    -o UpdateHostKeys=no -o CheckHostIP=no -o VerifyHostKeyDNS=no
    -o ControlMaster=no -o ControlPath=none -o ControlPersist=no)
  gt_check_effective "$GT_ALIAS" "$kh" "${GT_SSH[@]}" "$GT_HOST" || return 2
  return 0
}
g() { local t=$1; shift; timeout "$t" ssh "${GT_SSH[@]}" "$GT_HOST" "$(printf '%q ' "$@")" < /dev/null; }
# Files go over the same pinned ssh channel and options (no scp / limactl copy).
gcopy() { timeout "$GT_CT" ssh "${GT_SSH[@]}" "$GT_HOST" "umask 077; cat > $(printf '%q' "$2")" < "$1"; }
gfetch() { timeout "$GT_CT" ssh "${GT_SSH[@]}" "$GT_HOST" "cat -- $(printf '%q' "$1")" < /dev/null > "$2"; }
