# Guest transport shared by the acceptance drivers (sourced; OD-PREP-R1, 2026-12-09).
# Used by release/acceptance/mig/run-mig-e2e.sh and checks/low3/run-low3.sh.
#
# Host keys are always checked strictly; nothing here accepts an unknown or
# changed key.
#   ssh:<alias>  the alias must resolve (ssh -G) to StrictHostKeyChecking yes
#                and a real UserKnownHostsFile (not /dev/null) that holds the
#                guest's key, checked by the operator against the guest
#                console fingerprint.
#   lima:<vm>    Lima's generated ssh.config sets StrictHostKeyChecking no and
#                UserKnownHostsFile /dev/null, so `limactl shell` / `limactl
#                copy` are NOT used. The driver connects with plain ssh over
#                that config but overrides those options on the command line
#                (command-line options take precedence over the config file):
#                StrictHostKeyChecking=yes, UserKnownHostsFile=<pinned file>,
#                GlobalKnownHostsFile=/dev/null, HostKeyAlias=lima-<vm> (the
#                forwarded port changes per boot; the alias keeps the pin).
#                The pinned file (--lima-known-hosts) holds lines
#                "lima-<vm> <type> <base64>" built by the operator from the
#                guest's /etc/ssh/ssh_host_*_key.pub after comparing their
#                fingerprints with the ones the guest printed on its serial
#                console at first boot (cloud-init "SSH HOST KEY FINGERPRINTS",
#                <lima dir>/serial*.log). The effective options are re-read with
#                ssh -G and the transport is refused if they are not strict.
# Defines g <timeout> <argv...>, gcopy <local> <guest path>, gfetch <guest path>
# <local>. Returns 2 (usage / refused) from gt_setup on any problem.

gt_refuse() { echo "transport refused: $*" >&2; return 2; }

# gt_check_effective <ssh args...> : ssh -G of the final command line must be strict
gt_check_effective() {
  local cfg shk ukh
  cfg=$(ssh -G "$@" 2>/dev/null) || { gt_refuse "ssh -G failed"; return 2; }
  shk=$(printf '%s\n' "$cfg" | awk '$1=="stricthostkeychecking"{print $2}')
  [ "$shk" = true ] || [ "$shk" = yes ] || { gt_refuse "StrictHostKeyChecking is '$shk', must be yes"; return 2; }
  ukh=$(printf '%s\n' "$cfg" | awk '$1=="userknownhostsfile"{$1=""; print}')
  case " $ukh " in *" /dev/null "*|"  ") gt_refuse "UserKnownHostsFile is '${ukh# }': must be a real known_hosts file holding the console fingerprint"; return 2;; esac
  return 0
}

# gt_setup <guest spec> <lima known_hosts file or empty> <copy timeout>
gt_setup() {
  local spec=$1 limakh=$2 ct=${3:-120} dir
  GT_CT=$ct
  case $spec in
    lima:*)
      GT_VM=${spec#lima:}
      printf '%s' "$GT_VM" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$' || { gt_refuse "bad Lima instance name"; return 2; }
      [ -n "$limakh" ] && [ -f "$limakh" ] && [ -s "$limakh" ] || { gt_refuse "lima: needs --lima-known-hosts FILE (pinned guest host key, see lib/guest-transport.sh)"; return 2; }
      grep -q "^lima-$GT_VM " "$limakh" || { gt_refuse "--lima-known-hosts has no line for lima-$GT_VM"; return 2; }
      dir=$(limactl list "$GT_VM" --format '{{.Dir}}' 2>/dev/null) && [ -s "$dir/ssh.config" ] || { gt_refuse "no ssh.config for Lima instance $GT_VM"; return 2; }
      GT_HOST="lima-$GT_VM"
      GT_SSH=(-F "$dir/ssh.config" -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=\"$limakh\""
        -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o CheckHostIP=no -o "HostKeyAlias=$GT_HOST");;
    ssh:*)
      GT_HOST=${spec#ssh:}
      [ -z "$limakh" ] || { gt_refuse "--lima-known-hosts is for lima: guests only"; return 2; }
      GT_SSH=(-o BatchMode=yes);;
    *) gt_refuse "--guest must be lima:<vm> or ssh:<alias>"; return 2;;
  esac
  gt_check_effective "${GT_SSH[@]}" "$GT_HOST" || return 2
  return 0
}
g() { local t=$1; shift; timeout "$t" ssh "${GT_SSH[@]}" "$GT_HOST" "$(printf '%q ' "$@")" < /dev/null; }
# Files go over the same pinned ssh channel (no scp / limactl copy).
gcopy() { timeout "$GT_CT" ssh "${GT_SSH[@]}" "$GT_HOST" "umask 077; cat > $(printf '%q' "$2")" < "$1"; }
gfetch() { timeout "$GT_CT" ssh "${GT_SSH[@]}" "$GT_HOST" "cat -- $(printf '%q' "$1")" < /dev/null > "$2"; }
