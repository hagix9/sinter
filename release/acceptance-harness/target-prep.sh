#!/bin/bash
# Prepares one disposable acceptance target: the prerequisites RELEASE.md
# lists for a supported target (systemd, OpenSSH server, /bin/sh, attr) plus a
# dedicated non-root acceptance user with passwordless sudo -n and an SSH key
# pair for the loopback SSH check, and a running firewalld whose default zone
# allows ssh (v1.15.0 fw03 checks). Idempotent.
set -u
LOG=/tmp/target-prep.log
exec >> "$LOG" 2>&1
echo "== target prep start $(date -u +%Y-%m-%dT%H:%M:%SZ)"
. /etc/os-release
echo "os=$NAME $VERSION_ID $(uname -m)"

# Deterministic acceptance window: an unattended package transaction on the
# target would change the host and its package cache underneath the run, so the
# automatic update timers are stopped for the duration. This is host
# preparation only; it does not change the product under test.
for t in dnf-automatic.timer dnf-makecache.timer apt-daily.timer apt-daily-upgrade.timer; do
  if systemctl list-unit-files "$t" --no-legend 2>/dev/null | grep -q .; then
    systemctl disable --now "$t" >/dev/null 2>&1 && echo "stopped $t"
  fi
done
systemctl stop unattended-upgrades.service >/dev/null 2>&1
# A timer that fired before it was disabled leaves its service running (on a
# fresh RHEL-family VM, `dnf makecache --timer` about ten minutes after boot);
# a package check started meanwhile waits for the dnf lock. Such a run is
# never killed (an update stopped halfway can leave the host unbootable): wait
# until no package-manager service or process is left, three quiet checks in a
# row, for at most SINTER_PREP_QUIET_SECONDS (default 900). Otherwise stop
# without a prep.rc, which the driver records as a failed preparation.
busy() {
  local units n
  units=$(systemctl list-units --no-legend --state=activating,active,deactivating \
    'dnf-makecache.service' 'dnf-automatic*.service' 'apt-daily*.service' 'packagekit.service' 2>/dev/null | wc -l)
  n=$(ps -eo comm= | grep -cE '^(dnf|dnf-automatic|yum|apt|apt-get|dpkg|unattended-upgr|packagekitd)$')
  [ "$units" -gt 0 ] || [ "$n" -gt 0 ]
}
quiet=0; waited=0; limit=${SINTER_PREP_QUIET_SECONDS:-900}
while [ "$quiet" -lt 3 ]; do
  if busy; then quiet=0; else quiet=$((quiet + 1)); fi
  [ "$quiet" -ge 3 ] && break
  if [ "$waited" -ge "$limit" ]; then echo "STOP package manager still busy after ${waited}s"; exit 6; fi
  sleep 5; waited=$((waited + 5))
done
echo "package managers quiet (waited ${waited}s)"

# BEGIN pkg-prep
# Package lists and the attr prerequisite (v1.22.0, V0 findings H-8 and H-9;
# docs/design/v1.22.0/v1-acceptance-plan.md §3). On the Debian family the
# package lists are refreshed once, before anything is installed: Sinter never
# runs apt-get update (DESIGN §27), and a cloud image may come with no lists or
# stale ones, so a package check would fail for a reason that is not the
# product's. A failed refresh stops the preparation (exit 8), the counterpart of
# the drivers' dnf makecache. attr (/usr/bin/getfattr) is a documented target
# prerequisite that some cloud images lack (V0: EL8, Ubuntu 24.04); it is
# installed from the distribution's own repositories when missing, and a
# getfattr still missing stops the preparation (exit 3): an environment
# failure, never a product result. Every package-manager call is bounded.
PREP_ROOT=""   # the stand-in tests replace this line only
case "${ID_LIKE:-} ${NAME:-}" in *debian*|*ubuntu*|*Ubuntu*) PREP_FAM=debian ;; *) PREP_FAM=redhat ;; esac
if [ "$PREP_FAM" = debian ]; then
  if timeout -k 10 900 apt-get update -qq; then echo "package lists refreshed"
  else echo "STOP apt-get update failed: the package lists could not be refreshed"; exit 8; fi
fi
if [ ! -x "$PREP_ROOT/usr/bin/getfattr" ]; then
  echo "installing attr"
  if [ "$PREP_FAM" = debian ]; then DEBIAN_FRONTEND=noninteractive timeout -k 10 900 apt-get install -y -qq attr
  else timeout -k 10 900 dnf install -y -q attr; fi
fi
[ -x "$PREP_ROOT/usr/bin/getfattr" ] && echo "getfattr OK" || { echo "STOP getfattr missing"; exit 3; }
# END pkg-prep

# BEGIN kb-prep
# semanage (v1.22.0, V0 finding H-12): the harness needs it to record and put
# back SELinux booleans exactly; Sinter does not use it. On the RHEL family it
# is installed from the distribution's repositories when missing, and exactly
# the packages this added are written to a root-owned record, from which the
# harness removes them after its last boolean check. The package name
# policycoreutils-python-utils was measured on Rocky Linux 9 and 10 (V0); for
# AlmaLinux and RHEL 9/10 it is assumed. A semanage still missing stops the
# preparation (exit 9): an environment failure, never a product result.
KBPREP_REC=/opt/sinter-acceptance/prep-semanage.added
kbprep_set() { rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | grep -v '^gpg-pubkey-' | LC_ALL=C sort -u; }
if [ "$PREP_FAM" = redhat ] && [ ! -x "$PREP_ROOT/usr/sbin/semanage" ]; then
  echo "installing policycoreutils-python-utils"
  KBPREP_0=$(kbprep_set)
  timeout -k 10 900 dnf install -y -q policycoreutils-python-utils
  mkdir -p "$PREP_ROOT/opt/sinter-acceptance"
  LC_ALL=C comm -13 <(printf '%s\n' "$KBPREP_0") <(kbprep_set) > "$PREP_ROOT$KBPREP_REC"
  chmod 644 "$PREP_ROOT$KBPREP_REC"
  echo "semanage packages added: $(tr '\n' ' ' < "$PREP_ROOT$KBPREP_REC")"
fi
if [ "$PREP_FAM" = redhat ]; then
  [ -x "$PREP_ROOT/usr/sbin/semanage" ] && echo "semanage OK" || { echo "STOP semanage missing"; exit 9; }
fi
# END kb-prep

# BEGIN trust-prep
# rpm-build and createrepo_c (v1.22.0, Phase 2-D-R1): the unsigned-install
# check builds its test package and repository with them. On an image with
# older packages their installation updates packages that are installed already
# (measured on Rocky Linux 9), which the harness never does during the checks;
# here, before anything is recorded, it is host preparation like attr and
# chrony. They are not a target prerequisite of Sinter: when they are still
# missing the preparation goes on and the check itself reports it (SKIP or
# FAIL, never a pass).
if [ "$PREP_FAM" = redhat ]; then
  if ! command -v rpmbuild > /dev/null 2>&1 || ! command -v createrepo_c > /dev/null 2>&1; then
    echo "installing rpm-build createrepo_c"
    timeout -k 10 1200 dnf install -y -q --setopt=install_weak_deps=False rpm-build createrepo_c
  fi
  command -v rpmbuild > /dev/null 2>&1 && command -v createrepo_c > /dev/null 2>&1 && echo "package build tools OK" || echo "package build tools MISSING (the unsigned-install check will report it)"
fi
# END trust-prep

command -v systemctl >/dev/null && echo "systemd OK" || { echo "STOP no systemd"; exit 3; }
# chronyd: the service checks manage the chronyd unit. The GCE images of every
# target ship chrony; generic cloud images do not always (Ubuntu's use
# systemd-timesyncd, v1.17.0 local pilot), so it is installed here when no
# chronyd/chrony unit exists (this VM is disposable; on Ubuntu the package
# replaces systemd-timesyncd, as on the GCE images).
if ! systemctl list-unit-files chronyd.service chrony.service --no-legend 2>/dev/null | grep -q .; then
  echo "installing chrony"
  case "$ID_LIKE $NAME" in
    *debian*|*ubuntu*|*Ubuntu*) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq chrony ;;   # lists refreshed in pkg-prep
    *) dnf install -y -q chrony ;;
  esac
fi
systemctl list-unit-files chronyd.service chrony.service --no-legend 2>/dev/null | grep -q . && echo "chrony unit OK" || { echo "STOP no chronyd unit"; exit 3; }
[ -x /bin/sh ] && echo "/bin/sh OK" || { echo "STOP no /bin/sh"; exit 3; }
systemctl start sshd 2>/dev/null || systemctl start ssh 2>/dev/null
sleep 2
if ss -ltn 2>/dev/null | grep -q ':22 '; then echo "sshd listening OK"; else echo "STOP sshd not listening"; exit 3; fi

if ! id sinter >/dev/null 2>&1; then
  useradd -m -s /bin/bash sinter && echo "user sinter created"
else
  echo "user sinter exists"
fi
# Managed paths live under a root-owned tree so the product's trust-boundary
# check accepts them; the harness work area is separate and user-owned.
mkdir -p /opt/sinter-acceptance/state /opt/sinter-acceptance/ssh
chown root:root /opt/sinter-acceptance /opt/sinter-acceptance/state
chmod 755 /opt/sinter-acceptance /opt/sinter-acceptance/state
chown sinter:sinter /opt/sinter-acceptance/ssh
chmod 700 /opt/sinter-acceptance/ssh
mkdir -p /var/tmp/sinter-acceptance
chown sinter:sinter /var/tmp/sinter-acceptance
chmod 700 /var/tmp/sinter-acceptance
printf 'sinter ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/90-sinter-acceptance
chmod 440 /etc/sudoers.d/90-sinter-acceptance
echo "sudoers installed"

if [ ! -f /opt/sinter-acceptance/ssh/id_ed25519 ]; then
  sudo -u sinter ssh-keygen -q -t ed25519 -N '' -C acceptance -f /opt/sinter-acceptance/ssh/id_ed25519
  echo "keypair generated"
else
  echo "keypair exists"
fi
# The acceptance user's home comes from the account database (no fixed path).
SSHDIR="$(getent passwd sinter | cut -d: -f6)/.ssh"
install -d -m 700 -o sinter -g sinter "$SSHDIR"
touch "$SSHDIR/authorized_keys"
grep -q 'acceptance' "$SSHDIR/authorized_keys" 2>/dev/null || cat /opt/sinter-acceptance/ssh/id_ed25519.pub >> "$SSHDIR/authorized_keys"
chown sinter:sinter "$SSHDIR/authorized_keys"
chmod 600 "$SSHDIR/authorized_keys"
sudo -u sinter ssh-keyscan -H -p 22 127.0.0.1 2>/dev/null > /opt/sinter-acceptance/ssh/known_hosts.raw || true
grep -v '^#' /opt/sinter-acceptance/ssh/known_hosts.raw | grep -v '^$' > /opt/sinter-acceptance/ssh/known_hosts || true
chown sinter:sinter /opt/sinter-acceptance/ssh/known_hosts /opt/sinter-acceptance/ssh/id_ed25519.pub
chmod 600 /opt/sinter-acceptance/ssh/id_ed25519
echo "known_hosts lines: $(wc -l < /opt/sinter-acceptance/ssh/known_hosts)"
if sudo -u sinter ssh -i /opt/sinter-acceptance/ssh/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 22 127.0.0.1 'echo LOOPBACK_SSH_OK' 2>&1 | grep -q LOOPBACK_SSH_OK; then
  echo "loopback ssh OK"
else
  echo "STOP loopback ssh failed"
  exit 4
fi
sudo -u sinter sudo -n true && echo "passwordless sudo OK" || { echo "STOP passwordless sudo failed"; exit 5; }
# BEGIN fw-prep
# firewalld (docs/design/v1.15.0-release-and-acceptance.md §3.1): the fw03
# checks need a running firewalld. It is installed and started here when it is
# missing (this VM is disposable). Starting it changes the filtering of the
# management connection, so the zone of the default-route interface (the zone
# the runner's connection uses; the default zone when the interface is in
# none) must allow the ssh service or 22/tcp or have the target ACCEPT (the
# trusted zone of the GCE Rocky Linux images, measured in P7-R1), and a new
# loopback SSH session must work. Otherwise firewalld is put back as it was before (stopped and
# disabled when it was not active) and the preparation stops (exit 7). The
# state before is logged; nothing else is changed.
FW_PRE=$(command -v firewall-cmd >/dev/null 2>&1 && echo installed || echo missing)
FW_PREACT=$(systemctl is-active firewalld 2>/dev/null)
FW_PREEN=$(systemctl is-enabled firewalld 2>/dev/null)
UFW=$(command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -1 || echo "ufw absent")
echo "firewalld before: $FW_PRE active=$FW_PREACT enabled=$FW_PREEN ($UFW) dummy_links=$(ip -o link show type dummy 2>/dev/null | wc -l)"
fw_stop() { # fw_stop <reason>: firewalld back to the state before, then stop the preparation
  echo "STOP $1"
  if [ "$FW_PREACT" != active ]; then systemctl stop firewalld >/dev/null 2>&1; fi
  case "$FW_PREEN" in enabled) ;; *) systemctl disable firewalld >/dev/null 2>&1 ;; esac
  echo "firewalld restored: active=$(systemctl is-active firewalld 2>/dev/null) enabled=$(systemctl is-enabled firewalld 2>/dev/null)"
  exit 7; }
case "$UFW" in *"Status: active"*) echo "STOP ufw is active; firewalld would conflict with it"; exit 7 ;; esac
if [ "$FW_PRE" = missing ]; then
  case "$ID_LIKE $NAME" in
    *debian*|*ubuntu*|*Ubuntu*) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq firewalld ;;
    *) dnf install -y -q firewalld ;;
  esac
fi
systemctl enable --now firewalld >/dev/null 2>&1
# A firewalld just installed and started may not answer yet: v1.15.0 measured
# "Waiting on dbus connection..." from the first --state on a fresh AlmaLinux 10
# VM, and v1.16.0 RC 3 round 1 stopped here on the same OS. --state is asked
# again, each call bounded by timeout -k 5 10, every 3 s for at most
# SINTER_PREP_FW_WAIT seconds (default 60; run-target.sh does not pass it
# through sudo, so its runs use 60). The answer is compared unchanged, as
# before RC 4: only exactly "running" passes; whatever the last answer is
# otherwise still stops the preparation below. fw_show only shortens an
# answer to one line for the log. Waiting changes nothing on the host.
fw_state() { timeout -k 5 10 firewall-cmd --state 2>&1; }
fw_show() { printf '%s' "$1" | tr -d '\r' | tr '\n' ' ' | sed 's/ *$//' | cut -c1-120; }
FW_WAIT=${SINTER_PREP_FW_WAIT:-60}
case "$FW_WAIT" in ''|*[!0-9]*) FW_WAIT=60 ;; esac
[ "$FW_WAIT" -le 300 ] || FW_WAIT=300
FW_STATE=$(fw_state); FW_FIRST=$FW_STATE; FW_TRIES=1; FW_T0=$SECONDS
while [ "$FW_STATE" != running ] && [ $((SECONDS - FW_T0)) -lt "$FW_WAIT" ]; do
  sleep 3; FW_STATE=$(fw_state); FW_TRIES=$((FW_TRIES + 1))
done
echo "firewalld state wait: tries=$FW_TRIES waited=$((SECONDS - FW_T0))s limit=${FW_WAIT}s first=[$(fw_show "$FW_FIRST")] last=[$(fw_show "$FW_STATE")]"
FW_DEV=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
FW_MZ=$(firewall-cmd --get-zone-of-interface="$FW_DEV" 2>/dev/null) || FW_MZ=$(firewall-cmd --get-default-zone 2>/dev/null)
FW_SSH=$(firewall-cmd --zone="$FW_MZ" --query-service=ssh 2>/dev/null)
FW_P22=$(firewall-cmd --zone="$FW_MZ" --query-port=22/tcp 2>/dev/null)
# a zone whose target is ACCEPT allows every port; the runtime target is read from --list-all
# (--get-target answers only with --permanent, measured)
FW_TGT=$(firewall-cmd --zone="$FW_MZ" --list-all 2>/dev/null | sed -n 's/^  target: //p')
echo "firewalld after: state=$FW_STATE default_route_dev=$FW_DEV zone=$FW_MZ ssh_service=$FW_SSH port22=$FW_P22 target=$FW_TGT version=$(firewall-cmd --version 2>/dev/null)"
[ "$FW_STATE" = running ] || fw_stop "firewalld is not running"
[ -n "$FW_DEV" ] && [ -n "$FW_MZ" ] || fw_stop "the default-route interface or its zone is unknown"
[ "$FW_SSH" = yes ] || [ "$FW_P22" = yes ] || [ "$FW_TGT" = ACCEPT ] || fw_stop "zone $FW_MZ of $FW_DEV allows neither the ssh service nor 22/tcp, and its target is not ACCEPT"
if sudo -u sinter ssh -i /opt/sinter-acceptance/ssh/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/opt/sinter-acceptance/ssh/known_hosts -p 22 127.0.0.1 'echo LOOPBACK_SSH_OK' 2>&1 | grep -q LOOPBACK_SSH_OK; then
  echo "loopback ssh after firewalld OK"
else
  fw_stop "loopback ssh failed after firewalld start"
fi
# END fw-prep
# the fw03 checks create a dummy interface; logged here, not required here
# (loading the dummy module may create dummy0 by itself: logged, so that the fw03 snapshot starts after it)
if ip link add sinterprep0 type dummy >/dev/null 2>&1; then ip link del sinterprep0; echo "dummy interface OK"; else echo "dummy interface unavailable"; fi
echo "dummy links after: $(ip -o link show type dummy 2>/dev/null | awk -F': ' '{print $2}' | tr '\n' ' ')"
df -h / | tail -1
echo "== target prep end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo 0 > /tmp/prep.rc
