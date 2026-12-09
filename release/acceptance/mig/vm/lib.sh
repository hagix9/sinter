# Shared helpers (sourced; root in the VM).
# --- OS helper (OD-PREP Ubuntu branch, 2026-12-09) -------------------------
# Sourced alone (SNMIGE_OS_ONLY=1) by the steps that run before this file is
# installed in /root/snmige or that do not source it (vm-setup.sh,
# vm-r3-13-cleanup.sh, vm-hk-before.sh, vm-hk-run.sh): they source the copy
# the driver extracted next to them. Only the commands differ by OS; the
# expected values of the plan do not (ADDENDUM-ACCPREP §2.4 :87).
#   IS_EL=1      os-release ID rocky, almalinux or rhel (SELinux, rpm, sshd unit)
#   IS_UBUNTU=1  os-release ID ubuntu (no SELinux, dpkg, ssh unit, /var/mail)
#   neither      os_supported fails: the step stops (fail closed)
OS_ID=$( . /etc/os-release 2>/dev/null; printf '%s' "${ID:-unknown}" )
IS_EL=0; IS_UBUNTU=0
case $OS_ID in rocky|almalinux|rhel) IS_EL=1;; ubuntu) IS_UBUNTU=1;; esac
if [ $IS_UBUNTU = 1 ]; then SSHD_UNIT=ssh; MAIL_SPOOL=/var/mail; else SSHD_UNIT=sshd; MAIL_SPOOL=/var/spool/mail; fi
os_supported() { [ $IS_EL = 1 ] || [ $IS_UBUNTU = 1 ]; }
# The package list line of before.txt / after: the label stays "rpm-qa" on EL
# (unchanged from the MIG-R1 evidence), "dpkg-query" on Ubuntu.
pkg_list_digest() {
  if [ $IS_UBUNTU = 1 ]; then dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' | sort | sha256sum | sed 's/-$/dpkg-query/'
  else rpm -qa | sort | sha256sum | sed 's/-$/rpm-qa/'; fi
}
# SELinux commands run on EL only; Ubuntu prints an explicit N/A line.
selinux_na() { echo "   N/A (SELinux not enabled on Ubuntu): $*"; }
# stat format of the host-key records: field 4 is the SELinux context on EL
# and the placeholder "-" on Ubuntu, so the 4-field comparisons still hold.
if [ $IS_UBUNTU = 1 ]; then HK_STAT='%n %a %U:%G - %i'; DIR_STAT='%n %a %U:%G -'; else HK_STAT='%n %a %U:%G %C %i'; DIR_STAT='%n %a %U:%G %C'; fi
# Required commands of the steps run after vm-setup.sh (MEDIUM-02, Owner #66;
# inventory and packages in mig/DEPENDENCIES.md). Step-specific commands are
# checked by their steps (vm-a7-diskfull.sh). Display-only helpers are not here.
SNMIGE_REQ_CMDS="getent useradd usermod userdel groupdel chage chpasswd openssl ssh ssh-keygen script setfacl getfacl setfattr getfattr findmnt mount umount timeout visudo sudo sha256sum stat find awk sed install readlink journalctl"
[ $IS_EL = 1 ] && SNMIGE_REQ_CMDS="$SNMIGE_REQ_CMDS restorecon chcon getenforce rpm"
[ $IS_UBUNTU = 1 ] && SNMIGE_REQ_CMDS="$SNMIGE_REQ_CMDS dpkg-query"
# missing_cmds LIST: prints the commands of LIST that are not found (none: empty)
missing_cmds() { local c m=; for c in $1; do command -v "$c" >/dev/null 2>&1 || m="$m $c"; done; printf '%s' "${m# }"; }
[ -n "${SNMIGE_OS_ONLY:-}" ] && return 0
# ---------------------------------------------------------------------------
P=snmige; W=/root/$P; D=/srv/${P}2e; BAD=/srv/${P}2e-bad
S=/var/tmp/snmige2e-build/target/debug/sinter
CONN=(--host localhost -u root -i $W/ctl_key --known-hosts $W/kh --no-ssh-config)
TAILC=$(tail -c 9 $W/col.pub | head -c 8)
# show_out FILE: the whole output, never cut (Owner #70 §9 B: a cut display
# lost the exit codes, reasons and written/refused lines in #67). Carriage
# returns and colour codes are stripped, blank lines dropped. LINES_MAX=0 is
# the only exception: the step prints its own filtered lines (the /etc tree
# lists thousands of paths) and the line count is shown. The product never
# prints a secret value; the driver's leak scan still checks every log.
show_out() {
  if [ "${LINES_MAX:-}" = 0 ]; then
    echo "   (full output not shown: $(grep -vc '^[[:space:]]*$' "$1") lines; the step prints its filtered lines)"; return 0
  fi
  tr -d '\r' < "$1" | sed 's/\x1b\[[0-9;]*m//g' | grep -v '^[[:space:]]*$' | sed 's/^/   | /'
}
# art NAME FILE: whether an artifact (or directory) was written.
art() { echo "   OBS $1 written: $(ls -d "$2" 2>/dev/null | wc -l | tr -d ' ')"; }
# sshd_mark / sshd_accepts SINCE: accepted SSH logins since the mark (journal
# of the sshd unit). 0 after a case = the case never logged in, so it read
# nothing on the target. Only the count is printed, never the log lines.
sshd_mark() { sleep 1; date +%s; }
sshd_accepts() { sleep 1; journalctl -u $SSHD_UNIT --since "@$1" -o cat 2>/dev/null | grep -c '^Accepted '; }
# insp NAME AGE: the entries of an artifact as recorded (path, class, kind,
# status; never content or hashes), in the order of the JSON inspect output.
insp() {
  [ -f "$2" ] || { echo "   OBS $1 inspect: no artifact"; return 0; }
  $S secrets inspect "$2" --identity $W/col.key --format json > $W/insp-$1.json 2>/dev/null; echo "   OBS $1 inspect rc=$?"
  grep -o '"artifact_status": *"[^"]*"\|"path": *"[^"]*"\|"class": *"[^"]*"\|"kind": *"[^"]*"\|"status": *"[^"]*"' $W/insp-$1.json | sed "s/^/   OBS $1 entry> /"
  rm -f $W/insp-$1.json
}
# col NAME [discover args...]: run discover under a pty answering yes + the
# recipient tail; record exit code, output (no secrets are ever printed).
col() {
  local name=$1; shift
  local cmd="$S discover $(printf '%q ' "${CONN[@]}" "$@"); echo SINTER_EXIT=\$?"
  printf 'yes\n%s\n' "${ANSWER_TAIL:-$TAILC}" | script -qc "$cmd" /dev/null > $W/out-$name.txt 2>&1
  local rc=$(tr -d '\r' < $W/out-$name.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
  echo "-- case $name: rc=$rc"
  show_out $W/out-$name.txt
  return 0
}
# nocol NAME [discover args...]: no tty (expects refusal before reading).
nocol() {
  local name=$1; shift
  $S discover "${CONN[@]}" "$@" > $W/out-$name.txt 2>&1 < /dev/null; local rc=$?
  echo "-- case $name: rc=$rc"; show_out $W/out-$name.txt
}
RCPT=(--recipient "$(cat $W/col.pub)")
# R3: the synthetic sudo invoker (NOPASSWD only through the test drop-in).
SU=${P}su; DROPIN=/etc/sudoers.d/91-snmige-e2e
CONN_SU=(--host localhost -u $SU -i $W/ctl_key --known-hosts $W/kh --no-ssh-config --sudo)
