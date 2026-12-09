set -u; source /root/snmige/lib.sh; cd $W
# sudo-rs recording check and environment record (OD-R2-1, Owner #63,
# 2026-12-09). Root in ONE disposable Ubuntu guest, after vm-setup.sh (driver:
# run-mig-e2e.sh --steps sudors). Ubuntu only (24.04: record which sudo is
# installed; 26.04: also the recording checks); any other OS stops here
# (fail closed; EL's sudo 1.9 recording check is vm-r3-01-recording.sh).
# Synthetic data only (prefix snmige); never prints a key, hash or file
# content. Every fixture this script creates is removed by its own trap.
# Never a verdict: observations labelled with case id, expected text and
# doc:line; the reviewer records the verdict with lib/acc_record.py.
#
# Plan / design (source of truth):
#   MIGCLOSE :23   ubuntu2404 MIG 必須（sudo 1.9 系か sudo-rs かを記録）
#   MIGCLOSE :24   ubuntu2604 MIG 必須（sudo-rs の記録検査も実測）
#   MIG-R1 :24     Ubuntu 24.04 / 26.04: 未実測 -> 拒否 (sudo-rs は記録の検査でも未実測として拒否)
#   MIG-R1 :36     §2.2 sudo item: `--sudo` read, `sudo -n -l` recording decision; sudo-rs 未実測
#   MIG-R1 :38     §2.2 fence item: expiry also denies publickey and NOPASSWD sudo
#   ADDENDUM-MIG :26  MIG-A8: root direct login -> passes; --sudo with log_output
#                  enabled or undeterminable -> refused
#   design migration-collect-restore.md :277-283 (§5.5): on Ubuntu 26.04 sudo-rs
#     the check is undeterminable and the secret part of a --sudo run refuses
#     (exit 3); "a root login is the alternative"; :297 (§5.6) `sudo -n -l`
#     sudo-rs to be measured; :526-529 and :1304-1307: whether an expired
#     invoker's sudo fails in PAM account (sudo-rs NOT VERIFIED until measured)
# Product (to know what to look for): src/collect.rs:1702-1710 refuses a --sudo
#   collection when os-release ID=ubuntu and VERSION_ID starts with "26"
#   (decided by the OS version, NOT by which sudo binary is installed), text
#   "the sudo policy of this OS version (sudo-rs) has not been measured; use a
#   root login", exit 3 (Connect, :154-160); the measured-environment gate
#   (src/collect.rs:1924-1935, COLLECT_MEASURED :209) runs first and refuses
#   with exit 4 on a build that does not list this environment.
os_supported || { echo "ABORT: unsupported os-release ID '$OS_ID'"; exit 3; }
[ $IS_UBUNTU = 1 ] || { echo "ABORT: not applicable on '$OS_ID': the sudo-rs procedure is for Ubuntu (MIGCLOSE :23-24)"; exit 3; }
SR=$W/sudors; XU=${P}sx; XDROP=/etc/sudoers.d/92-snmige-sudors; T=600
cleanup() {
  rm -f $DROPIN $XDROP
  # processes of the test-created user only, by PID after re-checking the owner
  # (no pkill / name match; OD-MEASURE #64 §9)
  if getent passwd $XU >/dev/null 2>&1; then
    for xp in $(ps -o pid= -u $XU 2>/dev/null); do
      [ "$(ps -o user= -p $xp 2>/dev/null | tr -d ' ')" = $XU ] && kill -TERM $xp 2>/dev/null && echo "   (trap) TERM sent to pid $xp of $XU"
    done
    sleep 1; echo "   (trap) processes of $XU left: $(ps -o pid= -u $XU 2>/dev/null | wc -l)"
    userdel -r $XU >/dev/null 2>&1; echo "   (trap) userdel $XU rc=$?"
  fi
  getent group $XU >/dev/null 2>&1 && groupdel $XU >/dev/null 2>&1
  echo "   (trap) drop-ins present: $(ls $DROPIN $XDROP 2>/dev/null | wc -l); visudo -c: $(visudo -cq >/dev/null 2>&1 && echo ok || echo FAIL)"
  rm -rf -- "$SR"
}
[ -e $SR ] && { echo "ABORT: $SR exists before the test"; exit 3; }
for f in $DROPIN $XDROP; do [ -e $f ] && { echo "ABORT: $f exists before the test"; exit 3; }; done
getent passwd $XU >/dev/null && { echo "ABORT: $XU exists before the test"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $SR
expect() { echo "   EXPECT $1: $2 [$3]"; }
sudoio() { if [ -d /var/log/sudo-io ]; then find /var/log/sudo-io -type f | wc -l; else echo absent; fi; }

echo "== SR-00 environment record (read-only)"
( . /etc/os-release; echo "   os-release: ID=$ID VERSION_ID=$VERSION_ID PRETTY_NAME=$PRETTY_NAME" ); echo "   arch: $(uname -m)"
echo "   sudo --version:"; LC_ALL=C sudo --version 2>&1 | head -3 | sed 's/^/     /'
SB=$(readlink -f /usr/bin/sudo 2>/dev/null); echo "   /usr/bin/sudo resolves to: ${SB:-none}"
for b in /usr/bin/sudo /usr/bin/sudo-rs /usr/bin/sudo.ws /usr/lib/cargo/bin/sudo /etc/alternatives/sudo; do [ -e "$b" ] || [ -L "$b" ] && echo "     $b -> $(readlink "$b" 2>/dev/null || echo '(regular file)')"; done
if LC_ALL=C sudo --version 2>/dev/null | head -1 | grep -qi 'sudo-rs'; then IMPL=sudo-rs; elif sudo --version >/dev/null 2>&1; then IMPL=sudo.ws; else IMPL=none; fi
echo "   OBS SR-00 sudo implementation in use: $IMPL"
echo "   update-alternatives --display sudo:"; update-alternatives --display sudo 2>&1 | head -8 | sed 's/^/     /'
echo "   update-alternatives --display visudo:"; update-alternatives --display visudo 2>&1 | head -4 | sed 's/^/     /'
[ -n "$SB" ] && echo "   owning package of $SB: $(dpkg -S "$SB" 2>/dev/null | head -1)"
echo "   packages:"; dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' sudo sudo-rs sudo-ldap 2>/dev/null | sed 's/^/     /'
echo "   sudo.conf Plugin lines:"; grep -nE '^[[:space:]]*Plugin' /etc/sudo.conf 2>/dev/null | sed 's/^/     /'; [ -e /etc/sudo.conf ] || echo "     /etc/sudo.conf absent"
MAJ=$( . /etc/os-release; printf '%s' "${VERSION_ID%%.*}" )
echo "   product rule: the sudo-rs refusal applies when ID=ubuntu and VERSION_ID starts with 26 (src/collect.rs:1704): $([ "$MAJ" = 26 ] && echo applies || echo 'does not apply')"
if [ "$MAJ" != 26 ]; then
  echo "   Ubuntu $MAJ: only the record above is required (MIGCLOSE :23); the recording checks of sudo 1.9 run in vm-r3-01-recording.sh"
  [ $IMPL = sudo-rs ] && echo "   NOTE: sudo-rs is in use on Ubuntu $MAJ; the product parses it as sudo 1.9 (no sudo-rs rule for this version): record and let the reviewer decide against MIG-R1 :36"
fi
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}" --include-secret $D/app.conf)
tcol() { local name=$1; shift
  local cmd="$S discover $(printf '%q ' "${CONN[@]}" "$@"); echo SINTER_EXIT=\$?"
  printf 'yes\n%s\n' "$TAILC" | timeout -k 10 $T script -qc "$cmd" /dev/null > $W/out-$name.txt 2>&1; local trc=$?
  echo $trc > $W/out-$name.trc
  echo "-- case $name: rc=$(tr -d '\r' < $W/out-$name.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1) (timeout wrapper rc=$trc)"
  tr -d '\r' < $W/out-$name.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -v '^$' | sed 's/^/   | /' | head -${LINES_MAX:-12}; }

# sr01_class OUTPUT WRAPPER_RC INCLUDED_PATH (Owner #65 LOW-01): ADMITTED only
# with sinter's own end line SINTER_EXIT=0, wrapper rc 0 and the preview listing
# the included path; REFUSED only with exit 4 and the gate's own text
# (src/collect.rs:1931-1934, :247); anything else (other error, timeout, no end
# line) is UNKNOWN = NOT VERIFIED. The absence of the refusal text is never a pass.
sr01_class() { local o=$1 trc=$2 p=$3 rc
  rc=$(tr -d '\r' < "$o" 2>/dev/null | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
  if [ "$trc" = 124 ] || [ "$trc" = 137 ]; then echo "UNKNOWN timeout (wrapper rc $trc)"
  elif [ -z "$rc" ]; then echo "UNKNOWN no SINTER_EXIT end line (wrapper rc ${trc:-none})"
  elif [ "$rc" = 4 ] && grep -q 'collection is refused (preview and encrypted alike): .*\(has not been measured for this feature\|could not be determined\)' "$o"; then echo "REFUSED measured-environment gate (exit 4)"
  elif [ "$rc" = 0 ] && [ "$trc" = 0 ] && grep -qF -- "$p" "$o"; then echo "ADMITTED exit 0, the preview lists $p"
  else echo "UNKNOWN exit $rc (wrapper rc ${trc:-none})"; fi; }
echo "== SR-01 applicability of the product on this environment (preview, root login, no secret read)"
tcol sr-01-preview --secrets preview --secret-purpose restore --include-secret $D/app.conf
SR01=$(sr01_class $W/out-sr-01-preview.txt "$(cat $W/out-sr-01-preview.trc 2>/dev/null)" $D/app.conf); GATE=${SR01%% *}
echo "   OBS SR-01 measured-environment gate: $SR01"
case $GATE in
  REFUSED) echo "   -> the recording checks below cannot be reached on this build; the gate refusal is the observation (MIG-R1 :10, :24)";;
  ADMITTED) echo "   -> the gate admits this environment (measure-only or formal build)";;
  *) echo "   SR-01 NOT VERIFIED: neither a clean pass nor the gate refusal was observed; SR-02..SR-04 are recorded, the reviewer does not read them as a gate result";;
esac

echo "== SR-02 root direct login, encrypted collection (sudo not used)"
expect SR-02 "gate admitted: exit 0 (root login; no sudo plugin runs; 'a root login is the alternative'). gate refused: exit 4 gate refusal" "ADDENDUM-MIG :26; design :277-283; MIG-R1 :24"
LINES_MAX=6 tcol sr-02-root "${PRE[@]}" --secrets-output $SR/sr-02.age
echo "   artifact present: $(ls $SR/sr-02.age 2>/dev/null | wc -l)"

echo "== SR-03 --sudo, NOPASSWD drop-in without log settings (raw sudo -n -l recorded)"
printf '# sinter-synthetic-test (removed after the test)\n%s ALL=(ALL) NOPASSWD: ALL\n' $SU > $SR/dropin-nolog
visudo -cqf $SR/dropin-nolog; echo "   visudo -c rc=$?"
install -m 0440 -o root -g root $SR/dropin-nolog $DROPIN
echo "   raw sudo -n -l of the invoker (argv measurement, design :297):"
timeout -k 5 60 su -s /bin/bash $SU -c 'LC_ALL=C sudo -n -l' < /dev/null 2>&1 | head -20 | sed 's/^/   sudo -l | /'
echo "   sudo -n -l rc: $(timeout -k 5 60 su -s /bin/bash $SU -c 'LC_ALL=C sudo -n -l' < /dev/null >/dev/null 2>&1; echo $?) (124 = timed out)"
echo "   sudo-io files before: $(sudoio)"
if [ "$MAJ" = 26 ]; then expect SR-03 "gate admitted: exit 3, 'the sudo policy of this OS version (sudo-rs) has not been measured; use a root login', nothing read. gate refused: exit 4 gate refusal" "MIG-R1 :24, :36; design :280-283"
else expect SR-03 "as MIG-A8 for sudo 1.9: exit 0, or 3 if undeterminable" "ADDENDUM-MIG :26"; fi
CONN_ROOT=("${CONN[@]}"); CONN=("${CONN_SU[@]}"); LINES_MAX=6 tcol sr-03-sudo "${PRE[@]}" --secrets-output $SR/sr-03.age; CONN=("${CONN_ROOT[@]}")
echo "   OBS SR-03 sudo-rs refusal lines: $(grep -c 'sudo-rs) has not been measured' $W/out-sr-03-sudo.txt); artifact present: $(ls $SR/sr-03.age 2>/dev/null | wc -l)"

echo "== SR-04 --sudo, drop-in with Defaults log_output (installed only if visudo accepts it)"
printf '# sinter-synthetic-test (removed after the test)\nDefaults:%s log_output\n%s ALL=(ALL) NOPASSWD: ALL\n' $SU $SU > $SR/dropin-log
visudo -cqf $SR/dropin-log > $SR/visudo-log.txt 2>&1; VL=$?; echo "   visudo -c rc=$VL"; sed 's/^/   visudo | /' $SR/visudo-log.txt | head -4
if [ $VL = 0 ]; then
  install -m 0440 -o root -g root $SR/dropin-log $DROPIN
  timeout -k 5 60 su -s /bin/bash $SU -c 'LC_ALL=C sudo -n -l' < /dev/null 2>&1 | head -20 | sed 's/^/   sudo -l | /'
  expect SR-04 "refused (exit 3) before any secret read; on Ubuntu 26.04 by the sudo-rs rule; gate refused: exit 4" "ADDENDUM-MIG :26; MIG-R1 :24"
  CONN=("${CONN_SU[@]}"); LINES_MAX=6 tcol sr-04-sudo-log "${PRE[@]}" --secrets-output $SR/sr-04.age; CONN=("${CONN_ROOT[@]}")
  echo "   artifact present: $(ls $SR/sr-04.age 2>/dev/null | wc -l); sudo-io files after: $(sudoio)"
else
  echo "   OBS SR-04 not installed: this sudo's visudo rejects 'Defaults log_output' (recorded; the plan has no rule for it: reviewer decides against MIG-R1 :36)"
fi
rm -f $DROPIN

echo "== SR-05 PAM account stage of an expired NOPASSWD invoker (no sinter; synthetic user $XU)"
expect SR-05 "before expiry: sudo -n true rc 0; after chage -E 1: refused (PAM account). The plan has no numeric rule: reviewer decides" "MIG-R1 :38; design :526-529, :1304-1307"
useradd -r -m -s /bin/bash -c sinter-synthetic-test $XU; echo "   useradd $XU rc=$?"
printf '# sinter-synthetic-test (removed after the test)\n%s ALL=(ALL) NOPASSWD: ALL\n' $XU > $SR/dropin-x
visudo -cqf $SR/dropin-x && install -m 0440 -o root -g root $SR/dropin-x $XDROP; echo "   drop-in installed: $([ -e $XDROP ] && echo yes || echo no)"
XUID=$(id -u $XU); XGID=$(id -g $XU)
asx() { timeout -k 5 60 setpriv --reuid=$XUID --regid=$XGID --init-groups -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C sudo -n true 2>&1; echo "rc=$?"; }
echo "   before expiry: $(asx | tr '\n' ' ')"
chage -E 1 -- $XU; echo "   chage -E 1 rc=$?"
echo "   OBS SR-05 after expiry: $(asx | tr '\n' ' ')"
chage -E -1 -- $XU
echo "   sudo-io files at end: $(sudoio)"
echo "SUDORS_DONE"
