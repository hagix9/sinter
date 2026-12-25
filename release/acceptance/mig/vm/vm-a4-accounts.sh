set -u; source /root/snmige/lib.sh; cd $W
# MIG-A4 account checks (OD-R2-1, Owner #63, 2026-12-09): the expiry fence is
# refused by plan for the connection account, the --sudo invoker and uid 0.
# Root in ONE disposable guest, after vm-setup.sh (driver: run-mig-e2e.sh
# --steps a4). Synthetic data only (prefix snmige); never prints a password,
# hash or key (the hash is generated, encrypted at once, never echoed).
# Every fixture this script creates is removed by its own trap.
# Prints observations labelled with case id, expected text and doc:line;
# never a verdict (the reviewer records it with lib/acc_record.py).
#
# Expected values (source of truth):
#   ADDENDUM-MIG :22   MIG-A4 "接続アカウント・--sudo の呼び出し元・uid 0 は plan で拒否"
#   design migration-collect-restore.md :462-489 (§7.3 RH-1): plan refuses any
#     change that needs the fence (hash, lock or aging) for (a) the connection
#     account (name or uid), (b) the --sudo invoker, (c) uid 0, (d)
#     undeterminable; no override; fixed message "the expiry fence cannot be
#     applied to the account used to connect or to uid 0; nothing was changed"
#   design :1165 (13.3): each refusal changes nothing (shadow fields before = after)
# Product (exact text and exit code, used only to know what to look for):
#   src/accounts.rs:426 FENCE_ACCOUNT_REFUSAL; :1899-1906 refusal "refusing to
#   change the password of user NAME (WHY): ..."; :2498-2526 fence_decision
#   (WHY = "uid 0" | "the connection account" | ...); :1218-1224 plan -> Plan
#   error = exit 4 (src/error.rs:26). The RH-1 check (:1899) runs before the
#   measured-OS precondition (:1908).
# SAFETY: apply is NOT run in this script. The plan names a plan refusal
# (ADDENDUM-MIG :22); an apply that was wrongly admitted would expire root or
# the connection account. Only plan runs, and only on synthetic recipes.
# Owner #70 §9 A: A4-CONN-RH1 (uid alias, plan only) is appended here; the A4-H
# hash and expiry cases, which need apply, are in vm-a4h-hashes.sh.
# Not covered here (unit tests only, src/accounts.rs:2534-2580): another name
# with the connection account's uid, a second uid 0 name, (d) undeterminable.
os_supported || { echo "ABORT: unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"; exit 3; }
A4=$W/a4; T=600
export SINTER_IDENTITY=$W/re.key
CONN_NS=(--host localhost -u $SU -i $W/ctl_key --known-hosts $W/kh --no-ssh-config)
AL4=${P}al
# del_alias: remove the uid alias row only. userdel refuses (rc 8) while ANY process runs under the shared
# uid, and the connection account's own session processes (e.g. its user manager) can outlive the SSH
# connection for a while (#70 run c70-11-a4). Wait for them (bounded, never signalled); if they remain,
# userdel -f skips only that busy check, and only when the alias has no home and no mail spool of its
# own (useradd -M -N: nothing else is removed). Never -r. On EL useradd also creates the mail spool
# (CREATE_MAIL_SPOOL) even with -M; it was absent before the test (checked below), so it is removed here
# only while it is still a regular, empty file (#70 run c70-11-a4-r2: leftovers 1).
del_alias() {
  local u h i sp=$MAIL_SPOOL/$AL4
  u=$(id -u $AL4 2>/dev/null) || return 0
  for i in $(seq 1 30); do [ -z "$(ps -o pid= -u "$u" 2>/dev/null)" ] && break; sleep 2; done
  echo "   alias uid processes before removal: $(ps -o pid= -u "$u" 2>/dev/null | wc -l)"
  h=$(getent passwd $AL4 | cut -d: -f6)
  if [ -n "$(ps -o pid= -u "$u" 2>/dev/null)" ] && [ "$h" = "/home/$AL4" ] && [ ! -e "$h" ] && [ ! -e /var/spool/mail/$AL4 ]; then
    userdel -f $AL4; echo "   userdel -f $AL4 rc=$? (busy uid; alias has no home or mail spool)"
  else
    userdel $AL4; echo "   userdel $AL4 rc=$?"
  fi
  if ! getent passwd $AL4 > /dev/null && [ -f "$sp" ] && [ ! -L "$sp" ] && [ ! -s "$sp" ]; then
    rm -f -- "$sp"; echo "   alias mail spool (created by useradd, empty) removed"
  fi
  echo "   alias mail spool left: $([ -e "$sp" ] && echo yes || echo no)"
}
cleanup() {
  rm -f $DROPIN; echo "   (trap) drop-in present: $([ -e $DROPIN ] && echo yes || echo no); visudo -c: $(visudo -cq >/dev/null 2>&1 && echo ok || echo FAIL)"
  # Owner #70 §9 H/A fixtures: the uid alias has no home of its own (never -r)
  if getent passwd $AL4 > /dev/null; then echo "   (trap) removing uid alias $AL4"; del_alias; fi
  echo "   (trap) alias left: $(getent passwd $AL4 | wc -l)"
  rm -rf -- "$A4"
}
[ -e $A4 ] && { echo "ABORT: $A4 exists before the test"; exit 3; }
[ -e $DROPIN ] && { echo "ABORT: $DROPIN exists before the test"; exit 3; }
getent passwd $AL4 > /dev/null && { echo "ABORT: $AL4 exists before the test"; exit 3; }
[ -e "$MAIL_SPOOL/$AL4" ] && { echo "ABORT: $MAIL_SPOOL/$AL4 exists before the test"; exit 3; }
getent passwd $SU >/dev/null || { echo "ABORT: $SU missing (run vm-setup.sh first)"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $A4 $A4/secrets
sdig() { getent -s files shadow "$1" | sha256sum | cut -c1-64; }
SH0=$(sha256sum < /etc/shadow); R0=$(sdig root); S0=$(sdig $SU); U0=$(sdig ${P}u3)
echo "== A4 fixtures"
H=$(openssl passwd -6 -stdin <<< "$(openssl rand -hex 16)")
printf '%s' "$H" | $S secrets encrypt --recipient "$(cat $W/re.pub)" -o $A4/secrets/h.age - >/dev/null 2>&1; echo "   encrypt synthetic hash rc=$?"; unset H
urecipe() { # urecipe FILE NAME
  cat > "$1" <<EOF
version: 1
resources:
  - id: u
    type: user
    with:
      name: $2
      password_hash: { secret: secrets/h.age }
      password_locked: true
EOF
}
urecipe $A4/root.yaml root; urecipe $A4/su.yaml $SU; urecipe $A4/ctrl.yaml ${P}u3
printf '# sinter-synthetic-test (removed after the test)\n%s ALL=(ALL) NOPASSWD: ALL\n' $SU > $A4/dropin
visudo -cqf $A4/dropin; echo "   visudo -c drop-in rc=$?"
install -m 0440 -o root -g root $A4/dropin $DROPIN
if [ $IS_EL = 1 ]; then restorecon $DROPIN; else selinux_na "restorecon $DROPIN"; fi
# pl NAME RECIPE CONN...: plan only, bounded
pl() { local name=$1 r=$2; shift 2
  (cd $A4 && timeout -k 10 $T $S plan "$r" "$@" -dd) > $W/out-$name.txt 2>&1; local rc=$?
  echo "-- case $name: rc=$rc (124 = timed out)"
  show_out $W/out-$name.txt
  echo "   OBS $name fixed-message lines: $(grep -c 'the expiry fence cannot be applied to the account used to connect or to uid 0' $W/out-$name.txt)"; }
expect() { echo "   EXPECT $1: $2 [$3]"; }
FIX="plan refused (exit 4 per src/error.rs:26 for a plan refusal), fixed message, nothing changed"

echo "== A4-UID0 root login, desired user root (case c)"
expect A4-UID0 "$FIX; reason uid 0" "ADDENDUM-MIG :22; design :476, :481-483, :1165"
pl a4-uid0 root.yaml "${CONN[@]}"
echo "== A4-CONN login as $SU without --sudo, desired user $SU (case a)"
expect A4-CONN "$FIX; reason the connection account (the product names the same uid 'the account this run executes as' when the login user is the run user, src/accounts.rs:2510-2511; both name case (a)). NOTE: an unprivileged login may be refused earlier for another reason (shadow not readable); record the observed reason, reviewer decides" "ADDENDUM-MIG :22; design :474"
pl a4-conn su.yaml "${CONN_NS[@]}"
echo "== A4-SUDO login as $SU with --sudo, desired user $SU (case b)"
expect A4-SUDO "$FIX; reason the connection account (the invoker); no override ever" "ADDENDUM-MIG :22; design :475"
pl a4-sudo su.yaml "${CONN_SU[@]}"
pl a4-sudo-json su.yaml "${CONN_SU[@]}" --format json
echo "== A4-SUDO-UID0 login as $SU with --sudo, desired user root (case c through sudo)"
expect A4-SUDO-UID0 "$FIX; reason uid 0" "design :476"
pl a4-sudo-uid0 root.yaml "${CONN_SU[@]}"
echo "== A4-CTRL harness control: root login, desired user ${P}u3 (none of (a)-(c))"
expect A4-CTRL "no RH-1 refusal (the fixed message absent); other plan output as the build allows (unmeasured build: the measured-OS refusal of src/accounts.rs:1908)" "design :472-477 (scope of the refusal); harness control, not a plan case"
pl a4-ctrl ctrl.yaml "${CONN[@]}"

echo "== A4 nothing changed (digests compared, never printed)"
echo "   OBS A4 /etc/shadow unchanged: $([ "$(sha256sum < /etc/shadow)" = "$SH0" ] && echo yes || echo NO)"
echo "   OBS A4 root shadow record unchanged: $([ "$(sdig root)" = "$R0" ] && echo yes || echo NO)"
echo "   OBS A4 $SU shadow record unchanged: $([ "$(sdig $SU)" = "$S0" ] && echo yes || echo NO)"
echo "   OBS A4 ${P}u3 shadow record unchanged (plan only): $([ "$(sdig ${P}u3)" = "$U0" ] && echo yes || echo NO)"
echo "   EXPECT A4: shadow fields before = after for every case [design :1165]"
echo "== A4-CONN-RH1 another name with the connection account's uid (useradd -o; Owner #70 §9 A)"
# design :474 case (a) "the connection account (name or uid)"; src/accounts.rs fence_decision
# compares uids. Login as $SU with --sudo; the desired user is the alias, not $SU itself.
useradd -o -u "$(id -u $SU)" -g "$(id -g $SU)" -M -N -s /sbin/nologin -c sinter-synthetic-test $AL4 2>/dev/null || useradd -o -u "$(id -u $SU)" -g "$(id -g $SU)" -M -s /sbin/nologin -c sinter-synthetic-test $AL4; echo "   useradd -o $AL4 rc=$?"
echo "   OBS A4-CONN-RH1 alias uid equals $SU uid: $([ "$(id -u $AL4 2>/dev/null)" = "$(id -u $SU)" ] && echo yes || echo NO)"
urecipe $A4/alias.yaml $AL4
AS0=$(sdig $AL4); SS0=$(sdig $SU)
expect A4-CONN-RH1 "$FIX; reason the connection account (same uid as the invoker), no override" "ADDENDUM-MIG :22; design :474"
pl a4-conn-rh1 alias.yaml "${CONN_SU[@]}"
echo "   OBS A4-CONN-RH1 $AL4 shadow record unchanged: $([ "$(sdig $AL4)" = "$AS0" ] && echo yes || echo NO); $SU unchanged: $([ "$(sdig $SU)" = "$SS0" ] && echo yes || echo NO)"
del_alias; echo "   alias left: $(getent passwd $AL4 | wc -l); $SU still present: $(getent passwd $SU > /dev/null && echo yes || echo NO)"

echo "A4_DONE"
