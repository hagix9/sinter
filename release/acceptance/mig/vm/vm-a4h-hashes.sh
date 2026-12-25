set -u; source /root/snmige/lib.sh; cd $W
# MIG-A4 hash and expiry cases (Owner #70 §9 H, 2026-12-10). Root in ONE
# disposable guest, after vm-setup.sh and vm-a4-accounts.sh (driver:
# run-mig-e2e.sh --steps a4). Synthetic data only (prefix snmige); never
# prints a password or hash (digests compared as yes/no, the format prefix
# $y$/$6$/$5$ and the aging fields 3-9 only). Every fixture this script
# creates is removed by its own trap. Prints observations with EXPECT lines;
# never a verdict (the reviewer records it).
#
# Expected values (source of truth):
#   ADDENDUM-MIG :22 MIG-A4 "施錠あり・なし、期限切れ、パスワード期限切れ、存在しない
#     ユーザー、$y$ / $6$ 以外" -> "施錠は解除されない、期限切れは期限切れのまま"
#   (the lock case is the default flow, u2; the fence refusals are vm-a4-accounts.sh)
#   src/passwd_hash.rs: $y$ and $6$ are accepted, every other format is not
#   src/collect.rs: --include-password-hash of an absent account is a preflight refusal
# SAFETY: apply runs ONLY on the restore recipe generated from the artifact of
# the four synthetic accounts created here (${P}ea ${P}ep ${P}ey ${P}e5); never
# on root, the connection account or any account that existed before.
os_supported || { echo "ABORT: unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"; exit 3; }
A4=$W/a4h; T=600
HU="${P}ea ${P}ep ${P}ey ${P}e5"
export SINTER_IDENTITY=$W/re.key
cleanup() {
  local u; for u in $HU; do getent passwd $u > /dev/null && { userdel -r $u > /dev/null 2>&1; echo "   (trap) userdel -r $u rc=$?"; getent group $u > /dev/null && groupdel $u; }; done
  echo "   (trap) fixture users left: $(for u in $HU; do getent passwd $u; done | wc -l)"
  rm -rf -- "$A4"
}
[ -e $A4 ] && { echo "ABORT: $A4 exists before the test"; exit 3; }
for u in $HU ${P}nx; do getent passwd $u > /dev/null && { echo "ABORT: $u exists before the test"; exit 3; }; done
trap cleanup EXIT
mkdir -m 0700 $A4
expect() { echo "   EXPECT $1: $2 [$3]"; }
fs4() { getent -s files shadow "$1" | awk -F: '{m=substr($2,1,1); c=(m=="!")?"locked":"unlocked"; f=$2; sub(/^!+/,"",f); k=substr(f,1,3); print c " fmt=" k " f3-9=" $3 ":" $4 ":" $5 ":" $6 ":" $7 ":" $8 ":" $9}'; }
aging() { fs4 "$1" | sed 's/^[a-z]* fmt=[^ ]* //'; }
h2() { getent -s files shadow "$1" | cut -d: -f2 | sha256sum | cut -c1-16; }
sha6() { openssl passwd -6 -stdin <<< "$(openssl rand -hex 16)"; }
# tcol NAME [discover args...]: col() of lib.sh with a bounded run time, output kept whole.
tcol() { local name=$1; shift
  local cmd="$S discover $(printf '%q ' "${CONN[@]}" "$@"); echo SINTER_EXIT=\$?"
  printf 'yes\n%s\n' "$TAILC" | timeout -k 10 $T script -qc "$cmd" /dev/null > $W/out-$name.txt 2>&1; local trc=$?
  local rc=$(tr -d '\r' < $W/out-$name.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
  echo "-- case $name: rc=${rc:-none} (timeout wrapper rc=$trc; 124 = timed out)"; show_out $W/out-$name.txt; }
# run NAME CMD...: one bounded product run, output kept whole
run() { local name=$1; shift; (cd $A4 && timeout -k 10 $T "$@") > $W/out-$name.txt 2>&1; local rc=$?
  echo "-- case $name: rc=$rc (124 = timed out)"; show_out $W/out-$name.txt; }

echo "== A4-H fixtures"
for u in $HU; do useradd -r -m -s /bin/bash -c sinter-synthetic-test $u; echo "   useradd $u rc=$?"; done
printf '%s:%s\n' ${P}ea "$(sha6)" | chpasswd -e; chage -E 1 -- ${P}ea; echo "   ${P}ea: sha512 hash, account expired (chage -E 1) rc=$?"
printf '%s:%s\n' ${P}ep "$(sha6)" | chpasswd -e; chage -d 0 -- ${P}ep; echo "   ${P}ep: sha512 hash, password expired (chage -d 0) rc=$?"
printf '%s:%s\n' ${P}ey "$(openssl rand -hex 16)" | chpasswd -c YESCRYPT 2>/dev/null; echo "   ${P}ey: chpasswd -c YESCRYPT rc=$?"
printf '%s:%s\n' ${P}e5 "$(openssl passwd -5 -stdin <<< "$(openssl rand -hex 16)")" | chpasswd -e; echo "   ${P}e5: sha256crypt (\$5\$) rc=$?"
for u in $HU; do echo "   OBS A4-H before $u: $(fs4 $u)"; done
if [ "$(fs4 ${P}ey | sed -n 's/.* fmt=\([^ ]*\) .*/\1/p')" != '$y$' ]; then
  echo "   NOTE A4-Y: chpasswd on this guest did not produce a \$y\$ hash: the \$y\$ case is NOT-RUN (environment)"
fi
for u in $HU; do h2 $u > $A4/h-$u.dig; aging $u > $A4/f-$u.txt; done
PRE4=(--secrets encrypt --secret-purpose restore --recipient "$(cat $W/col.pub)")

echo "== A4-NX a nonexistent user"
expect A4-NX "refused before anything is read (preflight: the local account does not exist), no artifact" "ADDENDUM-MIG :22; src/collect.rs"
tcol a4-nx "${PRE4[@]}" --include-password-hash ${P}nx --secrets-output $A4/nx.age; art a4-nx $A4/nx.age

echo "== A4-H collection of the four hashes"
tcol a4-h "${PRE4[@]}" --include-password-hash ${P}ea --include-password-hash ${P}ep --include-password-hash ${P}ey --include-password-hash ${P}e5 --secrets-output $A4/h.age
art a4-h $A4/h.age; insp a4-h $A4/h.age
expect A4-OTHER "the \$5\$ hash is not carried as a password hash (src/passwd_hash.rs accepts \$y\$ and \$6\$ only); the reason is shown" "ADDENDUM-MIG :22"
HSHA=$(tr -d '\r' < $W/out-a4-h.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
if [ -z "$HSHA" ]; then
  echo "   no artifact: the restore observations cannot be made (NOT VERIFIED)"; echo "A4H_DONE"; exit 0
fi
cat > $A4/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $A4/hosts.yaml
run a4-rr $S secrets restore-recipe $A4/h.age --identity $W/col.key --target-host snmige-src --output-dir $A4/rr --recipient "$(cat $W/re.pub)" --expect-sha256 $HSHA
echo "   OBS a4-rr recipe user names: $(grep -E '^ +name: ' $A4/rr/restore.yaml 2>/dev/null | sed 's/^ *name: //' | tr -d '"' | tr '\n' ' ')"
if [ ! -f $A4/rr/restore.yaml ]; then
  echo "   no recipe written: the restore observations cannot be made (NOT VERIFIED)"; echo "A4H_DONE"; exit 0
fi
# the recipe may name only the synthetic accounts (SAFETY above); anything else stops here
for n in $(grep -E '^ +name: ' $A4/rr/restore.yaml | sed 's/^ *name: //' | tr -d '"'); do
  case " $HU " in *" $n "*) ;; *) echo "   ABORT: the recipe names an account outside the fixtures; apply not run"; exit 3;; esac
done

echo "== A4-H change the hashes after collection (aging put back with chage -d, so only the hash differs)"
for u in ${P}ea ${P}ep ${P}ey; do
  F3=$(getent -s files shadow $u | cut -d: -f3)
  printf '%s:%s\n' $u "$(sha6)" | chpasswd -e; [ -n "$F3" ] && chage -d "$F3" -- $u
  echo "   OBS A4-H $u hash differs from collected: $([ "$(h2 $u)" != "$(cat $A4/h-$u.dig)" ] && echo yes || echo NO); aging as before: $([ "$(aging $u)" = "$(cat $A4/f-$u.txt)" ] && echo yes || echo NO)"
done

echo "== A4-H plan, apply, re-apply"
run a4-h-plan $S plan $A4/rr/restore.yaml snmige-src --inventory $A4/hosts.yaml -dd
run a4-h-apply $S apply $A4/rr/restore.yaml snmige-src --inventory $A4/hosts.yaml -dd
for u in ${P}ea ${P}ep ${P}ey; do
  echo "   OBS A4-H after $u: $(fs4 $u)"
  echo "   OBS A4-H $u hash equals collected: $([ "$(h2 $u)" = "$(cat $A4/h-$u.dig)" ] && echo yes || echo no); aging fields 3-9 as collected: $([ "$(aging $u)" = "$(cat $A4/f-$u.txt)" ] && echo yes || echo NO)"
done
echo "   OBS A4-H ${P}ea account still expired (field 8 = 1): $([ "$(getent -s files shadow ${P}ea | cut -d: -f8)" = 1 ] && echo yes || echo NO)"
echo "   OBS A4-H ${P}ep password still expired (field 3 = 0): $([ "$(getent -s files shadow ${P}ep | cut -d: -f3)" = 0 ] && echo yes || echo NO)"
echo "   OBS A4-H ${P}e5 record unchanged: $([ "$(h2 ${P}e5)" = "$(cat $A4/h-${P}e5.dig)" ] && [ "$(aging ${P}e5)" = "$(cat $A4/f-${P}e5.txt)" ] && echo yes || echo NO)"
run a4-h-reapply $S apply $A4/rr/restore.yaml snmige-src --inventory $A4/hosts.yaml -dd
echo "   OBS A4-H re-apply CHANGED lines: $(grep -c '^CHANGED' $W/out-a4-h-reapply.txt)"
expect A4-H "expired account and expired password stay expired after the restore (fields 3-9 as collected); \$y\$ and \$6\$ hashes restored; the \$5\$ hash not carried; re-apply changes nothing" "ADDENDUM-MIG :22"

echo "== A4-\$5\$ report, no-carry and recreation (Owner #71 section 8.4; hashes by digest bool only)"
python3 - "$A4/rr/restore-report.json" "${P}e5" <<'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("   OBS A4-5 report: (restore-report.json not readable)"); sys.exit(0)
for u in d.get("users", []):
    if u.get("name") == sys.argv[2]:
        print("   OBS A4-5 report user: state=%s locked=%s password=%s" % (u.get("state"), u.get("locked"), u.get("password")))
PYEOF
U5ID=""
for ln in $(grep -nE '^  - id: user_[0-9]+$' $A4/rr/restore.yaml | cut -d: -f1); do
  blk=$(sed -n "${ln},$((ln+12))p" $A4/rr/restore.yaml)
  case "$blk" in *"${P}e5"*) U5ID=$(printf '%s' "$blk" | sed -n 's/^  - id: \(user_[0-9]*\).*/\1/p' | head -1);; esac
done
echo "   OBS A4-5 recipe user resource for the \$5\$ account: id=${U5ID:-none}"
if [ -n "$U5ID" ]; then
  ln=$(grep -nE "^  - id: ${U5ID}$" $A4/rr/restore.yaml | cut -d: -f1 | head -1)
  echo "   OBS A4-5 recipe block field names:"; sed -n "${ln},$((ln+12))p" $A4/rr/restore.yaml | grep -oE '^[[:space:]]*[a-z_]+:' | tr -d ' :' | tr '\n' ' '; echo
  echo "   OBS A4-5 recipe block has secret ref: $(sed -n "${ln},$((ln+12))p" $A4/rr/restore.yaml | grep -c 'secret:'), has password_hash: $(sed -n "${ln},$((ln+12))p" $A4/rr/restore.yaml | grep -c 'password_hash:')"
fi
# Mutate the \$5\$ hash to a different \$5\$ value; a restore that does not
# carry the format must leave the mutated record untouched (digest bool).
printf '%s:%s\n' ${P}e5 "$(openssl passwd -5 -stdin <<< "$(openssl rand -hex 16)")" | chpasswd -e; echo "   chpasswd -5 (mutate) rc=$?"
h2 ${P}e5 > $A4/h-${P}e5-mut.dig
echo "   OBS A4-5 mutated differs from collected: $([ "$(cat $A4/h-${P}e5.dig)" != "$(cat $A4/h-${P}e5-mut.dig)" ] && echo yes || echo NO); fmt still: $(fs4 ${P}e5 | sed -n 's/.*fmt=\([^ ]*\).*/\1/p')"
run a4-e5-apply $S apply $A4/rr/restore.yaml snmige-src --inventory $A4/hosts.yaml -dd
echo "   OBS A4-5 after apply equals mutated (not restored to collected): $([ "$(h2 ${P}e5)" = "$(cat $A4/h-${P}e5-mut.dig)" ] && echo yes || echo NO); equals collected: $([ "$(h2 ${P}e5)" = "$(cat $A4/h-${P}e5.dig)" ] && echo yes || echo no)"
# Delete the synthetic account and apply again: it must be recreated
# without the \$5\$ hash (created locked, per the report wording).
userdel -r ${P}e5 > /dev/null 2>&1; echo "   userdel ${P}e5 rc=$?; passwd entry now: $(getent passwd ${P}e5 >/dev/null && echo present || echo absent)"
run a4-e5-recreate $S apply $A4/rr/restore.yaml snmige-src --inventory $A4/hosts.yaml -dd
if getent passwd ${P}e5 > /dev/null; then
  echo "   OBS A4-5 recreated: yes; $(fs4 ${P}e5)"
  echo "   OBS A4-5 recreated fmt is not \$5\$: $([ "$(fs4 ${P}e5 | sed -n 's/.*fmt=\([^ ]*\).*/\1/p')" != '$5$' ] && echo yes || echo NO)"
else
  echo "   OBS A4-5 recreated: NO (account absent after apply)"
fi
echo "   OBS A4-5 other fixture accounts still present: $(for u in ${P}ea ${P}ep ${P}ey; do getent passwd $u >/dev/null && printf '%s ' $u; done)"
expect A4-5 "the \$5\$ account is unsupported_format in the restore report with the not-carried reason; the recipe carries no secret reference for it; apply neither restores the collected hash nor leaves the mutated one changed; a deleted account is recreated locked and without a \$5\$ hash" "Owner #71 section 8.4; src/restore_recipe.rs state_str and report password field"
echo "A4H_DONE"
