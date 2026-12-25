#!/bin/bash
# MIG-BACKUP-SAFETY real-host E2E (Owner instruction #8 §12), root inside the VM, local target.
# Synthetic data only (prefix snmigbs). Never prints a secret, a canary or file content: only
# exit codes, sanitized output lines (canary-checked), digests compared as yes/no, listings.
# Usage: vm-bs-e2e.sh <sinter-binary>
set -u
S=${1:?sinter binary}
P=snmigbs; W=/root/$P; D=/srv/$P
ST=/root/.sinter/backups
abort() { echo "ABORT: $*"; exit 3; }
ts() { date -u +%FT%TZ; }
CAN=$(cat $W/canary.txt 2>/dev/null)
# run NAME CMD...: record rc and output; fail loudly if the canary or old secret leaks.
run() {
  local name=$1; shift
  "$@" > $W/out-$name.txt 2>&1; local rc=$?
  echo "-- $name: rc=$rc"
  local leak=0
  for needle in "$(cat $W/canary.txt)" "$(cat $W/old.txt)"; do
    grep -qF -- "$needle" $W/out-$name.txt && leak=1
  done
  echo "   secret-in-output: $([ $leak = 0 ] && echo no || echo YES-LEAK)"
  tr -d '\r' < $W/out-$name.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -vE '^\s*$' | sed 's/^/   | /'   # never cut (Owner #70 §9 B)
  return 0
}
stores() { ls -1 $ST 2>/dev/null | sort; }
digest() { sha256sum < "$1" | cut -c1-16; }
ident() { stat -c '%i %s %Y %a %U:%G' "$1"; }
leak_scan() { # files under the stores holding the canary or the old secret
  local n=0
  for needle in "$(cat $W/canary.txt)" "$(cat $W/old.txt)"; do
    n=$((n + $(grep -rlF -- "$needle" /root/.sinter /var/lib/sinter 2>/dev/null | wc -l)))
  done
  echo $n
}

case "${2:-all}" in
all) ;;
*) abort "unknown mode" ;;
esac

echo "== S0 setup $(ts)"
[ -e $W ] && abort "$W exists"; [ -e $D ] && abort "$D exists"
getent passwd ${P}u >/dev/null && abort "${P}u exists"
mkdir -m 0700 $W
echo "   /root/.sinter existed before: $([ -e /root/.sinter ] && echo yes || echo no)" | tee $W/sinter-dir-before.txt
echo "   /var/lib/sinter existed before: $([ -e /var/lib/sinter ] && echo yes || echo no)" | tee -a $W/sinter-dir-before.txt
stores > $W/stores-before.txt; echo "   backup run dirs before: $(wc -l < $W/stores-before.txt)"
sha256sum /etc/shadow | cut -c1-16 > $W/shadow-before.dig
echo "snmigbs-canary-$(openssl rand -hex 12)" > $W/canary.txt
echo "snmigbs-oldsecret-$(openssl rand -hex 12)" > $W/old.txt
chmod 0600 $W/canary.txt $W/old.txt
mkdir -p $W/r/secrets $D/app $D/app2 $D/other
printf 'plain synthetic configuration\n' > $D/other/conf
install -m 0600 $W/old.txt $D/app2/k
$S secrets keygen -o $W/r/id.key > $W/out-keygen.txt 2>&1; echo "   keygen rc=$?"
RCP=$(grep -o 'age1[0-9a-z]*' $W/out-keygen.txt | head -1)
[ -n "$RCP" ] || RCP=$(grep -o 'age1[0-9a-z]*' $W/r/id.key | head -1)
$S secrets encrypt --recipient "$RCP" -o $W/r/secrets/k.age $W/canary.txt > $W/out-enc.txt 2>&1; echo "   encrypt rc=$?"
$S secrets encrypt --recipient "$RCP" -o $W/r/secrets/h.age - > /dev/null 2>&1 <<< "$(openssl passwd -6 -salt snmigbs "$(openssl rand -hex 16)")"; echo "   encrypt hash rc=$?"
export SINTER_IDENTITY=$W/r/id.key
res_k() { # $1 = path
cat <<EOF
  - id: k
    type: file
    sensitive: true
    with:
      path: $1
      content: { secret: secrets/k.age }
      mode: "0600"
EOF
}
{ echo "version: 1"; echo "resources:"; res_k $D/app/k; } > $W/r/nobk.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; res_k $D/app/k; } > $W/r/bk-parent.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app/k]"; echo "resources:"; res_k $D/app/k; } > $W/r/bk-direct.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D]"; echo "resources:"; res_k $D/app/k; } > $W/r/bk-grand.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/other]"; echo "resources:"; res_k $D/app/k; } > $W/r/bk-unrel.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app2]"; echo "resources:"; res_k $D/app2/k; } > $W/r/first-existing.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c.conf, content: \"x\\n\" }"; } > $W/r/01_backup.yaml
{ echo "version: 1"; echo "resources:"; res_k $D/app/k; } > $W/r/02_secret.yaml
printf 'version: 1\nrecipes: [01_backup.yaml, 02_secret.yaml]\n' > $W/r/bundle.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [/root/.ssh]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c4.conf, content: \"x\\n\" }"; } > $W/r/dotssh.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [/etc]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c3.conf, content: \"x\\n\" }"; } > $W/r/audit-etc.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [/etc/ssh]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c2.conf, content: \"x\\n\" }"; } > $W/r/hostkeys.yaml
cat > $W/r/user-shadow.yaml <<EOF
version: 1
backup:
  paths: [/etc/shadow]
resources:
  - id: u
    type: user
    with:
      name: ${P}u
      password_hash: { secret: secrets/h.age }
EOF
cd $W/r
echo "SETUP_DONE"

echo "== S1 restore without backup (restore-equivalent recipe: a sensitive file with secret content) $(ts)"
run s1-apply $S apply nobk.yaml -dd
echo "   k exists: $([ -f $D/app/k ] && echo yes || echo no)"

echo "== S2 the restored secret is in place"
echo "   content equals the synthetic secret: $([ "$(digest $D/app/k)" = "$(digest $W/canary.txt)" ] && echo yes || echo no)"
echo "   ident: $(ident $D/app/k)"
ident $D/app/k > $W/k-ident-before.txt

echo "== S3 backup declared over the secret: validate warns"
run s3-validate $S validate bk-parent.yaml
echo "   warning names the refusal: $(grep -c 'backup_covers_secret' $W/out-s3-validate.txt)"

echo "== S4 plan is refused (parent, direct, grandparent; text and JSON)"
for c in bk-parent bk-direct bk-grand; do
  run s4-plan-$c $S plan $c.yaml -dd
  echo "   reason backup_covers_secret: $(grep -c backup_covers_secret $W/out-s4-plan-$c.txt)"
done
run s4-plan-json $S plan bk-parent.yaml --format json
run s4-plan-verbose $S plan bk-parent.yaml --verbose

echo "== S5 apply is refused (parent, direct, grandparent; text and JSON; --sudo)"
for c in bk-parent bk-direct bk-grand; do
  run s5-apply-$c $S apply $c.yaml -dd
done
run s5-apply-json $S apply bk-parent.yaml --format json
run s5-apply-sudo $S apply bk-parent.yaml --sudo -dd
run s5-bundle-apply $S apply bundle.yaml -dd
run s5-user-shadow-plan $S plan user-shadow.yaml -dd
run s5-user-shadow-apply $S apply user-shadow.yaml -dd
echo "   synthetic user created: $(getent passwd ${P}u >/dev/null && echo YES || echo no)"
echo "   /etc/shadow unchanged: $([ "$(sha256sum /etc/shadow | cut -c1-16)" = "$(cat $W/shadow-before.dig)" ] && echo yes || echo NO)"
echo "   bundle file c.conf created: $([ -e $D/app/c.conf ] && echo YES || echo no)"
run s5-hostkeys-apply $S apply hostkeys.yaml -dd
echo "   reason names the host keys: $(grep -c 'SSH host private keys' $W/out-s5-hostkeys-apply.txt)"
echo "   file c2.conf created: $([ -e $D/app/c2.conf ] && echo YES || echo no)"

echo "== S6 no plaintext copy"
stores > $W/stores-after-refusal.txt
echo "   new backup run dirs: $(comm -13 $W/stores-before.txt $W/stores-after-refusal.txt | wc -l)"
echo "   /var/lib/sinter exists now: $([ -e /var/lib/sinter ] && echo yes || echo no)"
echo "   files holding a synthetic secret under the stores: $(leak_scan)"

echo "== S7 nothing changed"
echo "   k ident unchanged: $([ "$(ident $D/app/k)" = "$(cat $W/k-ident-before.txt)" ] && echo yes || echo NO)"
echo "   k content still the secret: $([ "$(digest $D/app/k)" = "$(digest $W/canary.txt)" ] && echo yes || echo no)"

echo "== S8 an unrelated backup still works"
run s8-apply $S apply bk-unrel.yaml -dd
stores > $W/stores-after-unrel.txt
NEW=$(comm -13 $W/stores-after-refusal.txt $W/stores-after-unrel.txt)
echo "   new backup run dirs: $(echo "$NEW" | grep -c .)"
for n in $NEW; do
  echo "   store $n mode=$(stat -c %a $ST/$n) entries: $(cd $ST/$n && find . -mindepth 1 | sort | tr '\n' ' ')"
  echo "   copy equals source: $([ "$(digest $ST/$n$D/other/conf)" = "$(digest $D/other/conf)" ] && echo yes || echo no)"
done
echo "   files holding a synthetic secret under the stores: $(leak_scan)"

echo "== S9 re-apply without backup: no change"
run s9-apply $S apply nobk.yaml -dd
echo "   k ident unchanged: $([ "$(ident $D/app/k)" = "$(cat $W/k-ident-before.txt)" ] && echo yes || echo NO)"

echo "== S10 first apply with a secret already on the host"
ident $D/app2/k > $W/k2-ident-before.txt
run s10-plan $S plan first-existing.yaml -dd
run s10-apply $S apply first-existing.yaml -dd
stores > $W/stores-after-first.txt
echo "   new backup run dirs: $(comm -13 $W/stores-after-unrel.txt $W/stores-after-first.txt | wc -l)"
echo "   existing file unchanged: $([ "$(ident $D/app2/k)" = "$(cat $W/k2-ident-before.txt)" ] && [ "$(digest $D/app2/k)" = "$(digest $W/old.txt)" ] && echo yes || echo NO)"
echo "   files holding a synthetic secret under the stores: $(leak_scan)"
echo "== S11 audit is not refused (re-audit N-01)"
stores > $W/stores-before-audit.txt
run s11-audit-secret $S audit bk-parent.yaml
run s11-audit-secret-json $S audit bk-parent.yaml --format json
run s11-audit-etc $S audit audit-etc.yaml
run s11-plan-etc $S plan audit-etc.yaml -dd
echo "   audit refused with backup_covers_secret: $(cat $W/out-s11-audit-secret.txt $W/out-s11-audit-secret-json.txt $W/out-s11-audit-etc.txt | grep -c backup_covers_secret)"
echo "   plan of the same /etc recipe refused: $(grep -c backup_covers_secret $W/out-s11-plan-etc.txt)"
echo "   file c3.conf created: $([ -e $D/app/c3.conf ] && echo YES || echo no)"
echo "   new backup run dirs: $(comm -13 $W/stores-before-audit.txt <(stores) | wc -l)"
echo "== S12 a .ssh directory is refused (re-audit N-02)"
run s12-apply-dotssh $S apply dotssh.yaml -dd
echo "   reason names the convention: $(grep -c 'private keys by convention' $W/out-s12-apply-dotssh.txt)"
echo "   file c4.conf created: $([ -e $D/app/c4.conf ] && echo YES || echo no)"
echo "   new backup run dirs: $(comm -13 $W/stores-before-audit.txt <(stores) | wc -l)"
echo "   files holding a synthetic secret under the stores: $(leak_scan)"
echo "== S13 Owner #70 §9 B/H additions $(ts)"
stores > $W/stores-before-s13.txt
echo "-- S13a S5-bundle before contact: the same bundle against an unreachable inventory host (TEST-NET-1 192.0.2.1)"
: > $W/r/kh-empty; chmod 0600 $W/r/kh-empty
printf 'hosts:\n  bs-unreach:\n    address: 192.0.2.1\n    user: root\n    known_hosts: %s\n' $W/r/kh-empty > $W/r/unreach.yaml
# with --inventory every recipe of a bundle must name its hosts (inventory.rs resolve_with_selector):
# the same two recipes with targets bs-unreach, otherwise the refusal is "declares no targets" (c70 run).
# They stay in $W/r so that the secret reference secrets/k.age resolves as for the other recipes.
for f in 01_backup 02_secret; do awk 'NR==1{print; print "targets:"; print "  hosts: [bs-unreach]"; next} {print}' $W/r/$f.yaml > $W/r/ur-$f.yaml; done
printf 'version: 1\nrecipes: [ur-01_backup.yaml, ur-02_secret.yaml]\n' > $W/r/ur-bundle.yaml
T0=$(date +%s); run s13a-bundle-unreach timeout -k 5 120 $S apply ur-bundle.yaml bs-unreach --inventory unreach.yaml -dd
echo "   OBS S13a earlier refusals (must be 0): declares-no-targets $(grep -c 'declares no targets' $W/out-s13a-bundle-unreach.txt), secret-reference-invalid $(grep -c 'secret reference invalid' $W/out-s13a-bundle-unreach.txt)"
echo "   OBS S13a elapsed seconds: $(( $(date +%s) - T0 )); reason backup_covers_secret: $(grep -c backup_covers_secret $W/out-s13a-bundle-unreach.txt)"
echo "   EXPECT S5-bundle: exit 2 with backup_covers_secret; a contact attempt would end in a connection error (exit 3) or the 120 s bound (124) [ADDENDUM-MIG-R1 :99]"
echo "-- S13b --skip-recipe leaves the secret recipe out: still refused"
run s13b-bundle-skip $S apply bundle.yaml --skip-recipe 02_secret -dd
echo "   OBS S13b reason backup_covers_secret: $(grep -c backup_covers_secret $W/out-s13b-bundle-skip.txt); c.conf created: $([ -e $D/app/c.conf ] && echo YES || echo no)"
echo "   EXPECT S13b: refused (exit 2) although 02_secret is skipped [ADDENDUM-MIG-R1 :99]"
echo "-- S13c state: absent of the secret file with a backup over it"
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; echo "  - id: k"; echo "    type: file"; echo "    sensitive: true"; echo "    with: { path: $D/app/k, state: absent }"; } > $W/r/absent.yaml
run s13c-absent-plan $S plan absent.yaml -dd
if grep -q backup_covers_secret $W/out-s13c-absent-plan.txt; then
  run s13c-absent-apply $S apply absent.yaml -dd
else
  echo "   OBS S13c plan was NOT refused with backup_covers_secret: apply not run (it would remove the secret and copy it)"
fi
echo "   OBS S13c k still present and unchanged: $([ "$(ident $D/app/k)" = "$(cat $W/k-ident-before.txt)" ] && echo yes || echo NO)"
echo "   EXPECT S13c: plan and apply refused (exit 2, backup_covers_secret), nothing copied or changed [ADDENDUM-MIG-R1 :98]"
echo "-- S13d compatibility: backups of configuration files are still taken (/etc/ssh/sshd_config, a configuration directory)"
mkdir -m 0755 /etc/snmigbs-conf; printf 'plain synthetic configuration\n' > /etc/snmigbs-conf/app.conf
{ echo "version: 1"; echo "backup:"; echo "  paths: [/etc/ssh/sshd_config, /etc/snmigbs-conf]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c5.conf, content: \"x\\n\" }"; } > $W/r/compat.yaml
S13D0=$(stores | tr '\n' ' ')
run s13d-compat-apply $S apply compat.yaml -dd
for n in $(comm -13 <(echo "$S13D0" | tr ' ' '\n' | grep . | sort) <(stores)); do
  echo "   OBS S13d store $n entries: $(cd $ST/$n && find . -mindepth 1 -type f | sort | tr '\n' ' ')"
  echo "   OBS S13d sshd_config copy equals source: $([ "$(digest $ST/$n/etc/ssh/sshd_config 2>/dev/null)" = "$(digest /etc/ssh/sshd_config)" ] && echo yes || echo no); app.conf copy equals source: $([ "$(digest $ST/$n/etc/snmigbs-conf/app.conf 2>/dev/null)" = "$(digest /etc/snmigbs-conf/app.conf)" ] && echo yes || echo no)"
done
echo "   EXPECT S13d: apply 0, a backup holding both copies [ADDENDUM-MIG-R1 :102]"
echo "-- S13e a directory named private is refused (an existing system one and a synthetic one)"
PRIV=/etc/pki/tls/private; [ -d $PRIV ] || PRIV=/etc/ssl/private
mkdir -m 0700 $D/private; printf 'plain\n' > $D/private/x.conf
for pv in $PRIV $D/private; do
  t=s13e-private-$(echo $pv | tr '/' '_')
  { echo "version: 1"; echo "backup:"; echo "  paths: [$pv]"; echo "resources:"; echo "  - id: c"; echo "    type: file"; echo "    with: { path: $D/app/c6.conf, content: \"x\\n\" }"; } > $W/r/$t.yaml
  run $t-apply $S apply $t.yaml -dd
  echo "   OBS S13e $pv c6.conf created: $([ -e $D/app/c6.conf ] && echo YES || echo no)"
done
echo "   EXPECT S13e: refused (exit 2), nothing created [ADDENDUM-MIG-R1 :104]"
rm -rf /etc/snmigbs-conf; echo "   /etc/snmigbs-conf removed: $([ -e /etc/snmigbs-conf ] && echo NO || echo yes)"
echo "   new backup run dirs in S13: $(comm -13 $W/stores-before-s13.txt <(stores) | wc -l) (S13d only)"
echo "   files holding a synthetic secret under the stores: $(leak_scan)"
echo "E2E_DONE $(ts)"
