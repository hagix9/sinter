set -u; source /root/snmige/lib.sh; cd $W
# `sinter secrets restore-recipe --selinux-relabel` on a real host
# (OD-PREP, 2026-12-09). Root in ONE disposable guest, after vm-setup.sh
# (driver: run-mig-e2e.sh --steps relabel). Synthetic data only; never prints
# a key, hash or file content. Every fixture is removed by its own trap.
#
# Plan: ADDENDUM-MIGCLOSE §3 :58 — conditional: required on EL (Rocky / Alma;
# RHEL under option B); Ubuntu is recorded N/A with the reason (SELinux not
# enabled), never PASS. The plan gives no concrete pass values. The script
# prints observations; the reviewer compares them with the design and records
# the verdict with lib/acc_record.py.
#
# Product interfaces (src/main.rs of work/v1.18.0):
#   secrets restore-recipe ... --selinux-relabel     src/main.rs:634-636
#   secrets restore-recipe --map-path SRC=DST        src/main.rs:616-618
#   discover --secrets encrypt ... (see vm-r3-02-collect.sh) src/main.rs:204-235
#   plan / apply RECIPE SELECTOR --inventory         src/main.rs:67-70
# Generator: src/restore_recipe.rs:2102-2121 (one `command` resource relabel_N
# per restored root, /usr/sbin/restorecon -R -v -- <root>, changed_when
# result.stdout != ""). Design: docs/design/v1.18.0/migration-collect-restore.md:849.
SRC=/srv/${P}2e-rl-src; DST=/srv/${P}2e-rl-dst; RL=$W/relabel
cleanup() { rm -rf -- "$SRC" "$DST" "$RL"; }
echo "== --selinux-relabel ($( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m))"
if [ $IS_UBUNTU = 1 ]; then
  selinux_na "--selinux-relabel (MIGCLOSE :58: record N/A with this reason; never PASS)"
  echo "   getenforce present: $(command -v getenforce >/dev/null && echo yes || echo no)"
  echo "RELABEL_NA"; exit 0
fi
echo "   SELinux mode: $(getenforce 2>/dev/null || echo unknown) (the plan expects EL with SELinux enabled; a mode other than Enforcing is reported to the reviewer)"
echo "VERDICT BASIS: not defined numerically in the plan; reviewer compares with the design (migration-collect-restore.md:849) — audit to confirm"
# v1.19.0 b3 kit change (MEASURE-PLAN-B3-R10-X86_64 §5, SELinux disabled): the expected value for the disabled
# state is fixed BEFORE the run (Owner approval item OA-5). Enforcing and permissive are unchanged.
SELD=0; [ "$(getenforce 2>/dev/null)" = Disabled ] && SELD=1
if [ $SELD = 1 ]; then
  echo "   EXPECT RL-DISABLED (SELinux disabled; Owner-approved expected value, plan §5): the collection succeeds (rc 0, artifact written); every audit of the --selinux-relabel recipe states relabel_0 as NOT_AUDITABLE explicitly (a NOT_AUDITABLE relabel_0 line and not_auditable >= 1 in the summary); nothing is reported as a label verification or a label restore"
  echo "   EXPECT RL-DISABLED: the label EXPECT lines below (RL-EFFECT, RL2, RL3, RL4) presume labels and are N/A in this mode; a PASS/compliant file entry or a relabel_0 apply line is NEVER counted as a successful label verification or label restore"
fi
for x in $SRC $DST $RL; do [ -e $x ] && { echo "ABORT: $x exists before the test"; exit 3; }; done
trap cleanup EXIT
mkdir -m 0700 $RL
cat > $RL/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $RL/hosts.yaml
echo "== source tree $SRC (one file with a non-default type)"
mkdir -m 0755 $SRC $SRC/sub
printf 'plain\n' > $SRC/plain.txt; printf 'nested\n' > $SRC/sub/n.txt
printf 'labelled\n' > $SRC/labelled.txt; chcon -t httpd_sys_content_t $SRC/labelled.txt; echo "   chcon rc=$?"
find $SRC | sort | while read -r f; do echo "   src $(stat -c '%C' "$f") ${f#$SRC}"; done
echo "== collection (expect 0)"
col rl --secrets encrypt --secret-purpose restore "${RCPT[@]}" --include-secret $SRC --secrets-output $RL/rl.age
SHA=$(tr -d '\r' < $W/out-rl.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
[ -n "$SHA" ] || { echo "   no artifact: the relabel observations cannot be made (record NOT VERIFIED; on a release build of an unmeasured OS the gate refuses collection)"; exit 1; }
RR=(secrets restore-recipe $RL/rl.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA --map-path $SRC=$DST)
echo "== generated recipes: without and with --selinux-relabel"
$S "${RR[@]}" --output-dir $RL/rr-plain > $RL/rr-plain.log 2>&1; echo "   without: rc=$?"
$S "${RR[@]}" --selinux-relabel --output-dir $RL/rr > $RL/rr.log 2>&1; echo "   with --selinux-relabel: rc=$?"
[ -f $RL/rr/restore.yaml ] || { echo "   no recipe written: nothing more to observe"; exit 1; }
echo "   relabel resources: $(grep -cE '^  - id: relabel_[0-9]+$' $RL/rr/restore.yaml)"
awk '/^  - id: relabel_/{p=1} p&&/^  - id: /&&!/relabel_/{p=0} p' $RL/rr/restore.yaml | sed 's/^/   > /'
echo "   lines added by the flag (diff of the two recipes, '>' = added):"
diff $RL/rr-plain/restore.yaml $RL/rr/restore.yaml | grep -E '^[<>]' | sed 's/^/     /'
export SINTER_IDENTITY=$W/re.key
echo "== apply"
$S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply1.txt 2>&1; echo "   rc=$?"
show_out $RL/apply1.txt
echo "== labels after apply: restored path, actual context, policy default (matchpathcon), restorecon -n -v"
MPC=$(command -v matchpathcon || true)
find $DST 2>/dev/null | sort | while read -r f; do
  echo "   dst ${f#$DST} actual=$(stat -c '%C' "$f") default=$( [ -n "$MPC" ] && $MPC -n "$f" 2>/dev/null || echo 'matchpathcon-not-installed')"
done
echo "   restorecon -n -v -R $DST (lines = paths whose label differs from policy):"
restorecon -n -v -R $DST 2>&1 | sed 's/^/     | /'
echo "   restorecon -n -v line count: $(restorecon -n -v -R $DST 2>/dev/null | wc -l)"
echo "== re-apply"
$S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply2.txt 2>&1; echo "   rc=$?"
echo "   CHANGED lines: $(grep -c '^CHANGED' $RL/apply2.txt)"; show_out $RL/apply2.txt
find $DST 2>/dev/null | sort | while read -r f; do echo "   dst ${f#$DST} actual=$(stat -c '%C' "$f")"; done
echo "== RL-EFFECT the relabel's own effect (Owner #70 §9 B): a restored file whose label differs from the policy default"
# The first apply wrote labels already equal to the default, so restorecon had nothing to fix.
# Here a restored file is given a non-default type; the recipe WITHOUT --selinux-relabel is the
# control (expect the label to stay wrong), the recipe WITH it is the case (expect restorecon to
# put the default back and the relabel resource to report a change).
chcon -t httpd_sys_content_t $DST/plain.txt; echo "   chcon rc=$?"
echo "   OBS RL-EFFECT drifted: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed)"
$S apply $RL/rr-plain/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply-ctl.txt 2>&1; echo "-- case rl-effect-control (no --selinux-relabel): rc=$?"; show_out $RL/apply-ctl.txt
echo "   OBS RL-EFFECT after control apply: actual=$(stat -c %C $DST/plain.txt); restorecon -n lines: $(restorecon -n -v -R $DST 2>/dev/null | wc -l)"
$S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply-eff.txt 2>&1; echo "-- case rl-effect (with --selinux-relabel): rc=$?"; show_out $RL/apply-eff.txt
echo "   OBS RL-EFFECT relabel_0 CHANGED lines: $(grep -cE '^CHANGED +relabel_0' $RL/apply-eff.txt)"
echo "   OBS RL-EFFECT after relabel apply: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed); restorecon -n lines: $(restorecon -n -v -R $DST 2>/dev/null | wc -l)"
echo "   EXPECT RL-EFFECT: control leaves the type httpd_sys_content_t (or the file resource restores it itself: recorded); the relabel apply reports relabel_0 changed and the type equals the policy default; restorecon -n then 0 lines [design migration-collect-restore.md:849]"
echo "== RL-EFFECT2 audit and report label comparison (Owner #71 section 8.3)"
# Design: "`audit` and the report compare labels" (migration-collect-restore.md:849).
# Drift the label again, then record what audit and the apply report say
# BEFORE and AFTER the relabel apply. Observations only; the reviewer judges
# against the design text quoted in the evidence.
chcon -t httpd_sys_content_t $DST/plain.txt; echo "   chcon rc=$? (drift again)"
echo "   OBS RL2 drifted: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed); restorecon -n lines: $(restorecon -n -v -R $DST 2>/dev/null | wc -l); getenforce=$(getenforce 2>/dev/null)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit-drift.txt 2>&1; echo "   audit (drifted, relabel recipe): rc=$?"; show_out $RL/audit-drift.txt
echo "   OBS RL2 audit-drift label-mentions: $(grep -ciE 'selinux|label|context' $RL/audit-drift.txt)"
timeout -k 10 600 $S audit $RL/rr-plain/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit-drift-plain.txt 2>&1; echo "   audit (drifted, plain recipe): rc=$?"; show_out $RL/audit-drift-plain.txt
echo "   OBS RL2 audit-drift-plain label-mentions: $(grep -ciE 'selinux|label|context' $RL/audit-drift-plain.txt)"
timeout -k 10 600 $S apply $RL/rr-plain/restore.yaml snmige-src --inventory $RL/hosts.yaml --format json > $RL/apply-ctl2.json 2>&1; echo "   apply plain (drifted): rc=$?"
echo "   OBS RL2 apply-plain-json label-mentions: $(grep -ciE 'selinux|label|context' $RL/apply-ctl2.json); relabel_0 lines: $(grep -c 'relabel_0' $RL/apply-ctl2.json)"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("   OBS RL2 apply-plain summary:", json.dumps(d.get("summary", d.get("outcome", "no-summary-key")), sort_keys=True))' $RL/apply-ctl2.json 2>/dev/null || echo "   OBS RL2 apply-plain summary: (json shape differs; file kept in evidence dir listing only)"
echo "   OBS RL2 after plain apply: actual=$(stat -c %C $DST/plain.txt)"
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml --format json > $RL/apply-eff2.json 2>&1; echo "   apply relabel (drifted): rc=$?"
echo "   OBS RL2 apply-relabel relabel_0 CHANGED lines: $(grep -cE 'relabel_0.*(changed|CHANGED)' $RL/apply-eff2.json); label-mentions: $(grep -ciE 'selinux|label|context' $RL/apply-eff2.json)"
echo "   OBS RL2 after relabel apply: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed); restorecon -n lines: $(restorecon -n -v -R $DST 2>/dev/null | wc -l)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit-fixed.txt 2>&1; echo "   audit (after relabel): rc=$?"; show_out $RL/audit-fixed.txt
echo "   OBS RL2 audit-fixed label-mentions: $(grep -ciE 'selinux|label|context' $RL/audit-fixed.txt)"
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply-eff3.txt 2>&1; echo "   re-apply relabel (idempotence): rc=$?"
echo "   OBS RL2 re-apply relabel_0 CHANGED lines: $(grep -cE '^CHANGED +relabel_0' $RL/apply-eff3.txt); CHANGED lines total: $(grep -c '^CHANGED' $RL/apply-eff3.txt)"; show_out $RL/apply-eff3.txt
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); es=[e for e in d.get("entries",[]) if "selinux" in e.get("not_preserved",[])]; print("   OBS RL2 restore-report entries with selinux not_preserved:", len(es), "of", len(d.get("entries",[])))' $RL/rr/restore-report.json 2>/dev/null || echo "   OBS RL2 restore-report: (not read)"
echo "   EXPECT RL2: audit and the apply report compare the label (design migration-collect-restore.md:849): the drifted state is shown as differing before the relabel apply and as matching after it; re-apply changes nothing"
echo "== RL3 audit label conformance (Owner #72 section 10.1 / design 10.1)"
# State now: labels correct (after the RL2 idempotent re-apply).
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit72-ok.txt 2>&1; echo "   audit72 (correct labels, marked recipe): rc=$?"; show_out $RL/audit72-ok.txt
timeout -k 10 600 $S audit $RL/rr-plain/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit72-ok-plain.txt 2>&1; echo "   audit72 (correct labels, plain recipe): rc=$?"; show_out $RL/audit72-ok-plain.txt
chcon -t httpd_sys_content_t $DST/plain.txt; echo "   chcon rc=$? (drift for RL3)"
echo "   OBS RL3 drifted: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit72-drift.txt 2>&1; echo "   audit72 (drifted, marked recipe): rc=$?"; show_out $RL/audit72-drift.txt
echo "   OBS RL3 audit72-drift entry_3 status line: $(grep -E 'entry_3' $RL/audit72-drift.txt)"
echo "   OBS RL3 audit72-drift selinux_type detail lines: $(grep -c 'selinux_type' $RL/audit72-drift.txt)"
echo "   OBS RL3 audit72-drift summary: $(grep -m 1 -E 'summary:' $RL/audit72-drift.txt)"
echo "   OBS RL3 audit72-drift label unchanged after audit: actual=$(stat -c %C $DST/plain.txt)"
timeout -k 10 600 $S audit $RL/rr-plain/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit72-drift-plain.txt 2>&1; echo "   audit72 (drifted, plain recipe): rc=$?"; show_out $RL/audit72-drift-plain.txt
echo "   OBS RL3 audit72-plain summary: $(grep -m 1 -E 'summary:' $RL/audit72-drift-plain.txt)"
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply72.txt 2>&1; echo "   apply72 (relabel recipe on drift): rc=$?"; show_out $RL/apply72.txt
echo "   OBS RL3 after apply72: actual=$(stat -c %C $DST/plain.txt) default=$( [ -n "$MPC" ] && $MPC -n $DST/plain.txt 2>/dev/null || echo matchpathcon-not-installed); restorecon -n lines: $(restorecon -n -v -R $DST 2>/dev/null | wc -l)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit72-fixed.txt 2>&1; echo "   audit72 (after relabel): rc=$?"; show_out $RL/audit72-fixed.txt
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply72b.txt 2>&1; echo "   apply72 re-apply (idempotence): rc=$?"
echo "   OBS RL3 re-apply CHANGED lines: $(grep -c '^CHANGED' $RL/apply72b.txt)"
echo "== RL3 unmanaged custom label is preserved"
CUST=$W/custom-label.txt; printf 'custom\n' > $CUST; chcon -t httpd_sys_content_t $CUST; echo "   chcon custom rc=$? actual=$(stat -c %C $CUST)"
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply72c.txt 2>&1; echo "   apply72 (with custom file nearby): rc=$?"
echo "   OBS RL3 custom label after apply: actual=$(stat -c %C $CUST) (unchanged if still httpd_sys_content_t); CHANGED lines: $(grep -c '^CHANGED' $RL/apply72c.txt)"; rm -f $CUST
echo "== RL3 customizable-default restorecon probe (synthetic subdir only)"
PROBE=/var/www/html/${P}72probe
if [ -e "$PROBE" ]; then echo "   OBS RL3 probe path pre-exists: skipped cleanup-safely (not touched)"; else
  mkdir -p $PROBE; printf 'probe\n' > $PROBE/f.txt
  echo "   OBS RL3 probe default=$( $MPC -n $PROBE/f.txt 2>/dev/null || echo none) initial=$(stat -c %C $PROBE/f.txt)"
  chcon -t var_t $PROBE/f.txt; echo "   OBS RL3 probe drifted to var_t: actual=$(stat -c %C $PROBE/f.txt)"
  restorecon -v $PROBE/f.txt > $RL/probe-restorecon.txt 2>&1; echo "   restorecon rc=$? out: $(cat $RL/probe-restorecon.txt)"
  echo "   OBS RL3 probe after restorecon: actual=$(stat -c %C $PROBE/f.txt)"
  rm -rf $PROBE; echo "   OBS RL3 probe removed: $([ -e $PROBE ] && echo NO || echo yes)"
fi
echo "== RL3 local policy (semanage fcontext) probe, fixture path only"
if command -v semanage > /dev/null 2>&1; then
  printf 'pol\n' > $DST/pol.txt
  echo "   OBS RL3 pol before: default=$( $MPC -n $DST/pol.txt 2>/dev/null || echo none) actual=$(stat -c %C $DST/pol.txt)"
  semanage fcontext -a -t httpd_sys_content_t "$DST/pol.txt" > $RL/pol-add.txt 2>&1; echo "   semanage add rc=$? out: $(cat $RL/pol-add.txt)"
  restorecon -v $DST/pol.txt > $RL/pol-r1.txt 2>&1; echo "   restorecon rc=$? out: $(cat $RL/pol-r1.txt)"
  echo "   OBS RL3 pol under local policy: default=$( $MPC -n $DST/pol.txt 2>/dev/null || echo none) actual=$(stat -c %C $DST/pol.txt)"
  semanage fcontext -d -t httpd_sys_content_t "$DST/pol.txt" > $RL/pol-del.txt 2>&1; echo "   semanage del rc=$? out: $(cat $RL/pol-del.txt)"
  restorecon -v $DST/pol.txt > $RL/pol-r2.txt 2>&1; echo "   restorecon rc=$? out: $(cat $RL/pol-r2.txt)"
  echo "   OBS RL3 pol restored: default=$( $MPC -n $DST/pol.txt 2>/dev/null || echo none) actual=$(stat -c %C $DST/pol.txt)"
  rm -f $DST/pol.txt
else
  echo "   OBS RL3 semanage unavailable on this guest: local-policy probe skipped (unit coverage only)"
fi
echo "   EXPECT RL3: audit of the marked recipe reports selinux_type drift on the drifted file (exit 7) and PASS after relabel; the plain recipe does not compare labels; audit changes no label; the unmanaged custom label and all contents/owners/modes are unchanged; re-apply changes nothing [design 10.1]"
echo "== RL4 managed scope inside the root (Owner #73 MEDIUM-03) and local-policy audit"
echo "   generated relabel command: $(grep -A2 'type: command' $RL/rr/restore.yaml | grep -m1 'args:' || grep 'restorecon' $RL/rr/restore.yaml)"
echo "   OBS RL4 recursive flag present: $(grep -c '\"-R\"' $RL/rr/restore.yaml)"
printf 'unmanaged\n' > $DST/unmanaged.txt; chcon -t httpd_sys_content_t $DST/unmanaged.txt
mkdir -p $DST/unmanageddir; printf 'inner\n' > $DST/unmanageddir/inner.txt; chcon -t httpd_sys_content_t $DST/unmanageddir/inner.txt
OUTSIDE=$W/rl-outside.txt; printf 'outside\n' > $OUTSIDE; chcon -t httpd_sys_content_t $OUTSIDE
ln -s $OUTSIDE $DST/link-out
for f in $DST/unmanaged.txt $DST/unmanageddir/inner.txt $DST/link-out; do echo "   OBS RL4 pre $f: type=$(stat -c %C $f | cut -d: -f3) sha=$(sha256sum $f | cut -c1-16) mode=$(stat -c %a $f) owner=$(stat -c %U:%G $f)"; done
echo "   OBS RL4 pre outside target: type=$(stat -c %C $OUTSIDE | cut -d: -f3)"
chcon -t httpd_sys_content_t $DST/plain.txt; echo "   chcon managed rc=$? (drift plain.txt again)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit73-drift.txt 2>&1; echo "   audit73 (drift, marked): rc=$?"; show_out $RL/audit73-drift.txt
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply73.txt 2>&1; echo "   apply73 (scoped relabel): rc=$?"; show_out $RL/apply73.txt
echo "   OBS RL4 managed plain.txt after: actual=$(stat -c %C $DST/plain.txt)"
for f in $DST/unmanaged.txt $DST/unmanageddir/inner.txt; do echo "   OBS RL4 post $f: type=$(stat -c %C $f | cut -d: -f3) sha=$(sha256sum $f | cut -c1-16) mode=$(stat -c %a $f) owner=$(stat -c %U:%G $f)"; done
echo "   OBS RL4 symlink still a link: $([ -L $DST/link-out ] && echo yes || echo NO) target type=$(stat -c %C $OUTSIDE | cut -d: -f3)"
timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit73-fixed.txt 2>&1; echo "   audit73 (after scoped relabel): rc=$?"; show_out $RL/audit73-fixed.txt
timeout -k 10 600 $S apply $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml -dd > $RL/apply73b.txt 2>&1; echo "   apply73 re-apply: rc=$?"
echo "   OBS RL4 re-apply CHANGED lines: $(grep -c '^CHANGED' $RL/apply73b.txt)"
echo "== RL4 local policy audit (fixture path only)"
if command -v semanage > /dev/null 2>&1; then
  semanage fcontext -a -t httpd_sys_content_t "$DST/plain.txt" > $RL/pol73-add.txt 2>&1; echo "   semanage add rc=$? out: $(cat $RL/pol73-add.txt)"
  echo "   OBS RL4 policy default now: $( $MPC -n $DST/plain.txt 2>/dev/null || echo none) actual=$(stat -c %C $DST/plain.txt)"
  timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit73-pol.txt 2>&1; echo "   audit73 (local policy expects httpd, file is var): rc=$?"; show_out $RL/audit73-pol.txt
  restorecon -v $DST/plain.txt > $RL/pol73-r1.txt 2>&1; echo "   restorecon rc=$? out: $(cat $RL/pol73-r1.txt)"
  timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit73-pol2.txt 2>&1; echo "   audit73 (after policy relabel): rc=$?"; show_out $RL/audit73-pol2.txt
  semanage fcontext -d -t httpd_sys_content_t "$DST/plain.txt" > $RL/pol73-del.txt 2>&1; echo "   semanage del rc=$? out: $(cat $RL/pol73-del.txt)"
  restorecon -v $DST/plain.txt > $RL/pol73-r2.txt 2>&1; echo "   restorecon rc=$? out: $(cat $RL/pol73-r2.txt)"
  echo "   OBS RL4 policy restored: default=$( $MPC -n $DST/plain.txt 2>/dev/null || echo none) actual=$(stat -c %C $DST/plain.txt)"
  echo "   OBS RL4 fcontext left for plain.txt: $(semanage fcontext -l 2>/dev/null | grep -cF "$DST/plain.txt")"
  timeout -k 10 600 $S audit $RL/rr/restore.yaml snmige-src --inventory $RL/hosts.yaml > $RL/audit73-final.txt 2>&1; echo "   audit73 (final): rc=$?"; show_out $RL/audit73-final.txt
else
  echo "   OBS RL4 semanage unavailable: local-policy audit skipped (unit coverage only)"
fi
rm -f $OUTSIDE
echo "   EXPECT RL4: only managed paths are relabeled (no -R in the generated command); unmanaged files/dirs and the symlink target inside the root keep label, content, owner and mode; audit uses the local policy default; re-apply changes nothing [design 10.1]"
if [ $SELD = 1 ]; then
  n_aud=0; n_na=0
  for f in $RL/audit-drift.txt $RL/audit-fixed.txt $RL/audit72-ok.txt $RL/audit72-drift.txt $RL/audit72-fixed.txt $RL/audit73-drift.txt $RL/audit73-fixed.txt; do
    [ -f $f ] || continue; n_aud=$((n_aud+1)); grep -qE '^NOT_AUDITABLE +relabel_0' $f && grep -qE 'summary:.* [1-9][0-9]* not_auditable' $f && n_na=$((n_na+1))
  done
  echo "   OBS RL-DISABLED collection rc: $(tr -d '\r' < $W/out-rl.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1); artifact written: $(ls $RL/rl.age 2>/dev/null | wc -l)"
  echo "   OBS RL-DISABLED audits of the marked recipe: $n_aud; of them stating NOT_AUDITABLE relabel_0 with not_auditable >= 1: $n_na"
  echo "   OBS RL-DISABLED audit lines naming SELinux disabled as the reason (recorded, not an expectation): $(cat $RL/audit*.txt 2>/dev/null | grep -ciE 'selinux.*(disabled|not enabled)')"
  echo "   OBS RL-DISABLED selinux_type detail lines in all audits: $(cat $RL/audit*.txt 2>/dev/null | grep -c 'selinux_type')"
  echo "   OBS RL-DISABLED label verification / label restore: N/A (SELinux disabled); never PASS"
fi
echo "   canary (synthetic, setup) in outputs: $(cat $W/out-rl.txt $RL/*.log $RL/apply*.txt $RL/audit*.txt $RL/*.json 2>/dev/null | grep -cF -- "$(cat $W/canary.txt)")"
cleanup; trap - EXIT
echo "   fixtures left: $(ls -d $SRC $DST $RL 2>/dev/null | wc -l)"
echo "RELABEL_DONE"
