#!/bin/bash
# Backup refusal, register / result case A-01 (OD-R2-1, Owner #63, 2026-12-09).
# Root in ONE disposable guest, local target (like vm-bs-e2e.sh; driver:
# run-mig-e2e.sh --steps a01). Synthetic data only (prefix snmigea01); never
# prints a secret, canary or file content: exit codes, counts, yes/no digests
# and sanitized output lines (canary-checked: YES-LEAK stops the driver).
# Every fixture this script creates is removed by its own trap (the backup run
# directories that appear during the run, compared with the listing taken
# before; /root/.sinter and /var/lib/sinter only when absent before).
# Never a verdict: observations labelled with case id, expected text and
# doc:line; the reviewer records the verdict with lib/acc_record.py.
# Usage: vm-a01-register.sh <sinter-binary>
#
# Expected values (source of truth):
#   MIG-R1 :103  sensitive なリソースの register・結果から作った内容を書くファイルを覆う backup が
#                拒否されること（A-01）
#   MIG-R1 :98   plan / apply とも終了コード 2（backup_covers_secret）、backup の保存領域が
#                作られず、何もコピー・読み取り・変更されない; 初回 apply（秘密が既にある／まだ
#                ない）、text と JSON、--verbose の有無で同じ; 出力に秘密の値も秘密のパスも出ない
#   MIG-R1 :105  validate は警告を出して終了コード 0
#   MIG-R1 :106  対象 OS: 各 MIG 必須ラベル (MIGCLOSE :57: each MIG label and aarch64)
# Recipe shapes: the audit reproduction (audit-artifacts/v1.18.0-impl/migbs/
#   independent-audit/AUDIT-MIGBS.md:25, :52; RECHECK-MIGBS.md:20, :33) and the
#   unit test src/restore_engine_tests.rs:495-523 (cases "register" and
#   "result"; the non-sensitive producer as control, :518-522).
set -u
S=${1:?sinter binary}
P=snmigea01; W=/root/$P; D=/srv/$P; ST=/root/.sinter/backups; T=600
abort() { echo "ABORT: $*"; exit 3; }
ts() { date -u +%FT%TZ; }
SNMIGE_OS_ONLY=1 source "$(dirname "$0")/lib.sh" || abort "OS helper (lib.sh next to this script) missing"
os_supported || abort "unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"
[ -e $W ] && abort "$W exists"; [ -e $D ] && abort "$D exists"
stores() { ls -1 $ST 2>/dev/null | sort; }
B_SINTER=$([ -e /root/.sinter ] && echo yes || echo no); B_STORE=$([ -e $ST ] && echo yes || echo no); B_VARLIB=$([ -e /var/lib/sinter ] && echo yes || echo no)
mkdir -m 0700 $W; stores > $W/stores-before.txt
cleanup() {
  local n
  for n in $(comm -13 $W/stores-before.txt <(stores)); do
    case "$n" in */*|.|..|'') continue ;; esac
    rm -rf -- "$ST/$n"; echo "   (trap) removed backup run dir (own): $n rc=$?"
  done
  [ $B_SINTER = no ] && [ -e /root/.sinter ] && { rm -rf -- /root/.sinter; echo "   (trap) removed /root/.sinter (absent before)"; }
  [ $B_VARLIB = no ] && [ -e /var/lib/sinter ] && { rm -rf -- /var/lib/sinter; echo "   (trap) removed /var/lib/sinter (absent before)"; }
  rm -rf -- $W $D
  echo "   (trap) left: $(ls -d $W $D 2>/dev/null | wc -l)"
}
trap cleanup EXIT
echo "== A01 setup $(ts)"
echo "   /root/.sinter existed before: $B_SINTER; /var/lib/sinter existed before: $B_VARLIB; backup run dirs before: $(wc -l < $W/stores-before.txt)"
echo "snmigea01-canary-$(openssl rand -hex 12)" > $W/canary.txt; chmod 0600 $W/canary.txt
mkdir -p $W/r $D/app; printf 'plain synthetic configuration\n' > $D/app/other.conf
gen() { # gen SENSITIVE(true|false) MARKER
  printf '  - id: gen\n    type: command\n'
  [ "$1" = true ] && printf '    sensitive: true\n'
  printf '    with: { program: /usr/bin/touch, args: ["%s"], register: g }\n' "$2"; }
kfile() { printf '  - id: k\n    type: file\n    depends_on: [gen]\n    with:\n      path: %s/app/k\n      content: "%s"\n' $D "$1"; }
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; gen true $W/ran-reg; kfile '{{ registers.g.stdout }}'; } > $W/r/reg.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; gen true $W/ran-res; kfile '{{ resources.gen.changed }}'; } > $W/r/res.yaml
{ echo "version: 1"; echo "backup:"; echo "  paths: [$D/app]"; echo "resources:"; gen false $W/ran-ctrl; kfile '{{ registers.g.stdout }}'; } > $W/r/ctrl.yaml
cd $W/r
# run NAME CMD...: bounded; rc, refusal count, leak and path checks, sanitized head.
run() { local name=$1; shift
  timeout -k 10 $T "$@" > $W/out-$name.txt 2>&1; local rc=$?
  echo "-- $name: rc=$rc (124 = timed out)"
  echo "   secret-in-output: $(grep -qF -- "$(cat $W/canary.txt)" $W/out-$name.txt && echo YES-LEAK || echo no)"
  echo "   reason backup_covers_secret: $(grep -c backup_covers_secret $W/out-$name.txt); names resource k: $(grep -c 'resource k' $W/out-$name.txt); secret path $D/app/k shown: $(grep -cF -- "$D/app/k" $W/out-$name.txt)"
  grep -vE '^\s*$' $W/out-$name.txt | sed 's/^/   | /' | head -${LINES_MAX:-10}; }
state() { # state CASE MARKER
  echo "   OBS $1 producer ran (marker): $([ -e $2 ] && echo YES || echo no); k exists: $([ -e $D/app/k ] && echo yes || echo no); new backup run dirs: $(comm -13 $W/stores-before.txt <(stores) | wc -l); backup store dir created by this run: $([ $B_STORE = no ] && [ -e $ST ] && echo YES || echo no)"; }
expect() { echo "   EXPECT $1: $2 [$3]"; }
REF="plan and apply exit 2 (backup_covers_secret), no backup store created, the producer not run, nothing written; no secret value or secret path in the output"

echo "== A01-V validate (register recipe)"
expect A01-V "validate warns, exit 0" "MIG-R1 :105"
run a01-validate $S validate reg.yaml

echo "== A01-REG register of a sensitive command -> content of a non-sensitive file (secret not yet on the host)"
expect A01-REG "$REF; text, JSON and --verbose alike" "MIG-R1 :103, :98"
run a01-reg-plan $S plan reg.yaml -dd
run a01-reg-plan-json $S plan reg.yaml --format json
run a01-reg-plan-verbose $S plan reg.yaml --verbose
run a01-reg-apply $S apply reg.yaml -dd
run a01-reg-apply-json $S apply reg.yaml --format json
run a01-reg-apply-verbose $S apply reg.yaml --verbose
state A01-REG $W/ran-reg

echo "== A01-RES result of a sensitive command (resources.gen.changed) -> content of a non-sensitive file"
expect A01-RES "$REF" "MIG-R1 :103, :98"
run a01-res-plan $S plan res.yaml -dd
run a01-res-apply $S apply res.yaml -dd
run a01-res-apply-json $S apply res.yaml --format json
state A01-RES $W/ran-res

echo "== A01-EXIST the secret file already on the host (first apply, synthetic canary content)"
install -m 0600 $W/canary.txt $D/app/k; K0=$(stat -c '%i %s %Y %a %U:%G' $D/app/k); C0=$(sha256sum < $D/app/k)
expect A01-EXIST "$REF; the existing file unchanged" "MIG-R1 :98 (初回 apply、秘密が既にある)"
run a01-exist-plan $S plan reg.yaml -dd
run a01-exist-apply $S apply reg.yaml -dd
run a01-exist-apply-res $S apply res.yaml -dd
echo "   OBS A01-EXIST k unchanged: $([ "$(stat -c '%i %s %Y %a %U:%G' $D/app/k)" = "$K0" ] && [ "$(sha256sum < $D/app/k)" = "$C0" ] && echo yes || echo NO)"
echo "   OBS A01-EXIST producers ran: reg=$([ -e $W/ran-reg ] && echo YES || echo no) res=$([ -e $W/ran-res ] && echo YES || echo no); new backup run dirs: $(comm -13 $W/stores-before.txt <(stores) | wc -l)"
n=0; for d in $(comm -13 $W/stores-before.txt <(stores)); do grep -rqF -- "$(cat $W/canary.txt)" "$ST/$d" 2>/dev/null && n=$((n+1)); done
echo "   OBS A01-EXIST backup run dirs holding the canary: $n"
rm -f $D/app/k

echo "== A01-CTRL harness control: the same recipe with a non-sensitive producer (not a plan case)"
expect A01-CTRL "not refused: apply exit 0, the backup is taken as before (shows that the refusal depends on the sensitivity)" "src/restore_engine_tests.rs:518-522; MIG-R1 :101 (backup that covers no secret works as before)"
run a01-ctrl-apply $S apply ctrl.yaml -dd
state A01-CTRL $W/ran-ctrl
echo "A01_DONE $(ts)"
