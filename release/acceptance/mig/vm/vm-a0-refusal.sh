set -u; source /root/snmige/lib.sh; cd $W
# MIG-A0: refusal on an environment that is not measured (OD-PREP, 2026-12-09).
# Root in ONE disposable guest, release build, after vm-setup.sh (driver:
# run-mig-e2e.sh --steps a0). Synthetic data only; never prints a key, hash or
# file content. Every fixture this script creates is removed by its own trap.
#
# Plan: ADDENDUM-MIG-R1 §2.3 :44 (expected value), :7 and :10 (recorded as a
# "gate operation check", never PASS or N/A), :21 and :26 (refusal reasons).
# This script prints observations labelled with the case id and the expected
# text of the plan; the reviewer records the verdict with lib/acc_record.py.
# Its exit status is not a verdict.
#
# Product interfaces used (verified against src/main.rs of work/v1.18.0):
#   discover --secrets exclude|preview|encrypt        src/main.rs:204-207
#   discover --include-secret / --secret-purpose / --recipient / --secrets-output
#                                                     src/main.rs:209-235
#   discover --host/-u/-i/--known-hosts/--no-ssh-config (CONN, lib.sh)
#                                                     src/main.rs:175-190
#   discover --output                                 src/main.rs:194-197
#   plan / apply / audit RECIPE SELECTOR --inventory  src/main.rs:67-72, :1737-1766, ExecOpts :1022-1031
#   secrets encrypt - -o OUT -r RECIPIENT             src/main.rs:538, :670-686
# Refusal texts (for the expected values only, not used as a pass rule):
#   gate        src/collect.rs:214-251 ("<id> <major> on <arch> has not been
#               measured for this feature" / "... could not be determined"),
#               raised before any collection argv, src/collect.rs:1919-1933
#   fence       src/accounts.rs:2147-2165 (FENCE_MEASURED_OS, :421)
A0=/srv/${P}2e-a0; FU=${P}a0
INV=(--inventory $A0/hosts.yaml)
export SINTER_IDENTITY=$W/re.key
cleanup() {
  getent passwd $FU >/dev/null 2>&1 && { userdel -r $FU >/dev/null 2>&1; echo "   (trap) userdel $FU rc=$?"; }
  getent group $FU >/dev/null 2>&1 && groupdel $FU >/dev/null 2>&1
  rm -rf -- "$A0"
}
getent passwd $FU >/dev/null && { echo "ABORT: $FU exists before the test"; exit 3; }
[ -e $A0 ] && { echo "ABORT: $A0 exists before the test"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $A0
OSV=$( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ); ARCH=$(uname -m)
MAJOR=$(printf '%s' "${OSV#* }" | cut -d. -f1)
EXPECT_REASON="${OSV%% *} $MAJOR on $ARCH has not been measured for this feature"
echo "== MIG-A0 gate operation check (ADDENDUM-MIG-R1 :10: recorded as a gate operation check, not PASS or N/A)"
echo "   environment: $OSV $ARCH; binary: $(sha256sum $S | cut -c1-64)"
echo "   expected refusal reason (MIG-R1 :21): \"$EXPECT_REASON\""
echo "   or, when the facts cannot be read (MIG-R1 :26): \"... could not be determined\""
echo "   note: on an environment listed in COLLECT_MEASURED / FENCE_MEASURED_OS (src/collect.rs:209,"
echo "   src/accounts.rs:421; today rocky 10 aarch64 only) MIG-A0 does not apply"
cat > $A0/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $A0/hosts.yaml

# "Nothing was read" evidence: the product's own refusal text, plus the
# access time of the selected file. Method: the file's atime is set into the
# past; under relatime/strictatime any read updates it, so an unchanged atime
# means the file was not read. The method is checked on a control file first
# (method control, not a plan item). With noatime/nodiratime-only mounts that
# never update atime the observation is reported as not available.
MOPTS=$(findmnt -no OPTIONS -T $D 2>/dev/null)
ATIME_OK=1
case ",$MOPTS," in *,noatime,*) ATIME_OK=0;; esac
past() { touch -a -d '2000-01-01 00:00:00 UTC' -- "$1"; stat -c %X -- "$1"; }
if [ $ATIME_OK = 1 ]; then
  printf 'control\n' > $A0/control.txt
  c0=$(past $A0/control.txt); cat $A0/control.txt > /dev/null; c1=$(stat -c %X $A0/control.txt)
  echo "   atime method control (not a plan item): read updates atime: $([ "$c0" != "$c1" ] && echo yes || echo no)"
  [ "$c0" != "$c1" ] || ATIME_OK=0
fi
[ $ATIME_OK = 1 ] || echo "   atime observation not available on this mount (options: $MOPTS); the refusal text is the only evidence"
atime_case() { # NAME CMD...: runs CMD, then reports whether $D/app.conf was read
  local name=$1; shift; local a0 a1
  [ $ATIME_OK = 1 ] && a0=$(past $D/app.conf)
  "$@"
  if [ $ATIME_OK = 1 ]; then a1=$(stat -c %X $D/app.conf); echo "   $name: selected file read (atime changed): $([ "$a0" != "$a1" ] && echo YES || echo no)"; fi
}
reason() { # NAME: whether the output carries the expected reason text
  local f=$W/out-$1.txt
  echo "   $1: expected reason text present: $(tr -d '\r' < $f | grep -cF -- "$EXPECT_REASON") ; 'could not be determined': $(tr -d '\r' < $f | grep -c 'could not be determined') ; 'nothing was read': $(tr -d '\r' < $f | grep -c 'nothing was read')"
}
PRE=(--secret-purpose restore "${RCPT[@]}" --include-secret $D/app.conf)

echo "== A0-1 discover --secrets preview (expect: refused before any command; reason as above; nothing written)"
atime_case a0-preview col a0-preview --secrets preview "${PRE[@]}"
reason a0-preview
echo "   files written in $A0 by the case: $(find $A0 -newer $A0/hosts.yaml \( -name '*.age' -o -name '.sinter-*' -o -name '*.json' \) | wc -l)"

echo "== A0-2 discover --secrets encrypt (expect: refused before any command; reason as above; no artifact, no temp file)"
atime_case a0-encrypt col a0-encrypt --secrets encrypt "${PRE[@]}" --secrets-output $A0/a0-encrypt.age
reason a0-encrypt
echo "   artifact written: $(ls $A0/a0-encrypt.age* 2>/dev/null | wc -l) ; temp files: $(find $A0 -name '.sinter-tmp-*' | wc -l)"

# Expiry fence: a NEW synthetic user (never the connection account or uid 0,
# so only the platform precondition can refuse), hash encrypted from a pipe
# (never on disk in plaintext), identity = re.key.
fence_recipe() { # DIR EXTRA-YAML-LINES
  install -d -m 0700 $1/secrets
  openssl rand -hex 16 | openssl passwd -6 -stdin | $S secrets encrypt - -o $1/secrets/h.age -r "$(cat $W/re.pub)" > /dev/null 2>&1
  echo "   synthetic hash secret encrypted: rc=$? (ciphertext only; value never shown)"
  printf 'version: 1\nresources:\n  - id: %s\n    type: user\n    with:\n      name: %s\n      password_hash: { secret: secrets/h.age }\n%b' "$FU" "$FU" "$2" > $1/recipe.yaml
}
fence_run() { # NAME DIR
  local name=$1 dir=$2 ph
  for ph in plan apply; do
    $S $ph $dir/recipe.yaml snmige-src "${INV[@]}" -dd > $W/out-$name-$ph.txt 2>&1; echo "   $name $ph rc=$?"
    grep -iE 'measured|refus|password_locked|password_aging|summary|error' $W/out-$name-$ph.txt | head -6 | sed 's/^/   | /'
  done
  echo "   $name: user $FU exists after plan+apply: $(getent passwd $FU >/dev/null && echo YES || echo no)"
}
echo "== A0-3 expiry fence, password_locked (expect: plan and apply refused, account not created; MIG-R1 :7, :44)"
fence_recipe $A0/fence-locked '      password_locked: true\n'
fence_run a0-fence-locked $A0/fence-locked
echo "== A0-4 expiry fence, password_aging (expect: plan and apply refused, account not created; MIG-R1 :7, :44)"
fence_recipe $A0/fence-aging '      password_aging: { last_change: 20400, min_days: 0, max_days: 99999, warn_days: 7, inactive_days: null, expire_date: null }\n'
fence_run a0-fence-aging $A0/fence-aging

echo "== A0-5 ordinary plan / apply / audit (expect: not affected by the gate; MIG-R1 :44)"
install -d -m 0700 $A0/ordinary
printf 'version: 1\nresources:\n  - id: a0_ordinary\n    type: file\n    with:\n      path: %s\n      content: "snmige-a0 ordinary\\n"\n      owner: root\n      group: root\n      mode: "0644"\n' $A0/ordinary.txt > $A0/ordinary/recipe.yaml
for ph in plan apply audit; do
  dd=-dd; [ $ph = audit ] && dd=   # audit prints its status line without it
  $S $ph $A0/ordinary/recipe.yaml snmige-src "${INV[@]}" $dd > $W/out-a0-ordinary-$ph.txt 2>&1; echo "   $ph rc=$?"
  grep -vE '^\s*$' $W/out-a0-ordinary-$ph.txt | tail -3 | sed 's/^/   | /'
done
echo "   managed file present after apply: $([ -f $A0/ordinary.txt ] && echo yes || echo no)"

echo "== A0-6 discover --secrets exclude (expect: not affected; candidate written; MIG-R1 :44)"
$S discover "${CONN[@]}" --secrets exclude --output $A0/discover-exclude.yaml > $W/out-a0-discover-exclude.txt 2>&1 < /dev/null; echo "   rc=$?"
grep -iE 'measured|refus|error|wrote|written' $W/out-a0-discover-exclude.txt | head -4 | sed 's/^/   | /'
echo "   candidate written: $(ls $A0/discover-exclude.yaml 2>/dev/null | wc -l) ; provenance written: $(ls $A0/discover-exclude.yaml.discover.json 2>/dev/null | wc -l)"

echo "== canary (synthetic) in this step's outputs: $(cat $W/out-a0-*.txt | tr -d '\r' | grep -cF -- "$(cat $W/canary.txt)")"
cleanup; trap - EXIT
echo "   fixtures left: $(ls -d $A0 2>/dev/null | wc -l) user $FU: $(getent passwd $FU | wc -l)"
echo "A0_DONE"
