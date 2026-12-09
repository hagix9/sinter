set -u; source /root/snmige/lib.sh; cd $W
# SIGKILL residue of collection and restore-recipe (OD-PREP, 2026-12-09).
# Root in ONE disposable guest, after vm-setup.sh (driver: run-mig-e2e.sh
# --steps sigkill). Synthetic data only; never prints a key, hash or file
# content: residue is described by name, size, type and counts only. Every
# fixture, the residue included, is removed by its own trap after it is
# recorded.
#
# Plan: ADDENDUM-MIGCLOSE §3 :59 — required on at least rocky10 and
# ubuntu2604; residue is recorded and must match the documentation (residue
# that the documentation states is allowed). The reviewer compares the
# observations below with the DOCUMENTED lines and records the verdict with
# lib/acc_record.py; the exit status is not a verdict.
# Documented statements compared:
#   docs-site/src/content/docs/en/guides/migration.md:455-460 (both cases)
#   docs/design/v1.18.0/migration-collect-restore.md:699-707 (collection temp
#     file, ciphertext only) and :910-918 (restore staging directory)
#   src/restore_recipe.rs:859 RESIDUE_NOTE (printed by restore-recipe)
#
# Product interfaces (src/main.rs of work/v1.18.0):
#   discover --secrets encrypt ... --secrets-output   src/main.rs:204-235
#   secrets restore-recipe ... --output-dir           src/main.rs:582-652
# Names: collection temp file .sinter-tmp-<pid>-<nanos> beside the output
# (src/secrets_cli.rs:575); staging directory .sinter-restore-staging-<pid>-
# <nanos> beside --output-dir (src/restore_recipe.rs:854, :919-930).
#
# Kill point (the plan does not fix it; a choice for audit): the run is
# polled every 0.05 s and sent SIGKILL as soon as the temp file (collection)
# or the staging directory (restore-recipe) holds at least KILL_AT bytes, so
# the residue contains streamed data rather than only a header. The 16 MiB
# synthetic file of vm-setup.sh makes the stream long enough. If the run ends
# before that point, the case is reported as "kill point not reached" (not a
# PASS) with the run's exit code. Child processes of the killed sinter are
# then terminated (task-owned) and listed.
K=/srv/${P}2e-kill; KILL_AT=1048576
cleanup() {
  for p in $(pgrep -f -- "$K/" 2>/dev/null); do kill -TERM "$p" 2>/dev/null; done
  rm -rf -- "$K"
}
[ -e $K ] && { echo "ABORT: $K exists before the test"; exit 3; }
trap cleanup EXIT
mkdir -m 0700 $K
cat > $K/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
chmod 0600 $K/hosts.yaml
CAN=$(cat $W/canary.txt); H=$(getent -s files shadow ${P}u1 | cut -d: -f2)
echo "== SIGKILL residue ($( . /etc/os-release; printf '%s %s' "$ID" "$VERSION_ID" ) $(uname -m)); kill point: >= $KILL_AT bytes streamed"
# size of a file or of a directory tree, in bytes
bytes() { if [ -d "$1" ]; then du -sb -- "$1" 2>/dev/null | cut -f1; else stat -c %s -- "$1" 2>/dev/null || echo 0; fi; }
# killrun NAME PATTERN: wait for the residue PATTERN in $K, SIGKILL sinter at KILL_AT
killrun() {
  local name=$1 pat=$2 pid r t=0 kids
  pid=$(pgrep -n -f -- "$K/$name" | while read -r p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sinter ] && echo $p; done | tail -1)
  while [ $t -lt 6000 ]; do   # at most 300 s
    [ -z "$pid" ] && pid=$(pgrep -f -- "$K/$name" | while read -r p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sinter ] && echo $p; done | tail -1)
    r=$(find $K -maxdepth 1 -name "$pat" 2>/dev/null | head -1)
    if [ -n "$r" ] && [ -n "$pid" ] && [ "$(bytes "$r")" -ge $KILL_AT ]; then
      kids=$(pgrep -P "$pid" | tr '\n' ' ')
      kill -KILL "$pid"; echo "   $name: SIGKILL sent at $(bytes "$r") bytes in ${r##*/}"
      for c in $kids; do kill -TERM "$c" 2>/dev/null && echo "   $name: child $(cat /proc/$c/comm 2>/dev/null || echo exited) terminated"; done
      return 0
    fi
    [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null && { echo "   $name: kill point not reached (the run ended first)"; return 1; }
    sleep 0.05; t=$((t+1))
  done
  echo "   $name: kill point not reached within 300 s"; return 1
}
# describe PATH: name, type, size, content class; counts only
describe() {
  local r=$1 f
  [ -e "$r" ] || return 0
  find "$r" | sort | while read -r f; do
    if [ -d "$f" ]; then echo "     dir  ${f#$K/} mode $(stat -c %a "$f")"; continue; fi
    local cls
    if [ "$(head -c 21 "$f" 2>/dev/null)" = "age-encryption.org/v1" ]; then cls="age ciphertext (header present)"
    elif [ ! -s "$f" ]; then cls="empty"
    elif LC_ALL=C grep -qI . "$f" 2>/dev/null; then cls="text (plaintext; metadata expected only)"
    else cls="binary without an age header"; fi
    echo "     file ${f#$K/} mode $(stat -c %a "$f") size $(stat -c %s "$f") class: $cls"
    echo "          canary: $(grep -caF -- "$CAN" "$f") ; ${P}u1 hash: $( [ -n "$H" ] && grep -caF -- "$H" "$f" || echo n/a ) ; private-key header: $(grep -ca -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY' "$f") ; age secret key: $(grep -ca 'AGE-SECRET-KEY-1' "$f")"
  done
}
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")

echo "== K-1 SIGKILL during collection (discover --secrets encrypt)"
echo "   DOCUMENTED: a killed collection can leave a .sinter-tmp-… file holding only ciphertext (migration.md:457-460); \"ciphertext only (… possibly truncated …)\", never deleted automatically (design :701-707)"
cmd="$S discover $(printf '%q ' "${CONN[@]}" "${PRE[@]}") --include-secret $D/big-16MiB.bin --include-secret $D/app.conf --secrets-output $K/col-kill.age; echo SINTER_EXIT=\$?"
( printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-kill-col.txt 2>&1 ) & BG=$!
killrun col-kill.age '.sinter-tmp-*'; wait $BG 2>/dev/null
tr -d '\r' < $W/out-kill-col.txt | grep -E 'SINTER_EXIT|sinter:|refused|measured' | head -4 | sed 's/^/   | /'
echo "   artifact published: $(ls $K/col-kill.age 2>/dev/null | wc -l) ; temp files: $(find $K -maxdepth 1 -name '.sinter-tmp-*' | wc -l)"
for r in $(find $K -maxdepth 1 -name '.sinter-tmp-*'); do describe "$r"; done

echo "== K-2 SIGKILL during secrets restore-recipe"
echo "   DOCUMENTED: a killed restore-recipe can leave a .sinter-restore-staging-… directory holding ciphertext and plaintext metadata (paths, owners, modes, user names, uids, lock and aging values), never secret content or hashes (migration.md:455-460; design :910-918; RESIDUE_NOTE src/restore_recipe.rs:859)"
LINES_MAX=6 col kill-src "${PRE[@]}" --include-secret $D/big-16MiB.bin --include-secret $D/app.conf --include-password-hash ${P}u1 --secrets-output $K/src.age
SHA=$(tr -d '\r' < $W/out-kill-src.txt | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1)
if [ -z "$SHA" ]; then
  echo "   no input artifact: K-2 not run (record NOT VERIFIED; on a release build of an unmeasured OS the gate refuses collection)"
else
  $S secrets restore-recipe $K/src.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $SHA --output-dir $K/rr-kill > $W/out-kill-rr.txt 2>&1 & BG=$!
  killrun rr-kill '.sinter-restore-staging-*'; wait $BG 2>/dev/null; echo "   restore-recipe exit status: $?"
  grep -E 'sinter:|staging|remove' $W/out-kill-rr.txt | head -4 | sed 's/^/   | /'
  echo "   output dir published: $(ls -d $K/rr-kill 2>/dev/null | wc -l) ; staging dirs: $(find $K -maxdepth 1 -name '.sinter-restore-staging-*' | wc -l)"
  for r in $(find $K -maxdepth 1 -name '.sinter-restore-staging-*'); do describe "$r"; done
fi

echo "== residue outside $K (names only)"
echo "   .sinter-* under /tmp /var/tmp /root/snmige /srv (outside $K): $(find /tmp /var/tmp /root/snmige /srv -xdev -name '.sinter-*' 2>/dev/null | grep -v "^$K/" | wc -l)"
hits=$(grep -rlF -- "$CAN" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v -e '^/root/snmige/canary.txt$' -e '^/var/tmp/snmige2e-build/')
echo "   canary in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
echo "   canary in this step's outputs: $(cat $W/out-kill-*.txt | tr -d '\r' | grep -cF -- "$CAN")"
unset CAN H
echo "   sinter processes left: $(pgrep -x sinter | wc -l)"
cleanup; trap - EXIT
echo "   residue removed after recording: fixtures left $(ls -d $K 2>/dev/null | wc -l)"
echo "SIGKILL_DONE"
