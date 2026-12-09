set -u; source /root/snmige/lib.sh; cd $W
# MIG-R1 real-host cases (Owner instruction #6 §13). Root in the VM, after the
# MIG-E steps (needs hosts.yaml, r3/hk.age, r3/ssh-file.age, r3/tree.age and
# rr-hk/restore.yaml). Synthetic data only; never prints a key, hash or file
# content. Every fixture this script creates is removed by its own trap.
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
R1=/srv/${P}2e-r1; DROPIN=/etc/ssh/sshd_config.d/99-snmige-r1.conf; DER=/etc/ssh/snmige-r1-test.der
AL=/etc/sinter/discover-recipients; ALB=$W/allow-list.r1-backup
FP=$(awk '{print $3}' $W/hostkey.txt)
sha_of() { tr -d '\r' < "$1" | sed -n 's/.*ciphertext sha256 \([0-9a-f]\{64\}\)).*/\1/p' | head -1; }
etcssh() { find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | cut -c1-64; }
sshdT() { /usr/sbin/sshd -T 2>/dev/null | grep '^hostkey ' | sort; }
mainpid() { systemctl show -p MainPID --value $SSHD_UNIT; }  # OD-PREP: sshd (EL) / ssh (Ubuntu), lib.sh
cleanup() {
  umount /etc/machine-id 2>/dev/null
  [ -f $ALB ] && { cp -p $ALB $AL; rm -f $ALB; }
  rm -f $DROPIN $DER; rm -rf $R1
}
trap cleanup EXIT
E0=$(etcssh); T0=$(sshdT | sha256sum | cut -c1-16); PID0=$(mainpid)
echo "   before: /etc/ssh tree ${E0:0:16} sshd -T hostkeys $T0 sshd MainPID recorded"
mkdir -m 0700 $R1
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")

echo "== R1-01 --allow-private-keys over a non-root login without --sudo (expect refusal, nothing read)"
CONN_NS=(--host localhost -u $SU -i $W/ctl_key --known-hosts $W/kh --no-ssh-config)
cmd="$S discover $(printf '%q ' "${CONN_NS[@]}" "${PRE[@]}") --allow-private-keys --include-secret /home/$SU/.ssh/authorized_keys --secrets-output $R1/r1-01.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-01.txt 2>&1
tr -d '\r' < $W/out-r1-01.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'SINTER_EXIT|root login|sshd|sinter:' | head -4 | sed 's/^/   | /'
echo "   artifact written: $(ls $R1/r1-01.age 2>/dev/null | wc -l)"

echo "== R1-02 recipient allow-list (expect 2 each, nothing read or decrypted)"
cp -p $AL $ALB
TSHA=$(cat $W/r3/tree.sha)
rm -f $AL
echo "-- R1-02a unset: collection without keys or hashes"
nocol r1-02a "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02a.age
echo "   artifact written: $(ls $R1/r1-02a.age 2>/dev/null | wc -l)"
echo "-- R1-02b unset: restore-recipe"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $R1/rr-02b --recipient "$(cat $W/re.pub)" --expect-sha256 $TSHA 2>&1 | sed 's/^/   | /' | head -3; echo "   rc=${PIPESTATUS[0]} dir written: $(ls -d $R1/rr-02b 2>/dev/null | wc -l)"
echo "-- R1-02c empty file"
: > $AL; chown root:root $AL; chmod 0644 $AL
nocol r1-02c "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02c.age
echo "-- R1-02d partial: only one of two recipients listed"
$S secrets keygen -o $R1/stranger.key 2>/dev/null
printf '# sinter-synthetic-test\n%s\n' "$(cat $W/col.pub)" > $AL
nocol r1-02d --secrets encrypt --secret-purpose restore "${RCPT[@]}" --recipient "$($S secrets keygen -y $R1/stranger.key)" --include-secret $D/app.conf --secrets-output $R1/r1-02d.age
echo "-- R1-02e group-writable file (unsafe)"
cp -p $ALB $AL; chmod 0664 $AL
nocol r1-02e "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02e.age
cp -p $ALB $AL; rm -f $ALB
echo "   artifacts written in R1-02: $(ls $R1/*.age 2>/dev/null | wc -l)"
echo "-- R1-02f valid file restored: collection of the same file (expect 0)"
LINES_MAX=4 col r1-02f "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02f.age

echo "== R1-03 custom HostKey outside /etc/ssh (drop-in on disk only; sshd is not reloaded)"
install -d -m 0700 $R1/hk
ssh-keygen -q -t ed25519 -N '' -C sinter-synthetic-test -f $R1/hk/test_host_ed25519_key
printf '# sinter-synthetic-test\nHostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey %s\n' $R1/hk/test_host_ed25519_key > $DROPIN; chmod 0600 $DROPIN
echo "   sshd -T now lists the custom key: $(/usr/sbin/sshd -T 2>/dev/null | grep -c "^hostkey $R1/hk/test_host_ed25519_key$")"
echo "-- R1-03a --allow-private-keys only (expect refusal: host identity needs --allow-host-keys)"
LINES_MAX=6 col r1-03a "${PRE[@]}" --allow-private-keys --include-secret $R1/hk/test_host_ed25519_key --secrets-output $R1/r1-03a.age
echo "   artifact written: $(ls $R1/r1-03a.age 2>/dev/null | wc -l)"
echo "-- R1-03b the same key inside a selected directory (expect it left out as a host key)"
LINES_MAX=0 col r1-03b "${PRE[@]}" --allow-private-keys --include-secret $R1/hk --secrets-output $R1/r1-03b.age
tr -d '\r' < $W/out-r1-03b.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'test_host_ed25519_key|SINTER_EXIT|excluded' | head -6 | sed 's/^/   | /'
if [ -f $R1/r1-03b.age ]; then
  $S secrets inspect $R1/r1-03b.age --identity $W/col.key --format json 2>/dev/null | grep -o '"path": *"[^"]*test_host_ed25519_key[^"]*"' | sed 's/^/   in artifact: /'
  echo "   (no line above = the custom host key is not in the artifact)"
fi
rm -f $DROPIN
echo "   drop-in removed; sshd -T hostkeys back: $([ "$(sshdT | sha256sum | cut -c1-16)" = "$T0" ] && echo yes || echo NO)"

echo "== R1-04 DER private key under /etc/ssh (expect a host identity: refused with --allow-private-keys only)"
openssl genpkey -algorithm ed25519 -outform DER -out $DER 2>/dev/null; chmod 0600 $DER
LINES_MAX=6 col r1-04 "${PRE[@]}" --allow-private-keys --include-secret $DER --secrets-output $R1/r1-04.age
echo "   artifact written: $(ls $R1/r1-04.age 2>/dev/null | wc -l)"
# regression observability (added 2026-12-07 after round 1: rc 4 with an artifact; output lines only, no content)
tr -d '\r' < $W/out-r1-04.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'entries by class|^ +[a-z_]+: [0-9]+$|permissions:|excluded|refused|failed|PARTIAL|partial|snmige-r1-test|SINTER_EXIT' | head -14 | sed 's/^/   | /'
if [ -f $R1/r1-04.age ]; then
  $S secrets inspect $R1/r1-04.age --identity $W/col.key --format json 2>/dev/null | grep -o '"artifact_status": *"[^"]*"\|"path": *"[^"]*snmige-r1-test[^"]*"\|"class": *"[^"]*"' | sort | uniq -c | sed 's/^/   in artifact: /'
  echo "   (no path line above = the DER key is not in the artifact)"
fi
rm -f $DER

echo "== R1-05 a user key mapped onto a host-identity path (expect the entry not restored)"
SSHA=$(sha_of $W/out-ssh-file.txt)
for extra in "" "--allow-host-keys --confirm-source-host-key $FP"; do
  out=$R1/rr-05-$( [ -z "$extra" ] && echo a || echo b )
  $S secrets restore-recipe $W/r3/ssh-file.age --identity $W/col.key --target-host snmige-src --output-dir $out --recipient "$(cat $W/re.pub)" --expect-sha256 $SSHA --allow-private-keys $extra --map-path /home/${P}u1/.ssh/id_ed25519=/etc/ssh/ssh_host_ed25519_key > $out.log 2>&1
  echo "-- R1-05 ${extra:-(no host-key permission)}: rc=$?"
  grep -E 'not restored|refused|entries|sinter:' $out.log | head -4 | sed 's/^/   | /'
  echo "   recipe writes /etc/ssh/ssh_host_ed25519_key: $(grep -s -c 'path: /etc/ssh/ssh_host_ed25519_key' $out/restore.yaml || true)"
  grep -o '"refused": *"[^"]*"' $out/restore-report.json 2>/dev/null | sort | uniq -c | sed 's/^/   report /'
done

echo "== R1-06 /etc/machine-id unreadable as a machine id (empty file bind-mounted)"
: > $R1/empty-machine-id; chmod 0444 $R1/empty-machine-id
if [ $IS_EL = 1 ]; then chcon --reference=/etc/machine-id $R1/empty-machine-id; else selinux_na "chcon --reference=/etc/machine-id (empty machine-id)"; fi
mount --bind $R1/empty-machine-id /etc/machine-id; echo "   bind mount rc=$?"
echo "-- R1-06a host-key collection (expect refusal before any file is read)"
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $R1/r1-06a.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-06a.txt 2>&1
tr -d '\r' < $W/out-r1-06a.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'SINTER_EXIT|machine-id|sinter:' | head -4 | sed 's/^/   | /'
echo "   artifact written: $(ls $R1/r1-06a.age 2>/dev/null | wc -l)"
echo "-- R1-06b same-host plan (expect refusal: machine_id unavailable)"
$S plan $W/rr-hk/restore.yaml snmige-src "${INV[@]}" > $W/out-r1-06b.txt 2>&1; echo "   plan rc=$?"
grep -E 'machine_id|unavailable|summary' $W/out-r1-06b.txt | head -3 | sed 's/^/   | /'
umount /etc/machine-id; echo "   umount rc=$? machine-id mounts now: $(findmnt -n /etc/machine-id | wc -l)"

echo "== R1-07 rebuilt-host recovery recipe"
# regression fix (2026-12-07): vm-hk-run.sh (05d, which runs before this step) re-collects the host key into
# $W/hk.age and overwrites out-hk.txt, so the sha in out-hk.txt belongs to $W/hk.age, not to $W/r3/hk.age.
HKSHA=$(sha_of $W/out-hk.txt)
OTHER=$(ssh-keygen -lf $R1/hk/test_host_ed25519_key.pub -E sha256 | awk '{print $2}')
RR=(secrets restore-recipe $W/hk.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $HKSHA --allow-private-keys --allow-host-keys --confirm-source-host-key $FP)
echo "-- R1-07a recovery key equal to the recorded key (expect 2)"
$S "${RR[@]}" --rebuilt-host-recovery $FP --output-dir $R1/rr-07a 2>&1 | head -2 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "-- R1-07b recovery on an artifact without host identity (expect 2)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $TSHA --rebuilt-host-recovery $OTHER --output-dir $R1/rr-07b 2>&1 | head -2 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "-- R1-07c recovery pinned to another (synthetic) key: recipe written (expect 0)"
$S "${RR[@]}" --rebuilt-host-recovery $OTHER --output-dir $R1/rr-07c > $R1/rr-07c.log 2>&1; echo "   rc=$?"
grep -E '^# REBUILT-HOST|machine_id|recovery|target_ssh_host_key_sha256' $R1/rr-07c/restore.yaml | head -6 | sed 's/^/   > /'
grep -o '"host_identity_path": *"[^"]*"' $R1/rr-07c/restore-report.json | sed 's/^/   report /'
echo "-- R1-07d plan of that recipe on this host (its key is the source key): expect a WARNING line"
$S plan $R1/rr-07c/restore.yaml snmige-src "${INV[@]}" > $W/out-r1-07d.txt 2>&1; echo "   plan rc=$?"
grep -E 'WARNING|rebuilt-host|summary' $W/out-r1-07d.txt | head -3 | sed 's/^/   | /'
# regression observability (added 2026-12-07 after round 1: no WARNING line matched): case-insensitive
grep -iE 'warn|rebuilt|recovery|machine_id|source host' $W/out-r1-07d.txt | head -6 | sed 's/^/   i| /'
echo "   (a host whose key is neither: covered by unit tests; a real rebuilt host is a formal acceptance condition)"

echo "== after"
echo "   /etc/ssh unchanged: $([ "$(etcssh)" = "$E0" ] && echo yes || echo NO)"
echo "   sshd -T hostkeys unchanged: $([ "$(sshdT | sha256sum | cut -c1-16)" = "$T0" ] && echo yes || echo NO)"
echo "   sshd MainPID unchanged: $([ "$(mainpid)" = "$PID0" ] && echo yes || echo NO)"
cleanup; trap - EXIT
echo "   allow-list restored: $(cmp -s <(sed -n 2p $AL) $W/col.pub && echo yes || echo NO) fixtures left: $(ls -d $R1 $DROPIN $DER 2>/dev/null | wc -l)"
