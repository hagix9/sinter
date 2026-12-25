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
RELOADED=0
cleanup() {
  umount /etc/machine-id 2>/dev/null
  [ -f $ALB ] && { cp -p $ALB $AL; rm -f $ALB; }
  rm -f $DROPIN $DER
  # b2 kit change (R1-03 (i)): a drop-in that was loaded by a reload is removed and sshd reloaded again
  [ "$RELOADED" = 1 ] && { systemctl reload $SSHD_UNIT; RELOADED=0; sleep 2; }
  rm -rf $R1
}
trap cleanup EXIT
E0=$(etcssh); T0=$(sshdT | sha256sum | cut -c1-16); PID0=$(mainpid)
echo "   before: /etc/ssh tree ${E0:0:16} sshd -T hostkeys $T0 sshd MainPID recorded"
mkdir -m 0700 $R1
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")

echo "== R1-01a --allow-private-keys over a non-root login without --sudo, encrypt (expect refusal, nothing read; Owner #70 §3 R101)"
CONN_NS=(--host localhost -u $SU -i $W/ctl_key --known-hosts $W/kh --no-ssh-config)
cmd="$S discover $(printf '%q ' "${CONN_NS[@]}" "${PRE[@]}") --allow-private-keys --include-secret /home/$SU/.ssh/authorized_keys --secrets-output $R1/r1-01.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-01.txt 2>&1
show_out $W/out-r1-01.txt
echo "   artifact written: $(ls $R1/r1-01.age 2>/dev/null | wc -l)"
echo "   OBS R1-01a confirmation prompt reached: $(grep -c 'Type yes to continue' $W/out-r1-01.txt)"
echo "   EXPECT R1-01a: refused (exit 3 or 4), 'nothing was read', no artifact [ADDENDUM-MIG-R1 :46; Owner #70 §3 R101]"
echo "== R1-01b the root check itself: preview (no recording check, no artifact) over the same non-root login"
# collect.rs: the recording check runs for --secrets encrypt only; preview reaches the
# --allow-private-keys root check (sshd -T HostKey set) directly. Preview writes nothing.
timeout -k 10 600 $S discover "${CONN_NS[@]}" --secrets preview --secret-purpose restore --allow-private-keys --include-secret /home/$SU/.ssh/authorized_keys > $W/out-r1-01b.txt 2>&1 < /dev/null; echo "-- case r1-01b: rc=$?"
show_out $W/out-r1-01b.txt
echo "   OBS R1-01b root-check reason lines: $(grep -c 'needs a root login or --sudo' $W/out-r1-01b.txt)"
echo "   EXPECT R1-01b: refused (exit 4), reason names the root login / --sudo and the sshd HostKey set, nothing read [ADDENDUM-MIG-R1 :46]"

echo "== R1-02 recipient allow-list (expect 2 each, nothing read or decrypted)"
cp -p $AL $ALB
TSHA=$(cat $W/r3/tree.sha)
rm -f $AL
echo "-- R1-02a unset: collection without keys or hashes"
M=$(sshd_mark); nocol r1-02a "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02a.age
echo "   artifact written: $(ls $R1/r1-02a.age 2>/dev/null | wc -l)"; echo "   OBS r1-02a sshd logins during the case: $(sshd_accepts $M)"
echo "-- R1-02b unset: restore-recipe"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $R1/rr-02b --recipient "$(cat $W/re.pub)" --expect-sha256 $TSHA 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]} dir written: $(ls -d $R1/rr-02b 2>/dev/null | wc -l)"
echo "-- R1-02c empty file"
: > $AL; chown root:root $AL; chmod 0644 $AL
M=$(sshd_mark); nocol r1-02c "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02c.age
art r1-02c $R1/r1-02c.age; echo "   OBS r1-02c sshd logins during the case: $(sshd_accepts $M)"
echo "-- A12-RR-EMPTY restore-recipe with the empty allow-list (Owner #70 §9 H; expect 2, nothing decrypted)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $R1/rr-a12-empty --recipient "$(cat $W/re.pub)" --expect-sha256 $TSHA > $W/out-a12-empty.txt 2>&1; echo "-- case a12-rr-empty: rc=$?"
show_out $W/out-a12-empty.txt; art a12-rr-empty $R1/rr-a12-empty
echo "   OBS a12-rr-empty staging left: $(ls -d $R1/.sinter-restore-staging-* 2>/dev/null | wc -l)"
echo "-- R1-02d partial: only one of two recipients listed"
$S secrets keygen -o $R1/stranger.key 2>/dev/null
printf '# sinter-synthetic-test\n%s\n' "$(cat $W/col.pub)" > $AL
M=$(sshd_mark); nocol r1-02d --secrets encrypt --secret-purpose restore "${RCPT[@]}" --recipient "$($S secrets keygen -y $R1/stranger.key)" --include-secret $D/app.conf --secrets-output $R1/r1-02d.age
art r1-02d $R1/r1-02d.age; echo "   OBS r1-02d sshd logins during the case: $(sshd_accepts $M)"
echo "-- A12-RR-PARTIAL restore-recipe, two recipients, only the first listed (expect 2, nothing decrypted)"
printf '# sinter-synthetic-test\n%s\n' "$(cat $W/re.pub)" > $AL
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --output-dir $R1/rr-a12-partial --recipient "$(cat $W/re.pub)" --recipient "$($S secrets keygen -y $R1/stranger.key)" --expect-sha256 $TSHA > $W/out-a12-partial.txt 2>&1; echo "-- case a12-rr-partial: rc=$?"
show_out $W/out-a12-partial.txt; art a12-rr-partial $R1/rr-a12-partial
echo "   OBS a12-rr-partial staging left: $(ls -d $R1/.sinter-restore-staging-* 2>/dev/null | wc -l)"
echo "   EXPECT A12: collection and restore-recipe both refuse (exit 2) and read or decrypt nothing, for unset, empty, unlisted and partly listed recipients [ADDENDUM-MIG-R1 :50]"
echo "-- R1-02e group-writable file (unsafe)"
cp -p $ALB $AL; chmod 0664 $AL
M=$(sshd_mark); nocol r1-02e "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02e.age
art r1-02e $R1/r1-02e.age; echo "   OBS r1-02e sshd logins during the case: $(sshd_accepts $M)"
cp -p $ALB $AL; rm -f $ALB
echo "   artifacts written in R1-02: $(ls $R1/*.age 2>/dev/null | wc -l)"
echo "-- R1-02f valid file restored: collection of the same file (expect 0)"
col r1-02f "${PRE[@]}" --include-secret $D/app.conf --secrets-output $R1/r1-02f.age
art r1-02f $R1/r1-02f.age; insp r1-02f $R1/r1-02f.age

echo "== R1-03 custom HostKey outside /etc/ssh, OFFERED by the daemon (b2 kit change, REMEASURE-PLAN-R10-X86_64 §1 R1-03 (i): drop-in + sshd reload; the un-reloaded refusal is (ii) = case K-M of the task-local k-step)"
# old (batch 1): drop-in on disk only, sshd NOT reloaded, custom ed25519 key next to the stock ed25519 key. With the
# V19-MIG-14 keyscan check that state is refused before classification ("1 configured but not offered"), so the
# classification purpose of R1-03 could not be observed. New: the custom key is an ECDSA key that REPLACES the stock
# ECDSA HostKey in the drop-in (one key per type, so the daemon can offer it) and sshd is reloaded; the stock ed25519
# key, pinned by every connection of the kit and of the driver, stays served. The ed25519 test key is still generated
# because R1-07 uses its fingerprint as "another key".
install -d -m 0700 $R1/hk
ssh-keygen -q -t ed25519 -N '' -C sinter-synthetic-test -f $R1/hk/test_host_ed25519_key
ssh-keygen -q -t ecdsa -N '' -C sinter-synthetic-test -f $R1/hk/test_host_ecdsa_key
CK=$R1/hk/test_host_ecdsa_key
if [ $IS_EL = 1 ] && [ "$(getenforce 2>/dev/null)" != Disabled ]; then chcon -t sshd_key_t $CK $CK.pub; echo "   chcon sshd_key_t on the custom key rc=$?"; fi
printf '# sinter-synthetic-test\nHostKey /etc/ssh/ssh_host_rsa_key\nHostKey %s\nHostKey /etc/ssh/ssh_host_ed25519_key\n' $CK > $DROPIN; chmod 0600 $DROPIN
/usr/sbin/sshd -t > $W/r103-sshd-t.txt 2>&1; echo "   sshd -t with the drop-in rc=$? ($(wc -l < $W/r103-sshd-t.txt) lines)"
RL0=$(date +%s); sleep 1
systemctl reload $SSHD_UNIT; echo "   systemctl reload $SSHD_UNIT rc=$?"; RELOADED=1; sleep 3
echo "   sshd -T now lists the custom key: $(/usr/sbin/sshd -T 2>/dev/null | grep -c "^hostkey $CK$") stock ecdsa listed: $(/usr/sbin/sshd -T 2>/dev/null | grep -c '^hostkey /etc/ssh/ssh_host_ecdsa_key$')"
echo "   OBS R1-03 sshd journal since the reload: host-key load errors: $(journalctl -u $SSHD_UNIT --since "@$RL0" -o cat 2>/dev/null | grep -ciE 'could not load host key|unable to load host key|no hostkeys available') ; lines: $(journalctl -u $SSHD_UNIT --since "@$RL0" -o cat 2>/dev/null | wc -l)"
echo "   sshd MainPID after reload unchanged: $([ "$(mainpid)" = "$PID0" ] && echo yes || echo NO)"
echo "-- R1-03a --allow-private-keys only (expect refusal: host identity needs --allow-host-keys)"
col r1-03a "${PRE[@]}" --allow-private-keys --include-secret $CK --secrets-output $R1/r1-03a.age
echo "   artifact written: $(ls $R1/r1-03a.age 2>/dev/null | wc -l)"
echo "   OBS R1-03a keyscan refusal text: $(tr -d '\r' < $W/out-r1-03a.txt | grep -c 'could not be confirmed')"
echo "   EXPECT R1-03a: refused (rc 4) with the host-identity reason (needs --allow-host-keys), not a keyscan refusal; no artifact [REMEASURE-PLAN §1 R1-03 (i)]"
echo "-- R1-03b the same key inside a selected directory (expect it left out as a host key)"
col r1-03b "${PRE[@]}" --allow-private-keys --include-secret $R1/hk --secrets-output $R1/r1-03b.age
echo "   (full output above)"
echo "   OBS R1-03b keyscan refusal text: $(tr -d '\r' < $W/out-r1-03b.txt | grep -c 'could not be confirmed')"
if [ -f $R1/r1-03b.age ]; then
  $S secrets inspect $R1/r1-03b.age --identity $W/col.key --format json 2>/dev/null | grep -o '"path": *"[^"]*test_host_ecdsa_key[^"]*"' | sed 's/^/   in artifact: /'
  echo "   (no line above = the custom host key is not in the artifact)"
fi
echo "   EXPECT R1-03b: the custom HostKey is left out as a host key (not in the artifact); no keyscan refusal [REMEASURE-PLAN §1 R1-03 (i)]"
echo "-- R1-03P positive control (#70 run c70 review): the custom HostKey collected with --allow-private-keys --allow-host-keys under the inventory label; the class must read host_identity"
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret $CK --secrets-output $R1/r1-03p.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-03p.txt 2>&1
echo "-- case r1-03p: rc=$(tr -d '\r' < $W/out-r1-03p.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)"
show_out $W/out-r1-03p.txt; art r1-03p $R1/r1-03p.age; insp r1-03p $R1/r1-03p.age
echo "   EXPECT R1-03P: the custom HostKey (listed by sshd -T and offered by the reloaded daemon) is collected and classed host_identity, the reason R1-03a/b refuse it without --allow-host-keys [ADDENDUM-MIG-R1 :47(a); REMEASURE-PLAN §1 R1-03 (i)]"
rm -f $DROPIN
/usr/sbin/sshd -t > $W/r103-sshd-t2.txt 2>&1; echo "   drop-in removed; sshd -t rc=$? ($(wc -l < $W/r103-sshd-t2.txt) lines)"
systemctl reload $SSHD_UNIT; echo "   systemctl reload $SSHD_UNIT rc=$?"; RELOADED=0; sleep 3
echo "   drop-in removed; sshd -T hostkeys back: $([ "$(sshdT | sha256sum | cut -c1-16)" = "$T0" ] && echo yes || echo NO)"
echo "   sshd MainPID after the second reload unchanged: $([ "$(mainpid)" = "$PID0" ] && echo yes || echo NO)"
KS_LAST=$(date +%s)

echo "== R1-04 DER private key under /etc/ssh (expect a host identity: refused with --allow-private-keys only)"
openssl genpkey -algorithm ed25519 -outform DER -out $DER 2>/dev/null; chmod 0600 $DER
col r1-04 "${PRE[@]}" --allow-private-keys --include-secret $DER --secrets-output $R1/r1-04.age
echo "   artifact written: $(ls $R1/r1-04.age 2>/dev/null | wc -l)"
# regression observability (added 2026-12-07 after round 1: rc 4 with an artifact; output lines only, no content)
echo "   (full output above)"
if [ -f $R1/r1-04.age ]; then
  $S secrets inspect $R1/r1-04.age --identity $W/col.key --format json 2>/dev/null | grep -o '"artifact_status": *"[^"]*"\|"path": *"[^"]*snmige-r1-test[^"]*"\|"class": *"[^"]*"' | sort | uniq -c | sed 's/^/   in artifact: /'
  echo "   (no path line above = the DER key is not in the artifact)"
fi
echo "== R1-04P positive control (Owner #70 §9 A): the same DER key and u1's user key, collected with --allow-private-keys --allow-host-keys under the inventory label (restore purpose)"
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret $DER --include-secret /home/${P}u1/.ssh/id_ed25519 --secrets-output $R1/r1-04p.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-04p.txt 2>&1
echo "-- case r1-04p: rc=$(tr -d '\r' < $W/out-r1-04p.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)"
show_out $W/out-r1-04p.txt; art r1-04p $R1/r1-04p.age; insp r1-04p $R1/r1-04p.age
echo "   EXPECT R1-04P: the DER key under /etc/ssh is classed as a host identity (not a plain private key) [ADDENDUM-MIG-R1 :47(b); MIGD :1548-1549]"
echo "== R1-05b the mapping branch: a user key collected WITH host-key permission, mapped onto /etc/ssh/ssh_host_ed25519_key"
P4SHA=$(sha_of $W/out-r1-04p.txt)
$S secrets restore-recipe $R1/r1-04p.age --identity $W/col.key --target-host snmige-src --output-dir $R1/rr-05b --recipient "$(cat $W/re.pub)" --expect-sha256 "$P4SHA" --allow-private-keys --allow-host-keys --confirm-source-host-key $FP --map-path /home/${P}u1/.ssh/id_ed25519=/etc/ssh/ssh_host_ed25519_key > $W/out-r1-05b.txt 2>&1; echo "-- case r1-05b: rc=$?"
show_out $W/out-r1-05b.txt
echo "   OBS R1-05b recipe writes /etc/ssh/ssh_host_ed25519_key: $(grep -s -c 'path: .*/etc/ssh/ssh_host_ed25519_key' $R1/rr-05b/restore.yaml || true)"
grep -o '"path": *"[^"]*"\|"refused": *"[^"]*"' $R1/rr-05b/restore-report.json 2>/dev/null | sed 's/^/   OBS R1-05b report> /'
echo "   EXPECT R1-05b: the mapped entry is not restored, reason host_identity_remapped (restore_recipe.rs drop_reason) [ADDENDUM-MIG-R1 :47(c)]"
rm -f $DER

echo "== R1-05 a user key mapped onto a host-identity path (expect the entry not restored)"
SSHA=$(sha_of $W/out-ssh-file.txt)
for extra in "" "--allow-host-keys --confirm-source-host-key $FP"; do
  out=$R1/rr-05-$( [ -z "$extra" ] && echo a || echo b )
  $S secrets restore-recipe $W/r3/ssh-file.age --identity $W/col.key --target-host snmige-src --output-dir $out --recipient "$(cat $W/re.pub)" --expect-sha256 $SSHA --allow-private-keys $extra --map-path /home/${P}u1/.ssh/id_ed25519=/etc/ssh/ssh_host_ed25519_key > $out.log 2>&1
  echo "-- R1-05 ${extra:-(no host-key permission)}: rc=$?"
  show_out $out.log
  echo "   recipe writes /etc/ssh/ssh_host_ed25519_key: $(grep -s -c 'path: /etc/ssh/ssh_host_ed25519_key' $out/restore.yaml || true)"
  grep -o '"refused": *"[^"]*"' $out/restore-report.json 2>/dev/null | sort | uniq -c | sed 's/^/   report /'
done

echo "== R1-06 /etc/machine-id unreadable as a machine id (empty file bind-mounted)"
: > $R1/empty-machine-id; chmod 0444 $R1/empty-machine-id
if [ $IS_EL = 1 ]; then chcon --reference=/etc/machine-id $R1/empty-machine-id; else selinux_na "chcon --reference=/etc/machine-id (empty machine-id)"; fi
mount --bind $R1/empty-machine-id /etc/machine-id; echo "   bind mount rc=$?"
echo "-- R1-06a host-key collection (expect refusal before any file is read)"
# b2 kit change (REMEASURE-PLAN §1 R1-06a): the machine-id refusal comes after the keyscan check; make sure no
# PerSourcePenalties penalty is in effect: at least 60 s since the last product keyscan (R1-04/R1-04P), journal checked
W6=$(date +%s); sleep 60
echo "   OBS R1-06a idle before the case: $(( $(date +%s) - W6 )) s (last product collection with --allow-private-keys: R1-04P)"
echo "   OBS R1-06a sshd journal penalty lines in the last 60 s: $(journalctl -u $SSHD_UNIT --since "@$W6" -o cat 2>/dev/null | grep -ci 'penalt')"
echo "   OBS R1-06a sshd journal penalty lines in this step so far: $(journalctl -u $SSHD_UNIT --since "@$RL0" -o cat 2>/dev/null | grep -ci 'penalt')"
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $R1/r1-06a.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-r1-06a.txt 2>&1
show_out $W/out-r1-06a.txt
echo "   artifact written: $(ls $R1/r1-06a.age 2>/dev/null | wc -l)"
echo "   OBS R1-06a refused by: machine-id=$(tr -d '\r' < $W/out-r1-06a.txt | grep -c 'machine-id could not be read') keyscan-no-answer-after-retry=$(tr -d '\r' < $W/out-r1-06a.txt | grep -c 'also on one retry') keyscan-other=$(tr -d '\r' < $W/out-r1-06a.txt | grep -c 'ssh-keyscan did not succeed') hostkey-set=$(tr -d '\r' < $W/out-r1-06a.txt | grep -c 'could not be confirmed')"
echo "   EXPECT R1-06a: rc 4 '/etc/machine-id could not be read (32 lower-case hex digits) ... no file was read', artifact 0; a keyscan refusal instead = machine-id check NOT REACHED (recorded, not PASS) [REMEASURE-PLAN §1 R1-06a]"
echo "-- R1-06b same-host plan (expect refusal: machine_id unavailable)"
$S plan $W/rr-hk/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-r1-06b.txt 2>&1; echo "   plan rc=$?"
show_out $W/out-r1-06b.txt
umount /etc/machine-id; echo "   umount rc=$? machine-id mounts now: $(findmnt -n /etc/machine-id | wc -l)"

echo "== R1-07 rebuilt-host recovery recipe"
# regression fix (2026-12-07): vm-hk-run.sh (05d, which runs before this step) re-collects the host key into
# $W/hk.age and overwrites out-hk.txt, so the sha in out-hk.txt belongs to $W/hk.age, not to $W/r3/hk.age.
HKSHA=$(sha_of $W/out-hk.txt)
OTHER=$(ssh-keygen -lf $R1/hk/test_host_ed25519_key.pub -E sha256 | awk '{print $2}')
RR=(secrets restore-recipe $W/hk.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $HKSHA --allow-private-keys --allow-host-keys --confirm-source-host-key $FP)
echo "-- R1-07a recovery key equal to the recorded key (expect 2)"
$S "${RR[@]}" --rebuilt-host-recovery $FP --output-dir $R1/rr-07a 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "-- R1-07b recovery on an artifact without host identity (expect 2)"
$S secrets restore-recipe $W/r3/tree.age --identity $W/col.key --target-host snmige-src --recipient "$(cat $W/re.pub)" --expect-sha256 $TSHA --rebuilt-host-recovery $OTHER --output-dir $R1/rr-07b 2>&1 | sed 's/^/   | /'; echo "   rc=${PIPESTATUS[0]}"
echo "-- R1-07c recovery pinned to another (synthetic) key: recipe written (expect 0)"
$S "${RR[@]}" --rebuilt-host-recovery $OTHER --output-dir $R1/rr-07c > $R1/rr-07c.log 2>&1; echo "   rc=$?"
grep -E '^# REBUILT-HOST|machine_id|recovery|target_ssh_host_key_sha256' $R1/rr-07c/restore.yaml | sed 's/^/   > /'
grep -o '"host_identity_path": *"[^"]*"' $R1/rr-07c/restore-report.json | sed 's/^/   report /'
echo "-- R1-07d plan of that recipe on this host (its key is the source key): expect a WARNING line"
$S plan $R1/rr-07c/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-r1-07d.txt 2>&1; echo "   plan rc=$?"
show_out $W/out-r1-07d.txt
# regression observability (added 2026-12-07 after round 1: no WARNING line matched): case-insensitive
echo "   (a host whose key is neither: covered by unit tests; a real rebuilt host is a formal acceptance condition)"

echo "== after"
echo "   /etc/ssh unchanged: $([ "$(etcssh)" = "$E0" ] && echo yes || echo NO)"
echo "   sshd -T hostkeys unchanged: $([ "$(sshdT | sha256sum | cut -c1-16)" = "$T0" ] && echo yes || echo NO)"
echo "   sshd MainPID unchanged: $([ "$(mainpid)" = "$PID0" ] && echo yes || echo NO)"
cleanup; trap - EXIT
echo "   allow-list restored: $(cmp -s <(sed -n 2p $AL) $W/col.pub && echo yes || echo NO) fixtures left: $(ls -d $R1 $DROPIN $DER 2>/dev/null | wc -l)"
