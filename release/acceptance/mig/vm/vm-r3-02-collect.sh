set -u; source /root/snmige/lib.sh; cd $W
mkdir -p -m 0700 $W/r3
H1=/home/${P}u1
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}")
sha256sum $S | sed 's/^/   binary: /'
echo "== 04a tree + three password hashes (expect 4: only the 16 MiB + 1 file fails)"
col tree "${PRE[@]}" --include-secret $D --include-password-hash ${P}u1 --include-password-hash ${P}u2 --include-password-hash ${P}u3 --secrets-output $W/r3/tree.age --snapshot $W/r3/tree.snapshot.json --procedure $W/r3/tree.procedure.txt
echo "== 04b .ssh private key file without --allow-private-keys (expect 2, before contact)"
nocol ssh-file-noperm "${PRE[@]}" --include-secret $H1/.ssh/id_ed25519 --secrets-output $W/r3/x0.age
echo "== 04c .ssh private key file with --allow-private-keys (expect 0)"
col ssh-file "${PRE[@]}" --allow-private-keys --include-secret $H1/.ssh/id_ed25519 --secrets-output $W/r3/ssh-file.age
insp 04c-ssh-file $W/r3/ssh-file.age
echo "== 04d .ssh directory without --allow-private-keys"
col ssh-dir-noperm "${PRE[@]}" --include-secret $H1/.ssh --secrets-output $W/r3/ssh-dir-noperm.age
insp 04d-ssh-dir-noperm $W/r3/ssh-dir-noperm.age
echo "== 04e .ssh directory with --allow-private-keys (expect 0)"
col ssh-dir "${PRE[@]}" --allow-private-keys --include-secret $H1/.ssh --secrets-output $W/r3/ssh-dir.age
insp 04e-ssh-dir $W/r3/ssh-dir.age
echo "== 05a shadow/gshadow- explicitly (expect 2, before contact)"
nocol shadow-explicit "${PRE[@]}" --include-secret /etc/shadow --secrets-output $W/r3/x1.age
nocol gshadow-explicit "${PRE[@]}" --include-secret /etc/gshadow- --secrets-output $W/r3/x2.age
echo "== 05b /etc through its parent (shadow family excluded; F-4: no forbidden_content on openssl.cnf / bash completion)"
LINES_MAX=0 col etc "${PRE[@]}" --include-secret /etc --secrets-output $W/r3/etc.age
tr -d '\r' < $W/out-etc.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -E 'PARTIAL|failed|shadow|opasswd|forbidden_content|openssl.cnf|bash_completion|/etc/ssh/|excluded [0-9]+ entries in all|encrypted artifact|SINTER_EXIT' | sed 's/^/   | /'
echo "   forbidden_content lines: $(tr -d '\r' < $W/out-etc.txt | grep -c forbidden_content)"
echo "== 05c symlink and hardlink to /etc/shadow inside a selected tree"
echo "   fixtures: $(cd $BAD && for f in *; do printf '%s=%s ' "$f" "$(stat -c %F "$f")"; done)"
col bad-tree "${PRE[@]}" --include-secret $BAD --secrets-output $W/r3/bad-tree.age
insp 05c-bad-tree $W/r3/bad-tree.age
echo "== 05d hardlink to /etc/shadow as an explicit root (expect 4a, nothing published)"
col bad-hl-root "${PRE[@]}" --include-secret $BAD/hardlink-to-shadow --secrets-output $W/r3/bad-hl-root.age
art 05d-bad-hl-root $W/r3/bad-hl-root.age
echo "== 05e symlink to /etc/shadow as an explicit root"
col bad-sl-root "${PRE[@]}" --include-secret $BAD/link-to-shadow --secrets-output $W/r3/bad-sl-root.age
art 05e-bad-sl-root $W/r3/bad-sl-root.age; insp 05e-bad-sl-root $W/r3/bad-sl-root.age
echo "== 06a host key without permission (expect 2)"
nocol hk-noperm "${PRE[@]}" --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $W/r3/hk1.age
echo "== 06b host key with permissions but purpose deploy (expect 2)"
nocol hk-deploy --secrets encrypt --secret-purpose deploy "${RCPT[@]}" --allow-host-keys --allow-private-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $W/r3/hk2.age
echo "== 06c host key with permissions, cli host (no specific label; expect refusal)"
col hk-clihost "${PRE[@]}" --allow-host-keys --allow-private-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $W/r3/hk3.age
echo "== 06d host key with a specific inventory label, restore purpose (F-6: expect 0)"
cat > $W/hosts.yaml <<HOSTS
hosts:
  snmige-src:
    address: localhost
    user: root
    known_hosts: $W/kh
    identity_files: [$W/ctl_key]
HOSTS
cmd="$S discover snmige-src --inventory $W/hosts.yaml --no-ssh-config --secrets encrypt --secret-purpose restore --recipient $(cat $W/col.pub) --allow-private-keys --allow-host-keys --include-secret /etc/ssh/ssh_host_ed25519_key --secrets-output $W/r3/hk.age; echo SINTER_EXIT=\$?"
printf 'yes\n%s\n' "$TAILC" | script -qc "$cmd" /dev/null > $W/out-hk.txt 2>&1
tr -d '\r' < $W/out-hk.txt | sed 's/\x1b\[[0-9;]*m//g' | grep -v '^$' | sed 's/^/   | /'
getfattr -h -d -m - --absolute-names /etc/ssh 2>/dev/null | sed -n 's/^\(security\.[a-z]*\)=.*/   \/etc\/ssh carries \1/p'
echo "== 07 wrong confirmation tail (expect refusal)"
ANSWER_TAIL=wrongtai col wrong-tail "${PRE[@]}" --include-secret $D/app.conf --secrets-output $W/r3/wrong-tail.age
art 07-wrong-tail $W/r3/wrong-tail.age
echo "== artifacts"
ls -la $W/r3 | awk 'NR>1{print "   " $1 " " $5 " " $NF}'
