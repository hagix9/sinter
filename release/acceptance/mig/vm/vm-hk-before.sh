# Before-records for the same-host host key recovery (the "before" part of e2e-r3b/vm-hk-setup.sh; the
# controller key, inventory, identities and allow-list already exist from vm-setup.sh / vm-r3-02-collect.sh).
# Never prints key bytes; digests stay in the VM.
set -u
P=snmige; W=/root/$P
echo "== probe: sehash on this host (read-only)"
for d in / /etc /etc/ssh; do printf '   %-9s sehash=%s\n' $d "$(getfattr -h --absolute-names -n security.sehash $d >/dev/null 2>&1 && echo yes || echo no)"; done
echo "== before: host keys (digests kept in the VM only), modes, contexts, sshd"
for f in /etc/ssh/ssh_host_*; do sha256sum "$f"; done > $W/hk-bytes.before
stat -c '%n %a %U:%G %C %i' /etc/ssh/ssh_host_* > $W/hk-meta.before; sed 's/ [0-9]*$//; s/^/   /' $W/hk-meta.before
find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | cut -c1-64 > $W/etcssh.before
stat -c '%n %a %U:%G %C' /etc/ssh | sed 's/^/   /'
systemctl show -p MainPID -p ActiveState sshd | tr '\n' ' ' | tee $W/sshd.before | sed 's/^/   /'; echo
echo "   host key fingerprint recorded at setup: $(awk '{print $3}' $W/hostkey.txt)"
# the unmapped refusal step (vm-r3-03b) left a recipe dir with the same name; restore-recipe never overwrites
rm -rf $W/rr-hk; echo "   removed the 03b recipe dir rr-hk: $([ -e $W/rr-hk ] && echo no || echo yes)"
