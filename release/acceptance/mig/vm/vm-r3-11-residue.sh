set -u; source /root/snmige/lib.sh; cd $W
CAN=$(cat $W/canary.txt)
H=$(getent -s files shadow ${P}u1 | cut -d: -f2)
K=$(sed -n 3p /home/${P}u1/.ssh/id_ed25519)
HK=$(sed -n 3p /etc/ssh/ssh_host_ed25519_key)
echo "== 14 plaintext residue (file names only; values never printed)"
for name in canary hash privkey hostkey; do
  case $name in canary) v=$CAN;; hash) v=$H;; privkey) v=$K;; hostkey) v=$HK;; esac
  hits=$(grep -rlF -- "$v" /tmp /var/tmp /root/snmige /var/log 2>/dev/null | grep -v -e '^/root/snmige/canary.txt$' | grep -v '^/var/tmp/snmige2e-build/' )
  echo "   $name in /tmp /var/tmp /root/snmige /var/log: ${hits:-none}"
  echo "   $name in the journal (this boot): $(journalctl -b --no-pager 2>/dev/null | grep -cF -- "$v")"
done
unset CAN H K HK
echo "   temporary/staging leftovers: $(find /tmp /var/tmp /root/snmige /srv -xdev \( -name '.sinter-tmp-*' -o -name '.sinter-restore-staging-*' \) 2>/dev/null | wc -l)"
echo "   files under /root/snmige by type:"; find /root/snmige -type f | sed 's/.*\.//' | sort | uniq -c | sed 's/^/     /'
echo "   artifact modes: $(find /root/snmige -name '*.age' ! -perm 0600 | wc -l) not 0600"
echo "   journal lines from sinter: $(journalctl -b --no-pager 2>/dev/null | grep -ci sinter)"
