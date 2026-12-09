set -u
P=snmige; W=/root/$P
# OD-PREP Ubuntu branch: OS helper from the lib.sh copy next to this script
# (/root/snmige/lib.sh is removed below). Without it the cleanup still runs
# with the EL commands and says so.
SNMIGE_OS_ONLY=1 source "$(dirname "$0")/lib.sh" 2>/dev/null || { echo "   WARNING: OS helper missing; EL commands used"; IS_EL=1; IS_UBUNTU=0; MAIL_SPOOL=/var/spool/mail
  pkg_list_digest() { rpm -qa | sort | sha256sum | sed 's/-$/rpm-qa/'; }; selinux_na() { echo "   N/A (SELinux not enabled on Ubuntu): $*"; }; }
echo "== 16 cleanup"
umount /etc/machine-id 2>/dev/null; echo "   machine-id mounts: $(findmnt -n /etc/machine-id | wc -l)"
rm -f /etc/sudoers.d/91-snmige-e2e; echo "   visudo -c: $(visudo -cq >/dev/null 2>&1 && echo ok || echo FAIL)"
cp -p $W/root-authorized_keys.orig /root/.ssh/authorized_keys
if [ $IS_EL = 1 ]; then restorecon /root/.ssh/authorized_keys; else selinux_na "restorecon /root/.ssh/authorized_keys"; fi
echo "   root authorized_keys restored: $(sha256sum /root/.ssh/authorized_keys | cut -c1-16)"
for u in ${P}u1 ${P}u2 ${P}u3 ${P}su; do pkill -u $u 2>/dev/null; done; sleep 1
for u in ${P}u1 ${P}u2 ${P}u3 ${P}su; do userdel -r $u > /dev/null 2>&1; echo "   userdel -r $u rc=$?"; done
for u in ${P}u1 ${P}u2 ${P}u3 ${P}su; do getent group $u > /dev/null && groupdel $u; done
rm -rf /srv/${P}2e /srv/${P}2e-restored /srv/${P}2e-bad /srv/${P}2e-hk
echo "   /etc/shadow nlink=$(stat -c %h /etc/shadow)"
if grep -q '^0 sudo-io-dir$' $W/before.txt && [ -d /var/log/sudo-io ]; then
  echo "   /var/log/sudo-io created by this test: $(find /var/log/sudo-io -type f | wc -l) files; removed"; rm -rf /var/log/sudo-io
fi
rm -f /etc/sinter/discover-recipients
if [ -e $W/created-etc-sinter ]; then rmdir /etc/sinter && echo "   /etc/sinter (created by this test) removed"; fi
rm -rf /var/tmp/snmige2e-build /var/tmp/snmige2e-src.tar.gz
cp $W/before.txt /var/tmp/snmige-before.txt
rm -rf $W
echo "== after"
{ sha256sum /etc/sudo.conf /etc/sudoers /root/.ssh/authorized_keys /etc/passwd /etc/group /etc/shadow /etc/gshadow;
  stat -c '%n nlink=%h ino=%i' /etc/shadow; ls -la /tmp /var/tmp | grep -v snmige-before | sha256sum | sed 's/-$/tmp-listing/';
  pkg_list_digest;
  ls -la /etc/sudoers.d | awk 'NR>1{print $1, $3, $NF}' | sha256sum | sed 's/-$/sudoers.d-listing/';
  find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | sed 's/-$/etc-ssh-tree/';
  sha256sum /etc/machine-id; findmnt -n /etc/machine-id | wc -l | sed 's/$/ machine-id-mounts/';
  ls -d /var/log/sudo-io 2>/dev/null | wc -l | sed 's/$/ sudo-io-dir/'; } > /var/tmp/snmige-after.txt
diff /var/tmp/snmige-before.txt /var/tmp/snmige-after.txt | awk '{ if ($0 ~ /shadow$|machine-id$/) print "   (digest line withheld) " $NF; else print "   " $0 }'; echo "   diff_rc=$(diff -q /var/tmp/snmige-before.txt /var/tmp/snmige-after.txt >/dev/null; echo $?)"
echo "   prefix users: $(getent passwd | grep -c "^$P") groups: $(getent group | grep -c "^$P") shadow: $(grep -c "^$P" /etc/shadow) gshadow: $(grep -c "^$P" /etc/gshadow) subuid: $(grep -c "^$P" /etc/subuid /etc/subgid | tr '\n' ' ')"
echo "   leftovers: $(ls -d /srv/${P}* /root/$P /home/${P}* $MAIL_SPOOL/${P}* /etc/sinter/discover-recipients /etc/sudoers.d/91-snmige-e2e /var/tmp/snmige2e* 2>/dev/null | wc -l)"
ls -la /etc/sinter 2>/dev/null | awk 'NR>1{print "   /etc/sinter: " $1 " " $NF}'
rm -f /var/tmp/snmige-before.txt /var/tmp/snmige-after.txt
