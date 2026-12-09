#!/bin/bash
# MIG E2E setup (root). Synthetic data only; test prefix snmige. Never prints a
# password, hash, key or file content.
set -u
P=snmige; W=/root/$P; D=/srv/${P}2e; BAD=/srv/${P}2e-bad
abort() { echo "ABORT: $*"; exit 3; }
# OD-PREP Ubuntu branch: this step runs before the driver installs lib.sh in
# /root/snmige, so it sources only the OS helper of the copy next to it.
SNMIGE_OS_ONLY=1 source "$(dirname "$0")/lib.sh" || abort "OS helper (lib.sh next to this script) missing"
os_supported || abort "unsupported os-release ID '$OS_ID' (EL or Ubuntu only)"
echo "== os: $OS_ID (EL=$IS_EL Ubuntu=$IS_UBUNTU)"
echo "== before (prefix must be absent)"
for u in ${P}u1 ${P}u2 ${P}u3 ${P}su; do getent passwd $u >/dev/null && abort "$u exists"; done
[ -e /etc/sudoers.d/91-snmige-e2e ] && abort "drop-in exists"
[ -e $W ] && abort "$W exists"; [ -e $D ] && abort "$D exists"; [ -e $BAD ] && abort "$BAD exists"
[ -e /etc/sinter/discover-recipients ] && abort "allow-list exists"
mkdir -m 0700 $W
{ sha256sum /etc/sudo.conf /etc/sudoers /root/.ssh/authorized_keys /etc/passwd /etc/group /etc/shadow /etc/gshadow;
  stat -c '%n nlink=%h ino=%i' /etc/shadow; ls -la /tmp /var/tmp | sha256sum | sed 's/-$/tmp-listing/';
  pkg_list_digest;
  ls -la /etc/sudoers.d | awk 'NR>1{print $1, $3, $NF}' | sha256sum | sed 's/-$/sudoers.d-listing/';
  find /etc/ssh -type f | sort | xargs sha256sum | sha256sum | sed 's/-$/etc-ssh-tree/';
  sha256sum /etc/machine-id; findmnt -n /etc/machine-id | wc -l | sed 's/$/ machine-id-mounts/';
  ls -d /var/log/sudo-io 2>/dev/null | wc -l | sed 's/$/ sudo-io-dir/'; } > $W/before.txt
awk '{ if ($2 ~ /shadow$|machine-id$/) print "  (digest withheld) " $2; else print "  " $0 }' $W/before.txt
echo "  stock sudo.conf Plugin lines:"; grep -nE '^[[:space:]]*Plugin' /etc/sudo.conf | sed 's/^/    /'
cp -p /root/.ssh/authorized_keys $W/root-authorized_keys.orig
echo "== synthetic accounts"
for u in ${P}u1 ${P}u2 ${P}u3; do useradd -r -m -s /bin/bash -c sinter-synthetic-test $u; echo "  useradd $u rc=$?"; done
for u in ${P}u1 ${P}u2 ${P}u3; do
  PW=$(openssl rand -hex 16); H=$(printf '%s' "$PW" | openssl passwd -6 -stdin); unset PW
  printf '%s:%s\n' $u "$H" | chpasswd -e; echo "  chpasswd -e $u rc=$?"; unset H
done
chage -m 1 -M 180 -W 10 -- ${P}u1; echo "  chage u1 rc=$?"
usermod -L -- ${P}u2; echo "  usermod -L u2 rc=$?"
chage -M 90 -W 7 -E $(( $(date -u +%s) / 86400 + 365 )) -- ${P}u3; echo "  chage -E u3 rc=$?"
for u in ${P}u1 ${P}u2 ${P}u3; do getent -s files shadow $u | awk -F: '{m=substr($2,1,1); c=(m=="!")?"locked":"unlocked"; print "  " $1 " " c " f3-9=" $3 ":" $4 ":" $5 ":" $6 ":" $7 ":" $8 ":" $9}'; done
echo "== synthetic sudo invoker ${P}su (no sudo rule until the test drop-in)"
useradd -r -m -s /bin/bash -c sinter-synthetic-test ${P}su; echo "  useradd ${P}su rc=$?"
echo "== synthetic .ssh of u1 (test key generated here)"
H1=/home/${P}u1
install -d -m 0700 -o ${P}u1 -g ${P}u1 $H1/.ssh
ssh-keygen -q -t ed25519 -N '' -C sinter-synthetic-test -f $H1/.ssh/id_ed25519
cp $H1/.ssh/id_ed25519.pub $H1/.ssh/authorized_keys
printf 'Host example.invalid\n  User synthetic\n' > $H1/.ssh/config
chown ${P}u1:${P}u1 $H1/.ssh/*; chmod 0600 $H1/.ssh/id_ed25519 $H1/.ssh/authorized_keys $H1/.ssh/config
if [ $IS_EL = 1 ]; then restorecon -R $H1/.ssh; else selinux_na "restorecon -R $H1/.ssh"; fi
ls -la $H1/.ssh | awk 'NR>1{print "  " $1 " " $3 " " $NF}'
echo "== synthetic tree $D"
mkdir -p "$D/日本語 ディレクトリ" $D/empty-dir $D/sub/deeper
printf 'こんにちは synthetic\n' > "$D/日本語 ディレクトリ/メモ 1.txt"
head -c 4096 /dev/urandom > $D/bin.dat
head -c 16777216 /dev/urandom > $D/big-16MiB.bin
head -c 16777217 /dev/urandom > $D/big-16MiB-plus1.bin
CAN="SNMIGE2E-CANARY-$(openssl rand -hex 8)"; echo "$CAN" > $W/canary.txt; chmod 0600 $W/canary.txt
printf 'token = %s\n' "$CAN" > $D/app.conf; chmod 0640 $D/app.conf
printf 'nested\n' > $D/sub/deeper/n.txt
ln -s "日本語 ディレクトリ/メモ 1.txt" $D/link-rel; ln -s /etc/hostname $D/link-abs; ln -s nowhere $D/link-dangling
printf 'hard\n' > $D/hard-a; ln $D/hard-a $D/hard-b
printf 'acl\n' > $D/acl.txt; setfacl -m u:${P}u1:r $D/acl.txt; echo "  setfacl rc=$?"
printf 'xattr\n' > $D/xattr.txt; setfattr -n user.snmige -v synthetic $D/xattr.txt; echo "  setfattr rc=$?"
printf 'selinux\n' > $D/selinux.txt
if [ $IS_EL = 1 ]; then chcon -t httpd_sys_content_t $D/selinux.txt; echo "  chcon rc=$?"; else selinux_na "chcon -t httpd_sys_content_t $D/selinux.txt"; fi
chown -R root:root $D; chmod 0755 $D
echo "== refusal fixtures $BAD"
mkdir -m 0700 $BAD
ln -s /etc/shadow $BAD/link-to-shadow
ln /etc/shadow $BAD/hardlink-to-shadow; echo "  hardlink to /etc/shadow rc=$? nlink=$(stat -c %h /etc/shadow)"
printf 'ordinary\n' > $BAD/ordinary.txt
echo "== controller key for root@localhost (test key; restored at cleanup)"
ssh-keygen -q -t ed25519 -N '' -C sinter-synthetic-test-ctl -f $W/ctl_key
cat $W/ctl_key.pub >> /root/.ssh/authorized_keys
install -d -m 0700 -o ${P}su -g ${P}su /home/${P}su/.ssh
install -m 0600 -o ${P}su -g ${P}su $W/ctl_key.pub /home/${P}su/.ssh/authorized_keys
if [ $IS_EL = 1 ]; then restorecon -R /home/${P}su/.ssh; else selinux_na "restorecon -R /home/${P}su/.ssh"; fi
# OD-PREP-R1: the loopback known_hosts is built from the guest's own public key
# file (no ssh-keyscan, i.e. no trust-on-first-use); same content as before.
printf 'localhost %s\n' "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" > $W/kh; chmod 0600 $W/kh
ssh -i $W/ctl_key -o UserKnownHostsFile=$W/kh -o StrictHostKeyChecking=yes -o BatchMode=yes root@localhost true < /dev/null; echo "  ssh root@localhost rc=$?"
ssh -i $W/ctl_key -o UserKnownHostsFile=$W/kh -o StrictHostKeyChecking=yes -o BatchMode=yes ${P}su@localhost true < /dev/null; echo "  ssh ${P}su@localhost rc=$?"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print "  host key " $2}' | tee $W/hostkey.txt
echo "== age identities (synthetic, generated by sinter)"
S=/var/tmp/snmige2e-build/target/debug/sinter
$S secrets keygen --help >/dev/null 2>&1 && echo "  keygen available"
cd $W
$S secrets keygen -o $W/col.key 2>/dev/null; echo "  keygen col rc=$?"
$S secrets keygen -o $W/re.key 2>/dev/null; echo "  keygen re rc=$?"
$S secrets keygen -y $W/col.key > $W/col.pub; $S secrets keygen -y $W/re.key > $W/re.pub
echo "== allow-list (root-owned, fixed path; removed at cleanup)"
# OD-PREP: a freshly built guest has no /etc/sinter; create it (and remember
# that this test did, so the cleanup step removes it again).
if [ ! -d /etc/sinter ]; then install -d -m 0755 -o root -g root /etc/sinter && : > $W/created-etc-sinter; echo "  /etc/sinter created by this test"; fi
printf '# sinter-synthetic-test\n%s\n%s\n' "$(cat $W/col.pub)" "$(cat $W/re.pub)" > /etc/sinter/discover-recipients
chown root:root /etc/sinter/discover-recipients; chmod 0644 /etc/sinter/discover-recipients
ls -la /etc/sinter/discover-recipients | awk '{print "  " $1 " " $3 " " $NF}'
echo "SETUP_DONE"
