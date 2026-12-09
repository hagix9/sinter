#!/usr/bin/env bash
# LOW-3 guest setup (root). Records the environment, checks the documented
# target prerequisites (nothing is installed: a missing one stops with exit 1),
# and creates the test account, its key, the strict known_hosts file and the
# directories of lib-low3.sh. Idempotent on a guest it set up before.
# The binary under test was installed to /var/lib/snlow3/bin/sinter by the driver.
. "$(dirname "$0")/lib-low3.sh"
[ "$(id -u)" = 0 ] || { echo "SETUP-FAIL: not root"; exit 1; }
echo "== environment"
. /etc/os-release 2>/dev/null
echo "os.id=${ID:-?}"; echo "os.version_id=${VERSION_ID:-?}"; echo "os.arch=$(uname -m)"
echo "kernel=$(uname -r)"
echo "virt=$(systemd-detect-virt 2>/dev/null || echo unknown)"
echo "selinux=$(getenforce 2>/dev/null || echo none)"
echo "apparmor=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo none)"
echo "sudo=$(sudo -V 2>/dev/null | head -1)"
echo "hostname=$(hostname)"
echo "binary=$(sha256sum "$EXE" | cut -c1-64) $("$EXE" --version 2>&1 | head -1)"
miss=
for p in /usr/sbin/sshd /usr/bin/ssh /usr/bin/ssh-keygen /usr/bin/python3 /usr/bin/getfattr /usr/sbin/visudo /usr/bin/hostnamectl /usr/bin/touch; do
  [ -x "$p" ] || miss="$miss $p"
done
# getfattr: a documented target prerequisite of plan and apply (release/tunnel-smoke/README.md, tunnel_smoke.py:705-707)
[ -z "$miss" ] || { echo "SETUP-FAIL: missing prerequisites:$miss (install them on the guest image; this script installs nothing)"; exit 1; }
systemctl is-active --quiet sshd 2>/dev/null || systemctl is-active --quiet ssh 2>/dev/null || { echo "SETUP-FAIL: sshd is not running"; exit 1; }
hk=/etc/ssh/ssh_host_ed25519_key.pub
[ -r "$hk" ] || { echo "SETUP-FAIL: $hk missing"; exit 1; }

install -d -m 0755 -o root -g root "$SN" "$SN/bin" "$SB"
install -d -m 0700 -o root -g root "$ST" "$CTL" "$REQ" "$WK" "$KD"
[ -f "$SN/hostname.orig" ] || hostname > "$SN/hostname.orig"
if id "$TUSER" > /dev/null 2>&1 && [ ! -f "$SN/account.created" ]; then
  echo "SETUP-FAIL: account $TUSER exists and was not created by this kit; refusing to touch it"; exit 1
fi
if ! id "$TUSER" > /dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$TUSER" || { echo "SETUP-FAIL: useradd"; exit 1; }
  echo created > "$SN/account.created"
fi
th=$(getent passwd "$TUSER" | cut -d: -f6)
printf '%s ALL=(root) NOPASSWD: ALL\n' "$TUSER" > "$SN/sudoers.new"
visudo -cf "$SN/sudoers.new" > /dev/null || { echo "SETUP-FAIL: sudoers drop-in invalid"; exit 1; }
install -m 0440 -o root -g root "$SN/sudoers.new" /etc/sudoers.d/90-snlow3 && rm -f -- "$SN/sudoers.new"
[ -f "$KD/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C snlow3-acceptance -f "$KD/id_ed25519"
install -d -m 0700 -o "$TUSER" -g "$TUSER" "$th/.ssh"
install -m 0600 -o "$TUSER" -g "$TUSER" "$KD/id_ed25519.pub" "$th/.ssh/authorized_keys"
# strict host key: the guest's own host key file, never a scan and never accept-new
printf '127.0.0.1 %s\n' "$(cut -d' ' -f1,2 "$hk")" > "$KD/known_hosts"
chmod 0600 "$KD/known_hosts"
r=$(ssh -i "$KD/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
      -o UserKnownHostsFile="$KD/known_hosts" -o ConnectTimeout=20 -p 22 "$TUSER@127.0.0.1" sudo -n /usr/bin/true 2>&1 && echo ok)
[ "$r" = ok ] || { echo "SETUP-FAIL: ssh/sudo to $TUSER@127.0.0.1 does not work: $(printf '%s' "$r" | head -c 300)"; exit 1; }
echo "ssh_loopback=ok"
echo SETUP_DONE
