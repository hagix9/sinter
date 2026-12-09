#!/usr/bin/env bash
# LOW-3 guest cleanup (root): restores the hostname, removes the test
# account (only when g-setup.sh created it), its sudoers drop-in and
# /var/lib/snlow3. Always run by the driver, also after a failure.
# The tunnel step cleans up after itself (low3_tunnel.py); its accounts and
# store stay on the disposable guest, which is discarded after the run.
set -u
SN=/var/lib/snlow3
r_host=skipped
if [ -s "$SN/hostname.orig" ]; then
  if [ "$(hostname)" != "$(cat "$SN/hostname.orig")" ]; then
    hostnamectl set-hostname "$(cat "$SN/hostname.orig")" && r_host=restored || r_host=FAILED
  else r_host=unchanged; fi
fi
r_acct=kept
if [ -f "$SN/account.created" ] && id snlow3 > /dev/null 2>&1; then
  pkill -u snlow3 2>/dev/null; sleep 1
  userdel -r snlow3 > /dev/null 2>&1 && r_acct=removed || r_acct=FAILED
fi
rm -f -- /etc/sudoers.d/90-snlow3
r_sudo=$([ -e /etc/sudoers.d/90-snlow3 ] && echo FAILED || echo removed)
case $SN in /var/lib/snlow3) rm -rf -- "$SN";; esac
r_dir=$([ -e "$SN" ] && echo FAILED || echo removed)
rm -rf -- /root/snlow3-scripts; rm -f -- /tmp/snlow3-v1171.tar.gz /tmp/snlow3-scripts.tar /run/snlow3-l5b.conf
echo "CLEANUP hostname=$r_host account=$r_acct sudoers=$r_sudo state=$r_dir"
case "$r_host $r_acct $r_sudo $r_dir" in *FAILED*) exit 1;; esac
echo CLEANUP_DONE
