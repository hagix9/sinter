set -u; source /root/snmige/lib.sh; cd $W
PRE=(--secrets encrypt --secret-purpose restore "${RCPT[@]}" --include-secret $D/app.conf)
sudoio() { if [ -d /var/log/sudo-io ]; then find /var/log/sudo-io -type f | wc -l; else echo absent; fi; }
echo "== R3-F1a root direct login, stock sudo.conf unchanged (expect 0)"
grep -nE '^[[:space:]]*Plugin' /etc/sudo.conf | sed 's/^/   sudo.conf: /'
echo "   sudo.conf equals the stock file: $([ "$(sha256sum < /etc/sudo.conf)" = "$(grep ' /etc/sudo.conf$' $W/before.txt | awk '{print $1"  -"}')" ] && echo yes || echo no)"
col f1-root "${PRE[@]}" --secrets-output $W/f1-root.age
echo "== R3-F1b --sudo, drop-in with log_output (expect 3, refused before any secret read)"
echo "   sudo-io files before: $(sudoio)"
printf '# sinter-synthetic-test (removed after the test)\nDefaults:%s log_output\n%s ALL=(ALL) NOPASSWD: ALL\n' $SU $SU > $W/dropin-log
visudo -cqf $W/dropin-log; echo "   visudo -c rc=$?"
install -m 0440 -o root -g root $W/dropin-log $DROPIN
if [ $IS_EL = 1 ]; then restorecon $DROPIN; else selinux_na "restorecon $DROPIN"; fi
su -s /bin/bash $SU -c 'LC_ALL=C sudo -n -l' < /dev/null 2>&1 | sed 's/^/   sudo -l | /' | head -12
CONN_ROOT=("${CONN[@]}"); CONN=("${CONN_SU[@]}"); col f1-sudo-log "${PRE[@]}" --secrets-output $W/f1-sudo-log.age
ls $W/f1-sudo-log.age* 2>&1 | sed 's/^/   /'
echo "   sudo-io files after: $(sudoio)"
if [ -d /var/log/sudo-io ]; then
  CAN=$(cat $W/canary.txt); n=0
  while IFS= read -r f; do (zcat -f -- "$f" 2>/dev/null | grep -qF -- "$CAN") && n=$((n+1)); done < <(find /var/log/sudo-io -type f)
  unset CAN; echo "   sudo-io files containing the canary: $n"
fi
echo "== R3-F1c --sudo, drop-in without log_output (expect 0, or 3 if undeterminable)"
printf '# sinter-synthetic-test (removed after the test)\n%s ALL=(ALL) NOPASSWD: ALL\n' $SU > $W/dropin-nolog
visudo -cqf $W/dropin-nolog; echo "   visudo -c rc=$?"
install -m 0440 -o root -g root $W/dropin-nolog $DROPIN
if [ $IS_EL = 1 ]; then restorecon $DROPIN; else selinux_na "restorecon $DROPIN"; fi
su -s /bin/bash $SU -c 'LC_ALL=C sudo -n -l' < /dev/null 2>&1 | sed 's/^/   sudo -l | /' | head -12
col f1-sudo-nolog "${PRE[@]}" --secrets-output $W/f1-sudo-nolog.age; CONN=("${CONN_ROOT[@]}")
echo "== drop-in removed"
rm -f $DROPIN; echo "   drop-in present: $([ -e $DROPIN ] && echo yes || echo no); visudo -c: $(visudo -cq >/dev/null 2>&1 && echo ok || echo FAIL)"
echo "   sudo-io files at end: $(sudoio)"
ls -la $W/f1-*.age 2>/dev/null | awk '{print "   " $1 " " $5 " " $NF}'
