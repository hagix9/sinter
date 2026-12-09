#!/bin/bash
# MIG-BACKUP-SAFETY E2E cleanup (root in the VM). Removes only what the E2E made: the
# snmigbs work and data directories, the backup run directories that appeared during the
# run (compared with the listing taken before), /root/.sinter and /var/lib/sinter only when
# they did not exist before, and a synthetic user if one was ever created.
set -u
P=snmigbs; W=/root/$P; D=/srv/$P; ST=/root/.sinter/backups
echo "== cleanup $(date -u +%FT%TZ)"
if [ -f $W/stores-before.txt ]; then
  ls -1 $ST 2>/dev/null | sort > $W/stores-final.txt
  for n in $(comm -13 $W/stores-before.txt $W/stores-final.txt); do
    case "$n" in */*|.|..|'') continue ;; esac
    rm -rf -- "$ST/$n"; echo "   removed backup run dir (own): $n rc=$?"
  done
  if grep -q '^   /root/.sinter existed before: no' $W/sinter-dir-before.txt; then
    rm -rf -- /root/.sinter; echo "   removed /root/.sinter (did not exist before) rc=$?"
  fi
  if grep -q '^   /var/lib/sinter existed before: no' $W/sinter-dir-before.txt && [ -e /var/lib/sinter ]; then
    rm -rf -- /var/lib/sinter; echo "   removed /var/lib/sinter (did not exist before) rc=$?"
  fi
else
  echo "   no listing from setup: backup stores left untouched"
fi
getent passwd ${P}u >/dev/null && { userdel -r ${P}u 2>/dev/null; echo "   userdel ${P}u rc=$?"; }
rm -rf -- /srv/snmigbs /root/snmigbs /etc/snmigbs-conf
echo "   left: $(ls -d /srv/snmigbs /root/snmigbs /etc/snmigbs-conf 2>/dev/null | wc -l) user: $(getent passwd ${P}u | wc -l)"
echo "CLEANUP_DONE"
