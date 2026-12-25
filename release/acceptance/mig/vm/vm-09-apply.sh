set -u; source /root/snmige/lib.sh; cd $W
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
f2() { getent -s files shadow $1 | cut -d: -f2 | sha256sum | cut -c1-16; }
fs() { getent -s files shadow $1 | awk -F: '{m=substr($2,1,1); c=(m=="!")?"locked":"unlocked"; print $1 " " c " f3-9=" $3 ":" $4 ":" $5 ":" $6 ":" $7 ":" $8 ":" $9}'; }
R=/srv/snmige2e-restored
echo "== 11a apply"
$S apply $W/rr-mapped/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply1.txt 2>&1; echo "   rc=$?"
grep -vE '^\s*$' $W/out-apply1.txt | grep -vE '^ok ' | sed 's/^/   | /' | tail -30
echo "== 11b verify on the host"
for u in ${P}u1 ${P}u2 ${P}u3; do echo "   $u hash equals collected: $([ "$(f2 $u)" = "$(cat $W/hash-collected-$u.dig)" ] && echo yes || echo no); $(fs $u)"; done
cd /srv/snmige2e
for f in "日本語 ディレクトリ/メモ 1.txt" bin.dat big-16MiB.bin app.conf sub/deeper/n.txt hard-a hard-b acl.txt xattr.txt selinux.txt; do
  a=$(sha256sum < "$f" | cut -c1-16); b=$(sha256sum < "$R/$f" 2>/dev/null | cut -c1-16)
  echo "   content $f: $([ "$a" = "$b" ] && echo match || echo DIFFERENT) mode src=$(stat -c %a "$f") dst=$(stat -c %a "$R/$f" 2>/dev/null) owner dst=$(stat -c %U:%G "$R/$f" 2>/dev/null)"
done
for l in link-rel link-abs link-dangling; do echo "   link $l: src=$(readlink $l) dst=$(readlink $R/$l)"; done
echo "   empty-dir: $([ -d $R/empty-dir ] && [ -z "$(ls -A $R/empty-dir)" ] && echo present-empty || echo missing)"
echo "   hard-a/hard-b same inode at dst: $([ "$(stat -c %i $R/hard-a)" = "$(stat -c %i $R/hard-b)" ] && echo yes || echo no-independent-copies)"
echo "   acl dst: $(getfacl -cp $R/acl.txt 2>/dev/null | grep -c '^user:snmigeu1') named-user entries (src $(getfacl -cp acl.txt | grep -c '^user:snmigeu1'))"
echo "   xattr dst: $(getfattr -h --only-values -n user.snmige $R/xattr.txt 2>/dev/null || echo none)"
if [ $IS_EL = 1 ]; then echo "   selinux src=$(stat -c %C selinux.txt) dst=$(stat -c %C $R/selinux.txt)"; else selinux_na "selinux src/dst context of selinux.txt"; fi
cd $W
echo "== 11c audit"
$S audit $W/rr-mapped/restore.yaml snmige-src "${INV[@]}" > $W/out-audit1.txt 2>&1; echo "   rc=$?"
grep -vE '^\s*$' $W/out-audit1.txt | tail -8 | sed 's/^/   | /'
echo "== 11d re-apply (expect no change)"
$S apply $W/rr-mapped/restore.yaml snmige-src "${INV[@]}" -dd > $W/out-apply2.txt 2>&1; echo "   rc=$?"
grep -cE '^CHANGED' $W/out-apply2.txt | sed 's/^/   CHANGED lines: /'; tail -4 $W/out-apply2.txt | sed 's/^/   | /'
