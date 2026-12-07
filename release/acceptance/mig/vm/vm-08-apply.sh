set -u; source /root/snmige/lib.sh; cd $W
export SINTER_IDENTITY=$W/re.key
INV=(--inventory $W/hosts.yaml)
f2() { getent -s files shadow $1 | cut -d: -f2 | sha256sum | cut -c1-16; }
fs() { getent -s files shadow $1 | awk -F: '{m=substr($2,1,1); c=(m=="!")?"locked":"unlocked"; print $1 " " c " f3-9=" $3 ":" $4 ":" $5 ":" $6 ":" $7 ":" $8 ":" $9}'; }
for u in ${P}u1 ${P}u2 ${P}u3; do f2 $u > $W/hash-collected-$u.dig; done
echo "== 10a change u1's hash after collection (so the restore must set it back)"
PW=$(openssl rand -hex 16); H=$(printf '%s' "$PW" | openssl passwd -6 -stdin); unset PW
printf '%s:%s\n' ${P}u1 "$H" | chpasswd -e; unset H; chage -m 1 -M 180 -W 10 -- ${P}u1
echo "   u1 hash digest equals collected: $([ "$(f2 ${P}u1)" = "$(cat $W/hash-collected-${P}u1.dig)" ] && echo yes || echo no)"
echo "== 10b plan"
$S plan $W/rr-mapped/restore.yaml snmige-src "${INV[@]}" > $W/out-plan1.txt 2>&1; echo "   rc=$?"
sed 's/^/   | /' $W/out-plan1.txt | head -60
