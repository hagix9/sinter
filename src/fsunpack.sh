# Sinter fixed unpacking script (docs/design/v1.25.0/r1-features-fetch-unpack.md). A constant: never built at
# run time and never extended; every varying value arrives as an argument. Run as: sh -c <this text> sh <op> <args...>
#   unpack <dir> <dir-id|-> <base> <archive> <sha256> <tar|gz|xz> <top 0|1> <max-bytes> <max-entries> <seconds> <mode> <uid> <gid>
#   check  <path> <sha256> <top 0|1> <mode> <uid> <gid>          read-only
# unpack makes <dir>/<base>, which must not exist, from the archive with this SHA-256. Everything is done in the
# private directory ".sinter-unpack.XXXXXXXX" (0700) in <dir>: a copy of the archive is checked, listed and
# judged, unpacked by an account without rights (as root the random number G, which no other process has),
# judged again as the tree it became, given its owner, and renamed to <base> in one step. <dir> must be a
# directory nobody else can rename entries in; it is pinned as fd 4.
# The tree holds the record .sinter-unpacked (owner: the account of this script, 0444, one name): the archive,
# the settings and a digest of the whole tree. check computes the digest again.
# Exit code: 0 done ("UNPACK:done", or for check one of "UNPACK:same|no-record|other-archive|settings|changed"),
# 3 REJECT (arguments or places not proven: nothing was made), 6 not unpacked or not known, with one line
# "UNPACK:<why>"; any other code: a step failed. <dir>/<base> exists only after exit 0, or when the script was
# cut off or failed (neither 3 nor 6) after its rename. "UNPACK:left" follows when the private directory remains,
# "UNPACK:label:<word of label_tree>" when the SELinux types of the policy could not be given (fslabel.sh).
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C.UTF-8
export PATH LC_ALL
unset TAR_OPTIONS POSIXLY_CORRECT GZIP XZ_OPT XZ_DEFAULTS 2>/dev/null || :
reject() { printf 'REJECT: %s\n' "$1" >&2; exit 3; }
no() { printf 'UNPACK:%s\n' "$1"; exit 6; }
num() { case $1 in ''|*[!0-9]*) reject "bad arguments";; esac; }
abs() { case $1 in /*) ;; *) reject "bad arguments";; esac; }
R=.sinter-unpacked
me=$(id -u)
settings() { printf '%s %s %s %s' "$1" "$(printf %s "$2" | sed 's/^0*//')" "$3" "$4"; }  # <top> <mode> <uid> <gid>
digest() {  # cwd = the tree ; prints its digest; anything that could not be read is printed too, so the answer is then no digest
  { { find . ! -path "./$R" -printf '%y %m %U %G %P\t%l\0' | sort -z
      find . -type f ! -path "./$R" -print0 | sort -z | xargs -0 -r sha256sum -z --; } | sha256sum | cut -c1-64; } 2>&1
}
is_sha() { [ ${#1} = 64 ] || return 1; case $1 in *[!0-9a-f]*) return 1;; esac; }
[ $# -ge 1 ] || reject "no operation"
op=$1; shift
case $op in
check)
  [ $# = 6 ] || reject "bad arguments"
  abs "$1"; is_sha "$2" || reject "bad arguments"; num "$3"; num "$4"; num "$5"; num "$6"
  { [ -d "$1" ] && [ ! -L "$1" ]; } || reject "not a directory"
  cd -P -- "$1" 2>/dev/null || no unreadable
  { [ -e $R ] || [ -L $R ]; } || { printf 'UNPACK:no-record\n'; exit 0; }
  case "$(stat -c '%F %u %h %a' -- $R)" in "regular file $me 1 444") ;; *) printf 'UNPACK:no-record\n'; exit 0;; esac
  rec=$(head -c 400 $R 2>/dev/null) || no unreadable
  case $rec in "sinter-unpacked-1 $2 "*) ;; "sinter-unpacked-1 "*) printf 'UNPACK:other-archive\n'; exit 0;; *) printf 'UNPACK:no-record\n'; exit 0;; esac
  case $rec in "sinter-unpacked-1 $2 $(settings "$3" "$4" "$5" "$6") "*) ;; *) printf 'UNPACK:settings\n'; exit 0;; esac
  d=$(digest); is_sha "$d" || no unreadable
  if [ "$rec" = "sinter-unpacked-1 $2 $(settings "$3" "$4" "$5" "$6") $d" ]; then printf 'UNPACK:same\n'; else printf 'UNPACK:changed\n'; fi
  exit 0
  ;;
unpack) [ $# = 13 ] || reject "bad arguments";;
*) reject "unknown operation";;
esac
dir=$1 did=$2 base=$3 archive=$4 want=$5 kind=$6 top=$7 max=$8 most=$9; shift 9; secs=$1 mode=$2 uid=$3 gid=$4
abs "$dir"; abs "$archive"; is_sha "$want" || reject "bad arguments"
for n in "$top" "$max" "$most" "$secs" "$mode" "$uid" "$gid"; do num "$n"; done
case $base in ''|.|..|*/*) reject "bad arguments";; esac
case $kind in tar) dec=cat;; gz) dec='gzip -dc';; xz) dec='xz -dc --memlimit=1GiB';; *) reject "bad arguments";; esac
for t in tar ${dec%% *} find sort xargs sha256sum realpath timeout; do command -v "$t" >/dev/null 2>&1 || no "tool:$t"; done
cd -P -- "$dir" 2>/dev/null || reject "cannot enter the directory"
[ "$did" = - ] || [ "$(stat -c '%d:%i' .)" = "$did" ] || reject "the directory is not the one that was checked"
set -- $(stat -c '%u %a' .)
[ "$1" = 0 ] || [ "$1" = "$me" ] || reject "the parent directory belongs to another account"
case $2 in *[2367]?|*[2367]) reject "the parent directory can be changed by others";; [2367]???) reject "the parent directory has the setgid bit";; esac
exec 4< .
here=$PWD
{ [ ! -e "$base" ] && [ ! -L "$base" ]; } || no exists

G=$(( $(od -An -N4 -tu4 /dev/urandom) % 1000000000 + 3000000000 ))
s=$(mktemp -d -p . .sinter-unpack.XXXXXXXX); s=${s#./}
case $s in .sinter-unpack.????????) ;; *) reject "unexpected directory name";; esac
sid=$(stat -c '%d:%i' "$s")
clean() {  # nobody else can rename entries in <dir>, so the name still leads to this directory
  r=$?; trap - EXIT; cd -P -- /proc/self/fd/4 2>/dev/null || cd /
  if [ "$(stat -c '%d:%i' "$s" 2>/dev/null)" = "$sid" ]; then chmod -R u+rwX -- "$s" 2>/dev/null || :; rm -rf --one-file-system -- "$s" 2>/dev/null || printf 'UNPACK:left\n'; fi
  exit $r
}
trap clean EXIT
cd -P -- "$s"
as=
if [ "$me" = 0 ]; then
  command -v setpriv >/dev/null 2>&1 || no tool:setpriv
  chown "0:$G" .; chmod 0710 .
  as="setpriv --reuid $G --regid $G --clear-groups --no-new-privs"
fi
end=$(( $(date +%s) + secs ))
low() {  # an account without rights, and what is left of the time limit
  rest=$((end - $(date +%s))); [ $rest -gt 0 ] || return 124
  $as timeout -k 5 $rest "$@" 4<&-
}

# 1. a copy of the archive, so that what was checked is what is unpacked
[ -f "$archive" ] || no no-archive
cat -- "$archive" > a 2>/dev/null || no copy
got=$(sha256sum a); got=${got%% *}
[ "$got" = "$want" ] || no "digest:$got"

# 2. the size of everything in it, headers too, before a byte is written
said=$(exec 9>&1; { r=0; low $dec < a 2>/dev/null 9>&- || r=$?; printf '%s\n' "$r" >&9; } | head -c $((max + 1)) 9>&- | wc -c > n 9>&-)
[ "$(cat n)" -le "$max" ] || no size
[ "$said" = 0 ] || { [ "$said" != 124 ] || no time; no broken; }

# 3. the list: kinds, permissions, names
list() { { low $dec < a | low tar -t --quoting-style=escape "$@" -f - | head -n $((most + 1)); } 2>/dev/null; }
list -v --numeric-owner > v; list > l
n=$(wc -l < l)
[ "$n" -gt 0 ] || no broken
[ "$n" -le "$most" ] || no entries
[ "$(wc -l < v)" = "$n" ] || no broken
if grep -qv '^[-dl]' v; then no kind; fi
if grep -qvE '^(l|[-d][r-][w-][x-][r-][w-][x-][r-][w-][x-] )' v; then no setid; fi
if grep -qF '\' l || ! grep -q '' l; then no name; fi
if grep -qE '^/|(^|/)\.\.(/|$)' l; then no path; fi
if grep -qE "(^|/)\\$R(/|\$)" l; then no name; fi
sed -E 's,/(\./)+,/,g; s,//+,/,g; s,^(\./)+,,; s,/\.$,/,' l | grep -vE '^\.?/?$' > m || no broken
{ grep -v '/$' m || :; } | sort > f
[ -z "$(uniq -d f)" ] || no twice
{ grep '/$' m || :; } | sed 's,/$,,' | sort -u > d
[ -z "$(sort f d | uniq -d)" ] || no twice

# 4. unpack
mkdir t
[ "$me" != 0 ] || chown "$G:$G" t
r=0; { low $dec < a 2>/dev/null | low tar -x --keep-old-files --no-same-owner --no-same-permissions --no-acls --no-selinux --no-xattrs -C t -f - >/dev/null 2>&1; } || r=$?
[ $r != 124 ] || no time
[ $r = 0 ] || no unpack
rm -f a

# 5. the tree it became
cd t
[ -z "$(find . ! -type f ! -type d ! -type l -print -quit)" ] || no kind
[ -z "$(find . -type f -links +1 -print -quit)" ] || no kind
[ -z "$(find . ! -type l -perm /7000 -print -quit)" ] || no setid
find . ! -type d -printf '%P\n' | sort | cmp -s - ../f || no twice
[ "$(find . | head -n $((2 * most + 2)) | wc -l)" -le $((2 * most + 1)) ] || no entries
sum=0; for x in $(find . -type f -printf '%s\n' | sort -n | uniq -c | sed -E 's/^ *([0-9]+) ([0-9]+)$/\1:\2/'); do
  [ ${#x} -le 18 ] || no size
  sum=$((sum + ${x%:*} * ${x#*:})); [ $sum -le "$max" ] || no size
done
cd ..
N="n${s#.sinter-unpack.}"  # random: no link in the archive can name the directory it is judged in
if [ "$top" = 1 ]; then
  [ "$(find t -mindepth 1 -maxdepth 1 -printf '%y\n')" = d ] || no top
  one=$(find t -mindepth 1 -maxdepth 1 -printf '%P\n')
  chmod u+rwx "t/$one"
  mv -T -- "t/$one" "$N"
else
  mv -T -- t "$N"
fi
# a link must lead to something inside, also under the final name: its text never goes above the top as written
# (what is left of <directory of the link>/<text> without "." and "name/.." starts with ".." exactly then), and
# what it leads to is inside
up=$PWD
cd "$N"
[ -z "$(find . -type l -lname '/*' -print -quit)" ] || no link
find . -type l -exec realpath -m --relative-to=. -- {} + > ../k 2>/dev/null || no link
if grep -qE '^(/|\.\.(/|$))' ../k; then no link; fi
find . -type l -printf '%h/%l\0' > ../k || no link
LC_ALL=C sed -z -E 's,/+,/,g; s,/(\./)+,/,g; s,^(\./)+,,; s,/\.$,,; :a; s,(^|/)([^/.][^/]*|\.[^/.][^/]*|\.\.[^/]+)/\.\.(/|$),\1,; ta' ../k > ../j || no link
if LC_ALL=C grep -zqE '^\.\.(/|$)' ../j; then no link; fi

# 6. owner, permissions, record, SELinux types
[ "$me" != 0 ] || chown -R -h -P "$uid:$gid" .
[ "$me" = 0 ] || [ "$(stat -c '%u %g' .)" = "$uid $gid" ] || no owner
chmod -R u+rwX,go-w .
chmod "$mode" .
d=$(digest); is_sha "$d" || no unreadable
printf 'sinter-unpacked-1 %s %s %s\n' "$want" "$(settings "$top" "$mode" "$uid" "$gid")" "$d" > $R
chmod 0444 $R
[ "$me" != 0 ] || chown 0:0 $R
w=$(label_tree "${here%/}/$base" "$up")
tree_to_disk . || no disk

# 7. its place
cd -P -- /proc/self/fd/4
{ [ ! -e "$base" ] && [ ! -L "$base" ]; } || no exists
mv -T -- "$s/$N" "$base" || exit 1
printf 'UNPACK:done\n'
case $w in '?'*) printf 'UNPACK:label:%s\n' "$w";; esac
