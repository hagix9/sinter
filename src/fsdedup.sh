# Sinter fixed script for per-host backup directories (DESIGN §40.12). A constant: never built at run time and never
# extended; every varying value arrives as an argument. Run as the invocation: sh -c <this text> sh <op> <host-dir> ...
#   check  <host-dir> <host> [<path>...] [// <path>...]   read-only: is this directory this host's, and is each name
#          free or ours; the paths after // are encrypted copies
#   open   the same arguments; the same, makes the marker of a new directory and answers with the target's clock
#   seen   <host-dir> <path|-> <source> <recipients> <clock>   read-only: UNCHANGED when the last encrypted copy is of
#          this very state of the source, else READ and the identity of the source
#   put    <host-dir> <stage|run> <path> <source> <identity> <bytes>   stores the ciphertext on standard input with
#          the attributes of the source, which must still have that identity
#   bare   <host-dir> <stage|run> <path> <source>   copies /etc/security, or one file of old password hashes in it, while
#          those files are empty: they are made empty with their attributes, their content is never read
#   settle <host-dir> <stage> <path> [<source> <clock> [<recipients>]]   compares the staged copy with the last backup
#          and publishes it if it differs; with <recipients> it is an encrypted copy
#   plain  <host-dir> <path>               read-only: counts the plaintext copies of a source path that is encrypted now
#   drop   <host-dir> <stage>              removes the stage of this run
#   list   <host-dir> <path|->             read-only: every copy of a source path (- for all) in this host's directory
#          and in the run directories beside it, one record per copy: layout, last/old/run, kind, type, time, name
# Paths are relative to the host directory. Nothing outside the stage is ever deleted or overwritten: an older backup
# only gets a dated name. No file content is printed, and nothing derived from the content of an encrypted file is kept
# but its ciphertext. Exit: 0 done, 3 REJECT (every earlier backup is still there).
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
reject() { printf 'REJECT: %s\n' "$1" >&2; exit 3; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
[ $# -ge 3 ] || reject "bad arguments"
op=$1 dir=$2 third=$3
shift 3
case $dir in /*/*) ;; *) reject "bad arguments";; esac
{ [ "$op" = list ] && ! exists "$dir"; } || { [ -d "$dir" ] && [ ! -L "$dir" ]; } || reject "the host directory is not a directory"
mark=$dir/.sinter-host
records=$dir/.sinter-paths
hash() { h=$(sha256sum | cut -c1-64); [ "${#h}" = 64 ] || reject "sha256sum does not work"; printf '%s' "$h"; }
record_of() { k=$(printf '%s' "$1" | hash) || exit 3; printf '%s' "$records/$k"; }
# Its content is on the disk before it gets its name: an empty record would refuse the path for ever.
write_record() { r=$(record_of "$1") || exit 3; printf '%s\n' "$2" > "$r.new" && to_disk "$r.new" && mv -fT -- "$r.new" "$r" || reject "cannot write the backup record"; }
# Put a staged copy on disk. Only for a directory the whole file system, once: it waits for what others write there too.
# A link has no content of its own: its name is in its directory.
written() {
  if [ -L "$1" ] || { [ ! -f "$1" ] && [ ! -d "$1" ]; }; then to_disk "${1%/*}"
  elif [ -d "$1" ]; then tree_to_disk "$1"
  else to_disk "$1"; fi
}
# A backup counts when its name is on the disk too. Until then its record says so, and a run that finds this takes a new
# copy: asking the disk a second time is no proof, since it tells of a failed write only once.
doubt="
state unwritten"
doubtful() { [ "$(field "$1" state)" = unwritten ]; }
unwritten="the disk did not confirm the new backup, so it does not count; earlier backups are as they were"
above() { # every name on the way to the last copy of $rel, from three directories above the store (Sinter may have made two)
  rest=$rel at=
  set -- "$dir"
  while :; do
    case $rest in */*) ;; *) break;; esac
    at=$at${at:+/}${rest%%/*} rest=${rest#*/}
    set -- "$@" "$dir/$at"
  done
  up=$dir n=3
  while [ "$n" -gt 0 ] && [ -n "${up%/*}" ]; do
    up=${up%/*} n=$((n - 1))
    # One this account may not read cannot be waited for alone.
    if [ -r "$up" ]; then set -- "$@" "$up"; else system_to_disk "$dir" || return 1; break; fi
  done
  to_disk "$@" "$records"
}
lock() { exec 9>>"$dir/.sinter-lock" || reject "cannot open the lock"; flock -w 120 9 || reject "another run is using this directory, or flock is missing"; }
relative() { case $1 in ''|/*|*/|*//*|.sinter-*|.|..|./*|../*|*/./*|*/../*|*/.|*/..) reject "bad path";; esac; }
number() { case $1 in ''|*[!0-9]*) return 1;; esac; [ "${#1}" -le 18 ]; }
run_name() { case $1 in ''|.|..|*[!A-Za-z0-9._-]*) reject "bad stage";; esac; }
hex() { case $1 in *[!0-9a-f]*) return 1;; esac; [ "${#1}" = 64 ]; }
stage_name() { case $1 in *[!A-Za-z0-9._-]*|.sinter-stage-) reject "bad stage";; .sinter-stage-*) ;; *) reject "bad stage";; esac; }
machine() {
  m=$(head -c 64 /etc/machine-id 2>/dev/null | tr -d '\n')
  case $m in ''|uninitialized) printf '%s' -;; *) printf '%s' "$m" | hash;; esac
}
# The identity of a regular file: any write and any change of an attribute gives another one (the change time).
identity() {
  { [ -f "$1" ] && [ ! -L "$1" ]; } || return 1
  stat -c '%d:%i:%.9Z:%s:%.9Y' -- "$1"
}
# Whether identity $2 of file $1 stands for its content: it last changed well before the clock $3 that was read before
# the file was, on a file system whose change time is this machine's.
proves() {
  c=${2#*:*:} c=${c%%.*}
  number "$c" && number "$3" && [ $((c + 3)) -le "$3" ] || return 1
  case $(stat -f -c %T -- "$1") in ext2/ext3|xfs|btrfs|tmpfs|overlayfs|zfs|f2fs) return 0;; esac
  return 1
}
field() { sed -n "s/^$2 //p" "$1" 2>/dev/null | head -n 1; }
# Whether the last copy of path $1 is an intact encrypted copy, for recipients $3, of the state $2 of its source $4.
same_state() {
  r=$(record_of "$1") || exit 3
  { [ -f "$dir/$1" ] && [ ! -L "$dir/$1" ]; } || return 1
  ! doubtful "$r" || return 1
  [ "$(field "$r" kind)" = encrypted ] && [ "$(field "$r" source)" = "$2" ] || return 1
  [ "$(field "$r" recipients)" = "$3" ] && [ "$(field "$r" copy)" = "$(hash < "$dir/$1")" ] || return 1
  [ "$(stat -c '%f %u %g %Y' -- "$dir/$1")" = "$(stat -c '%f %u %g %Y' -- "$4")" ]
}
# Every directory above a backup only mirrors a path; the backup itself has a record. So one declared path cannot
# write into, or replace, what belongs to another one or to an older backup.
layout() {
  rest=$1 at=
  while :; do
    case $rest in */*) ;; *) break;; esac
    at=$at${at:+/}${rest%%/*} rest=${rest#*/}
    exists "$dir/$at" || continue
    r=$(record_of "$at") || exit 3
    if [ -L "$dir/$at" ] || [ ! -d "$dir/$at" ] || [ -e "$r" ]; then
      reject "$1 lies below $at, which is itself a backup here; give one of the two paths its own directory, or set timestamp: true"
    fi
  done
  exists "$dir/$1" || return 0
  r=$(record_of "$1") || exit 3
  case $(head -n 1 -- "$r" 2>/dev/null) in
    'current '*) ;;
    *) reject "$1 already exists here and is not the last backup of that path; give the path its own directory, or set timestamp: true";;
  esac
  if [ "$(field "$r" kind)" != "$2" ]; then
    reject "$1 is ${2:+not }an encrypted copy here, and this run would keep the other kind under that name; give the path its own directory"
  fi
}
# What a restore needs, one object per record: type, mode, owner, group, modification time, size, link target; the
# links between files of one tree; every file's digest; every extended attribute, ACLs included. Not the access and
# change times, and not a directory's modification time. 0: written, 2: something here cannot be compared.
describe() {
  name=./${1##*/} out=$2
  cd -- "${1%/*}" || return 2
  links=-
  if [ -d "$name" ] && [ ! -L "$name" ]; then links=%n; fi
  find "$name" -type d -printf 'd %m %U %G %P\0' -o -type l -printf 'l %U %G %T@ %P//%l\0' \
    -o -printf "%y %m %U %G %T@ $links %s %P\\0" > "$out.a" || return 2
  [ -z "$(find "$name" \( -type b -o -type c \) -print -quit)" ] || return 2
  find "$name" -print0 > "$out.n" && find "$name" -type f -print0 > "$out.f" || return 2
  sort -z < "$out.a" > "$out" && sort -z < "$out.f" > "$out.g" && sort -z < "$out.n" > "$out.m" || return 2
  xargs -0 -r sha256sum -- < "$out.g" >> "$out" || return 2
  command -v getfattr >/dev/null 2>&1 || return 2
  xargs -0 -r getfattr -h -d -m - -e hex -- < "$out.m" > "$out.x" 2>/dev/null || return 2
  sed '/^security\.evm=/d' < "$out.x" >> "$out" || return 2
}
later() { # is time $1 later than time $2 (seconds.nanoseconds)
  a=${1%.*}${1#*.} b=${2%.*}${2#*.}
  { [ -n "$a" ] && [ -n "$b" ]; } || return 1
  case $a$b in *[!0-9]*) return 1;; esac
  [ "${#a}" -le 19 ] && [ "${#b}" -le 19 ] && [ "$a" -gt "$b" ]
}
free_name() { # a dated name of path $1 that nothing has
  stamp=$(date -u +%Y%m%d-%H%M%SZ) suffix=$stamp n=0
  case $stamp in ????????-??????Z) ;; *) reject "date does not work";; esac
  while r=$(record_of "$1.$suffix") || exit 3; exists "$dir/$1.$suffix" || exists "$r"; do
    n=$((n + 1)) suffix=$stamp-$n
  done
}
entry() { # <layout> <last|old|run> <plain|encrypted|?> <time|-> <path of the copy> <source path of it>
  if [ -L "$5" ]; then t=symlink; elif [ -d "$5" ]; then t=directory; elif [ -f "$5" ]; then t=file; else t=other; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\0' "$1" "$2" "$3" "$t" "$4" "$5" "$6"
}
wanted() { # is source path $1 the one asked for, or a directory above it ($2 = 1: or a copy of it, dated or encrypted)
  [ "$want" = - ] && return 0
  case $want in "$1"|"$1"/*) return 0;; esac
  [ "$2" = 1 ] && case $1 in "$want".age|"$want".????????-??????Z*|"$want".age.????????-??????Z*) return 0;; esac
  return 1
}
# Every copy below $dir/$2 has a record; $3 is the source path so far. A subshell per level keeps the variables apart.
walk() (
  for e in "$dir${2:+/}$2"/* "$dir${2:+/}$2"/.[!.]* "$dir${2:+/}$2"/..?*; do
    exists "$e" || continue
    b=${e##*/}
    [ -n "$2" ] || case $b in latest|.sinter-*) continue;; esac
    [ -n "$2" ] || ! run_id "$b" || continue
    wanted "$3/$b" 1 || continue
    r=$(record_of "${2:+$2/}$b") || exit 3
    if [ -f "$r" ]; then
      k=$(field "$r" kind)
      w=$(field "$r" current)
      s=old
      [ -z "$w" ] || s=last
      entry "$1" "$s" "${k:-plain}" "${w:--}" "$e" "$3/$b"
    elif [ -d "$e" ] && [ ! -L "$e" ]; then
      walk "$1" "${2:+$2/}$b" "$3/$b" || exit 3
    fi
  done
)
run_id() { # is $1 the name of a run directory: <UTC time>-<random>, or 32 digits of an approval, and a recipe's label
  case $1 in [0-9]*T[0-9]*Z-*) return 0;; esac
  q=${1%%-*}
  case $q in *[!0-9a-f]*) return 1;; esac
  [ "${#q}" = 32 ]
}
runs() { # the run directories of layout $1 below $2; nothing records which paths were declared, so files are listed
  for e in "$2"/*; do
    { [ -d "$e" ] && [ ! -L "$e" ] && run_id "${e##*/}"; } || continue
    if [ "$want" != - ]; then
      if exists "$e$want"; then entry "$1" run plain - "$e$want" "$want"; fi
      f=$e$want.age k=plain
      if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(head -c 21 "$f" 2>/dev/null | tr -d '\000')" = age-encryption.org/v1 ]; then k=encrypted; fi
      if exists "$f"; then entry "$1" run "$k" - "$f" "$want.age"; fi
      continue
    fi
    find "$e" -type f -printf "$1\\trun\\t?\\tfile\\t-\\t%p\\t/%P\\0" -o -type l -printf "$1\\trun\\t?\\tsymlink\\t-\\t%p\\t/%P\\0" ||
      reject "cannot list $e"
  done
}
case $op in
list)
  want=$third
  case $want in -) ;; /*) relative "${want#/}";; *) reject "bad arguments";; esac
  if [ -d "$dir" ]; then
    if [ -d "$records" ]; then
      if [ -d "$dir/latest" ]; then walk latest latest '' || exit 3; fi
      walk host '' '' || exit 3
    fi
    runs host-run "$dir"
  fi
  runs run "${dir%/*}"
  ;;
check|open)
  name=$third
  [ "$op" = check ] || lock
  want=$(printf 'host %s\nmachine %s' "$name" "$(machine)")
  if [ -f "$mark" ] && [ ! -L "$mark" ]; then
    [ "$(cat -- "$mark")" = "$want" ] || reject "$dir holds the backups of another machine of this name; use another host name in the inventory or another backup directory"
  elif exists "$mark" || [ -n "$(ls -A -- "$dir" | grep -v '^\.sinter-')" ]; then
    reject "$dir has content that is not from Sinter's per-host backups; use another backup directory"
  elif [ "$op" = open ]; then
    printf '%s\n' "$want" > "$mark.new" && to_disk "$mark.new" && mv -T -- "$mark.new" "$mark" || reject "cannot write the marker"
  fi
  if [ "$op" = open ] && [ ! -d "$records" ]; then mkdir -- "$records" || reject "cannot make the record directory"; fi
  kind=
  for p in "$@"; do
    if [ "$p" = // ]; then kind=encrypted; continue; fi
    relative "$p"
    layout "$p" "$kind"
  done
  printf 'OK %s\n' "$(date +%s)"
  ;;
drop)
  stage_name "$third"
  rm -rf -- "${dir:?}/$third" || reject "cannot remove the stage"
  printf 'OK\n'
  ;;
seen)
  [ $# = 3 ] || reject "bad arguments"
  src=$1 to=$2 clock=$3
  hex "$to" || reject "bad arguments"
  id=$(identity "$src") || reject "the source is not a regular file"
  if [ "$third" != - ]; then
    relative "$third"
    layout "$third" encrypted
    if proves "$src" "$id" "$clock" && same_state "$third" "$id" "$to" "$src"; then printf 'OK UNCHANGED -\n'; exit 0; fi
  fi
  printf 'OK READ %s\n' "$id"
  ;;
put)
  [ $# = 4 ] || reject "bad arguments"
  rel=$1 src=$2 id=$3 bytes=$4
  run_name "$third"
  relative "$rel"
  { [ -d "$dir/$third" ] && [ ! -L "$dir/$third" ]; } || reject "the run directory is missing"
  new=$dir/$third/$rel
  mkdir -p -- "${new%/*}" || reject "cannot make the directory of the copy"
  exists "$new" && reject "the copy exists already"
  undo() { rm -f -- "$new"; reject "$1"; }
  { cat > "$new"; } 2>/dev/null || undo "cannot write to the store"
  [ "$(stat -c %s -- "$new")" = "$bytes" ] || undo "the copy was not written in full"
  sum=$(hash < "$new") || undo "cannot read the copy"
  [ "$(identity "$src")" = "$id" ] || undo "the file changed while it was being read"
  cp --attributes-only --preserve=all --no-dereference --no-target-directory -- "$src" "$new" 2>/dev/null ||
    undo "cannot keep the attributes of the file"
  [ "$(stat -c '%f %u %g %Y' -- "$src")" = "$(stat -c '%f %u %g %Y' -- "$new")" ] || undo "cannot keep the attributes of the file"
  [ "$(identity "$src")" = "$id" ] || undo "the file changed while it was being read"
  [ "$(hash < "$new")" = "$sum" ] || undo "the copy changed while its attributes were set"
  printf 'OK\n'
  ;;
bare)
  [ $# = 2 ] || reject "bad arguments"
  rel=$1 src=$2
  run_name "$third"
  relative "$rel"
  { [ -d "$dir/$third" ] && [ ! -L "$dir/$third" ]; } || reject "the run directory is missing"
  new=$dir/$third/$rel
  mkdir -p -- "${new%/*}" || reject "cannot make the directory of the copy"
  exists "$new" && reject "the copy exists already"
  empty() { # is every file of old password hashes that is there an empty regular file
    if [ -d "$src" ]; then set -- "$src"/opasswd "$src"/opasswd.* "$src"/nopasswd; else set -- "$src"; fi
    for f in "$@"; do
      exists "$f" || continue
      { [ -f "$f" ] && [ ! -L "$f" ] && [ ! -s "$f" ]; } || return 1
    done
  }
  [ ! -L "$src" ] || reject "it is a symbolic link"
  empty || reject "it holds old password hashes now"
  # Every name with its attributes, every file empty; then the content of all but those files. What a run that is cut
  # off leaves has no hash in it either.
  cp -a --attributes-only --preserve=mode,ownership,timestamps --no-target-directory -- "$src" "$new" 2>/dev/null ||
    reject "copy failed"
  if [ -d "$src" ]; then
    set --
    for e in "$src"/* "$src"/.[!.]* "$src"/..?*; do
      exists "$e" || continue
      case ${e##*/} in opasswd|opasswd.*|nopasswd) continue;; esac
      set -- "$@" "$e"
    done
    [ $# = 0 ] ||
      cp -a --remove-destination --preserve=mode,ownership,timestamps --target-directory="$new" -- "$@" 2>/dev/null ||
      reject "copy failed"
    touch -r "$src" -- "$new" || reject "cannot keep the attributes"
  fi
  empty || reject "it got old password hashes while it was copied"
  printf 'OK\n'
  ;;
plain)
  relative "$third"
  n=0 first=
  count() { { [ -f "$1" ] && [ ! -L "$1" ]; } || return 0; n=$((n + 1)); first=${first:-$1}; }
  for f in "$dir/latest/$third" "$dir/latest/$third".????????-??????Z* "$dir"/.sinter-stage-*/latest/"$third" \
    "$dir/$third" "$dir/$third".????????-??????Z*; do
    count "$f"
  done
  for e in "$dir"/* "${dir%/*}"/*; do
    if run_id "${e##*/}"; then count "$e/$third"; fi
  done
  printf 'OK %s %s\n' "$n" "$first"
  ;;
settle)
  stage=$third rel=${1-} src=${2-} clock=${3-} to=${4-}
  kind=${to:+encrypted}
  stage_name "$stage"
  relative "$rel"
  new=$dir/$stage/$rel cur=$dir/$rel tmp=$dir/$stage/.sinter-tmp
  exists "$new" || reject "the new copy is missing"
  lock
  layout "$rel" "$kind"
  id=
  if [ -n "$src" ]; then id=$(identity "$src") && proves "$src" "$id" "$clock" || id=; fi
  about=${id:+
source $id}
  if [ -n "$kind" ]; then
    hex "$to" || reject "bad arguments"
    sum=$(hash < "$new") || exit 3
    about="$about
kind encrypted
recipients $to
copy $sum"
    if [ -n "$id" ] && same_state "$rel" "$id" "$to" "$src"; then printf 'OK UNCHANGED -\n'; exit 0; fi
  fi
  copied=$(stat -c %.9Z -- "$new") || reject "cannot read the new copy"
  note=
  if exists "$cur"; then
    r=$(record_of "$rel") || exit 3
    was=$(sed -n '1s/^current //p' "$r")
    same=
    if [ -z "$kind" ]; then
      [ -d "$tmp" ] || mkdir -- "$tmp" || reject "cannot write to the store"
      a=0 b=0
      (describe "$new" "$tmp/new") || a=$?
      (describe "$cur" "$tmp/cur") || b=$?
      if [ "$a$b" != 00 ]; then
        # What cannot be compared is still the same when nothing changed the source since the last copy.
        if [ -n "$id" ] && [ "$(field "$r" source)" = "$id" ]; then same=1; else note=unverified; fi
      elif [ "$(hash < "$tmp/new")" = "$(hash < "$tmp/cur")" ]; then
        same=1
      fi
    fi
    again=
    if doubtful "$r"; then
      same= again=1
      # No proof, but a disk that still fails gets no further copy.
      above || reject "$unwritten"
    fi
    if [ -n "$same" ]; then
      if later "$copied" "$was"; then write_record "$rel" "current $copied$about"; fi
      printf 'OK UNCHANGED -\n'
      exit 0
    fi
    written "$new" || reject "the new copy could not be written to disk"
    free_name "$rel"
    write_record "$rel.$suffix" "old${kind:+
kind $kind}"
    if later "$was" "$copied"; then
      # A run that copied later has already published: this older copy is kept under a dated name.
      mv -T -- "$new" "$cur.$suffix" || reject "cannot store the copy"
      if [ -n "$again" ]; then above; else to_disk "${cur%/*}" "$records"; fi || reject "$unwritten"
      printf 'OK OLDER %s %s\n' "$suffix" "$note"
      exit 0
    fi
    linked=0
    if { [ -L "$cur" ] || [ ! -d "$cur" ]; } && { [ -L "$new" ] || [ ! -d "$new" ]; }; then
      if ln -PT -- "$cur" "$cur.$suffix" 2>/dev/null; then linked=1; fi
    fi
    # The last backup has its dated name before the undated one changes hands; a second name of the same file, where
    # the file system has them, so that the undated name is never missing.
    if [ "$linked" = 0 ]; then
      if exists "$cur.$suffix"; then reject "the dated name is taken"; fi
      mv -T -- "$cur" "$cur.$suffix" || reject "cannot give the last backup its dated name"
    fi
    write_record "$rel" "current $copied$about$doubt"
    if ! mv -fT -- "$new" "$cur"; then
      [ "$linked" = 1 ] || mv -T -- "$cur.$suffix" "$cur" || reject "cannot publish the new backup; the last one is now $rel.$suffix"
      reject "cannot publish the new backup"
    fi
    # After a run that could not confirm it, also the directories that run made.
    if [ -n "$again" ]; then above; else to_disk "${cur%/*}" "$records"; fi || reject "$unwritten"
    write_record "$rel" "current $copied$about"
    printf 'OK UPDATED %s %s\n' "$suffix" "$note"
    exit 0
  fi
  written "$new" || reject "the new copy could not be written to disk"
  rest=$rel at=
  while :; do
    case $rest in */*) ;; *) break;; esac
    at=$at${at:+/}${rest%%/*} rest=${rest#*/}
    [ ! -d "$dir/$at" ] || continue
    r=$(record_of "$at") || exit 3
    rm -f -- "$r"
    mkdir -- "$dir/$at" || reject "cannot make the directory of the backup"
  done
  write_record "$rel" "current $copied$about$doubt"
  mv -T -- "$new" "$cur" || reject "cannot publish the new backup"
  # Also the directories an earlier run made: it may not have come this far.
  above || reject "$unwritten"
  write_record "$rel" "current $copied$about"
  printf 'OK NEW -\n'
  ;;
*) reject "bad arguments";;
esac
