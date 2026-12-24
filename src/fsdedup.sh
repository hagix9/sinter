# Sinter fixed script for per-host backup directories (DESIGN §40.12). A constant: never built at run time and never
# extended; every varying value arrives as an argument. Run as the invocation: sh -c <this text> sh <op> <host-dir> ...
#   check  <host-dir> <host> [<path>...]   read-only: is this directory this host's, and is each name free or ours
#   open   <host-dir> <host> [<path>...]   the same, and makes the marker of a new directory
#   settle <host-dir> <stage> <path>       compares the staged copy with the last backup and publishes it if it differs
#   drop   <host-dir> <stage>              removes the stage of this run
# Paths are relative to the host directory. Nothing outside the stage is ever deleted or overwritten: an older backup
# only gets a dated name. No file content is printed. Exit: 0 done, 3 REJECT (every earlier backup is still there).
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
{ [ -d "$dir" ] && [ ! -L "$dir" ]; } || reject "the host directory is not a directory"
mark=$dir/.sinter-host
records=$dir/.sinter-paths
hash() { h=$(sha256sum | cut -c1-64); [ "${#h}" = 64 ] || reject "sha256sum does not work"; printf '%s' "$h"; }
record_of() { k=$(printf '%s' "$1" | hash) || exit 3; printf '%s' "$records/$k"; }
write_record() { r=$(record_of "$1") || exit 3; printf '%s\n' "$2" > "$r.new" && mv -fT -- "$r.new" "$r" || reject "cannot write the backup record"; }
lock() { exec 9>>"$dir/.sinter-lock" || reject "cannot open the lock"; flock -w 120 9 || reject "another run is using this directory, or flock is missing"; }
relative() { case $1 in ''|/*|*/|*//*|.sinter-*|.|..|./*|../*|*/./*|*/../*|*/.|*/..) reject "bad path";; esac; }
stage_name() { case $1 in *[!A-Za-z0-9._-]*|.sinter-stage-) reject "bad stage";; .sinter-stage-*) ;; *) reject "bad stage";; esac; }
machine() {
  m=$(head -c 64 /etc/machine-id 2>/dev/null | tr -d '\n')
  case $m in ''|uninitialized) printf '%s' -;; *) printf '%s' "$m" | hash;; esac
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
      reject "$1 lies below $at, which is itself a backup here; give one of the two paths its own directory"
    fi
  done
  exists "$dir/$1" || return 0
  r=$(record_of "$1") || exit 3
  case $(head -n 1 -- "$r" 2>/dev/null) in
    'current '*) ;;
    *) reject "$1 already exists here and is not the last backup of that path; give the path its own directory";;
  esac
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
case $op in
check|open)
  name=$third
  [ "$op" = check ] || lock
  want=$(printf 'host %s\nmachine %s' "$name" "$(machine)")
  if [ -f "$mark" ] && [ ! -L "$mark" ]; then
    [ "$(cat -- "$mark")" = "$want" ] || reject "$dir holds the backups of another machine of this name; use another host name in the inventory or another backup directory"
  elif exists "$mark" || [ -n "$(ls -A -- "$dir" | grep -v '^\.sinter-')" ]; then
    reject "$dir has content that is not from Sinter's per-host backups; use another backup directory"
  elif [ "$op" = open ]; then
    printf '%s\n' "$want" > "$mark.new" && mv -T -- "$mark.new" "$mark" || reject "cannot write the marker"
  fi
  if [ "$op" = open ] && [ ! -d "$records" ]; then mkdir -- "$records" || reject "cannot make the record directory"; fi
  for p in "$@"; do relative "$p"; layout "$p"; done
  printf 'OK\n'
  ;;
drop)
  stage_name "$third"
  rm -rf -- "${dir:?}/$third" || reject "cannot remove the stage"
  printf 'OK\n'
  ;;
settle)
  stage=$third rel=${1-}
  stage_name "$stage"
  relative "$rel"
  new=$dir/$stage/$rel cur=$dir/$rel tmp=$dir/$stage/.sinter-tmp
  exists "$new" || reject "the new copy is missing"
  lock
  layout "$rel"
  copied=$(stat -c %.9Z -- "$new") || reject "cannot read the new copy"
  note=
  if exists "$cur"; then
    [ -d "$tmp" ] || mkdir -- "$tmp" || reject "cannot write to the store"
    a=0 b=0
    (describe "$new" "$tmp/new") || a=$?
    (describe "$cur" "$tmp/cur") || b=$?
    r=$(record_of "$rel") || exit 3
    was=$(sed -n '1s/^current //p' "$r")
    if [ "$a$b" != 00 ]; then
      note=unverified
    elif [ "$(hash < "$tmp/new")" = "$(hash < "$tmp/cur")" ]; then
      if later "$copied" "$was"; then write_record "$rel" "current $copied"; fi
      printf 'OK UNCHANGED -\n'
      exit 0
    fi
    sync -f -- "$dir/$stage" || reject "the new copy could not be written to disk"
    free_name "$rel"
    write_record "$rel.$suffix" old
    if later "$was" "$copied"; then
      # A run that copied later has already published: this older copy is kept under a dated name.
      mv -T -- "$new" "$cur.$suffix" || reject "cannot store the copy"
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
    if ! mv -fT -- "$new" "$cur"; then
      [ "$linked" = 1 ] || mv -T -- "$cur.$suffix" "$cur" || reject "cannot publish the new backup; the last one is now $rel.$suffix"
      reject "cannot publish the new backup"
    fi
    write_record "$rel" "current $copied"
    sync -f -- "$dir" || :
    printf 'OK UPDATED %s %s\n' "$suffix" "$note"
    exit 0
  fi
  sync -f -- "$dir/$stage" || reject "the new copy could not be written to disk"
  rest=$rel at=
  while :; do
    case $rest in */*) ;; *) break;; esac
    at=$at${at:+/}${rest%%/*} rest=${rest#*/}
    [ -d "$dir/$at" ] && continue
    r=$(record_of "$at") || exit 3
    rm -f -- "$r"
    mkdir -- "$dir/$at" || reject "cannot make the directory of the backup"
  done
  write_record "$rel" "current $copied"
  mv -T -- "$new" "$cur" || reject "cannot publish the new backup"
  sync -f -- "$dir" || :
  printf 'OK NEW -\n'
  ;;
*) reject "bad arguments";;
esac
