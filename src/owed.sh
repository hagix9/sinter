# Sinter fixed script: the record of handlers that are owed on a target (docs/design/v1.24.0/handler-reconvergence.md).
# A constant: never built at run time and never extended; every varying value arrives as an argument. Run with the
# run's own identity, for `put` and `drop` only under the lock of the apply, as
#   sh -c <this text> sh <path> <proc> <machine-id file> <root-dir> <account-dir> <op> ...
#   list                                                            every entry, read-only
#   put  <key> <run> <state> <kind> <action> <definition> <invocation> [<resource> ...]   write or replace one entry
#   drop <key>                                                      remove one entry
# An entry is one file, named by the digests of a resource and of a handler. One that stands for several resources names
# their digests in it. It holds digests and fixed words, never a path, a unit, an argument or content, and it never says
# what to run.
# Exit: 0 done ("SINTER-OWED OK <entries>" is the last line), 3 REJECT (the reason is one word).
set -u
umask 077
reject() { printf 'REJECT: %s\n' "$1" >&2; exit 3; }
[ $# -ge 6 ] || reject arguments
PATH=$1
export PATH
LC_ALL=C
export LC_ALL
proc=$2 machine=$3 rootdir=$4 userdir=$5 op=$6
shift 6
for t in stat mkdir rm mv cat id sha256sum cut sync; do
  command -v "$t" >/dev/null 2>&1 || reject "missing-$t"
done
word() { case $1 in ''|*[!A-Za-z0-9._-]*) return 1;; esac; }
hex() { case $1 in ''|*[!0-9a-f]*) return 1;; esac; [ "${#1}" = "$2" ]; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
key() { hex "${1%-*}" 32 && hex "${1##*-}" 32 && [ "${#1}" = 65 ]; }
kind() { case "$1 $2" in 'service restart'|'service reload'|'ca_trust refresh'|'command run') ;; *) return 1;; esac; }
me=$(id -u)
case $me in ''|*[!0-9]*) reject identity;; esac
# A real directory of root or this account that nobody else can write to.
guarded() {
  { [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
  s=$(stat -c '%u %a' -- "$1") || return 1
  case ${s% *} in 0|"$me") ;; *) return 1;; esac
  case ${s#* } in *[2367]?|*[2367]) return 1;; esac
}
# The directory above: as above, or root's with the sticky bit, where nobody can move or replace what is not theirs.
parent() { guarded "$1" || { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = 0 ] && [ -k "$1" ]; }; }
# A plain file of this account with one name that nobody else can write to, or nothing at all.
plain() {
  exists "$1" || return 0
  { [ -f "$1" ] && [ ! -L "$1" ]; } || return 1
  s=$(stat -c '%u %h %a' -- "$1") || return 1
  case $s in "$me 1 "*[2367]?|"$me 1 "*[2367]) return 1;; "$me 1 "*) ;; *) return 1;; esac
}
boot=$(cat "$proc/sys/kernel/random/boot_id" 2>/dev/null)
word "$boot" || reject no-boot-id
if [ "$me" = 0 ]; then
  dir=$rootdir
else
  id=$(cat "$machine" 2>/dev/null)
  [ -n "$id" ] || reject no-machine-id
  id=$(printf %s "$id" | sha256sum | cut -c1-16)
  hex "$id" 16 || reject no-machine-id
  dir=$userdir-$id
fi
case $dir in /*/*/*) ;; *) reject arguments;; esac
base=${dir%/*}
parent "${base%/*}" || reject unsafe-parent
for d in "$base" "$dir"; do
  if ! exists "$d"; then
    [ "$op" = put ] || { printf 'SINTER-OWED BOOT %s\nSINTER-OWED OK 0\n' "$boot"; exit 0; }
    mkdir -m 0700 -- "$d" 2>/dev/null || exists "$d" || reject cannot-create-directory
    # One that stayed would be taken for a directory on the disk by the next run.
    to_disk "${d%/*}" || { rmdir -- "$d" 2>/dev/null; reject cannot-write; }
  fi
  guarded "$d" || reject unsafe-directory
done
[ "$(stat -c %u -- "$dir")" = "$me" ] || reject unsafe-directory
# Without an entry it may come from a run that was killed before its name was on the disk.
if [ "$op" = put ]; then
  for f in "$dir"/*; do break; done
  exists "$f" || to_disk "$base" "${base%/*}" || reject cannot-write
fi
cd -- "$dir" || reject unsafe-directory
[ "$(stat -c %d:%i -- .)" = "$(stat -c %d:%i -- "$dir")" ] || reject unsafe-directory

# Read an entry; only what this script writes is accepted.
load() {
  e_format= e_run= e_boot= e_state= e_kind= e_action= e_definition= e_invocation= e_for=
  while IFS=' ' read -r k v; do
    case $k in
      format) [ "$v" = 1 ] || return 1; e_format=$v;;
      run) word "$v" || return 1; e_run=$v;;
      boot) word "$v" || return 1; e_boot=$v;;
      state) case $v in intent|owed) ;; *) return 1;; esac; e_state=$v;;
      kind) word "$v" || return 1; e_kind=$v;;
      action) word "$v" || return 1; e_action=$v;;
      definition) hex "$v" 64 || return 1; e_definition=$v;;
      invocation) [ "$v" = - ] || hex "$v" 32 || return 1; e_invocation=$v;;
      for) hex "$v" 32 || return 1; e_for="$e_for $v";;
      *) return 1;;
    esac
  done < "$1" || return 1
  [ -n "$e_format" ] && [ -n "$e_run" ] && [ -n "$e_boot" ] && [ -n "$e_state" ] && [ -n "$e_definition" ] && [ -n "$e_invocation" ] &&
    kind "$e_kind" "$e_action"
}
case $op in
list)
  [ $# -eq 0 ] || reject arguments
  printf 'SINTER-OWED BOOT %s\n' "$boot"
  n=0
  for f in * .[!.]* ..?*; do
    exists "$f" || continue
    # What a write that was cut off left; the next write replaces it.
    if [ "$f" = .new ]; then plain "$f" || reject unsafe-entry; continue; fi
    key "$f" || reject unknown-file
    if ! { plain "$f" && [ -f "$f" ] && load "$f"; }; then
      exists "$f" || continue # an apply removed it in between
      reject unsafe-entry
    fi
    n=$((n + 1))
    [ "$n" -le 1000 ] || reject too-many-entries
    printf 'SINTER-OWED ENTRY %s %s %s %s %s %s %s %s%s\n' "$f" "$e_run" "$e_boot" "$e_state" "$e_kind" "$e_action" "$e_definition" "$e_invocation" "$e_for"
  done
  printf 'SINTER-OWED OK %s\n' "$n";;
put)
  [ $# -ge 7 ] || reject arguments
  key "$1" && word "$2" && kind "$4" "$5" && hex "$6" 64 || reject arguments
  case $3 in intent|owed) ;; *) reject arguments;; esac
  [ "$7" = - ] || hex "$7" 32 || reject arguments
  plain "$1" && plain .new || reject unsafe-entry
  new=$1 text=$(printf 'format 1\nrun %s\nboot %s\nstate %s\nkind %s\naction %s\ndefinition %s\ninvocation %s' "$2" "$boot" "$3" "$4" "$5" "$6" "$7")
  shift 7
  for d in "$@"; do hex "$d" 32 || reject arguments; done
  { { printf '%s\n' "$text" && { [ $# -eq 0 ] || printf 'for %s\n' "$@"; }; } > .new; } 2>/dev/null &&
    to_disk .new && mv -f -- .new "$new" 2>/dev/null && to_disk . || reject cannot-write
  echo 'SINTER-OWED OK 1';;
drop)
  [ $# -eq 1 ] && key "$1" || reject arguments
  plain "$1" || reject unsafe-entry
  rm -f -- "$1" 2>/dev/null && ! exists "$1" && to_disk . || reject cannot-remove
  echo 'SINTER-OWED OK 0';;
*) reject arguments;;
esac
exit 0
