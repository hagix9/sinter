# Sinter fixed script: the lock of one apply on its target (docs/design/v1.24.0/apply-lock.md). A constant: never built
# at run time and never extended; every varying value arrives as an argument. Run with the run's own identity as
#   sh -c <this text> sh <path> <proc> <cgroup-root> <machine-id file> <root-dir> <account-dir> <run-id> <wait-seconds>
# It answers one line, "SINTER-LOCK <answer>", and after HELD stays until its input ends or says Q. Input lines:
#   B  a command that may change something is about to start      P <pid>  its local process group     E  it has ended
#   L  how it ended is not known        Q  the run is over
# The record (apply.run) is there from HELD until it is known that no command of the run is left.
# Exit: 0 held and ended, 3 not held (nothing of another run was changed).
set -u
umask 077
[ $# -eq 8 ] || { echo 'SINTER-LOCK REFUSED arguments'; exit 3; }
PATH=$1
export PATH
LC_ALL=C
export LC_ALL
proc=$2 cgroups=$3 machine=$4 rootdir=$5 userdir=$6 run=$7 wait=$8
say() { printf 'SINTER-LOCK %s\n' "$1"; }
refuse() { say "REFUSED $1"; exit 3; }
for t in flock stat mkdir rm mv cat id date sha256sum cut; do
  command -v "$t" >/dev/null 2>&1 || refuse "missing-$t"
done
word() { case $1 in ''|*[!A-Za-z0-9._-]*) return 1;; esac; }
number() { case $1 in ''|*[!0-9]*) return 1;; esac; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
word "$run" && number "$wait" || refuse arguments
me=$(id -u)
number "$me" || refuse identity
# A real directory of root or this account that nobody else can write to.
guarded() {
  { [ -d "$1" ] && [ ! -L "$1" ]; } || return 1
  s=$(stat -c '%u %a' -- "$1") || return 1
  case ${s% *} in 0|"$me") ;; *) return 1;; esac
  case ${s#* } in *[2367]?|*[2367]) return 1;; esac
}
# The directory above: as above, or root's with the sticky bit, where nobody can move or replace what is not theirs.
parent() { guarded "$1" || { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = 0 ] && [ -k "$1" ]; }; }
# A plain file of the given account with one name, or nothing at all.
plain() {
  exists "$1" || return 0
  { [ -f "$1" ] && [ ! -L "$1" ]; } || return 1
  s=$(stat -c '%u %h %a' -- "$1") || return 1
  case $s in "$2 1 "*[2367]?|"$2 1 "*[2367]) return 1;; "$2 1 "*) ;; *) return 1;; esac
}

boot=$(cat "$proc/sys/kernel/random/boot_id" 2>/dev/null)
word "$boot" || refuse no-boot-id
# The start time of PID 1 tells a restarted container from the same boot. "-": not readable here.
init_start() { s=$(cat "$proc/1/stat" 2>/dev/null) || return 1; set -f; set -- ${s##*) }; [ $# -ge 20 ] && number "${20}" && printf %s "${20}"; }
init=$(init_start) || init=-
[ -n "$init" ] || init=-
# The login session's control group (cgroup v2), if this process is in one.
scope=-
if [ -f "$cgroups/cgroup.controllers" ] && [ -r "$proc/self/cgroup" ]; then
  while IFS= read -r l; do
    case $l in
      *..*|*[!A-Za-z0-9:/@._-]*) ;;
      # Only one that can be seen here: another run judges its end by its absence.
      0::/*/session-*.scope) [ ! -e "$cgroups${l#0::}" ] || scope=${l#0::};;
    esac
  done < "$proc/self/cgroup"
fi

# Read a record; only what this script writes is accepted.
load() {
  r_run= r_boot= r_init= r_scope= r_pid= r_at= r_state= r_left=
  while IFS=' ' read -r k v; do
    case $k in
      run) word "$v" || return 1; r_run=$v;;
      boot) word "$v" || return 1; r_boot=$v;;
      init) word "$v" || return 1; r_init=$v;;
      scope) case $v in -) ;; *..*|*[!A-Za-z0-9:/@._-]*) return 1;; /*/session-*.scope) ;; *) return 1;; esac; r_scope=$v;;
      pid) number "$v" || return 1; r_pid=$v;;
      at) number "$v" || return 1; r_at=$v;;
      state) case $v in active|cut|left) ;; *) return 1;; esac; r_state=$v;;
      left) [ "$v" = - ] || number "$v" || return 1; r_left="$r_left $v";;
      *) return 1;;
    esac
  done < "$1" || return 1
  [ -n "$r_run" ] && [ -n "$r_boot" ] && [ -n "$r_init" ] && [ -n "$r_scope" ] && [ -n "$r_pid" ] && [ -n "$r_at" ] && [ -n "$r_state" ]
}
# 0 only with proof that no command of the recorded run is left; $1: may its process groups be asked for.
ended() {
  if [ "$r_boot" != "$boot" ]; then why=restart; return 0; fi
  if [ "$r_init" != - ] && [ "$init" != - ] && [ "$r_init" != "$init" ]; then why=restart; return 0; fi
  if [ "$r_scope" != - ] && [ "$r_scope" != "$scope" ] && [ -f "$cgroups/cgroup.controllers" ] && [ ! -e "$cgroups$r_scope" ]; then
    why=session-ended
    return 0
  fi
  [ "$1" = own ] && [ "$r_state" != active ] && [ -n "$r_left" ] || return 1
  for g in $r_left; do
    [ "$g" != - ] && [ "$g" -gt 1 ] || return 1
    e=$(kill -s 0 -- "-$g" 2>&1) && return 1
    case $e in *'o such process'*) ;; *) return 1;; esac
  done
  why=commands-ended
}

# An ordinary account's run does not start while a root run is active or its end is unknown.
no_root_run() {
  exists "$rootdir/apply.run" || return 0
  if ! { guarded "$rootdir" && plain "$rootdir/apply.run" 0 && load "$rootdir/apply.run"; }; then
    exists "$rootdir/apply.run" || return 0 # it ended in between
    refuse unsafe-root-record
  fi
  ended other || { say "ROOT $r_state $r_run $r_pid $r_at"; exit 3; }
}
if [ "$me" = 0 ]; then
  dir=$rootdir mode=0755 mask=022 name=apply
else
  no_root_run
  id=$(cat "$machine" 2>/dev/null)
  [ -n "$id" ] || id=$boot
  id=$(printf %s "$id" | sha256sum | cut -c1-16)
  { word "$id" && [ "${#id}" = 16 ]; } || refuse no-machine-id
  dir=$userdir mode=0700 mask=077 name=apply-$id
fi
case $dir in /*/*) ;; /?*) refuse no-parent-directory;; *) refuse arguments;; esac
[ -d "${dir%/*}" ] || refuse no-parent-directory
parent "${dir%/*}" || refuse unsafe-parent
exists "$dir" || mkdir -m "$mode" -- "$dir" 2>/dev/null || exists "$dir" || refuse cannot-create-directory
guarded "$dir" && [ "$(stat -c %u -- "$dir")" = "$me" ] || refuse unsafe-directory
cd -- "$dir" || refuse unsafe-directory
[ "$(stat -c %d:%i -- .)" = "$(stat -c %d:%i -- "$dir")" ] || refuse unsafe-directory
lock=$name.lock rec=$name.run
plain "$lock" "$me" || refuse unsafe-lock
( : >> "$lock" ) 2>/dev/null || refuse cannot-open-lock
exec 9>> "$lock"
if [ "$wait" = 0 ]; then flock -n 9; else flock -w "$wait" 9; fi
rc=$?
if [ "$rc" = 1 ]; then
  if plain "$rec" "$me" && [ -f "$rec" ] && load "$rec"; then say "BUSY $r_run $r_pid $r_at"; else say 'BUSY - - -'; fi
  exit 3
fi
[ "$rc" = 0 ] || refuse flock-failed
# The file that was locked must still be the one at the path: otherwise another run could lock a new one.
plain "$lock" "$me" && [ "$(stat -L -c %d:%i -- /dev/fd/9)" = "$(stat -c %d:%i -- "$lock")" ] || refuse lock-replaced
# A root run may have started while this one waited.
[ "$me" = 0 ] || no_root_run
before=
if exists "$rec"; then
  plain "$rec" "$me" && load "$rec" || refuse unsafe-record
  ended own || { say "UNFINISHED $r_state $r_run $r_pid $r_at"; exit 3; }
  before=" $r_run $why"
fi
at=$(date +%s)
number "$at" || refuse clock
plain "$rec.new" "$me" || refuse unsafe-record
write_record() {
  (
    umask "$mask"
    {
      printf 'run %s\nboot %s\ninit %s\nscope %s\npid %s\nat %s\nstate %s\n' "$run" "$boot" "$init" "$scope" "$$" "$at" "$1"
      for g in $left; do printf 'left %s\n' "$g"; done
    } > "$rec.new" && mv -f -- "$rec.new" "$rec"
  ) 2>/dev/null
}
left=
write_record active || refuse cannot-write-record
trap '' HUP INT PIPE
say "HELD$before"

busy=0 group=- over=cut
while IFS= read -r line; do
  case $line in
    B) busy=1 group=-;;
    'P '*) number "${line#P }" && group=${line#P };;
    E) busy=0;;
    L) left="$left $group" busy=0;;
    Q) over=left; break;;
    *) left="$left -";;
  esac
done
[ "$busy" = 0 ] || left="$left $group"
if [ -z "$left" ] && rm -f -- "$rec" && ! exists "$rec"; then say RELEASED; else write_record "$over"; say KEPT; fi 2>/dev/null
exit 0
