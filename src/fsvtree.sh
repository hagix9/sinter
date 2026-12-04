# Sinter fixed validation-tree script (OD-P11, plugin-platform §6.7). A constant: it is never built at run
# time and never extended; every varying value arrives as an argument. Run as: sh -c <this text> sh <op> <args...>
#   make    <root> <root-id>
#   put     <root> <root-id> <T> <G|-> <T-id> <relpath> <mode>   (content on stdin)
#   discard <root> <root-id> <T> <G|-> <T-id>
# make prints "<T> <G|-> <T-id>" when T is made and left in place for put, the validator and discard.
# T is the private directory ".sinter-vtree.XXXXXXXX" (mode 0700) made in <root>, which must be a directory
# nobody else can rename entries in. As root T's identity is the random group G it was created with
# (setpriv --regid G); every later step proves owner, G and the device:inode recorded by make.
# <root> is pinned as fd 4 and T as fd 5. The script never renames anything, never publishes, never follows
# a symlink and never reads a file: put writes its standard input to one new file below T (relpath: 1 to 4
# components of [A-Za-z0-9._-], none "." or ".." or starting with "-"; directories it needs are made 0700;
# an existing name, a symlink or anything that is not its own directory is refused).
# Exit code: 0 done, 3 REJECT (identity or arguments not proven: nothing was written), 5 discard done but
# the state of T is unknown; any other code: a step failed. discard prints one last line, the only CLEANUP
# line: CLEANUP:clean | CLEANUP:left:<path> | CLEANUP:unknown (a <path> with a control character is "?").
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
[ $# -ge 1 ] || { printf 'REJECT: no operation\n' >&2; exit 3; }
op=$1; shift
me=$(id -u)
reject() { printf 'REJECT: %s\n' "$1" >&2; exit 3; }
case $op in
  make) [ $# = 2 ] || reject "bad arguments";;
  put) [ $# = 7 ] || reject "bad arguments";;
  discard) [ $# = 5 ] || reject "bad arguments";;
  *) reject "unknown operation";;
esac

trusted_dir() {  # cwd = <root>: nobody but root/us can rename or unlink entries here
  st=$(stat -c '%u %a' . 2>/dev/null) || return 1
  set -- $st
  [ $# = 2 ] || return 1
  [ "$1" = 0 ] || [ "$1" = "$me" ] || return 1
  case ${#2} in 1) m=000$2;; 2) m=00$2;; 3) m=0$2;; 4) m=$2;; *) return 1;; esac
  case $m in *[!0-7]*) return 1;; esac
  case ${m%???} in 1|3|5|7) return 0;; esac
  g=${m#??}; g=${g%?}; o=${m#???}
  case $g in 2|3|6|7) return 1;; esac
  case $o in 2|3|6|7) return 1;; esac
  return 0
}
no_setgid() {  # cwd = <root>: a directory made in it would inherit its group, so G could not identify it
  m=$(stat -c %a .)
  case ${#m} in 4) case ${m%???} in 2|3|6|7) return 1;; esac;; esac
  return 0
}
valid() {  # <kind> <value>
  case $1 in
    id) case $2 in ''|*[!0-9]*) return 1;; esac;;
    optid) [ "$2" = - ] || valid id "$2";;
    devino) case $2 in ''|*[!0-9:]*|:*|*:|*:*:*) return 1;; *:*) ;; *) return 1;; esac;;
    tree) case $2 in .sinter-vtree.*[!A-Za-z0-9]*|.sinter-vtree.|.sinter-vtree.*/*) return 1;; .sinter-vtree.*) ;; *) return 1;; esac;;
    mode) case $2 in [0-7][0-7][0-7]) ;; *) return 1;; esac;;
    rel)
      case $2 in ''|/*|*/|*//*) return 1;; esac
      n=0; rest=$2
      while :; do
        c=${rest%%/*}
        case $c in ''|.|..|-*|*[!A-Za-z0-9._-]*) return 1;; esac
        n=$((n + 1)); [ "$n" -le 4 ] || return 1
        case $rest in */*) rest=${rest#*/};; *) break;; esac
      done;;
  esac
}
pin_root() {  # <root> <root-id>  -> cwd = <root>, fd 4 = <root>
  valid devino "$2" || reject "bad directory identity"
  case $1 in /*) ;; *) reject "the directory must be an absolute path";; esac
  [ ! -L "$1" ] || reject "the directory is a symbolic link"
  cd -P -- "$1" 2>/dev/null || reject "cannot enter the directory"
  [ "$(stat -c '%d:%i' .)" = "$2" ] || reject "the directory is not the one that was checked"
  trusted_dir || reject "the directory could be changed by others: a validation tree is made only where nobody else can rename entries"
  exec 4< .
}
check_t() {  # cwd = T ; <G|-> <T-id|-> ; proves that cwd is the tree
  [ "$(stat -c %u .)" = "$me" ] || return 1
  if [ "$1" != - ]; then [ "$(stat -c %g .)" = "$1" ] || return 1; fi
  if [ "$2" != - ]; then [ "$(stat -c '%d:%i' .)" = "$2" ] || return 1; fi
}
show_t() {  # <t> ; the path of T as fd 5 reaches it, never more than one line
  p=$(readlink /proc/self/fd/5 2>/dev/null) || p=$1
  case $p in *[[:cntrl:]]*) p='?';; esac
  printf '%s' "$p"
}
enter_t() {  # <root> <root-id> <T> <G|-> <T-id>  -> cwd = T (proven), fd 4 = <root>, fd 5 = T
  valid tree "$3" && valid optid "$4" && valid devino "$5" || reject "bad tree identity"
  pin_root "$1" "$2"
  [ ! -L "$3" ] || reject "the tree name is a symbolic link"
  cd -P -- "$3" 2>/dev/null || reject "the tree is gone or was replaced; a stray .sinter-vtree.* may remain"
  check_t "$4" "$5" || reject "the tree is not the one made by make"
  [ "$(stat -c %a .)" = 700 ] || reject "the tree is not private"
  exec 5< .
}

case $op in
make)
  pin_root "$1" "$2"
  no_setgid || reject "the directory has the setgid bit: a directory made in it inherits its group, so Sinter cannot prove the tree is its own"
  if [ "$me" = 0 ]; then
    command -v setpriv >/dev/null 2>&1 || reject "setpriv (util-linux) is required to make a tree as root"
    G=$(( $(od -An -N4 -tu4 /dev/urandom) % 1000000000 + 3000000000 ))
    t=$(setpriv --regid "$G" --clear-groups mktemp -d -p . .sinter-vtree.XXXXXXXX)
  else
    G=-
    t=$(mktemp -d -p . .sinter-vtree.XXXXXXXX)
  fi
  t=${t#./}
  valid tree "$t" || reject "unexpected tree name; a stray .sinter-vtree.* may remain"
  [ ! -L "$t" ] || reject "the tree is not the one just created; a stray .sinter-vtree.* may remain"
  cd -P -- "$t" 2>/dev/null || reject "the tree cannot be entered; a stray .sinter-vtree.* may remain"
  if ! [ . -ef "../$t" ] || ! check_t "$G" - || [ "$(stat -c %a .)" != 700 ] || [ -n "$(ls -A)" ]; then
    reject "the tree is not the one just created; a stray .sinter-vtree.* may remain"
  fi
  tid=$(stat -c '%d:%i' .)
  valid devino "$tid" || exit 1
  printf '%s %s %s\n' "$t" "$G" "$tid"
  ;;
put)
  rel=$6; mode=$7
  valid rel "$rel" || reject "bad relative path"
  valid mode "$mode" || reject "bad mode"
  enter_t "$1" "$2" "$3" "$4" "$5"
  rest=$rel
  while :; do
    case $rest in */*) ;; *) break;; esac
    c=${rest%%/*}; rest=${rest#*/}
    [ ! -L "$c" ] || reject "a symbolic link in the tree"
    if [ ! -e "$c" ]; then mkdir -m 700 -- "$c"; fi
    [ -d "$c" ] && [ ! -L "$c" ] || reject "not a directory in the tree"
    cd -P -- "$c" 2>/dev/null || reject "cannot enter a directory in the tree"
    [ "$(stat -c %u .)" = "$me" ] || reject "a directory in the tree is not Sinter's own"
  done
  if [ -e "$rest" ] || [ -L "$rest" ]; then reject "the name exists in the tree"; fi
  set -C; cat > "$rest"; set +C
  [ -f "$rest" ] && [ ! -L "$rest" ] || exit 1
  chmod "$mode" "$rest"
  ;;
discard)
  t=$3; G=$4; tid=$5
  enter_t "$1" "$2" "$t" "$G" "$tid"
  find -P . -mindepth 1 -delete 2>/dev/null || true
  if cd -P -- /proc/self/fd/4 2>/dev/null && trusted_dir; then
    if [ "$G" != - ]; then
      find -P . -maxdepth 1 -mindepth 1 -name "$t" -type d -user "$me" -gid "$G" -inum "${tid#*:}" -empty -delete 2>/dev/null || true
    else
      find -P . -maxdepth 1 -mindepth 1 -name "$t" -type d -user "$me" -inum "${tid#*:}" -empty -delete 2>/dev/null || true
    fi
  fi
  n=$(stat -L -c %h /proc/self/fd/5 2>/dev/null) || n=
  case $n in
    0) printf 'CLEANUP:clean\n';;
    ''|*[!0-9]*) printf 'CLEANUP:unknown\n'; exit 5;;
    *) printf 'CLEANUP:left:%s\n' "$(show_t "$t")";;
  esac
  ;;
*) reject "unknown operation";;
esac
