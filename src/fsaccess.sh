# Sinter fixed script for files that decide who can administer the host (DESIGN §40.14): sudoers and sshd_config. A
# constant: never built at run time and never extended; every varying value is an argument. Run as root:
#   sh -c <this text> sh <op> <hints> ...
#   <hints> are lines "words<TAB>text": when visudo says these words, the text is told. Both are constants of Sinter.
#   check <sudoers|sshd> <candidate> <destination>   changes nothing: is the candidate valid alone (sudoers.d), and is
#         the whole configuration valid with the candidate in the place of the destination. The configuration is copied
#         into a private directory in /run for that, and its includes are followed there.
#   swap  <dir> <name> <stage> <payload-id> <present-id|-> <account|->   sudoers only: puts <stage>/payload in place,
#         checks the real configuration and that <account> can still use sudo without a password, and puts the previous
#         file back when a check fails. One process, because a later sudo might be refused.
# A tool's own words are never printed, since it may quote lines of the file; only a line number is. Exit: 0 done,
# 3 REJECT (nothing was changed), 4 PUTBACK (the previous state is back), 5 STUCK (it could not be put back),
# 6 UNWRITTEN (the present state is as it says, but it is not known to be on the disk).
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
reject() { printf 'REJECT: %s\n' "$1" >&2; exit 3; }
[ "$(id -u)" = 0 ] || reject "this file can only be checked as root"
[ $# -ge 1 ] || reject "bad arguments"
op=$1 hints=${2:-}
shift
[ $# = 0 ] || shift
same() { # is $1 the destination, by whatever name
  { [ -e "$1" ] && [ "$1" -ef "$dest" ]; } || { [ "${1##*/}" = "${dest##*/}" ] && [ "${1%/*}/." -ef "${dest%/*}/." ]; }
}
tool() { # runs a checker without its output; $why says what was wrong
  said=$(timeout -k 5 60 "$@" 2>&1 < /dev/null) && return 0
  rc=$?
  n=$(printf '%s\n' "$said" | sed -n -e 's/^.* line \([0-9]\{1,6\}\).*$/\1/p' -e 's/^[^:]*:\([0-9]\{1,6\}\):.*$/\1/p' | head -n 1)
  why="exit status $rc${n:+, line $n}"
  case ${1##*/} in visudo) ;; *) return 1;; esac
  while IFS='	' read -r words told; do
    [ -n "$words" ] || continue
    case $said in *"$words"*) why="$why; the visudo of this host is that of sudo-rs: $told"; break;; esac
  done << HINTS
$hints
HINTS
  return 1
}
plain_text() { [ "$(tr -d '\000' < "$1" | wc -c)" = "$(wc -c < "$1")" ]; }
# Copy configuration file $1 to $2 with its includes copied as well and named there. $3 is the depth. A subshell keeps
# the variables of each level apart.
conf() (
  [ "$3" -le 16 ] || reject "the includes are nested too deeply"
  from=$1
  if same "$1"; then from=$candidate; fi
  { [ -f "$from" ] && [ -r "$from" ] && plain_text "$from"; } || reject "the included file $1 cannot be read"
  held=0 more=1
  while [ $more = 1 ]; do
    end='\n'
    IFS= read -r line || { more=0 end=''; }
    [ $more = 1 ] || [ -n "$line" ] || break
    l=${line#"${line%%[![:space:]]*}"}
    new=$line
    case $kind:$l in
    sudoers:[#@]include[[:blank:]]*|sudoers:[#@]includedir[[:blank:]]*)
      [ $held = 0 ] || reject "$1 has an include after a continued line, which cannot be followed"
      word=${l%%[[:blank:]]*}
      arg=${l#"$word"}
      arg=${arg#"${arg%%[![:space:]]*}"}
      arg=${arg%"${arg##*[![:space:]]}"}
      case $arg in ''|*[[:space:]\"\\%#]*) reject "$1 has an include that cannot be followed (quotes, spaces, escapes and %h are not supported)";; esac
      case $arg in /*) ;; *) arg=${1%/*}/$arg;; esac
      case $word in
      ?include)
        t=$(mktemp "$work/f.XXXXXXXX") || reject "cannot write in /run"
        conf "$arg" "$t" $(($3 + 1)) || exit 3;;
      *)
        t=$(mktemp -d "$work/d.XXXXXXXX") || reject "cannot write in /run"
        seen=0
        for f in "$arg"/*; do
          b=${f##*/}
          case $b in *.*|*'~') continue;; esac
          [ -f "$f" ] || continue
          if same "$f"; then seen=1; fi
          conf "$f" "$t/$b" $(($3 + 1)) || exit 3
        done
        b=${dest##*/}
        case $b in *.*|*'~') seen=1;; esac
        if [ $seen = 0 ] && same "$arg/$b"; then conf "$dest" "$t/$b" $(($3 + 1)) || exit 3; fi;;
      esac
      new="$word $t";;
    sshd:[\"]*) reject "$1 has a quoted keyword, which is not supported";;
    sshd:[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:blank:]=]*)
      arg=${l#???????}
      arg=${arg#"${arg%%[![:space:]=]*}"}
      case $arg in ''|*[\"\\#]*) reject "$1 has an Include that cannot be followed (quotes, escapes and comments are not supported)";; esac
      new=
      set -f
      for pattern in $arg; do
        case $pattern in /*) ;; *) pattern=/etc/ssh/$pattern;; esac
        case ${pattern%/*} in *[*?[]*) reject "$1 has an Include with a pattern in a directory name, which cannot be followed";; esac
        set +f
        files=$(
          for f in "${pattern%/*}"/${pattern##*/}; do if [ -f "$f" ]; then printf '%s\n' "$f"; fi; done
          case ${dest##*/} in (${pattern##*/}) if [ ! -e "$dest" ] && same "${pattern%/*}/${dest##*/}"; then printf '%s\n' "$dest"; fi;; esac
        )
        set -f
        for f in $(printf '%s\n' "$files" | sort -u); do
          t=$(mktemp "$work/f.XXXXXXXX") || reject "cannot write in /run"
          conf "$f" "$t" $(($3 + 1)) || exit 3
          new="$new $t"
        done
      done
      set +f
      [ -z "$new" ] || new="Include$new";;
    esac
    case $line in *\\) held=1;; *) held=0;; esac
    printf "%s$end" "$new" || reject "cannot write in /run"
  done < "$from" > "$2"
)
case $op in
check)
  [ $# = 3 ] || reject "bad arguments"
  kind=$1 candidate=$2 dest=$3
  case $kind:$dest in
  sudoers:/etc/sudoers|sudoers:/etc/sudoers.d/*) main=/etc/sudoers name=visudo;;
  sshd:/etc/ssh/sshd_config|sshd:/etc/ssh/sshd_config.d/*) main=/etc/ssh/sshd_config name=sshd;;
  *) reject "bad arguments";;
  esac
  prog=$(command -v $name) || reject "$name is not installed on the host, so the file cannot be checked"
  { [ -f "$candidate" ] && [ ! -L "$candidate" ]; } || reject "the candidate is not a regular file"
  [ "$main" = "$dest" ] || [ -f "$main" ] || reject "there is no $main to check the file with"
  [ -n "$(find /run -maxdepth 0 -type d -uid 0 ! -perm /022)" ] || reject "/run is not a directory only root can write to"
  trap 'exit 3' HUP INT TERM
  work=$(mktemp -d /run/sinter-check.XXXXXXXX) || reject "cannot write in /run"
  trap 'rm -rf -- "$work"' EXIT
  if [ $kind = sudoers ] && [ "$main" != "$dest" ]; then
    tool "$prog" -cf "$candidate" || reject "visudo does not accept the file ($why)"
    printf 'the file alone\tvisudo -cf <the file>\taccepted\n'
  fi
  t=$(mktemp "$work/f.XXXXXXXX") || reject "cannot write in /run"
  conf "$main" "$t" 1 || exit 3
  if [ $kind = sudoers ]; then
    tool "$prog" -cf "$t" || reject "visudo does not accept the whole configuration with this file in it ($why)"
    printf 'the whole configuration with it\tvisudo -cf <private copy of the configuration>\taccepted\n'
  else
    tool "$prog" -t -f "$t" || reject "sshd does not accept the whole configuration with this file in it ($why)"
    printf 'the whole configuration with it\tsshd -t -f <private copy of the configuration>\taccepted\n'
  fi;;
swap)
  [ $# = 6 ] || reject "bad arguments"
  dir=$1 base=$2 stage=$3 payload=$4 present=$5 account=$6
  case $dir/$base in /etc/sudoers|/etc/sudoers.d/*) ;; *) reject "bad arguments";; esac
  case $base in ''|.|..|*/*) reject "bad arguments";; esac
  case $stage in .sinter-stage.*[!A-Za-z0-9]*|.sinter-stage.|*/*) reject "bad arguments";; .sinter-stage.*) ;; *) reject "bad arguments";; esac
  command -v visudo > /dev/null || reject "visudo is not installed on the host, so the file cannot be checked"
  cd -P -- "$dir" 2> /dev/null || reject "cannot enter the directory"
  [ -n "$(find . -maxdepth 0 -type d -uid 0 ! -perm /022)" ] || reject "others can write to the directory"
  [ -n "$(find "$stage/payload" -maxdepth 0 -type f -links 1 -uid 0 ! -perm /7022 2> /dev/null)" ] ||
    reject "sudo accepts only a file that belongs to root and that no group or other account can write"
  [ "$(stat -c %d:%i -- "$stage/payload")" = "$payload" ] || reject "the prepared file was replaced"
  id_of() { if [ -L "$base" ]; then printf link; elif [ -e "$base" ]; then stat -c %d:%i -- "./$base"; else printf -; fi; }
  [ "$(id_of)" = "$present" ] || reject "the present file changed meanwhile"
  previous=$stage/previous
  { [ ! -e "$previous" ] && [ ! -L "$previous" ]; } || reject "the staging directory is in use"
  uid= gid= home=
  if [ "$account" != - ]; then
    case $account in -*) reject "bad arguments";; esac
    entry=$(getent passwd "$account") || reject "the connecting account is not known on the host"
    IFS=: read -r user _ uid gid _ home _ << ENTRY
$entry
ENTRY
    case $uid:$gid in *[!0-9:]*|:*|*:) reject "the connecting account is not known on the host";; esac
    command -v setpriv > /dev/null || reject "setpriv (util-linux) is required to check the access of the connecting account"
  fi
  # As Sinter itself uses it, without a remembered password.
  access() {
    [ "$account" = - ] || tool setpriv --reuid "$uid" --regid "$gid" --init-groups env -i PATH="$PATH" HOME="$home" USER="$user" LOGNAME="$user" \
      /usr/bin/sudo -k -n -u root -- /usr/bin/env -i -C /root /bin/true
  }
  access || reject "the connecting account cannot use sudo without a password in the check, so a lost access could not be told"
  # From here to the end nothing stops the script: not a lost connection either.
  trap '' HUP INT TERM QUIT PIPE TSTP
  to_disk "$stage/payload" || reject "the new file could not be written to disk"
  [ "$present" = - ] || ln -T -- "$base" "$previous" || reject "cannot keep the present file"
  mv -fT -- "$stage/payload" "$base" || {
    rm -f -- "$previous"
    [ "$(id_of)" = "$present" ] && reject "cannot replace the file"
    printf 'STUCK: replacing the file failed\n' >&2; exit 5
  }
  bad=
  if ! tool visudo -cf /etc/sudoers; then bad="visudo does not accept the configuration with it ($why)"
  elif ! access; then bad="the connecting account could no longer use sudo without a password with it"
  fi
  if [ -n "$bad" ]; then
    if [ "$present" = - ]; then rm -f -- "$base"; else mv -fT -- "$previous" "$base"; fi
    # The rejected file may be on the disk already: then a power cut would bring it back.
    gone=1
    to_disk . || gone=
    if [ "$(id_of)" = "$present" ] && [ -z "$gone" ]; then
      printf 'UNWRITTEN: %s, and the previous state was put back, but the disk did not confirm that: after a power cut the refused file may be there\n' "$bad" >&2; exit 6
    fi
    if [ "$(id_of)" = "$present" ]; then printf 'PUTBACK: %s\n' "$bad" >&2; exit 4; fi
    printf 'STUCK: %s\n' "$bad" >&2; exit 5
  fi
  # It is in place and good, but the disk may not have its name: said, and a previous file stays in the stage.
  to_disk . || {
    if [ "$present" = - ]; then lost="it may be missing"; else lost="the previous file may be back"; fi
    printf 'UNWRITTEN: the new file is in place and passed the checks, but the disk did not confirm it: after a power cut %s\n' "$lost" >&2; exit 6
  }
  rm -f -- "$previous"
  printf 'the configuration in place\tvisudo -cf /etc/sudoers\taccepted\n'
  [ "$account" = - ] || printf 'the access of the connecting account\tsudo -k -n -u root -- /bin/true\tworks\n';;
*) reject "bad arguments";;
esac
