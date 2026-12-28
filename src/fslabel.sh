# Sinter fixed label functions: the one place that gives what Sinter makes its SELinux type
# (docs/design/v1.25.0/r2-files.md). A constant part of the fixed scripts that make files, put in front of them.
# Every function works on an object that is not at its final name yet, and prints one word:
#   -          this host or this file system has no labels: nothing done
#   set        a new object has the type the policy (with its local rules) gives its final path
#   none       the policy gives this path no type: a new object keeps the one it was made with
#   kept       the object has the context of the one it replaces
#   ?<why>     tool, unknown (the policy gave no answer) or refused: the type is not known to be right
# Only the type is set, as restorecon does; the SELinux user stays that of the process that made the object.
labels_on() { [ -e /sys/fs/selinux/enforce ]; }
not_set() {  # <object> ; a mount without its own labels has nothing to set
  o=$(findmnt -n -o OPTIONS -T "$1" 2>/dev/null) || o=seclabel
  case ",$o," in *,seclabel,*) printf '?refused';; *) printf '%s' -;; esac
}
label_object() {  # <file|lnk_file> <object> <directory> <new:NAME|keep:NAME|->
  if [ "$4" = - ] || ! labels_on; then printf '%s' -; return 0; fi
  p=${3%/}/${4#*:}
  case $4 in keep:*)
    c=$(stat -c %C -- "$p" 2>/dev/null) || { printf '?unknown'; return 0; }
    if chcon -h -- "$c" "$2" 2>/dev/null; then printf kept; else not_set .; fi
    return 0;;
  esac
  command -v matchpathcon >/dev/null 2>&1 || { printf '?tool'; return 0; }
  c=$(matchpathcon -n -m "$1" -- "$p" 2>/dev/null) || { printf '?unknown'; return 0; }
  case $c in '<<none>>') printf none; return 0;; *[[:space:]]*) printf '?unknown'; return 0;; *:*:?*) ;; *) printf '?unknown'; return 0;; esac
  c=${c#*:*:}
  if chcon -h -t "${c%%:*}" -- "$2" 2>/dev/null; then printf set; else not_set .; fi
}
label_tree() {  # cwd = a finished tree whose names have no newline and no backslash ; <final path> <private directory for lists>
  labels_on || { printf '%s' -; return 0; }
  command -v matchpathcon >/dev/null 2>&1 || { printf '?tool'; return 0; }
  p=$(printf %s "${1%/}" | sed 's/[\\%]/&&/g')
  for k in d:dir f:file l:lnk_file; do
    find . -type "${k%:*}" -printf '%p\n' > "$2/names" || { printf '?unknown'; return 0; }
    [ -s "$2/names" ] || continue
    find . -type "${k%:*}" -printf "$p/%P\\0" | xargs -0 matchpathcon -n -m "${k#*:}" -- > "$2/types" 2>/dev/null || { printf '?unknown'; return 0; }
    [ "$(wc -l < "$2/names")" = "$(wc -l < "$2/types")" ] || { printf '?unknown'; return 0; }
    for t in $(cut -d: -f3 "$2/types" | sort -u); do
      case $t in *[!A-Za-z0-9_]*) [ "$t" = '<<none>>' ] && continue; printf '?unknown'; return 0;; esac
      cut -d: -f3 "$2/types" | paste -d: - "$2/names" | sed -n "s/^$t://p" > "$2/these"
      xargs -d '\n' chcon -h -t "$t" -- < "$2/these" 2>/dev/null || { not_set .; return 0; }
    done
  done
  printf set
}
