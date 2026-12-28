# Sinter fixed disk functions: the one place that waits until something is on the disk and can tell when it did not get
# there (docs/design/v1.25.0/r2-sync.md). A constant part of the fixed scripts that promise it, put in front of them.
# "sync -- FILE" of uutils coreutils (Ubuntu 26.04) is sync(2), which never reports a failed write. So it is used only
# with GNU coreutils, there under the name gnusync; any other program gets -d (fdatasync) for a file, and -f (syncfs) and
# then -d for a directory. A failure is final: nothing else is tried, and sync without an operand is never used, since it would hide it.
disk_sync=
disk_program() {  # sets disk_sync: gnusync or sync when that one is GNU coreutils, else "other"
  [ -z "$disk_sync" ] || return 0
  for disk_sync in gnusync sync; do
    case $(LC_ALL=C "$disk_sync" --version 2>/dev/null </dev/null) in *'(GNU coreutils)'*) return 0;; esac
  done
  disk_sync=other
}
disk_ask() {  # <program> <operands>... ; 0 written, 2 this file system cannot do it for a directory, 1 anything else
  disk_said=$(LC_ALL=C "$@" 2>&1) && return 0
  # "Invalid argument" (uutils: "Invalid input") is no failed write.
  disk_other=$(printf '%s\n' "$disk_said" | grep -cv -e ': Invalid argument$' -e ': Invalid input$') || :
  [ "$disk_other" = 0 ] || return 1
  return 2
}
to_disk() {  # <path>... ; files and directories, never links ; 0 only when each of them is on the disk
  disk_program
  if [ "$disk_sync" != other ]; then
    disk_ask "$disk_sync" -- "$@" && return 0 || [ $? = 2 ] || return 1
    # Then the file system, but only when no file is asked for: that call may not report its data (Linux before 5.8).
    for disk_path in "$@"; do [ -d "$disk_path" ] || return 1; done
    system_to_disk "$@"
    return
  fi
  for disk_path in "$@"; do
    if [ -d "$disk_path" ]; then system_to_disk "$disk_path"; else sync -d -- "$disk_path" 2>/dev/null; fi || return 1
  done
}
system_to_disk() {  # <directory>... ; the file systems they are on ; names and attributes, and data as far as the kernel tells
  disk_program
  # For the file system Linux can say yes although its journal has just failed (seen with ext4 on 5.14 and 7.0). GNU
  # sync is asked for the directory first: that writes the names and tells. Afterwards newer kernels tell it as well.
  # With -d the directory alone may leave a name out, so there only afterwards.
  if [ "$disk_sync" = other ]; then
    sync -f -- "$@" 2>/dev/null || return 1
    disk_ask sync -d -- "$@" && return 0
  else
    disk_ask "$disk_sync" -- "$@" || [ $? = 2 ] || return 1
    "$disk_sync" -f -- "$@" 2>/dev/null || return 1
    disk_ask "$disk_sync" -- "$@" && return 0
  fi
  [ $? = 2 ]
}
tree_to_disk() {  # <directory> ; 0 only when all below it is on the disk
  # The file system once: names, attributes and most of the work. Then each file: Linux before 5.8 does not report the
  # failed write of a file's data for the file system, and later ones tell it only to the first who asks. What this
  # account may not read is left to the first step.
  system_to_disk "$1" || return 1
  if [ "$disk_sync" = other ]; then disk_one=sync; else disk_one=$disk_sync; fi
  find "$1" -type d ! '(' -readable -executable ')' -prune -o -type f -readable -exec "$disk_one" -d -- {} + 2>/dev/null || return 1
}
