#!/bin/bash
# Local gate/builder (release/local-gate): the body of one detached step,
# started by lg-step.sh as a transient systemd unit (root, cwd /).
#   lg-exec.sh <name> <timeout_s> <root|user> <command> [args...]
# The environment handed to the command is only the allow-listed RELV_* keys of
# /var/lib/relv/run.env (root-owned, written by the controller), as `env K=V`,
# the way the kit's stages passed them. A non-root step runs through
# `sudo -n -u <user> -H`, as in the kit. The exit status is written last.
set -u
name=$1 tmo=$2 user=$3
shift 3
OUTD=/var/lib/relv/out
E=()
if [ -f /var/lib/relv/run.env ] && [ ! -L /var/lib/relv/run.env ] && [ "$(stat -c %u /var/lib/relv/run.env)" = 0 ]; then
  while IFS= read -r line; do
    k=${line%%=*}
    case $k in
      RELV_HOST_CONFIRM | RELV_HOST_REGEX_GATE | RELV_HOST_REGEX_BUILD | RELV_HOST_RUN | RELV_RUSTUP_INIT_SHA256 | RELV_TIMEOUT_FACTOR | RELV_BUILD_LABEL)
        E+=("$line") ;;
    esac
  done < /var/lib/relv/run.env
fi
if [ "$user" = root ]; then
  timeout -k 60 "$tmo" env "${E[@]}" "$@" > "$OUTD/$name.out" 2>&1
else
  timeout -k 60 "$tmo" sudo -n -u "$user" -H env "${E[@]}" "$@" > "$OUTD/$name.out" 2>&1
fi
rc=$?
echo "$rc" > "$OUTD/$name.rc.tmp" && mv -f "$OUTD/$name.rc.tmp" "$OUTD/$name.rc"
