#!/bin/bash
# ============================================================================
# Remote run wrapper  --  HARNESS-FIX COPY (B2/B3)
# Runs the FROZEN acceptance-target.sh UNCHANGED, but inside a private mount
# namespace where /var/tmp/sinter-acceptance is bind-mounted onto this run's
# exclusive per-run directory. The real /var/tmp/sinter-acceptance is never
# deleted or replaced, and the raw log lands in the run-specific directory by
# construction (no post-hoc move/edit of the log).
#
# args: $1=per-run work dir  $2=label  $3=tarball  $4=exp_art  $5=exp_exe  $6=exp_ver
#       [$7=compatibility profile file  $8=profile name] (v1.17.0, both or none)
# Run as root (mount needs CAP_SYS_ADMIN). Exit 41/42 signal setup failure,
# 43 a profile file without a name (or the reverse).
# ============================================================================
set -u
WORK=$1; LABEL=$2; TARBALL=$3; EXP_ART=$4; EXP_EXE=$5; EXP_VER=$6
PROFILE_FILE=${7:-}; PROFILE_NAME=${8:-}
[ -d "$WORK" ] || exit 41
if [ -n "$PROFILE_FILE" ] || [ -n "$PROFILE_NAME" ]; then
  [ -n "$PROFILE_FILE" ] && [ -n "$PROFILE_NAME" ] || exit 43
  set -- "$LABEL" "$TARBALL" "$EXP_ART" "$EXP_EXE" "$EXP_VER" "$PROFILE_FILE" "$PROFILE_NAME"
else
  set -- "$LABEL" "$TARBALL" "$EXP_ART" "$EXP_EXE" "$EXP_VER"
fi
# private mount namespace: bind this run's dir over the frozen script's WORK path
exec unshare -m bash -c '
  w=$0
  mount --bind "$w" /var/tmp/sinter-acceptance || exit 42
  exec sudo -u sinter -H bash /tmp/acceptance-target.sh "$@"
' "$WORK" "$@"
