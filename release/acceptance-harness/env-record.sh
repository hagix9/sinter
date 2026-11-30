#!/bin/bash
# ============================================================================
# Sinter local acceptance — guest environment record (v1.17.0,
# docs/design/v1.17.0/acceptance-model.md §4.2 items 4–7). Runs INSIDE the
# guest over the pinned ssh connection and only reads (cache-only package
# metadata reads; nothing is installed, refreshed or changed).
# Usage: env-record.sh pre|post
# Output: one `key=value` per line; `mount=<target> <source> <fstype>` for each
# mount (the controller decides eligibility from these lines: a host share is
# never eligible).
# ============================================================================
set -u
PHASE=${1:-pre}
echo "phase=$PHASE"
echo "recorded_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
. /etc/os-release 2>/dev/null
echo "os_id=${ID:-unknown}"
echo "os_version_id=${VERSION_ID:-unknown}"
echo "os_pretty=${PRETTY_NAME:-unknown}"
echo "arch=$(uname -m)"
echo "kernel=$(uname -r)"
echo "virt=$(systemd-detect-virt 2>/dev/null || echo none)"
echo "cpu_model=$(lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -1)"
echo "cpu_vendor=$(lscpu 2>/dev/null | sed -n 's/^Vendor ID: *//p' | head -1)"
echo "cpu_count=$(nproc 2>/dev/null)"
echo "mem_total_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
echo "pid1=$(ps -p 1 -o comm= 2>/dev/null)"
echo "systemd=$(systemctl --version 2>/dev/null | head -1)"
if command -v getenforce >/dev/null 2>&1; then echo "selinux=$(getenforce 2>/dev/null)"; else echo "selinux=absent"; fi
echo "firewalld=$(systemctl is-active firewalld 2>/dev/null)"
echo "sudo_n=$(sudo -n true 2>/dev/null && echo yes || echo no)"
echo "default_route_dev=$(ip -4 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") print $(i+1)}' | head -1)"
echo "root_fs=$(findmnt -n -o FSTYPE / 2>/dev/null)"
echo "subuid=$(tr '\n' ' ' < /etc/subuid 2>/dev/null)"
awk '{print "mount=" $2 " " $1 " " $3}' /proc/self/mounts
if [ "$PHASE" = post ]; then
  if command -v dnf >/dev/null 2>&1; then
    # cache-only: the metadata the run itself downloaded; "Repo-updated" is the repository's own timestamp
    sudo dnf -C -q -v repolist --enabled 2>/dev/null | awk -F': ' '/^Repo-id/ {id=$2} /^Repo-updated/ {gsub(/^ +/, "", $2); print "repo=" id " updated=" $2}' | sed 's/ \+/ /g'
  fi
  if [ -d /var/lib/apt/lists ]; then
    for f in /var/lib/apt/lists/*_InRelease; do
      [ -f "$f" ] || continue
      echo "repo=$(basename "$f" _InRelease) date=$(sed -n 's/^Date: //p' "$f" | head -1)"
    done
  fi
fi
echo "env_record=done"
