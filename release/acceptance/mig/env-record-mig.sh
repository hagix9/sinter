#!/bin/sh
# Environment record for MIG measurement (ADDENDUM-MIG-R1 §3): run in the
# guest, read-only. Output key=value lines (acc_record.py reads os.id,
# os.version_id, os.arch). Records the implementations that matter to the
# fixed argv of collection: sudo vs sudo-rs, GNU coreutils vs uutils.
set -u
LC_ALL=C
export LC_ALL
emit() { printf '%s=%s\n' "$1" "$2"; }
. /etc/os-release 2>/dev/null || true
emit os.id "${ID:-unknown}"
emit os.version_id "${VERSION_ID:-unknown}"
emit os.pretty_name "${PRETTY_NAME:-unknown}"
emit os.arch "$(uname -m)"
emit kernel "$(uname -r)"
if command -v systemd-detect-virt >/dev/null 2>&1; then emit virt "$(systemd-detect-virt 2>/dev/null || echo none)"; fi
if command -v getenforce >/dev/null 2>&1; then emit selinux "$(getenforce)"; else emit selinux none; fi
pkgver() {
  if command -v rpm >/dev/null 2>&1; then rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$1" 2>/dev/null | head -1
  elif command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package}-${Version}\n' "$1" 2>/dev/null | head -1
  fi
}
for p in coreutils rust-coreutils findutils acl attr sudo sudo-rs openssh-server shadow-utils passwd login util-linux; do
  v=$(pkgver "$p"); [ -n "$v" ] && emit "pkg.$p" "$v"
done
if sudo --version 2>/dev/null | head -1 | grep -qi 'sudo-rs'; then emit sudo.impl sudo-rs
elif sudo --version >/dev/null 2>&1; then emit sudo.impl "sudo $(sudo --version 2>/dev/null | head -1 | awk '{print $NF}')"
else emit sudo.impl none; fi
if ls --version 2>/dev/null | head -1 | grep -qi 'uutils'; then emit coreutils.impl uutils
elif ls --version 2>/dev/null | head -1 | grep -qi 'GNU'; then emit coreutils.impl gnu
else emit coreutils.impl unknown; fi
emit sshd.version "$(/usr/sbin/sshd -V 2>&1 | head -1)"
