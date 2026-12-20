#!/usr/bin/env bash
# Prepare the disposable Ubuntu 24.04 x86_64 gate host for the strict
# RELEASE.md Step 4 gate (v1.8.0). Derived from the v1.5.0 gate-host-prepare.sh;
# remediation items G-5, G-6, G-8, G-12 (boot id), G-13 are marked below.
#
# Creates the gate user `sinter` (passwordless sudo, also the SSH reference
# target user) and `sinter-nosudo`, runs sshd from ssh.service on 22 and 2222,
# creates the loopback SSH test key and known_hosts on this host (they never
# leave it), installs the pinned Rust toolchain for the gate user and /work.
# Run as root after `RELV_HOST_CONFIRM=<short host name>`. Idempotent: a second
# run converges to the same state. Reboot afterwards and run
# gate-host-postreboot-check.sh before the first gate command (RELEASE.md).
# Local revision 1 (Sinter v1.17.0, release/local-gate): the host check takes
# the per-run marker (relv-host-lib.sh local revision 1), and rustup-init is no
# longer the unpinned sh.rustup.rs script: the x86_64-unknown-linux-gnu
# rustup-init binary is downloaded with its published .sha256 and must match
# both that file and RELV_RUSTUP_INIT_SHA256, which the controller fetched
# over its own connection before the run (two channels). Everything else is
# unchanged.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

GATE_USER=sinter
NOSUDO_USER=sinter-nosudo
RUST_TOOLCHAIN=1.98.1
export DEBIAN_FRONTEND=noninteractive

relv_log "== gate-host-prepare start"
relv_require_host gate root
relv_hex64 "${RELV_RUSTUP_INIT_SHA256:-}" || relv_die 64 "RELV_RUSTUP_INIT_SHA256 must be the expected SHA-256 of rustup-init"

# First-boot activity, then a quiet package-manager window for the whole
# preparation and gate (G-13). The timers stay disabled on this disposable host.
# Bounded: a stuck cloud-init must not hold the preparation forever.
timeout 900 cloud-init status --wait > /dev/null 2>&1 || true
relv_quiesce_packages

# Another apt run can still start between the quiet window and these commands. Wait for its lock (never remove it);
# a lock or a mirror that stays unusable ends the preparation. DPkg::Lock::Timeout does not cover the package
# lists, so the update is tried again.
for i in 1 2 3 4 5 6 7 8 9 10; do
  apt-get -o DPkg::Lock::Timeout=300 update -q && break
  [ "$i" -lt 10 ] || relv_die 5 "apt-get update failed 10 times (see the messages above)"
  relv_log "apt-get update failed (try $i of 10)"
  sleep 15
done
apt-get -o DPkg::Lock::Timeout=300 install -y -q build-essential pkg-config libssl-dev python3 git attr acl \
  openssh-server openssh-client curl ca-certificates

id "$GATE_USER" > /dev/null 2>&1 || useradd -m -s /bin/bash "$GATE_USER"
id "$NOSUDO_USER" > /dev/null 2>&1 || useradd -m -s /bin/bash "$NOSUDO_USER"
# Validated before it is installed: a broken fragment in sudoers.d would
# disable sudo on the whole host.
frag=$(mktemp)
printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$GATE_USER" > "$frag"
visudo -cf "$frag" > /dev/null || relv_die 4 "sudoers fragment rejected by visudo"
install -m 440 "$frag" "$RELV_ROOT/etc/sudoers.d/90-sinter-gate"
rm -f "$frag"
gate_home=$(getent passwd "$GATE_USER" | cut -d: -f6)
nosudo_home=$(getent passwd "$NOSUDO_USER" | cut -d: -f6)
relv_abspath "$gate_home" && relv_abspath "$nosudo_home" || relv_die 4 "unexpected home directory"

# sshd on 22 and 2222 from ssh.service only (no socket activation).
printf 'Port 22\nPort 2222\n' > "$RELV_ROOT/etc/ssh/sshd_config.d/10-sinter-gate.conf"
sshd -t || relv_die 4 "sshd configuration rejected"
systemctl disable --now ssh.socket > /dev/null 2>&1 || true
systemctl enable ssh.service > /dev/null 2>&1
systemctl restart ssh.service

# Loopback SSH test identity, authorized for both users; known_hosts by
# keyscan of this host itself (not a trust path to any other host).
sudo -n -u "$GATE_USER" -- sh -c 'umask 077; mkdir -p "$HOME/.ssh"; [ -f "$HOME/.ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -f "$HOME/.ssh/id_ed25519"'
for u in "$GATE_USER" "$NOSUDO_USER"; do
  h=$(getent passwd "$u" | cut -d: -f6)
  install -d -m 700 -o "$u" -g "$u" "$RELV_ROOT$h/.ssh"
  cat "$RELV_ROOT$gate_home/.ssh/id_ed25519.pub" >> "$RELV_ROOT$h/.ssh/authorized_keys"
  sort -u -o "$RELV_ROOT$h/.ssh/authorized_keys" "$RELV_ROOT$h/.ssh/authorized_keys"
  chown "$u:$u" "$RELV_ROOT$h/.ssh/authorized_keys"
  chmod 600 "$RELV_ROOT$h/.ssh/authorized_keys"
done
sudo -n -u "$GATE_USER" -- sh -c 'kh="$HOME/.ssh/known_hosts_gate"; : > "$kh"; for h in 127.0.0.1 localhost; do for p in 22 2222; do ssh-keyscan -p "$p" "$h" >> "$kh" 2> /dev/null; done; done; [ -s "$kh" ]' ||
  relv_die 4 "loopback known_hosts is empty"

# Pinned Rust toolchain for the gate user, from a rustup-init binary whose
# SHA-256 must equal the published .sha256 and RELV_RUSTUP_INIT_SHA256.
sudo -n -u "$GATE_USER" -- sh -c 'set -eu; d=$(mktemp -d); u=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu
curl --proto =https --tlsv1.2 -sSf "$u/rustup-init" -o "$d/rustup-init"; curl --proto =https --tlsv1.2 -sSf "$u/rustup-init.sha256" -o "$d/rustup-init.sha256"
pub=$(cut -d" " -f1 "$d/rustup-init.sha256"); got=$(sha256sum "$d/rustup-init" | cut -d" " -f1)
echo "rustup-init sha256 got=$got published=$pub expected='"$RELV_RUSTUP_INIT_SHA256"'"
[ "$got" = "$pub" ] && [ "$got" = '"$RELV_RUSTUP_INIT_SHA256"' ] || { echo "STOP rustup-init digest mismatch"; exit 5; }
chmod 700 "$d/rustup-init"; "$d/rustup-init" -y -q --profile minimal --default-toolchain '"$RUST_TOOLCHAIN"' -c rustfmt -c clippy
rm -rf "$d"; . "$HOME/.cargo/env"; rustc --version; cargo --version; cargo fmt --version; cargo clippy --version' || relv_die 5 "Rust toolchain installation failed"
install -d -m 755 -o "$GATE_USER" -g "$GATE_USER" "$RELV_ROOT/work"

# G-8: script(1) is a strict-mode test prerequisite.
sudo -n -u "$GATE_USER" -- sh -c 'command -v script' > /dev/null || relv_die 3 "script(1) is missing for $GATE_USER"
relv_log "script(1) present"

# G-5: the gate user's home and every directory above it carry no ACL or
# extended attribute (the trust checks refuse them); /work as well.
relv_check_no_acl_xattr "$gate_home" /work

# G-6: user.* xattrs as the gate user and security.* through sudo -n work on
# the filesystems the tests use, including a root-owned file under /root as
# tests/file_safety.rs does (closure revision).
relv_xattr_selftest "$GATE_USER" /tmp /work "$gate_home"
relv_xattr_selftest_root "$GATE_USER" /root

# The user without sudo reaches the secondary port with the same key and is
# refused by sudo (a sudo-capable second user would make the denied test pass
# for the wrong reason).
out=$(sudo -n -u "$GATE_USER" -- ssh -i "$gate_home/.ssh/id_ed25519" -o BatchMode=yes \
  -o UserKnownHostsFile="$gate_home/.ssh/known_hosts_gate" -o StrictHostKeyChecking=yes \
  -p 2222 "$NOSUDO_USER@127.0.0.1" 'id -un; sudo -n true > /dev/null 2>&1 && echo HAS_SUDO || echo NO_SUDO') ||
  relv_die 4 "loopback SSH to $NOSUDO_USER on port 2222 failed"
[ "$out" = "$(printf '%s\nNO_SUDO' "$NOSUDO_USER")" ] || relv_die 4 "$NOSUDO_USER must reach port 2222 and have no sudo"
relv_log "$NOSUDO_USER: SSH on 2222 ok, sudo refused"

# G-12: record the boot this preparation ran in, so the post-reboot check can
# prove the host was rebooted afterwards.
install -d -m 755 "$RELV_ROOT/var/lib/relv"
cat "$RELV_ROOT/proc/sys/kernel/random/boot_id" > "$RELV_ROOT/var/lib/relv/gate-prepare-boot-id"
relv_log "== gate-host-prepare end: reboot, then run gate-host-postreboot-check.sh"
