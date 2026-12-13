#!/usr/bin/env bash
# Sinter release step 4: mandatory Linux x86_64 validation gate (strict).
# Runs the pinned RELEASE.md commands, in order, in a clean checkout of
# RC_COMMIT, and writes all output to one log. Stops at the first failure.
# Derived from the v1.5.0 linux-gate.sh; remediation items L-6 and L-7, and
# S3-C1 (no Python bytecode cache in the checkout, below).
#
# Strict mode: SINTER_TEST_STRICT=1 turns every unmet test prerequisite into
# a hard failure (SINTER_TEST_REQUIRED panic) instead of a skip, so a PASS
# means no test skipped. The SSH reference target is this host itself
# (sshd on 22 and 2222, prepared by gate-host-prepare.sh); the throwaway
# local sshd suites are enabled with SINTER_TEST_LOCAL_SSHD=1.
#
# Usage (as the gate user, after gate-host-postreboot-check.sh):
#   RELV_HOST_CONFIRM=<short host name> linux-gate.sh /work/sinter <RC_COMMIT> /work/linux-gate.log [<steps>]
#
# v1.18.1 Phase 3 (release/local-gate/GATE-REUSE.md): before the steps the log records the environment
# (kernel, host package set digest, python/rustfmt/clippy/git versions), the SHA-256 of the harness
# scripts that run here, the per-step input fingerprints of the checkout (step_inputs.py) and the step
# selection. <steps> (optional, comma separated) runs only those pinned steps, in the pinned order;
# the others are logged "not-selected" and the verdict is PASS-SELECTED, which is never a gate PASS on
# its own: the other steps must be reused from earlier gate runs under step_inputs.py's decision.
# gateway-test needs root-test in the same run (it runs the root binary root-test built). Without the
# argument every step runs, exactly as before.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

[ $# -eq 3 ] || [ $# -eq 4 ] || relv_die 64 "usage: linux-gate.sh <repo> <RC_COMMIT> <log> [<steps>]"
REPO=$1 RC=$2 LOG=$3
ALL_STEPS="root-fmt root-clippy root-test installer-test checker-test gateway-fmt gateway-clippy gateway-test"
SELECT=${4:-$(echo $ALL_STEPS | tr ' ' ',')}
printf '%s' "$SELECT" | grep -Eq '^[a-z-]+(,[a-z-]+)*$' || relv_die 64 "steps must be a comma-separated list of step names"
for s in $(printf '%s' "$SELECT" | tr ',' ' '); do
  case " $ALL_STEPS " in *" $s "*) ;; *) relv_die 64 "unknown step $s" ;; esac
done
[ -z "$(printf '%s\n' "$SELECT" | tr ',' '\n' | LC_ALL=C sort | uniq -d)" ] || relv_die 64 "a step is listed twice"
selected() { case ",$SELECT," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
if selected gateway-test && ! selected root-test; then relv_die 64 "gateway-test needs root-test in the same run"; fi
NSEL=$(printf '%s\n' "$SELECT" | awk -F, '{print NF}')
relv_abspath "$REPO" && relv_abspath "$LOG" || relv_die 64 "repo and log must be plain absolute paths"
case "$REPO/" in /home/* | /root/*) relv_die 64 "the checkout must be outside any home directory (RELEASE.md)" ;; esac
relv_hex40 "$RC" || relv_die 64 "RC_COMMIT must be a full 40-character commit hash"
relv_require_host gate nonroot
# Order: gate-host-postreboot-check.sh must have passed in this boot, and the
# gate user's sudo -n must work, before any pinned command (a failure here is
# a preparation failure, not a gate result).
ok=$(cat "$RELV_ROOT/var/lib/relv/gate-postreboot-ok" 2> /dev/null || true)
[ -n "$ok" ] && [ "$ok" = "$(cat "$RELV_ROOT/proc/sys/kernel/random/boot_id")" ] ||
  relv_die 3 "gate-host-postreboot-check.sh has not passed in this boot"
sudo -n true > /dev/null 2>&1 || relv_die 3 "passwordless sudo -n is not available to the gate user"
cd "$REPO" || exit 2
[ -e "$LOG" ] && relv_die 64 "log $LOG already exists: a gate is never re-run in place"
exec > "$LOG" 2>&1
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
# The outer harness must NOT supply strictness: only the pinned root-test command does.
unset SINTER_TEST_STRICT SINTER_TEST_LOCAL_SSHD
export SINTER_TEST_SSH_HOST=127.0.0.1 SINTER_TEST_SSH_PORT=22 SINTER_TEST_SSH_USER=sinter
export SINTER_TEST_SSH_IDENTITY="$HOME/.ssh/id_ed25519" SINTER_TEST_SSH_KNOWN_HOSTS="$HOME/.ssh/known_hosts_gate"
export SINTER_TEST_SSH_NOSUDO_USER=sinter-nosudo
# S3-C1: Python writes no bytecode cache (__pycache__) into the checkout. In the
# S3 resume 2 gate every pinned command passed, but checker-test left
# release/__pycache__/ and release/tests/__pycache__/ behind and the final clean
# check failed. Only this is set: the pinned commands, their order and the
# clean checks before and after them are unchanged, so any other write fails.
export PYTHONDONTWRITEBYTECODE=1
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
echo "== gate start $(ts)"
echo "== host"
grep -E '^(NAME|VERSION_ID|PRETTY_NAME)=' "$RELV_ROOT/etc/os-release"
uname -m
rustc --version
cargo --version
# L-6: RELEASE.md forbids recording the SSH test inputs' values (user names,
# key and known_hosts paths). Only the variable names are logged.
echo "== strict test environment (names only)"
env | sed -n 's/^\(SINTER_TEST_[A-Z0-9_]*\)=.*/\1=<set>/p' | sort
# L-7: no build-size variables (CARGO_INCREMENTAL, CARGO_PROFILE_*) are set;
# the 50 GB gate disk does not need them, so the gate runs the pinned commands
# in the default cargo environment. Inherited CARGO_* names are listed.
echo "== cargo environment (names only)"
env | sed -n 's/^\(CARGO_[A-Z0-9_]*\)=.*/\1=<set>/p' | sort
echo "== python environment (names only)"
env | sed -n 's/^\(PYTHON[A-Z0-9_]*\)=.*/\1=<set>/p' | sort
# v1.18.1 M-90-5: the platform the gate ran on, observed inside the gate host (gate-record.py records it;
# nothing is assumed). systemd-detect-virt prints "none" (exit 1) when there is no VM / container; a
# missing tool or no answer is recorded as "unknown".
echo "== platform"
echo "machine $(uname -m)"
pv=$(systemd-detect-virt --vm 2> /dev/null); echo "vm ${pv:-unknown}"
pc=$(systemd-detect-virt --container 2> /dev/null); echo "container ${pc:-unknown}"
# P3-R4: the umask of the pinned commands.  RELEASE.md does not fix one; the gate user's session gives 002 on the Ubuntu 24.04
# gate host (a user-private group), and the v1.9.0 plugin unit tests create their temporary roots with it (775), which the
# plugin trust check refuses (an ancestor writable by group).  The session value is recorded, then 022 is set for every pinned
# command; nothing else in the environment changes.
echo "== umask (the gate user's session, then the pinned commands)"
echo "session $(umask)"
umask 022
echo "pinned $(umask)"
echo "== disk"
df -h . | tail -1
echo "== source"
git rev-parse HEAD
[ "$(git rev-parse HEAD)" = "$RC" ] || {
  echo "GATE FAIL: HEAD is not RC_COMMIT"
  exit 1
}
[ -z "$(git status --short)" ] || {
  echo "GATE FAIL: checkout is not clean"
  exit 1
}
echo "clean checkout of RC_COMMIT"
echo "== linux-only suites"
grep -l '^#!\[cfg(target_os = "linux")\]' tests/*.rs
# v1.18.1 Phase 3: observed environment, harness, input fingerprints, selection (header comment).
echo "== environment"
echo "kernel $(uname -r)"
if command -v dpkg-query > /dev/null 2>&1; then
  pk=$(dpkg-query -W -f '${Package} ${Version} ${Architecture}\n' 2> /dev/null | LC_ALL=C sort)
  [ -n "$pk" ] && echo "packages dpkg $(printf '%s\n' "$pk" | sha256sum | cut -d' ' -f1) $(printf '%s\n' "$pk" | wc -l | tr -d ' ')" || echo "packages unknown"
elif command -v rpm > /dev/null 2>&1; then
  pk=$(rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n' 2> /dev/null | LC_ALL=C sort)
  [ -n "$pk" ] && echo "packages rpm $(printf '%s\n' "$pk" | sha256sum | cut -d' ' -f1) $(printf '%s\n' "$pk" | wc -l | tr -d ' ')" || echo "packages unknown"
else
  echo "packages unknown"
fi
v=$(python3 --version 2>&1 | head -n 1); echo "python ${v:-unknown}"
v=$(rustfmt --version 2> /dev/null | head -n 1); echo "rustfmt ${v:-unknown}"
v=$(cargo clippy --version 2> /dev/null | head -n 1); echo "clippy ${v:-unknown}"
v=$(git --version 2> /dev/null | head -n 1); echo "git ${v:-unknown}"
echo "nproc $(nproc 2> /dev/null || echo unknown)"
echo "mem_kb $(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2> /dev/null || echo unknown)"
echo "== harness"
(cd "$here" && for f in *.sh *.py; do [ -f "$f" ] && [ ! -L "$f" ] && printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done | LC_ALL=C sort -k2)
echo "== step-inputs"
python3 -I release/local-gate/step_inputs.py fingerprint --repo "$REPO" --commit "$RC" --worktree "$REPO" --json-line
SIRC=$?
echo "== selection"
echo "steps $SELECT"
if [ "$SIRC" -ne 0 ] && [ "$NSEL" -ne 8 ]; then
  echo "GATE FAIL: the input fingerprints are required for a selected-steps run"
  echo "== gate end $(ts) verdict FAIL"
  exit 1
fi
run() {
  local name=$1
  shift
  if ! selected "$name"; then
    echo "== step $name not-selected"
    return 0
  fi
  echo "== step $name start $(ts)"
  echo "\$ $*"
  "$@"
  local rc=$?
  echo "== step $name rc=$rc end $(ts)"
  [ "$rc" -eq 0 ] || {
    echo "GATE FAIL: $name"
    echo "== gate end $(ts) verdict FAIL"
    exit 1
  }
}
run root-fmt cargo fmt --check
run root-clippy cargo clippy --locked --all-targets --all-features -- -D warnings
run root-test env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features
run installer-test python3 tests/installer/test_install.py
run checker-test python3 -m unittest discover -s release/tests
run gateway-fmt cargo fmt --manifest-path gateway/Cargo.toml --check
run gateway-clippy cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings
run gateway-test cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features
echo "== disk after"
df -h . | tail -1
echo "== source after"
git rev-parse HEAD
n=$(git status --short | wc -l | tr -d ' ')
echo "$n"
[ "$n" = 0 ] || {
  echo "GATE FAIL: the gate changed the checkout"
  echo "== gate end $(ts) verdict FAIL"
  exit 1
}
if [ "$NSEL" -eq 8 ]; then echo "== gate end $(ts) verdict PASS"; else echo "== gate end $(ts) verdict PASS-SELECTED"; fi
