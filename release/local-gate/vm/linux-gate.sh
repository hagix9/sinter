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
# selection; v1.18.1 Phase 3-R1 adds == host-inputs (environment allow-list, configuration outside the
# checkout, ignored and untracked files, Python site directories, tool binaries). <steps> (optional,
# comma separated) runs only those pinned steps, in the pinned order; the others are logged
# "not-selected" and the verdict is PASS-SELECTED, which is never a gate PASS on its own: the other steps
# must be reused from earlier gate runs under step_inputs.py's decision.
# gateway-test needs root-test in the same run (it runs the root binary root-test built). Without the
# argument every step runs, exactly as before.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

[ $# -eq 3 ] || [ $# -eq 4 ] || relv_die 64 "usage: linux-gate.sh <repo> <RC_COMMIT> <log> [<steps>]"
# v1.18.1 Phase 6-A (P4-N04): the gateway tests run SINTER_BIN when it is set; the gate binds them to the
# root binary this run builds instead, so the variable must not be set.
[ -z "${SINTER_BIN+x}" ] || relv_die 64 "SINTER_BIN must not be set: the gateway tests run the root binary the gate builds"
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
# >>> gate-fact git-state (v1.18.1 Phase 6-A-R1, R1 section 5; extracted verbatim by release/tests/test_step_inputs.py)
# a failing git is never a clean checkout or a HEAD: gs_head prints the commit or "unknown", gs_count the
# number of changed paths or "unknown" (git status failed), never 0 for a failure.
gs_head() { local h; h=$(git rev-parse HEAD 2> /dev/null) || h=; if printf '%s' "$h" | grep -Eqx '[0-9a-f]{40}'; then echo "$h"; else echo unknown; fi; }
gs_count() {
  local st
  st=$(git status --short 2> /dev/null) || { echo unknown; return 0; }
  if [ -z "$st" ]; then echo 0; else printf '%s\n' "$st" | wc -l | tr -d ' '; fi
}
# <<< gate-fact git-state
gs_h=$(gs_head)
echo "$gs_h"
[ "$gs_h" = "$RC" ] || {
  echo "GATE FAIL: HEAD is not RC_COMMIT"
  exit 1
}
gs_n=$(gs_count)
[ "$gs_n" = 0 ] || {
  echo "GATE FAIL: checkout is not clean (changed paths: $gs_n)"
  exit 1
}
echo "clean checkout of RC_COMMIT"
echo "== linux-only suites"
# >>> gate-fact suites (v1.18.1 Phase 6-A, P3R2-N01; extracted verbatim by release/tests/test_step_inputs.py)
# grep exits 0 (files listed), 1 (none) or 2 (an error, possibly after a partial list): an error is
# recorded as "unknown", never as a list, so the checker's comparison with the commit fails it.
if gf_lo=$(grep -l '^#!\[cfg(target_os = "linux")\]' tests/*.rs); then
  printf '%s\n' "$gf_lo"
else
  gf_rc=$?
  [ "$gf_rc" -eq 1 ] || echo "unknown grep-exit-$gf_rc"
fi
# <<< gate-fact suites
# v1.18.1 Phase 3: observed environment, harness, input fingerprints, selection (header comment).
echo "== environment"
echo "kernel $(uname -r)"
# >>> gate-fact packages (v1.18.1 Phase 3-R2, P3R1-M02; extracted verbatim by release/tests/test_step_inputs.py)
# A package-set digest only from a query, a sort and a digest that all succeeded on a complete, well-formed
# list: a failed query (even with partial output), an empty or malformed list, a failed sort, sha256sum or wc
# give "packages unknown", which is never equal to anything.
pkg_lines_ok() { # 0 only when grep ran and found no malformed line (exit 1); a malformed line (exit 0) or
  # an error of grep itself (exit 2 or more) is not ok (v1.18.1 Phase 6-A, P3R2-N01)
  local r
  grep -qvE '^[A-Za-z0-9][A-Za-z0-9+._~-]* [^ ]' <<< "$1"
  r=$?
  [ "$r" -eq 1 ]
}
pkg_set() { # <kind> <query command...>
  local kind=$1 q s h n
  shift
  if q=$("$@" 2> /dev/null) && [ -n "$q" ] && s=$(LC_ALL=C sort <<< "$q") && [ -n "$s" ] &&
    pkg_lines_ok "$s" &&
    h=$(sha256sum <<< "$s" | cut -d' ' -f1) && [[ $h =~ ^[0-9a-f]{64}$ ]] &&
    n=$(wc -l <<< "$s" | tr -d ' ') && [[ $n =~ ^[1-9][0-9]*$ ]]; then
    echo "packages $kind $h $n"
  else
    echo "packages unknown"
  fi
}
if command -v dpkg-query > /dev/null 2>&1; then
  pkg_set dpkg dpkg-query -W -f '${Package} ${Version} ${Architecture}\n'
elif command -v rpm > /dev/null 2>&1; then
  pkg_set rpm rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n'
else
  echo "packages unknown"
fi
# <<< gate-fact packages
v=$(python3 --version 2>&1 | head -n 1); echo "python ${v:-unknown}"
v=$(rustfmt --version 2> /dev/null | head -n 1); echo "rustfmt ${v:-unknown}"
v=$(cargo clippy --version 2> /dev/null | head -n 1); echo "clippy ${v:-unknown}"
v=$(git --version 2> /dev/null | head -n 1); echo "git ${v:-unknown}"
echo "nproc $(nproc 2> /dev/null || echo unknown)"
echo "mem_kb $(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2> /dev/null || echo unknown)"
echo "== harness"
(cd "$here" && for f in *.sh *.py; do [ -f "$f" ] && [ ! -L "$f" ] && printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done | LC_ALL=C sort -k2)
# v1.18.1 Phase 3-R1 (P3-M01/M02, GATE-REUSE.md): what else selects the tools, their configuration and the
# checkout contents. Only variable NAMES, fixed verdicts and SHA-256 of public binaries are written, never
# the value of a variable (the SINTER_TEST_SSH_* values are compared here with the values this script set).
# Anything outside the allow-list makes this run's results non-reusable; it does not change the run.
echo "== host-inputs"
hi_bad=""
for n in $(compgen -e | LC_ALL=C sort); do
  v=$(printenv "$n" 2> /dev/null) || v=""
  case "$n" in
    SINTER_TEST_SSH_HOST) [ "$v" = 127.0.0.1 ] || hi_bad="$hi_bad,$n" ;;
    SINTER_TEST_SSH_PORT) [ "$v" = 22 ] || hi_bad="$hi_bad,$n" ;;
    SINTER_TEST_SSH_USER) [ "$v" = sinter ] || hi_bad="$hi_bad,$n" ;;
    SINTER_TEST_SSH_NOSUDO_USER) [ "$v" = sinter-nosudo ] || hi_bad="$hi_bad,$n" ;;
    SINTER_TEST_SSH_IDENTITY) [ "$v" = "$HOME/.ssh/id_ed25519" ] || hi_bad="$hi_bad,$n" ;;
    SINTER_TEST_SSH_KNOWN_HOSTS) [ "$v" = "$HOME/.ssh/known_hosts_gate" ] || hi_bad="$hi_bad,$n" ;;
    PYTHONDONTWRITEBYTECODE) [ "$v" = 1 ] || hi_bad="$hi_bad,$n" ;;
    CARGO_HOME) [ "$v" = "$HOME/.cargo" ] || hi_bad="$hi_bad,$n" ;;
    RUSTUP_HOME) [ "$v" = "$HOME/.rustup" ] || hi_bad="$hi_bad,$n" ;;
    CARGO* | RUST* | SINTER* | PYTHON* | CLIPPY* | GIT_* | CC | CXX | CPP | LD | AR | AS | NM | RANLIB | CC_* | CXX_* | AR_* | \
      CFLAGS* | CXXFLAGS* | CPPFLAGS* | LDFLAGS* | LDLIBS | TARGET_* | HOST_* | PKG_CONFIG* | OPENSSL_* | LIBSSH2* | LIBZ* | \
      ZLIB* | LIBRARY_PATH | LD_LIBRARY_PATH | LD_PRELOAD | LD_AUDIT | CPATH | C_INCLUDE_PATH | CPLUS_INCLUDE_PATH | TMPDIR | \
      SSH_AUTH_SOCK | XDG_CONFIG_HOME | MAKEFLAGS | MFLAGS | CMAKE* | SOURCE_DATE_EPOCH | DEBUG | OPT_LEVEL | PROFILE | OUT_DIR)
      hi_bad="$hi_bad,$n" ;;
  esac
done
if [ -z "$hi_bad" ]; then echo "env ok"; else echo "env refused ${hi_bad#,}"; fi
hi_loc=""
for n in LANG LC_ALL LC_CTYPE LC_COLLATE LC_MESSAGES LC_NUMERIC LC_TIME TZ; do
  if v=$(printenv "$n" 2> /dev/null); then
    case "$v" in '' | *[!A-Za-z0-9_.@:/+-]*) v='<other>' ;; esac
  else
    v=-
  fi
  hi_loc="$hi_loc $n=$v"
done
echo "locale ${hi_loc# }"
hi_present() {
  local f
  for f in "$@"; do
    if [ -e "$f" ] || [ -L "$f" ]; then echo present; return 0; fi
  done
  echo none
}
hi_up=() hi_d=$(dirname "$REPO")
while :; do hi_up+=("$hi_d"); [ "$hi_d" = / ] && break; hi_d=$(dirname "$hi_d"); done
hi_c=() hi_f=() hi_k=() hi_t=()
for hi_d in "${hi_up[@]}"; do
  hi_c+=("$hi_d/.cargo/config" "$hi_d/.cargo/config.toml")
  hi_f+=("$hi_d/rustfmt.toml" "$hi_d/.rustfmt.toml")
  hi_k+=("$hi_d/clippy.toml" "$hi_d/.clippy.toml")
  hi_t+=("$hi_d/rust-toolchain" "$hi_d/rust-toolchain.toml")
done
hi_c+=("${CARGO_HOME:-$HOME/.cargo}/config" "${CARGO_HOME:-$HOME/.cargo}/config.toml")
hi_f+=("${XDG_CONFIG_HOME:-$HOME/.config}/rustfmt/rustfmt.toml" "${XDG_CONFIG_HOME:-$HOME/.config}/rustfmt/.rustfmt.toml")
echo "cargo-config-outside $(hi_present "${hi_c[@]}")"
echo "rustfmt-config-outside $(hi_present "${hi_f[@]}")"
echo "clippy-config-outside $(hi_present "${hi_k[@]}")"
echo "toolchain-file-outside $(hi_present "${hi_t[@]}")"
if hi_x=$(git status --porcelain --ignored --untracked-files=all 2> /dev/null | wc -l | tr -d ' '); then
  if [ "$hi_x" = 0 ]; then echo "checkout-extra none"; else echo "checkout-extra present $hi_x"; fi
else
  echo "checkout-extra unknown"
fi
if hi_py=$(python3 -c '
import hashlib, importlib.util, os, site, sys
h = hashlib.sha256()
for p in sys.path:
    h.update(b"P" + p.encode("utf-8", "surrogateescape") + b"\0")
for d in (site.getsitepackages() if hasattr(site, "getsitepackages") else []):
    if os.path.isdir(d):
        for n in sorted(os.listdir(d)):
            h.update(b"N" + d.encode("utf-8", "surrogateescape") + b"/" + n.encode("utf-8", "surrogateescape") + b"\0")
            if n.endswith(".pth"):
                with open(os.path.join(d, n), "rb") as f:
                    h.update(b"C" + hashlib.sha256(f.read()).digest())
for m in ("sitecustomize", "usercustomize"):
    s = importlib.util.find_spec(m)
    o = getattr(s, "origin", None) if s else None
    if o and os.path.isfile(o):
        with open(o, "rb") as f:
            h.update(b"M" + m.encode() + hashlib.sha256(f.read()).digest())
    else:
        h.update(b"M" + m.encode() + b"-")
u = site.getusersitepackages()
print("python-user-site " + ("present" if site.ENABLE_USER_SITE and os.path.exists(u) else "none"))
print("python-site-dirs " + h.hexdigest())
' 2> /dev/null) && [ "$(printf '%s\n' "$hi_py" | wc -l | tr -d ' ')" = 2 ]; then
  printf '%s\n' "$hi_py"
else
  echo "python-user-site unknown"
  echo "python-site-dirs unknown"
fi
if hi_v=$(rustc -vV 2> /dev/null) && [ -n "$hi_v" ]; then
  echo "rustc-vv $(printf '%s\n' "$hi_v" | sha256sum | cut -d' ' -f1)"
else
  echo "rustc-vv unknown"
fi
# >>> gate-fact tools (v1.18.1 Phase 3-R2, P3R1-M01; extracted verbatim by release/tests/test_step_inputs.py)
hi_sum() { # the SHA-256 of a readable regular file, else "unknown" (never an empty or partial value)
  local h
  h=$( (sha256sum "$1" | cut -d' ' -f1) 2> /dev/null)
  case "$h" in [0-9a-f]*) [ ${#h} -eq 64 ] && echo "$h" && return 0 ;; esac
  echo unknown
}
hi_tool() { # <path>: the SHA-256 of the regular file the path names after following every symbolic link;
  # "script" for an interpreter script (what it starts cannot be identified), "unknown" when unreadable
  local r
  r=$(readlink -f "$1" 2> /dev/null) && [ -n "$r" ] && [ -f "$r" ] || { echo unknown; return 0; }
  [ "$(head -c 2 "$r" 2> /dev/null)" = '#!' ] && { echo script; return 0; }
  hi_sum "$r"
}
# sudo is not readable by the gate user: its identity is the host package set (packages).
for t in cc c++ ld ar pkg-config python3 git sh bash tar ssh sshd; do
  hi_p=$(command -v "$t" 2> /dev/null || true)
  case "$hi_p" in /*) ;; *) hi_p="" ;; esac
  [ -n "$hi_p" ] || for hi_d in /usr/sbin /sbin; do [ -x "$hi_d/$t" ] && hi_p="$hi_d/$t" && break; done
  # P3R2-N03: like the Rust tools, a wrapper script (ccache, a compiler driver script) is "script": what
  # it starts and reads cannot be identified, so it refuses the reuse; links are followed to the file.
  if [ -n "$hi_p" ] && hi_r=$(readlink -f "$hi_p" 2> /dev/null) && [ -f "$hi_r" ]; then
    echo "tool $t $(hi_tool "$hi_r")"
  else
    echo "tool $t absent"
  fi
done
# The Rust tools the steps start: first what PATH selects for each name (a rustup proxy, a wrapper or the
# toolchain binary itself; a proxy and a symbolic link are identified by the file they resolve to), then the
# binaries of the toolchain rustc reports (its sysroot). A different proxy, wrapper or link target gives a
# different value even with the same sysroot; an unreadable sysroot gives "unknown".
for t in cargo rustc rustfmt cargo-clippy clippy-driver rustdoc rustup; do
  hi_p=$(command -v "$t" 2> /dev/null || true)
  case "$hi_p" in /*) echo "tool path/$t $(hi_tool "$hi_p")" ;; *) echo "tool path/$t absent" ;; esac
done
if hi_sr=$(rustc --print sysroot 2> /dev/null) && [ -n "$hi_sr" ] && [ -d "$hi_sr/bin" ]; then
  for t in rustc cargo rustfmt cargo-clippy clippy-driver rustdoc; do
    if [ -e "$hi_sr/bin/$t" ] || [ -L "$hi_sr/bin/$t" ]; then
      echo "tool rust/$t $(hi_tool "$hi_sr/bin/$t")"
    else
      echo "tool rust/$t absent"
    fi
  done
else
  for t in rustc cargo rustfmt cargo-clippy clippy-driver rustdoc; do echo "tool rust/$t unknown"; done
fi
# <<< gate-fact tools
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
# P6A-M02: the build area of this run. The cargo steps build into $REPO/target, which this run creates:
# cargo must use it (no CARGO_TARGET_DIR or CARGO_BUILD_TARGET_DIR, no target-dir in a cargo configuration:
# cargo metadata reports the directory it will use) and it must not exist before the gate. An existing
# directory or link is refused, never deleted or reused (gate-checkout.sh makes a fresh clone, so it is
# absent there). A marker with this run's id and commit is written into it and its device and inode are
# kept, so that the root-binary record can show that the binary it hashes was built in this directory.
echo "== build-area"
# >>> gate-fact build-area (v1.18.1 Phase 6-A-R1, P6A-M02; extracted verbatim by release/tests/test_step_inputs.py)
ba_fail() { echo "verdict refused"; echo "GATE FAIL: build area: $*"; return 1; }
ba_stat() { python3 -I -c 'import os, sys; s = os.lstat(sys.argv[1]); print("%d:%d" % (s.st_dev, s.st_ino))' "$1" 2> /dev/null; }
ba_real() { python3 -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1" 2> /dev/null; }
ba_create() { # REPO COMMIT: sets BA_DIR BA_RUN BA_ID BA_MARK and prints the build-area record; 1 when refused
  local repo=$1 commit=$2 td want lock tc
  BA_DIR= BA_RUN= BA_ID= BA_MARK=
  if [ -n "${CARGO_TARGET_DIR+x}" ] || [ -n "${CARGO_BUILD_TARGET_DIR+x}" ]; then
    ba_fail "CARGO_TARGET_DIR or CARGO_BUILD_TARGET_DIR is set"; return 1
  fi
  want=$(ba_real "$repo") && [ -n "$want" ] || { ba_fail "the checkout path cannot be resolved"; return 1; }
  td=$(cd "$repo" && cargo metadata --locked --offline --no-deps --format-version 1 2> /dev/null |
    python3 -I -c 'import json, sys; t = json.load(sys.stdin).get("target_directory"); print(t if isinstance(t, str) else "")') || td=
  [ "$td" = "$repo/target" ] || [ "$td" = "$want/target" ] || { ba_fail "cargo would not build into the checkout's target directory"; return 1; }
  if [ -e "$repo/target" ] || [ -L "$repo/target" ]; then
    ba_fail "target exists before the gate (an earlier build or a link): refused, never reused or deleted"; return 1
  fi
  mkdir "$repo/target" 2> /dev/null && [ -d "$repo/target" ] && [ ! -L "$repo/target" ] &&
    [ "$(ba_real "$repo/target")" = "$want/target" ] || { ba_fail "target cannot be created as a directory of the checkout"; return 1; }
  BA_DIR=$want/target
  BA_RUN=$(od -An -N16 -tx1 /dev/urandom 2> /dev/null | tr -d ' \n') || BA_RUN=
  printf '%s' "$BA_RUN" | grep -Eqx '[0-9a-f]{32}' || { ba_fail "no run id"; return 1; }
  lock=$( (cd "$repo" && sha256sum Cargo.lock | cut -d' ' -f1) 2> /dev/null) || lock=
  printf '%s' "$lock" | grep -Eqx '[0-9a-f]{64}' || { ba_fail "Cargo.lock cannot be read"; return 1; }
  tc=$( (cd "$repo" && rustc -vV | sha256sum | cut -d' ' -f1) 2> /dev/null) || tc=
  printf '%s' "$tc" | grep -Eqx '[0-9a-f]{64}' || { ba_fail "rustc -vV cannot be read"; return 1; }
  (set -C; printf 'run %s\ncommit %s\n' "$BA_RUN" "$commit" > "$BA_DIR/.sinter-gate-build-area") 2> /dev/null ||
    { ba_fail "the run marker cannot be written"; return 1; }
  BA_MARK=$(sha256sum "$BA_DIR/.sinter-gate-build-area" 2> /dev/null | cut -d' ' -f1) || BA_MARK=
  BA_ID=$(ba_stat "$BA_DIR")
  [ ${#BA_MARK} -eq 64 ] && [ -n "$BA_ID" ] || { ba_fail "the build area cannot be identified"; return 1; }
  printf 'run %s\ncommit %s\ncargo-lock %s\ntoolchain %s\ntarget-dir target\nstate created\nverdict ok\n' \
    "$BA_RUN" "$commit" "$lock" "$tc"
}
ba_same() { # 0: the build area is still the directory this run created, with its marker unchanged
  [ -n "${BA_DIR:-}" ] && [ -d "$BA_DIR" ] && [ ! -L "$BA_DIR" ] && [ "$(ba_stat "$BA_DIR")" = "$BA_ID" ] &&
    [ ! -L "$BA_DIR/.sinter-gate-build-area" ] &&
    [ "$(sha256sum "$BA_DIR/.sinter-gate-build-area" 2> /dev/null | cut -d' ' -f1)" = "$BA_MARK" ]
}
# <<< gate-fact build-area
ba_create "$REPO" "$RC" || {
  echo "== gate end $(ts) verdict FAIL"
  exit 1
}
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
# P4-N04: the root binary the gateway tests run (../target/debug/sinter) must be the one root-test built in
# this run from this checkout: the same SHA-256 after root-test, before and after gateway-test, and cargo
# must report it fresh (its fingerprint covers the sources, Cargo.lock, features, profile and toolchain).
# P6A-M02: and it is a regular file (not a link) at debug/sinter of the build area this run created, which
# is still that directory with its marker (ba_same); the record (schema root-binary/2) carries the run id
# and commit of the build-area record. cargo-fresh is a supplementary check, not the proof of origin.
# A check that cannot be made is not ok: gateway-test does not start and the gate fails.
gb_bin="$REPO/target/debug/sinter"
# >>> gate-fact root-binary (v1.18.1 Phase 6-A, P4-N04; extracted verbatim by release/tests/test_step_inputs.py)
gb_sum() { local h; h=$( (sha256sum "$gb_bin" | cut -d' ' -f1) 2> /dev/null); case "$h" in [0-9a-f]*) [ ${#h} -eq 64 ] && echo "$h" && return 0 ;; esac; echo unknown; }
gb_fresh_check() { # yes: cargo reports the bin target sinter fresh at $gb_bin; no; unknown
  local f
  f=$(cargo build --locked --offline --all-features --bin sinter --message-format=json 2> /dev/null |
    python3 -I -c '
import json, os, sys
want, n, ok = os.path.realpath(sys.argv[1]), 0, False
for ln in sys.stdin:
    try:
        m = json.loads(ln)
    except ValueError:
        print("unknown"); sys.exit(0)
    t = m.get("target") if isinstance(m, dict) and m.get("reason") == "compiler-artifact" else None
    if isinstance(t, dict) and t.get("name") == "sinter" and isinstance(t.get("kind"), list) and "bin" in t["kind"]:
        n += 1
        ok = m.get("fresh") is True and isinstance(m.get("executable"), str) and os.path.realpath(m["executable"]) == want
print("yes" if n == 1 and ok else "no")
' "$gb_bin") || f=unknown
  case "$f" in yes | no) echo "$f" ;; *) echo unknown ;; esac
}
gb_where() { # ok: gb_bin is a regular file, not a link, at debug/sinter of the build area of this run; else no
  local rp
  ba_same && [ -f "$gb_bin" ] && [ ! -L "$gb_bin" ] && [ ! -L "$BA_DIR/debug" ] || { echo no; return 0; }
  rp=$(ba_real "$gb_bin") && [ "$rp" = "$BA_DIR/debug/sinter" ] && echo ok || echo no
}
gb_before_check() { # sets gb_before gb_fresh gb_at; 0 when gateway-test may start (gb_root, gb_root_at: after root-test)
  gb_before=$(gb_sum)
  # one compiler-artifact message for the bin target "sinter", fresh, at the path the gateway tests run
  gb_fresh=$(gb_fresh_check)
  gb_at=$(gb_where)
  [ "$gb_root_at" = ok ] || gb_at=no
  [ "$gb_root" != unknown ] && [ "$gb_before" = "$gb_root" ] && [ "$gb_fresh" = yes ] &&
    [ "$(gb_sum)" = "$gb_root" ] && [ "$gb_at" = ok ]
}
gb_after_check() { # sets gb_after gb_at; 0 when the binary and its build area did not change while gateway-test ran
  gb_after=$(gb_sum)
  [ "$gb_at" != ok ] || gb_at=$(gb_where)
  [ "$gb_after" = "$gb_root" ] && [ "$gb_at" = ok ]
}
gb_print() { # [AFTER-GATEWAY-TEST]: the root-binary record (schema root-binary/2) without its verdict line
  printf 'schema root-binary/2\nrun %s\ncommit %s\nbinary target/debug/sinter %s\n' "$BA_RUN" "$RC" "$gb_at"
  printf 'after-root-test %s\nbefore-gateway-test %s\ncargo-fresh %s\n' "$gb_root" "$gb_before" "$gb_fresh"
  [ $# -eq 0 ] || printf 'after-gateway-test %s\n' "$1"
}
# <<< gate-fact root-binary
gb_root=unknown gb_root_at=no
if selected root-test; then gb_root=$(gb_sum); gb_root_at=$(gb_where); fi
run installer-test python3 tests/installer/test_install.py
run checker-test python3 -m unittest discover -s release/tests
run gateway-fmt cargo fmt --manifest-path gateway/Cargo.toml --check
run gateway-clippy cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings
if selected gateway-test && ! gb_before_check; then
  echo "== root-binary"
  gb_print
  echo "verdict mismatch"
  echo "GATE FAIL: gateway-test would not run the root binary root-test built from this checkout"
  echo "== gate end $(ts) verdict FAIL"
  exit 1
fi
run gateway-test cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features
if selected gateway-test; then
  gb_after_check
  gb_ok=$?
  echo "== root-binary"
  gb_print "$gb_after"
  if [ "$gb_ok" -ne 0 ]; then
    echo "verdict mismatch"
    echo "GATE FAIL: the root binary or its build area changed while gateway-test ran"
    echo "== gate end $(ts) verdict FAIL"
    exit 1
  fi
  echo "verdict ok"
fi
echo "== disk after"
df -h . | tail -1
echo "== source after"
gs_h=$(gs_head)
n=$(gs_count)
echo "$gs_h"
echo "$n"
[ "$gs_h" = "$RC" ] && [ "$n" = 0 ] || {
  echo "GATE FAIL: the gate changed the checkout (HEAD $gs_h, changed paths $n)"
  echo "== gate end $(ts) verdict FAIL"
  exit 1
}
if [ "$NSEL" -eq 8 ]; then echo "== gate end $(ts) verdict PASS"; else echo "== gate end $(ts) verdict PASS-SELECTED"; fi
