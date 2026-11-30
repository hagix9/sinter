#!/usr/bin/env bash
# Shared verification script: the same checks as .github/workflows/ci.yml,
# runnable on a developer machine, a local Linux VM, or (optionally) a
# GitHub-hosted runner. Nothing is skipped silently: every step either runs
# or the script stops with its name.
#
# Usage (from the repository root):
#   release/verify-local.sh [--jobs N] [--only STEP[,STEP...]] [--list]
#
#   --jobs N   run the release unittest suite as N parallel shards
#              (default 4; the shards together cover the whole suite, which
#              run_unittest_shard.py --check proves before running them)
#   --only     run only the named steps (for re-running one failed step;
#              the summary records which steps were not run)
#   --list     print the step names and exit
#
# The tested commit and the result of every step are written to
# ${VERIFY_LOG_DIR:-target/verify-local}/<UTC time>-<short sha>/ so that the
# evidence can be tied to the SHA (AGENTS: Test infrastructure and CI cost
# policy, section C).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

STEPS=(env fmt clippy test-build unit-tests installer release-tests gateway-fmt
       gateway-clippy build public-tree examples-selftest examples
       openstack-secrets tutorial-tests tutorial-commands gateway-tests advisories)

jobs=4
only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --jobs) jobs="$2"; shift 2 ;;
    --only) only="$2"; shift 2 ;;
    --list) printf '%s\n' "${STEPS[@]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$jobs" in ''|*[!0-9]*) echo "--jobs must be a positive integer" >&2; exit 2 ;; esac
[ "$jobs" -ge 1 ] || { echo "--jobs must be >= 1" >&2; exit 2; }

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.98.1}"
# The built binary, wherever CARGO_TARGET_DIR puts it.
tdir="${CARGO_TARGET_DIR:-target}"
case "$tdir" in /*) ;; *) tdir="$PWD/$tdir" ;; esac
bin="$tdir/debug/sinter"
sha="$(git rev-parse HEAD)"
dirty="$(git status --porcelain | wc -l | tr -d ' ')"
logdir="${VERIFY_LOG_DIR:-target/verify-local}/$(date -u +%Y%m%dT%H%M%SZ)-${sha:0:12}"
mkdir -p "$logdir"
summary="$logdir/SUMMARY.txt"
{ echo "commit $sha"; echo "dirty_paths $dirty"; echo "jobs $jobs"; } > "$summary"

selected() {
  [ -z "$only" ] && return 0
  case ",$only," in *",$1,"*) return 0 ;; esac
  return 1
}

run_step() {
  local name="$1"; shift
  if ! selected "$name"; then
    echo "NOT-RUN $name" >> "$summary"
    return 0
  fi
  local start=$SECONDS
  echo "==> $name"
  if "$@" > "$logdir/$name.log" 2>&1; then
    echo "PASS $name $((SECONDS - start))s" >> "$summary"
  else
    echo "FAIL $name $((SECONDS - start))s" >> "$summary"
    tail -n 40 "$logdir/$name.log" >&2
    echo "step $name failed; log: $logdir/$name.log" >&2
    exit 1
  fi
}

# The release unittest suite in parallel shards. Each shard records the
# tests it actually ran; the union is then checked against the discovered
# suite (every test exactly once, none failed). Every command is checked
# explicitly: this function runs inside `if` in run_step, where `set -e` does
# not apply.
release_tests() {
  local times=() pids=() k rc=0
  [ -f release/shard-times.json ] && times=(--times release/shard-times.json)
  python3 release/run_unittest_shard.py --shards "$jobs" --plan ${times[@]+"${times[@]}"} || return 1
  for ((k = 0; k < jobs; k++)); do
    python3 release/run_unittest_shard.py --shards "$jobs" --index "$k" ${times[@]+"${times[@]}"} \
      --record "$logdir/release-tests.shard$k.json" \
      > "$logdir/release-tests.shard$k.log" 2>&1 &
    pids+=("$!")
  done
  for k in "${!pids[@]}"; do
    if ! wait "${pids[$k]}"; then
      echo "release test shard $k failed (log: $logdir/release-tests.shard$k.log)"
      tail -n 30 "$logdir/release-tests.shard$k.log"
      rc=1
    fi
  done
  local records=()
  for ((k = 0; k < jobs; k++)); do
    [ -f "$logdir/release-tests.shard$k.json" ] || { echo "shard $k left no record"; return 1; }
    records+=("$logdir/release-tests.shard$k.json")
  done
  python3 release/run_unittest_shard.py --verify-records "${records[@]}" || return 1
  return "$rc"
}

# Rust tests that do not change the host (unit tests against the scripted
# target and the MCP and PTY integration tests). The root integration suite
# that changes the host stays in the release gate (RELEASE.md step 4).
unit_tests() {
  cargo test --locked --all-features --lib --bins || return 1
  cargo test --locked --all-features --test mcp --test mcp_conformance --test progress_cli_output || return 1
}

# Dependency advisories with the same pinned osv-scanner as advisories.yml,
# when it is available on this machine; otherwise the step fails with a
# reason (never a silent pass).
advisories() {
  local want="2.6.0" bin="${OSV_SCANNER:-$(command -v osv-scanner || true)}"
  if [ -z "$bin" ]; then
    echo "osv-scanner $want not found (set OSV_SCANNER=/path, or dispatch advisories.yml)"
    return 1
  fi
  "$bin" --version 2>&1 | grep -q "$want" || { echo "osv-scanner is not version $want"; return 1; }
  "$bin" scan source --lockfile Cargo.lock --lockfile gateway/Cargo.lock
}

run_step env bash -c 'uname -sm; (cat /etc/os-release 2>/dev/null || sw_vers); rustc --version; cargo --version; python3 --version; node --version 2>/dev/null || echo "node: not installed (tutorial steps need it)"'
run_step fmt cargo fmt --check
run_step clippy cargo clippy --locked --all-targets --all-features -- -D warnings
run_step test-build cargo test --locked --all-targets --all-features --no-run
run_step unit-tests unit_tests
run_step installer python3 tests/installer/test_install.py
run_step release-tests release_tests
run_step gateway-fmt cargo fmt --manifest-path gateway/Cargo.toml --check
run_step gateway-clippy cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings
run_step build cargo build --locked --all-features
run_step public-tree .github/scripts/check-public-tree.sh
run_step examples-selftest .github/scripts/validate-examples.sh "$bin" --self-test
run_step examples .github/scripts/validate-examples.sh "$bin"
run_step openstack-secrets cargo test --locked --all-features --test openstack_gen_secrets
run_step tutorial-tests node --test docs-site/scripts/check-tutorial-commands.test.mjs
run_step tutorial-commands env SINTER_BIN="$bin" TUTORIAL_REQUIRE_PIN=1 node docs-site/scripts/check-tutorial-commands.mjs
run_step gateway-tests env SINTER_BIN="$bin" cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features
run_step advisories advisories

echo "summary: $summary"
cat "$summary"
