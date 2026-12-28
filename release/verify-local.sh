#!/usr/bin/env bash
# Shared verification script and the single source of the verification
# commands: .github/workflows/ci.yml runs these steps through
# `release/verify-local.sh --only ...` instead of repeating the commands, so
# the hosted run and a run on a developer machine or a local Linux VM cannot
# drift apart (docs/design/v1.18.0/release-hardening.md §3, V117-L27). Nothing
# is skipped silently: every step either runs or the script stops with its
# name; an unknown step name is a usage error.
#
# Usage (from the repository root):
#   release/verify-local.sh [--jobs N] [--only STEP[,STEP...]] [--shard K]
#                           [--records DIR] [--expect-commit SHA] [--tee]
#   release/verify-local.sh --list | --print-steps-json | --validate-args ARGS...
#
#   --jobs N        the release unittest suite runs as N shards (default 4)
#   --only          run only the named steps (the summary records the others
#                   as NOT-RUN)
#   --shard K       release-tests: run only shard K of N (a hosted matrix job);
#                   without it every shard runs here, in parallel. Only with
#                   --only release-tests.
#   --records DIR   where release-tests writes the shard records and
#                   release-coverage reads them (default: the log directory)
#   --expect-commit release-coverage: the full 40-hex commit every shard
#                   record must name (default: HEAD of this checkout)
#   --tee           also print each step's output (hosted logs)
#   --list          print the step names and exit
#   --print-steps-json  print each step as JSON and exit: name, argv (for a
#                   step implemented by a shell function, argv is that
#                   function's name and "commands" lists the commands it
#                   runs), and linux_only (the step needs Linux userland:
#                   GNU tar/stat, sha256sum)
#   --validate-args only parse and check the remaining arguments, then exit
#                   (used by the workflow contract test)
#
# What the release unittest steps prove: release-tests runs every shard with
# `run_unittest_shard.py --record`; release-coverage runs
# `run_unittest_shard.py --verify-records` over the N records, which fails on
# a missing record, records of another commit or shard set, a test not run,
# run twice or not in the suite, a failed test, and a skip that
# release/expected-skips.txt does not list. `--plan` is printed only as a
# human-readable line; it proves nothing. A shard first removes its own old
# record, so a reused --records DIR never feeds a stale record to coverage.
#
# Host prerequisites of release-tests: python3 and `shasum` (the acceptance
# harness tests run the operator-side scripts, which hash with `shasum -a
# 256`). Debian/Ubuntu ship it with perl; on Rocky/RHEL install
# perl-Digest-SHA. Without it the step stops with that reason.
#
# The tested commit and the result of every step are written to
# ${VERIFY_LOG_DIR:-target/verify-local}/<UTC time>-<short sha>/ so that the
# evidence can be tied to the SHA (AGENTS: Test infrastructure and CI cost
# policy, section C).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Order: checks that take seconds and stop a release (versions, third-party licences, ignored and tracked
# files) before the long ones, so that a small mistake is not found after an hour (v1.20.0, E4).
# `fetch` downloads the locked dependencies: `third-party` reads them offline and would fail on a machine
# that has none yet (v1.21.0). It changes no Cargo.lock (--locked).
STEPS=(env fmt gateway-fmt versions fetch third-party public-tree clippy test-build build examples-selftest
       examples unit-tests installer openstack-secrets tutorial-tests tutorial-commands gateway-clippy
       gateway-tests release-tests release-coverage advisories)

usage() { echo "usage: release/verify-local.sh [--jobs N] [--only STEP,...] [--shard K] [--records DIR] [--expect-commit SHA] [--tee] | --list | --print-steps-json | --validate-args ARGS..." >&2; exit 2; }

jobs=4
only=""
shard=""
records=""
expect_commit=""
tee_out=0
print_json=0
validate_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --jobs) [ $# -ge 2 ] || usage; jobs="$2"; shift 2 ;;
    --only) [ $# -ge 2 ] && [ -n "$2" ] || { echo "--only needs a step list" >&2; usage; }; only="$2"; shift 2 ;;
    --shard) [ $# -ge 2 ] || usage; shard="$2"; shift 2 ;;
    --records) [ $# -ge 2 ] || usage; records="$2"; shift 2 ;;
    --expect-commit) [ $# -ge 2 ] || usage; expect_commit="$2"; shift 2 ;;
    --tee) tee_out=1; shift ;;
    --list) printf '%s\n' "${STEPS[@]}"; exit 0 ;;
    --print-steps-json) print_json=1; shift ;;
    --validate-args) validate_only=1; shift ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
case "$jobs" in ''|*[!0-9]*) echo "--jobs must be a positive integer" >&2; exit 2 ;; esac
[ "$jobs" -ge 1 ] || { echo "--jobs must be >= 1" >&2; exit 2; }
if [ -n "$shard" ]; then
  case "$shard" in *[!0-9]*) echo "--shard must be an integer" >&2; exit 2 ;; esac
  [ "$shard" -lt "$jobs" ] || { echo "--shard must be in [0, --jobs)" >&2; exit 2; }
  # a shard selects part of release-tests only; with any other step it would be ignored
  [ "$only" = "release-tests" ] || { echo "--shard needs --only release-tests" >&2; exit 2; }
fi
if [ -n "$expect_commit" ]; then
  case "$expect_commit" in *[!0-9a-f]*) echo "--expect-commit must be a full lowercase 40-hex commit id" >&2; exit 2 ;; esac
  [ "${#expect_commit}" = 40 ] || { echo "--expect-commit must be a full lowercase 40-hex commit id" >&2; exit 2; }
fi
if [ -n "$only" ]; then
  # every name in --only must be a step: a typo must not turn into a silent pass
  IFS=',' read -r -a wanted <<< "$only"
  [ "${#wanted[@]}" -ge 1 ] || { echo "--only names no step" >&2; exit 2; }
  for w in "${wanted[@]}"; do
    found=0
    for s in "${STEPS[@]}"; do [ "$s" = "$w" ] && found=1; done
    [ "$found" = 1 ] || { echo "--only: unknown step '$w' (see --list)" >&2; exit 2; }
  done
fi
if [ "$validate_only" = 1 ]; then
  echo "arguments ok"
  exit 0
fi

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.98.1}"
# The built binary, wherever CARGO_TARGET_DIR puts it.
tdir="${CARGO_TARGET_DIR:-target}"
case "$tdir" in /*) ;; *) tdir="$PWD/$tdir" ;; esac
bin="$tdir/debug/sinter"
sha="$(git rev-parse HEAD)"

if [ "$print_json" = 1 ]; then
  first=1
  printf '['
else
  dirty="$(git status --porcelain | wc -l | tr -d ' ')"
  logdir="${VERIFY_LOG_DIR:-target/verify-local}/$(date -u +%Y%m%dT%H%M%SZ)-${sha:0:12}"
  mkdir -p "$logdir"
  summary="$logdir/SUMMARY.txt"
  { echo "commit $sha"; echo "dirty_paths $dirty"; echo "jobs $jobs"; [ -z "$shard" ] || echo "shard $shard"; } > "$summary"
  [ -n "$records" ] || records="$logdir"
  mkdir -p "$records"
fi

selected() {
  [ -z "$only" ] && return 0
  case ",$only," in *",$1,"*) return 0 ;; esac
  return 1
}

json_str() {
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}

# The commands a function step runs (--print-steps-json), one per line.
step_commands() {
  local t=""
  [ "${#times[@]}" = 0 ] || t=" ${times[*]}"
  case "$1" in
    unit_tests)
      echo "cargo test --locked --all-features --lib --bins"
      echo "cargo test --locked --all-features --test mcp --test mcp_conformance --test progress_cli_output" ;;
    release_tests)
      echo "command -v shasum"
      echo "python3 release/run_unittest_shard.py --shards $jobs --index <K>$t --record <records>/release-tests.shard<K>.json   (K = --shard, or every K in [0, $jobs) in parallel)" ;;
    release_coverage)
      echo "python3 release/run_unittest_shard.py --shards $jobs --plan$t"
      echo "python3 release/run_unittest_shard.py --verify-records <records>/release-tests.shard{0..$((jobs - 1))}.json --expect-shards $jobs --expect-commit <--expect-commit or HEAD> --expected-skips release/expected-skips.txt" ;;
    versions)
      echo "python3 release/check_versions.py --skills"
      echo "python3 release/check_versions.py --inventory" ;;
    third_party)
      echo "python3 release/third-party/gen_third_party.py --check"
      echo "python3 release/third-party/gen_api_feature.py --check" ;;
    fetch_locked)
      echo "cargo fetch --locked"
      echo "cargo fetch --locked --manifest-path gateway/Cargo.toml" ;;
    advisories)
      echo "release/osv-scan.sh <osv-scanner>   (osv-scanner 2.6.0, OSV_SCANNER or PATH; lockfiles: release/osv-scan.sh --list)" ;;
  esac
}

# run_step [--linux-only] NAME COMMAND...
run_step() {
  local linux_only=false
  if [ "$1" = "--linux-only" ]; then linux_only=true; shift; fi
  local name="$1"; shift
  if [ "$print_json" = 1 ]; then
    [ "$first" = 1 ] || printf ','
    first=0
    printf '\n {"name": %s, "argv": [' "$(json_str "$name")"
    local a sep="" line
    for a in "$@"; do printf '%s%s' "$sep" "$(json_str "$a")"; sep=", "; done
    printf ']'
    if [ "$#" = 1 ] && [ "$(type -t "$1")" = "function" ]; then
      printf ', "function": true, "commands": ['
      sep=""
      while IFS= read -r line; do printf '%s%s' "$sep" "$(json_str "$line")"; sep=", "; done < <(step_commands "$1")
      printf ']'
    else
      printf ', "function": false'
    fi
    printf ', "linux_only": %s}' "$linux_only"
    return 0
  fi
  if ! selected "$name"; then
    echo "NOT-RUN $name" >> "$summary"
    return 0
  fi
  local start=$SECONDS ok=0
  echo "==> $name"
  if [ "$tee_out" = 1 ]; then
    if "$@" 2>&1 | tee "$logdir/$name.log"; then ok=1; fi
  else
    if "$@" > "$logdir/$name.log" 2>&1; then ok=1; fi
  fi
  if [ "$ok" = 1 ]; then
    echo "PASS $name $((SECONDS - start))s" >> "$summary"
  else
    echo "FAIL $name $((SECONDS - start))s" >> "$summary"
    [ "$tee_out" = 1 ] || tail -n 40 "$logdir/$name.log" >&2
    echo "step $name failed; log: $logdir/$name.log" >&2
    exit 1
  fi
}

times=()
[ -f release/shard-times.json ] && times=(--times release/shard-times.json)

# One shard (--shard K), or every shard in parallel. Each shard writes
# $records/release-tests.shard<K>.json with its commit, shard count, index and
# the outcome of every test it ran. Every command is checked explicitly: this
# function runs inside `if` in run_step, where `set -e` does not apply.
release_tests() {
  local pids=() k rc=0
  if ! command -v shasum > /dev/null 2>&1; then
    echo "release-tests need shasum (the acceptance harness tests hash with \`shasum -a 256\`):"
    echo "Debian/Ubuntu: perl; Rocky/RHEL: dnf install perl-Digest-SHA"
    return 1
  fi
  if [ -n "$shard" ]; then
    rm -f "$records/release-tests.shard$shard.json"
    python3 release/run_unittest_shard.py --shards "$jobs" --index "$shard" ${times[@]+"${times[@]}"} \
      --record "$records/release-tests.shard$shard.json"
    return
  fi
  for ((k = 0; k < jobs; k++)); do
    rm -f "$records/release-tests.shard$k.json"
  done
  for ((k = 0; k < jobs; k++)); do
    python3 release/run_unittest_shard.py --shards "$jobs" --index "$k" ${times[@]+"${times[@]}"} \
      --record "$records/release-tests.shard$k.json" \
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
  if [ "$rc" != 0 ]; then
    # report which tests failed or are missing; release-coverage stays the verdict
    release_coverage || true
  fi
  return "$rc"
}

# Coverage of the whole suite from the shard records (not from the selection
# logic): one complete record set of this commit, every test exactly once,
# no failure, no unexpected skip.
release_coverage() {
  local recs=() k
  python3 release/run_unittest_shard.py --shards "$jobs" --plan ${times[@]+"${times[@]}"} || return 1
  for ((k = 0; k < jobs; k++)); do
    recs+=("$records/release-tests.shard$k.json")
  done
  python3 release/run_unittest_shard.py --verify-records "${recs[@]}" --expect-shards "$jobs" \
    --expect-commit "${expect_commit:-$sha}" --expected-skips release/expected-skips.txt
}

# Version consistency that holds during development: built-in Skills name no
# current release (allow-list) and every version-bearing file is in the table.
versions() {
  python3 release/check_versions.py --skills || return 1
  python3 release/check_versions.py --inventory || return 1
}

# The crates of both lock files, for the steps that work offline.
fetch_locked() {
  cargo fetch --locked || return 1
  cargo fetch --locked --manifest-path gateway/Cargo.toml || return 1
}

# The notices of the released program, and those of the crates that only a
# build with the cargo feature `api` contains.
third_party() {
  python3 release/third-party/gen_third_party.py --check || return 1
  python3 release/third-party/gen_api_feature.py --check || return 1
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
  # release/osv-scan.sh checks the version and holds the lockfile list
  if [ -z "$bin" ]; then
    echo "osv-scanner $want not found (set OSV_SCANNER=/path, or dispatch advisories.yml)"
    return 1
  fi
  release/osv-scan.sh "$bin"
}

# A missing tool of a selected step stops the run before the first step, not after an hour.
if [ "$print_json" != 1 ]; then
  lack=""
  need() { # need <step> <command>
    ! selected "$1" || command -v "$2" > /dev/null 2>&1 || lack="$lack $1:$2"
  }
  need tutorial-tests node; need tutorial-commands node
  need release-tests shasum; need release-tests python3; need third-party python3; need versions python3
  if selected advisories && [ -z "${OSV_SCANNER:-}" ]; then need advisories osv-scanner; fi
  if [ -n "$lack" ]; then
    echo "missing commands (step:command):$lack" | tee -a "$summary" >&2
    echo "install them, or name the other steps with --only" >&2
    exit 1
  fi
fi

run_step env bash -c 'uname -sm; (cat /etc/os-release 2>/dev/null || sw_vers); rustc --version; cargo --version; python3 --version; node --version 2>/dev/null || echo "node: not installed (tutorial steps need it)"'
run_step fmt cargo fmt --check
run_step gateway-fmt cargo fmt --manifest-path gateway/Cargo.toml --check
run_step versions versions
run_step fetch fetch_locked
run_step third-party third_party
run_step public-tree .github/scripts/check-public-tree.sh
run_step clippy cargo clippy --locked --all-targets --all-features -- -D warnings
run_step test-build cargo test --locked --all-targets --all-features --no-run
run_step build cargo build --locked --all-features
run_step examples-selftest .github/scripts/validate-examples.sh "$bin" --self-test
run_step examples .github/scripts/validate-examples.sh "$bin"
run_step unit-tests unit_tests
run_step --linux-only installer python3 tests/installer/test_install.py
run_step openstack-secrets cargo test --locked --all-features --test openstack_gen_secrets
run_step tutorial-tests node --test docs-site/scripts/check-tutorial-commands.test.mjs
run_step tutorial-commands env SINTER_BIN="$bin" TUTORIAL_REQUIRE_PIN=1 node docs-site/scripts/check-tutorial-commands.mjs
run_step gateway-clippy cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings
run_step gateway-tests env SINTER_BIN="$bin" cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features
run_step release-tests release_tests
run_step release-coverage release_coverage
run_step advisories advisories

if [ "$print_json" = 1 ]; then
  printf '\n]\n'
  exit 0
fi
echo "summary: $summary"
cat "$summary"
