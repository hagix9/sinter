# v1.24.0 track D: quality items (research)

Status: research of 2026-12-25, no decision. "Records" are the project records outside this repository
(`project-records/`, `audit-artifacts/` and the feature register beside the work trees). Nothing here was run on
Linux; what was run on the development Mac says so.

## 1. Rust: from the pin to the installed version

**What the pin is.** 1.98.1. There is no `rust-toolchain` file and no `rust-version` in `Cargo.toml`; the version is
written in each place that installs or records a toolchain:

| Place | Use |
|---|---|
| `.github/workflows/ci.yml` (`RUSTUP_TOOLCHAIN` and two installs), `advisories.yml` (the same) | CI |
| `release/local-gate/vm/builder-prepare.sh`, `gate-host-prepare.sh` (`RUST_TOOLCHAIN`) | the release builder and the formal Linux gate |
| `release/third-party/policy.json` (`rust_std`: version and SHA-256), `THIRD-PARTY-LICENSES`, `THIRD-PARTY-LICENSES-rust-std.html` | licence texts of the standard library, shipped with a release |
| `RELEASE.md`, `release/local-gate/README.md`, the OpenStack tutorial (English and Japanese) | instructions; the tutorial states what the acceptance ran, so it changes only with a new run |
| `release/tests/` (`test_sbom`, `test_third_party_licenses`, `test_step_inputs`, `gatelog_fixture`) | synthetic values; they need not follow the pin |

The development Mac has 1.98.1 and, as its default, 1.100.1. 1.101.0 is installed too. A plain `cargo` on this
machine is therefore not the pinned one; use `rustup run 1.98.1 cargo …` for a result that counts.

**What 1.100.1 changes, observed on the Mac.** `cargo build` succeeds. `cargo clippy --all-targets -- -D warnings`
passes with 1.98.1 and fails with 1.100.1 with 5 errors, all in lines older than this version:

| Place | Lint |
|---|---|
| `src/resources.rs` (one place) | duplicated attribute |
| `src/ctlfile.rs` (two places) | `fetch_update` is deprecated; the suggested `try_update` was not checked to exist in 1.98.1 |
| `src/inifile.rs` (one place) | `needless_range_loop` |
| `src/plugin/include.rs` (one place) | `needless_bool` |

The register row F13 names the same subject. The full test suite, the gateway package, a release build and any Linux
build were **not** run with 1.100.1.

**What has to be done again after a change.**

1. The five places above; the pin in the CI, builder and gate files in one commit.
2. The licence texts: a new `COPYRIGHT-library.html`, its SHA-256 in `policy.json`, and the regenerated file
   (`release/third-party/README.md`, "After a dependency, feature, target or toolchain change").
3. The formal Linux gate completely: every step has the toolchain among its environment inputs
   (`release/local-gate/step-inputs.json`), so no earlier step result can be reused.
4. The builder's release build, the SBOM (it must name the builder's `rustc`) and the comparison of the binary.
5. The acceptance on the standard targets with the new binary. After the version commit of a release a toolchain
   change voids every later output of the candidate (`RELEASE.md`, "Source, test, or build-input change invalidates
   the candidate").

**Assessment.** The source change is small, the renewed evidence is not. The cheapest moment is before the first
release candidate of a version, never between a candidate and its release. The Owner's decision in the register
(§77.6) already places it at the start of a development cycle.

## 2. Mac runner lock test

**Fact.** `operate::tests::v1_runner_refuses_signed_snapshots_before_contact` failed once in a full run on the Mac:
2685 passed, 1 failed, with `used/runner.lock is held` when the test started its second runner on a store whose
first runner it had already dropped (`audit-artifacts/v1.23.0-phase2-r1/logs/first-failures/mac-runner-lock.log`).
The record of that phase gives a load average of 160 to 180 on 8 cores, and 20 later runs of the test alone passed.

**Mechanism, shown without Sinter code.** An `flock` lasts until every copy of the descriptor is closed. A thread that
starts a program copies all descriptors until the `exec`. With two such threads a lock released only by closing was
still held in 4,500 of 6,269 attempts, and in 0 of 2,435 when it was unlocked first
(`audit-artifacts/v1.23.0-phase2-r2/research/flock-fork-window.py` and `.out`). `src/plugin/protect.rs` had the same
defect and unlocks explicitly since; `runner.lock` and the host locks did not.

**Assessment.** The mechanism is certain, that it caused this one failure is likely but not proven: the run recorded
nothing more. The effect outside of tests is a refusal ("only one runner may run", or a host that counts as busy
until the next poll), never two runs at once. Both locks unlock explicitly since v1.25.0
(`HeldLock` in `src/operate/hostlock.rs`); a test keeps a copy of the descriptor open, as a child does, and fails
without that. The failure of the record stays "cause likely, not proven".

## 3. Tier R assembly test

**Fact.** `test_acceptance_tier_r` … `test_rocky_evidence_never_counts_for_an_alma_label` failed once in a full run on
the development Mac during v1.23.0 phase 2-R1. That run was stopped before it ended, so there is **no message**
(records `07-PHASE2-R1-REPORT.md` and `10-PHASE2-R2-REPORT.md` of v1.23.0). It passed alone, in its module, and 200
times in a row on Linux (`19-PHASE4-REPORT.md`; with the previous candidate).

**What the test depends on.** Three assemblies of a synthetic bundle, each run through the checker. The checker
unpacks the commit into a temporary directory and starts `git archive` and `cargo metadata --offline`
(`root_test_inventory` in `release/check_acceptance_manifest.py`). When either cannot run, the refusal has another
text and the test's expected message is missing. In the same phase this happened on another Mac, which has no
`cargo`: over 30 tests failed with `root test inventory: cargo metadata failed`. That is a different run and a known
cause; it only shows which way a disturbed environment fails.

**Added in v1.25.0 R1 (2026-12-26).** The cause is still unknown, but the explanation above does not hold for this test:

- The stopped run left one log after all (`audit-artifacts/v1.23.0-phase2-r1/logs/first-failures/release-run4-shard1.log`, one letter per
  test). In the order of shard 1 of 3, its 57th letter is this test, and it is `F`: an assertion failed. An expired time limit (60 s for each
  checker run) would be `E`; a stand-in `cargo` that hangs gives exactly that.
- A helper that fails is not the cause. The checker reports all errors together, so the expected message is still there: the test passes with a
  `cargo` that exits 101 or is killed and with a killed `git archive`, and it passed on that other Mac without `cargo`.
- What is left is a checker process that ended in another way (killed by a signal, or an uncaught exception), or an expected message that was
  really missing. Nothing recorded tells which.
- Not provoked: 1,593 runs in 20 minutes on eight parallel workers, on the development Mac with a load average between about 9 and 82, all passed (slowest
  12.7 s); so did the Tier R tests of that shard, in the old order in the old tree. The original load was 160 to 180.
- `release/run_unittest_shard.py` now writes the reason of a failure at once, not at the end of the run. A stopped run no longer loses it.

**Assessment.** Cause unknown, not solved. The checker drops the error output of `cargo metadata` and of `git archive`, so a
second occurrence could again leave nothing to read. Since v1.25.0 the refusal names the exit status, the signal or the
start error of the helper (not the output, which holds local paths). Repeating the test further is not useful without load on the
machine.

## 4. Known failure outside the normal gate

**Fact.** `collect_class::tests::mig_r1_negative_corpus` is ignored by default and runs through
`release/gate_not_run_items.py`, over up to 20,000 files of the system. On Linux it failed in v1.22.0 and v1.23.0;
the other six items of that list passed. On the Mac it passed (9,360 files, v1.22.0 phase 3-B).

**Cause, known.** cloud-init ships an example file with a base64-encoded private key. The product recognises it, which
is right. The test then demands that every match contains a key marker in plain text, which an encoded key does not.
The independent audit agreed that the expectation of the test is wrong (register M-01).

**What a correction needs.** For a match without a plain marker, decode the base64 text of the file in the test and
look for the marker there, still failing when neither holds; and a synthetic positive and negative case, so that the
weaker condition is proven not to accept a false positive. It must run on Linux with the real file before it counts.
Until then the result stays FAIL. The correction and the synthetic cases are in v1.25.0; the item
passed on Linux (Ubuntu 24.04, with the real file) on 2026-12-26.

## 5. JUnit in a real Jenkins

Run in v1.25.0 with freestyle jobs and with both documented pipelines; results in `../v1.25.0/jenkins-junit-check.md`.

**Verified so far** (v1.23.0 `10-PHASE2-R2-REPORT.md` §2): counts against the JSON output, two XML parsers, and the
published schema `junit-10.xsd` of the xunit plugin. The schema found a real defect in the first version, so reading
by a parser alone was not enough.

**Needed for a real check** (steps and expected counts: `../v1.25.0/jenkins-junit-check.md`):

- a disposable VM or container with Jenkins LTS, the JUnit and Pipeline plugins with their versions recorded, and
  the release binary of Sinter; downloads from the Jenkins site, hence an approval for them;
- a test host, or `localhost`, with a recipe that gives at least one PASS, DRIFT, UNHEALTHY and NOT_CONFIRMED;
- the documented pipeline without changes, and these runs: all compliant; drift (the step fails and the results are
  still collected); an unreachable host (`error`); a wrong command line (an empty file has to fail the build); names
  with `<`, `&`, quotes and non-ASCII text;
- as evidence, the counts and case names that Jenkins returns from its own test report API, compared with
  `--format json`. No screen capture is needed.

No account, licence or payment is involved. GitLab is a separate check with the same files.

## 6. Formal CT (ChatGPT through Secure MCP Tunnel, NR-36)

**State.** HOLD, NOT-RUN. v1.23.0 was released with an exception for that version only, which does not carry over.

**Why it is not a development task.** Only the Owner can operate the ChatGPT workspace, the tunnel and its restricted
key. Earlier attempts stopped at the installation in ChatGPT, and it is not known on which side the cause is.

**What is ready.** The steps, observations and the way to read the results: `31-PHASE4A-OWNER-ACTIONS-MCP.md` and
`MCP-REINV-REPORT.md` §9 of the v1.22.0 records. One session of at most three hours, without cost: E0 (the vendor's
own sample server, no Sinter), WC-0 (the existing connection as the baseline), E1 (`sinter mcp --allow-tools
sinter_get_version`). If E0 fails, the cause is not Sinter and E1 is not run.

**What a PASS needs.** With the real ChatGPT: connection, tool list, a read-only call with the correct result, repeated
calls and a reconnection, against the binary of the formal release candidate. A success with the macOS build separates
the causes; it is not the formal CT. The prepared macOS build is of v1.22.0 and would have to be made again. The
release needs either this or a new exception by the Owner for that version.
