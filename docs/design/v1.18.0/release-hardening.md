# v1.18.0 design: release hardening — version consistency, CI/local contract, shard coverage, the ETXTBSY test race and the next RC procedure

Status: **DESIGN, 2026-12-02.** Implementation status (2026-12-06): implemented
on the v1.18.0 development line, see `CHANGELOG.md` [Unreleased], "Release
engineering"; the text below is the design as written. Base: main `729164f`
(v1.17.0 + post-release fix F). Scope: register items V117-L26, L27, L28,
L29 (`SINTER_FUTURE_FEATURE_REGISTER.md` §18.2) and the procedural items
V117-L20, L21, L24 (§18.1); the RUSTSEC-2026-0374 exception is re-checked,
not changed. This document changes no product code, no test code, no
workflow and no release tool; every "change" below is a proposal for the
v1.18.0 development line, to be implemented, self-reviewed and audited
before the v1.18.0 release candidate is fixed.
Local machine details (host names, users, volume identifiers) stay in the
Owner's local environment file, never in this repository.
Evidence (local only): `audit-artifacts/v1.18.0-design-2026-12-02/residual/`.
Revision 2026-12-03 after the independent audit (CONDITIONAL GO,
`independent-audit/AUDIT-KVM-EXECMODEL-HARDENING.md`): M-10 (§6.1, the
local-gate scripts classified by role, count 20), M-11 (§2.2.1, allow-list
check applied to the real files, evidence `residual/m11/`), L-12 to L-14
(§5.2, §5.3), L-15 (§3.2), L-16 (§6.2), L-17 (§6.3).

Implementation note (2026-12-03, branch `work/v1.18.0-hardening`, self-reviewed
only): L26 option A, L27, L28, L29 (separate-process writer
`tests/common/exec_stub.rs`), the L20 table and coverage test and the L21
step-2 procedure are implemented as designed, with these differences:
`.agents/skills/**` is scanned in report mode (it is a snapshot pinned to
v1.5.1; rewriting it is out of scope); at `--stage rc` a mention of the new
version outside a stable form fails in the files of the docs-owned machine
points and is a review note in the documentation prose (development pages
legitimately describe the coming release and are published only with `D`;
the v1.17.0 RC had 26 such lines); the expected skips are a committed list
(`release/expected-skips.txt`); not implemented: `release/make_docs_commit.py`,
the `D` log digest in the approval set and the mechanical tier-record order
check in `make_approval_set.py` (the review checks both by hand).
Audit remediation r1 (2026-12-03, `AUDIT-HARDENING.md` M-1..M-3 and LOW
L-1..L-4, L-7, L-9): `--skills` honours `--rev` and both stages run the Skill
wording check; `--stage docs` requires `RC_COMMIT` to be the only parent;
shard record metadata is type-checked and indices sort numerically;
`--print-steps-json` reports `linux_only` and the commands of function steps;
`--shard` needs `--only release-tests` and `--expect-commit` a full SHA; a
shard removes its old record first; the contract check refuses
`continue-on-error` other than false and `if:` other than `always()` in
`ci.yml`; `release-tests` stops with a reason when `shasum` is missing
(RELEASE.md §Step 12b lists the Linux VM prerequisites).

## 1. What went wrong in v1.17.0 (facts this design starts from)

1. **Version split between embedded and docs data (L26).** The unit test
   `skills::tests::m5_builtin_resource_reference_matches_docs_data` requires
   `skills/builtin/sinter-resource-reference/references/resources.json` to be
   byte-identical to `docs-site/src/data/resources.json`. `webmcp:check`
   requires the docs file's `"version"` to equal the `Cargo.toml` version.
   The release procedure moves the docs file to the new version only in the
   post-publish docs commit `D` (step 12b; the site must not announce an
   unpublished version), and `D`'s allow-list (`docs-site/**`, …) does not
   contain `skills/**`. At the RC both files said 1.16.0 (test green); `D`
   moved only the docs copy to 1.17.0 (test red). A docs-only `D'` cannot fix
   it, and step 12b checked `D` with the docs checks only, not with the
   product tests, so the failure surfaced at step 17b, after publication.
2. **A workflow called a CLI option that did not exist (L25 → L27).**
   `ci.yml` called `run_unittest_shard.py --check`; the option had been
   replaced in 5b5b5f7. Nothing checks that the commands a workflow (or a
   script header, or a document) runs are accepted by the tool. The stale
   name still survives in the header comment of `release/verify-local.sh`
   ("which run_unittest_shard.py --check proves before running them").
3. **The hosted shards prove nothing about coverage (L28).** F replaced
   `--check` with `--plan`. `--plan` prints the per-shard counts of the
   selection logic; it neither runs nor checks anything. `ci.yml` still says
   "the release unittest suite is split into shards whose union is checked to
   be the whole suite" and "Proves that the four shards together are exactly
   the discovered suite". `release/verify-local.sh` does prove it, from
   execution records (`--record` per shard, then `--verify-records`).
4. **`gateway/tests/assembly.rs::child_contract` fails intermittently on
   Linux with ETXTBSY (L29).** First Linux verify-local of F: 7 passed /
   1 failed; diagnostic loop 3/30. The mechanism was not traced at the time.
   §5 records the trace made for this design.
5. **The impact table did not cover every tracked path (L20)** and **the
   tier assessment was recorded after the builder, not at step 2 (L21)**;
   both ended in Tier F, so the scope was not narrowed, but the procedure
   was not followed. **The Hyper-V adapter image fix 7d5f66c has only
   self-review (L24).**

## 2. V117-L26 — version consistency

### 2.1 Inventory of version-bearing files (base `729164f`)

"Machine" means a check or a test reads it; "prose" means only humans read
it. "When" is the step that must change it under the current procedure.

| # | Path | Form | Read by | When | Notes |
|---|---|---|---|---|---|
| V1 | `Cargo.toml` `[package].version` | machine | cargo, `env!("CARGO_PKG_VERSION")` (MCP `serverInfo`, `discover`, operate/approve/runner records, risk engine, built-in skill origin), `check-webmcp.mjs`, `smoke-webmcp.mjs`, `tier_assess.py` | step 2 | authoritative |
| V2 | `Cargo.lock` `name = "sinter"` version | machine | cargo `--locked` | step 2 | regenerated |
| V3 | `CHANGELOG.md` `## [X.Y.Z] - date` | prose (reviewed) | human review step 3 | step 2 | |
| V4 | `README.md`, `README.ja.md` current release, platform table, acceptance text | prose | humans; `tier_assess.py` PLATFORM_DOCS rule | step 2 (platform) and `D` | split between RC and `D` today |
| V5 | `skills/builtin/sinter-resource-reference/references/resources.json` `"version"` | machine (embedded in the binary by `build.rs`) | test m5 (byte equality with V6) | **not assigned to any step today** | root cause of the D failure |
| V6 | `docs-site/src/data/resources.json` `"version"` | machine | `check-webmcp.mjs` (= V1), test m5 (= V5) | `D` | |
| V7 | `docs-site/src/data/resources.ja.json` | machine (no version field) | test m5 | — | byte equality only |
| V8 | `docs-site/src/data/build-webmcp.ts` `release:`, artifact name, release URL, RHEL status text | machine + prose | `check-webmcp.mjs` (= `v`+V1) | `D` | |
| V9 | `docs-site/public/llms.txt` "Current release" | prose | — | `D` | not checked |
| V10 | `docs-site/src/data/doc-index.json`, `doc-index.ja.json` "based on vX" | prose | — | `D` | not checked |
| V11 | `docs-site/src/content/docs/**` (38 pages mention 1.17.0) | prose | partly `tests/file_merge.rs` (recipes, not versions) | `D` | |
| V12 | `.devcontainer/install-sinter.sh` `SINTER_VERSION=vX` | machine (download) | `start.yml` run | `D` | |
| V13 | `.github/workflows/start.yml` `sinter --version` expectation | machine | Start environment workflow | `D` | |
| V14 | `examples/start/README.md`, `README.ja.md` | prose | — | `D` | |
| V15 | `release/evidence/vX/acceptance-manifest.json` | machine | `verify_approval_set.py` (byte copy of the staged manifest) | `D` | |
| V16 | `skills/builtin/*/SKILL.md`, `references/ja.md` "Covers Sinter v1.16.0" / "Sinter v1.16.0 を対象" (20 lines in 10 skills), `sinter-aws-emulator` "current release (v1.16.0)", `sinter-resource-reference/SKILL.md` and `references/ja.md` quoting `"version": "1.16.0"` | prose, **embedded in the binary** | nobody | **not assigned** | already stale in the published v1.17.0 binary |
| V17 | `install.sh` / `docs-site/public/install.sh` | no version literal (`SINTER_VERSION` input); byte equality checked by `tests/installer/test_install.py` | installer test | — | |
| V18 | `gateway/Cargo.toml` `0.0.0` | machine | cargo | — | not a release version; out of scope |
| V19 | first-party plugin catalog versions (`plugins/first-party/**`) | machine | plugin tests | plugin changes | independent version line; out of scope |

Two structural facts follow:

- **Embedded data with a version (V5, V16) belongs to no step.** Nothing
  moves it at step 2 and `D` may not touch it.
- **Product tests read paths inside `D`'s allow-list.** Besides m5, the
  model tests walk `docs-site/src` (`src/model.rs`,
  `freeze_with_no_overrides_equals_load_model_on_every_shipped_file`,
  `check_structure_accepts_every_recipe_that_freezes`, and a third walker),
  `tests/file_merge.rs` reads two docs pages, and
  `tests/installer/test_install.py` compares `install.sh` with
  `docs-site/public/install.sh`. Any of them can turn red in `D` although
  `D` "only touches docs".

### 2.2 Options for the embedded/docs split

| Option | Idea | Pros | Cons | Verdict |
|---|---|---|---|---|
| A. Embedded copy has no version | Remove `"version"` from V5; the m5 test compares V5 with V6 after deleting V6's `version` key (structural JSON equality, not bytes) | Smallest change; RC and `D` can never disagree on a field the binary does not carry; docs keep their version for WebMCP | The skill resource no longer says which release it describes (the MCP `serverInfo.version` and the built-in skill `origin` "sinter built-in X.Y.Z" still do) | **Recommended** |
| B. Inject at build time | `build.rs` rewrites the `version` of V5 to `CARGO_PKG_VERSION` while embedding | Embedded data always matches the binary | `build.rs` starts rewriting skill bytes (the runtime validates built-in files with the imported-skill rules; a rewrite must keep that true); the source file and the embedded bytes differ, which complicates review and the m5 test | Acceptable, more moving parts |
| C. Generate docs data from the embedded copy | V6 is generated from V5 + V1 at docs build | One source of truth | `D` must then not change V6 by hand; docs build pipeline change; `check-webmcp.mjs` and the 12b workflow change | Later, if more data is shared |
| D. Keep bytes equal, move V5 at step 2 | Add V5 to the step-2 allow-list; m5 compares V5 with V6 modulo `version` and V5's version with V1 | No format change | Still two literal versions; step 2 and `D` must both remember; does not fix V16 | Fallback |
| E. Run product tests on `D` only | No data change; §2.4 alone | Catches every case | Detects instead of prevents; finds the problem late in the procedure | Needed anyway as a net, not as the fix |

Recommendation: **A + E**, and for V16 (prose embedded in the binary) a
rule that built-in skills never state which release they describe; where a
skill names a version, it states a stable fact (when something appeared or
changed), never "the current/latest release". §2.2.1 defines the check.

#### 2.2.1 Built-in skill version wording: allow-list check (audit M-11)

A deny-list of phrases misses wording nobody listed (the independent audit
found "describe Sinter v1.16.0 (the latest release)", "All built-in types
(v1.16.0)", "as they exist in v1.16.0" passing the first proposal). The
check is therefore an **allow-list**: every Sinter version token in
`skills/builtin/**` must sit inside one of the allowed forms; any other
occurrence fails.

- Tokens: `v<major>.<minor>[.<patch>]` (`(?<![\w.])v\d+\.\d+(?:\.\d+)?(?!\w)`)
  and the bare form `1.<minor>.<patch>`, which is how a JSON `"version"`
  value appears (Sinter's major version is 1; the token regex is updated
  with the major version).
- Allowed forms (the token must lie inside the match):

  | Form | Pattern (summary) | Example |
  |---|---|---|
  | plus | `vX.Y[.Z]+` | `parents: true (v1.16.0+)` |
  | since | `(since\|from\|added in\|introduced in\|new in) vX.Y[.Z]` (case-insensitive) | `shown by default since v1.5.2` |
  | ja-since | `vX.Y[.Z]\s*(から\|以降\|で追加\|で導入)` | `v1.17.0 から読み取り専用` |
  | event-in | `(released\|added\|introduced\|fixed\|changed\|removed\|deprecated) in vX.Y[.Z]` | `systemd_timer (released in v1.15.0)` |
  | ja-event | `vX.Y[.Z]\s*で(追加\|導入\|修正\|公開\|リリース\|変更\|削除)` | — |
  | since-column | the token is the whole cell of a Markdown table column headed `Since` or `導入` | the type table of `sinter-resource-reference` |
  | design-path | `docs/design/vX.Y.Z/` | `docs/design/v1.17.0/aws-provider-and-emulator.md` |

- In addition, these phrases fail with or without a number (they always
  mean "current"): `latest release`, `current release`, `covers sinter`,
  `describe sinter v`, `as they exist in`, `最新リリース`, `現在のリリース`,
  `を対象とします`.
- The JSON `"version"` key disappears from the embedded copy with option A,
  so a bare `1.x.y` in `skills/builtin/**` always fails.
- Applied to the 28 files at `729164f` (prototype, local evidence
  `residual/m11/`): 266 version tokens plus 31 deny-phrase hits; 213 tokens
  in allowed forms (plus 144, since-column 44, ja-since 12, since 6,
  design-path 6, event-in 1); **54 lines fail**:

  | Class | Lines | Meaning | Action |
  |---|---:|---|---|
  | S — current-version claim | 41 | "Covers Sinter v1.16.0" / "を対象とします" (20), "current release (v1.16.0)" / "現在のリリース" (aws, aws-emulator), "the latest release" / "最新リリース" (overview), "All built-in types (v1.16.0)" / "すべての組み込みタイプ（v1.16.0）", "all 22 built-in types of v1.16.0", "as they exist in v1.16.0", "many v1.16.0 types need root", the quoted `"version": "1.16.0"`, the embedded `"version": "1.17.0"` | remove the claim (option A removes the JSON key) |
  | H — historical fact in a non-allowed form | 13 | e.g. "v1.16.0 fixed …", "saved v1.15.0 plan output", "— v1.5.1 —", "From the v1.17.0 design documents" | rewrite into an allowed form (`fixed in v1.16.0`, `since v1.5.1`, a design path) |

  All four lines cited by the audit fail. Missed current-version claims:
  **0** — the 82 lines that carry a v1.16/v1.17 token and pass were all
  read and are stable facts (`vX+`, since column, `vX から／以降`, design
  paths); claims without a number ("not implemented in the current
  release") are caught by the phrase rule.
- The check is a release unit test over the real tree plus fixture tests:
  one fixture per allowed form (must pass) and one per known bad wording,
  including the three the audit found (must fail). It also runs over
  `.agents/skills/**`, which ships the same kind of text.

### 2.3 Mechanical check at RC preparation (step 2)

A new stdlib script, proposed name `release/check_versions.py`, run at
step 2 and step 3 (and by `verify-local.sh` as a step), reads a declarative
table (`release/version-points.toml`, one entry per V-row: path, extractor —
TOML key, JSON key, regex — expected relation and the step that owns it).
Modes:

- `--stage rc --version X.Y.Z`: V1, V2 equal X.Y.Z; V3 has a `## [X.Y.Z]`
  entry; embedded data (V5, V16) carries no version (or, if option D is
  chosen, equals X.Y.Z); every `D`-owned point (V6, V8, V12, V13, V15 and the
  prose rows) still names the **previous** release (the site must not
  announce X.Y.Z before publication).
- `--stage docs --version X.Y.Z --rc <RC>`: every `D`-owned point names
  X.Y.Z; nothing outside the allow-list changed between RC and `D`; the
  embedded data is byte-identical between RC and `D`.
- `--inventory`: lists every tracked file that contains the current or the
  previous version string but is not in the table (a new version-bearing
  file fails the step-3 review instead of being missed). The release unit
  tests run it on fixture trees.

Exit codes follow the existing tools (0 ok, 1 inconsistency, 2 usage or
unreadable input). The script never edits files.

### 2.4 Verifying the future docs commit before the RC is fixed

Rule: **the product tests must pass on `D` before step 13 approval, and a
candidate `D` must exist before the RC is frozen.**

1. **Step 2 (new sub-step 2c, "D preview")**: right after `RC_COMMIT` is
   made, create a *candidate* docs commit `Dc` (parent `RC_COMMIT`, the same
   allow-list) by hand or with a helper to be written (proposed name `release/make_docs_commit.py`; it does not exist today). `Dc` is never
   pushed and is not the approved `D`.
2. In a temporary worktree under the external tmp area, check out `Dc` and
   run, on the developer host: `check_versions.py --stage docs`, the docs
   checks of 12b, and the **D-impacted product tests**: the m5 test, the
   model walkers, `tests/file_merge.rs`, `tests/installer/test_install.py`,
   and every test the inventory (below) finds. On Linux, run
   `release/verify-local.sh --only unit-tests,installer,examples,tutorial-commands`
   at `Dc` on the local Linux VM. Record the logs with the `Dc` SHA.
3. **D-impact inventory** (mechanical, part of `check_versions.py
   --inventory`): `git grep` the Rust and Python test sources for the
   allow-list paths (`docs-site/`, `README`, `.devcontainer/`, `start.yml`,
   `examples/start/`, `release/evidence/`) and list the tests; a new match
   must be added to the list in the table or the step fails.
4. **Step 12b** keeps its docs checks and adds the same product-test set on
   the real `D` (the final manifest copy changes `D`), plus the full
   `verify-local.sh` on Linux at `D` before step 13 (today this happens only
   at 17b). The approval set records the `D` verification log digest
   (`make_approval_set.py` already records `D`; the log digest is new).
5. Because `D` differs from `RC_COMMIT` only in allow-listed paths, a red
   product test on `Dc`/`D` means a product test depends on docs data: the
   fix goes into the RC (return to step 1/2), never into `D`.

Cost: one extra local test run at step 2 and one at 12b (minutes on the
developer host, about 10 minutes for the Linux subset); no GCE, no hosted CI.

## 3. V117-L27 — CI and local verification contract

### 3.1 Current contract, step by step

| verify-local step | `ci.yml` | Same command? |
|---|---|---|
| env | "Record the environment" | similar |
| fmt, clippy, test-build | yes | yes |
| **unit-tests** (`--lib --bins`, `mcp`, `mcp_conformance`, `progress_cli_output`) | **missing** (CI compiles root tests with `--no-run` only) | **no** |
| installer | yes | yes |
| **release-tests** (`--plan`, N shards with `--record`, `--verify-records`) | 4 shards, `--plan` + `--index`, **no records, no verification** | **no** |
| gateway-fmt, gateway-clippy, build, public-tree, examples-selftest, examples, openstack-secrets, tutorial-tests, tutorial-commands | yes | yes |
| gateway-tests | separate job | yes |
| advisories | separate workflow `advisories.yml` (same pinned osv-scanner 2.6.0) | equivalent |

The `ci.yml` header says "The same checks run locally … with
release/verify-local.sh"; that is not true for unit-tests and for the shard
coverage. Whether the hosted shard job needs a Rust toolchain (it installs
none; `RUSTUP_TOOLCHAIN` is set globally) is NOT VERIFIED.

### 3.2 Design: one step catalogue, two drivers

- `release/verify-local.sh` stays the single source of the step commands.
  Add `--print-steps-json` that prints, for each step, its name, the exact
  argv and whether it needs Linux. `ci.yml` keeps its jobs but each job runs
  `release/verify-local.sh --only <steps>`, so the commands cannot drift.
  (The hosted runner is GitHub-hosted Ubuntu 24.04, which verify-local
  already supports.)
- A **contract test** (release unit test, runs locally and in the gate):
  parses `.github/workflows/*.yml` (a minimal YAML reader is enough for the
  `run:` lines; PyYAML is not required), extracts every invocation of a
  repository script (`release/*.py`, `release/*.sh`, `.github/scripts/*`,
  `docs-site/scripts/*`), and for each one:
  1. the script exists;
  2. for Python tools built on `argparse`, the arguments parse:
     the test imports the tool's parser (each tool exposes
     `build_parser()`; a one-line refactor per tool) and calls
     `parse_args()` on the extracted argv with `${{ … }}` expressions
     replaced by typed placeholders (`matrix.shard` → `0`); a
     `SystemExit(2)` fails the test with the file and line;
  3. for shell scripts, the option appears in the script's own `--list` /
     usage contract (verify-local: the step names must be in `STEPS`);
  4. the set of verify-local steps covered by the workflow jobs equals the
     declared set (`STEPS` minus an explicit, commented exclusion list,
     e.g. advisories → `advisories.yml`).
- The same extraction runs over the comments of repository scripts
  (`release/verify-local.sh`, `release/**/*.sh`, `.github/scripts/*`) in
  **fail mode**: a script header is part of the tool's contract, and the
  leftover `--check` in the verify-local header (line 12) is exactly the
  defect to catch (audit L-15). `RELEASE.md` and `docs/**` code blocks are
  scanned in **report mode** (stale option names in prose are listed for the
  step-3 review, not failed), because they legitimately describe older
  releases.
- **Release preparation**: step 3 adds "workflow contract test PASS" and
  "no hosted test workflow was skipped silently": if a `workflow_dispatch`
  CI run is used as `D` evidence, its job list must include the four shard
  jobs and the aggregation job of §4.

## 4. V117-L28 — shard coverage

### 4.1 The gap

| Item | verify-local | ci.yml |
|---|---|---|
| Selection shown | `--plan` | `--plan` (in every shard job, four times) |
| Shard execution records | `--record` per shard | none |
| Coverage proof from what ran | `--verify-records` (missing, extra, duplicates, failures; reports skips) | none |
| Claim in comments | consistent | "union is checked to be the whole suite" — **false** |

`--verify-records` also has two properties worth keeping in mind: skips are
accepted (`pass`, `skip`, `expected-failure` are success outcomes), and the
suite is re-discovered in the verifying process, so the verifier must run on
the same commit as the shards.

### 4.2 Design

```yaml
release-tests:          # matrix shard 0..3
  steps:
    - checkout
    - run: python3 release/run_unittest_shard.py --shards 4 --index ${{ matrix.shard }}
             --record shard-${{ matrix.shard }}.json
    - if: always()       # a failing shard still uploads its record
      uses: actions/upload-artifact@<pinned sha>   # name: release-shard-${{ matrix.shard }}
release-tests-coverage:
  needs: release-tests
  if: always()           # run even when a shard failed, so the report is complete
  steps:
    - checkout (same SHA)
    - uses: actions/download-artifact@<pinned sha>  # pattern release-shard-*, merge
    - run: python3 release/run_unittest_shard.py --verify-records shard-0.json shard-1.json shard-2.json shard-3.json
           --expect-shards 4 --expect-commit ${{ github.sha }}
```

Proposed tool changes (small, in `run_unittest_shard.py`):

1. `--record` also writes `{"commit", "shards", "index", "discovered"}`
   metadata; `--verify-records` checks that all records name the same
   commit and shard count, that the indices are exactly `0..N-1`, and that
   the commit equals `--expect-commit` (a record from another run or another
   SHA is refused). The current record format (id → outcome) stays readable
   for one release with a warning.
2. A missing record file is a failure (today the shell checks it).
3. Skips: `--max-skips K` or a committed `release/expected-skips.txt` (ids
   with a reason); an unexpected skip fails. v1.17.0 had 3 skips on Linux;
   they must be listed, not silently accepted.
4. `--plan` is removed from the shard jobs (it proves nothing) and kept
   only as a human-readable line in the coverage job.
5. The comments in `ci.yml` and `verify-local.sh` are rewritten to say
   exactly what is proved and where.

Artifacts carry only test ids, durations and outcomes (no secrets); the
upload/download actions are pinned by SHA like `actions/checkout`. Hosted CI
stays `workflow_dispatch`-only (AGENTS test-infrastructure policy); the
coverage job adds one short runner job per dispatch.

## 5. V117-L29 — `child_contract` ETXTBSY

### 5.1 Code facts

- `stub()` (assembly.rs) creates the script with `File::create` (Rust std
  opens with `O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC`), writes it, sets mode
  0755 and drops the file at the end of the function. `child_contract` then
  calls `McpChild::spawn` (product code, `gateway/src/bridge.rs`), which
  `Command::spawn`s the stub directly (absolute path, fixed argv).
- `child_contract`, `child_malformed_output`, `real_process_chain` and
  `gateway_readiness_failure_no_leak` hold `PROC_LOCK`. Three tests in the
  same binary fork **without** it: `gateway_requires_config`,
  `bridge_requires_credential` and `version_reports_test_auth_flag`
  (`Command::status`/`output`); `sigterm()` and `pgrep` also fork, under the
  lock of their own test only.
- Linux refuses `execve` with ETXTBSY while any open file description of
  the file is open for writing (`i_writecount > 0`). A child created by
  `fork`/`clone` without `CLONE_FILES` (also `posix_spawn`'s
  `CLONE_VM|CLONE_VFORK`) gets copies of all descriptors and keeps them until
  its own `execve`; `O_CLOEXEC` closes them only at that exec.
- The repository already fixed this class once: `tests/precondition_integrity.rs`
  (commit 58662b7) serializes "write a fake tool" and "spawn a fake tool"
  with one mutex and documents the mechanism.

### 5.2 Observation on Linux

Environment: the native aarch64 Rocky Linux 10.3 test VM on the LAN Mac
(kernel 6.12.0, 2 vCPU, 2.6 GiB), the `assembly` test binary of `729164f`
built with `CARGO_BUILD_JOBS=1` (gateway only), Rust 1.98.1. Diagnostic
runs, not verification; full record in the local evidence directory
(`residual/L29-INVESTIGATION.md`).

1. **Reproduced.** 60 runs of the `assembly` binary with `--test-threads 4`:
   1 ETXTBSY. Under `strace -f`: ETXTBSY in run 8. Both failures were in
   `child_malformed_output` (stub `sinter-bad`), not in `child_contract`:
   the race is a property of the stub pattern, not of one test. (The
   x86_64 failures of v1.17.0 were in `child_contract`.)
2. **The trace shows the inheritance directly** (`strace -f -tt -e
   trace=execve,openat,clone,clone3,fork,vfork,close,exit_group`):

   | time (s, relative) | thread / process | event |
   |---|---|---|
   | 0.000000 | test thread of `child_malformed_output` | `openat(".../sinter-bad", O_WRONLY\|O_CREAT\|O_TRUNC\|O_CLOEXEC) = 5` |
   | +0.000114 | another test thread (`bridge_requires_credential`, no `PROC_LOCK`) | `clone3(CLONE_VM\|CLONE_VFORK\|CLONE_CLEAR_SIGHAND)` — `posix_spawn`, **no `CLONE_FILES`**: the new process gets a copy of fd 5 |
   | +0.000364 | test thread | `close(5)` (the test's own writer is closed) |
   | +0.000426 | spawned process | `execve(sinter-bridge)` starts |
   | +0.000579 | `McpChild::spawn` child | `execve(".../sinter-bad") = -1 ETXTBSY` |
   | +0.000688 | spawned process | `execve(sinter-bridge)` returns 0 — only now is its copy of fd 5 closed by `O_CLOEXEC` |

   The window was about 0.7 ms; a passing run shows the same open/close
   pattern with no process-creating `clone3` in between.
3. **`/proc` demonstration** (a 60-line Python program, not the test). Variant A: a
   child forked between `open(O_WRONLY|O_CLOEXEC)` and `close` shows the
   stub in `/proc/<child>/fd` with `fdinfo` flags `02400001` (O_WRONLY +
   O_CLOEXEC + O_LARGEFILE) after the parent closed its descriptor;
   `execve` of the stub fails with errno 26 until the child execs, then
   succeeds. Variant B: with write → close → `rename` to the final name, the child's
   descriptor follows the inode to the final name and `execve` still fails.
   Variant C: the stub is written by a separate short-lived process
   (`sh -c 'cat > stub'`); the test process never opens it for writing. A
   child of the test process that is still before its exec (in the demo it
   was forked just before the writer started) holds no descriptor of the
   stub, and `execve` succeeds. The point shown is that no writable
   descriptor exists in the test process at any time, so a fork of the test
   process before, during or after the write has nothing to inherit; the
   demo did not separately time a fork during the write (audit L-12).
4. Not verified: the x86_64 failures themselves were not traced (no Linux
   x86_64 run in this investigation); the mechanism is the same kernel rule
   and the same Rust `posix_spawn` path, and the failing test there
   (`child_contract`) has the same unlocked forking neighbours.

### 5.3 Fix options compared

| Option | Effect on the mechanism | Verdict |
|---|---|---|
| Write, close, then atomic `rename` | The forked child holds the **inode**, not the name; after the rename the final path is the same inode with `i_writecount > 0`, so `execve` still fails (observed, §5.2 variant B) | **Ineffective alone** |
| `O_CLOEXEC` on the writer | Already set by Rust std (observed in the trace flags); CLOEXEC acts at exec, the race is between fork and exec | **Ineffective** (already in place) |
| Serialize: one test-binary-wide lock held while a stub is written *and* around every fork in the binary | No fork can happen while a writer fd exists; Rust's `spawn` returns only after the child has exec'd (exec errors are reported through a CLOEXEC pipe; `posix_spawn` with vfork semantics returns after exec), so the inherited copies are gone when the lock is released | **Effective**, proven pattern (58662b7). Must cover *all* forks in the binary, including the three unlocked tests, `sigterm()` and `pgrep`; an `RwLock` (writers exclusive, spawns shared) keeps the unlocked tests parallel |
| Writer in a separate process (the stub is written by a short-lived `sh -c 'cat > path'` child that the test waits for) | The writable fd exists only in the writer process; forks of the test process never inherit it (observed, §5.2 variant C) | **Effective**, no lock discipline needed; slightly slower (one extra spawn per stub) |
| Bounded retry on ETXTBSY around `McpChild::spawn` in the test | Hides the race; the product code must not retry (it would mask real problems) and a test-side retry changes nothing for other stub sites | Last resort only; not recommended |
| `--test-threads=1` for `assembly` in verify-local/CI | Removes concurrency in that binary; cost a few seconds | Mitigation, not a fix: the next stub test elsewhere has the same race; acceptable as a temporary measure only |

Recommended fix (to implement in v1.18.0, test code only): a shared test
helper `write_executable(dir, name, body)` that writes the file **in a
separate process** (or under the binary-wide writer lock if a separate
process is not wanted), used by `gateway/tests/assembly.rs` and by every
test that writes and then executes a stub. A survey of the tree found 28
files that write a shebang script, set an executable mode and run
`Command::new`; each needs a short review (whether the written file is
executed, whether other threads fork meanwhile). Four of them are unit
tests inside `src/` (`src/serve.rs`, `src/serve_setup.rs`,
`src/resources/exact_removal/tests.rs`, `src/skills/tests.rs`), which run as
one library test binary with many tests forking in parallel; the helper
must therefore live where both `#[cfg(test)]` code in `src/` and the
integration tests in `tests/` (and the gateway crate's tests) can use it,
not only in `tests/common` (audit L-13).

Acceptance of the fix, both parts required:

1. **Structural check (primary):** under
   `strace -f -e trace=openat,execve` on the Linux VM, no thread of the
   test process (any tid of the test binary's pid) opens a stub path with
   `O_WRONLY` or `O_RDWR`; every stub is written by a separate writer
   process that has exited before the stub is executed. With the
   alternative lock design, the check is instead that no process-creating
   `clone`/`clone3` (without `CLONE_THREAD`) of the test process lies
   between a stub's `openat` for writing and its `close` (audit L-13).
2. **Repeat loop (secondary):** the same loop as §5.2 on the aarch64 Linux
   VM and on the x86_64 Linux gate image, at least 200 runs of the
   `assembly` binary with `--test-threads 4`, 0 ETXTBSY. On its own this is
   weak evidence: at the unfixed aarch64 rate observed here (1 in 60), 200
   clean runs still happen with probability about (59/60)^200 ≈ 3.5 %; the
   loop guards against regressions in the rest of the binary, and the
   structural check is what proves the race is gone (audit L-14).

## 6. V117-L20, L21, L24 — procedure

### 6.1 L20: impact table coverage

Running `release/acceptance_impact.py --paths <all 932 tracked paths>` at
`729164f` reports 26 unmapped paths (area "unknown", full scope): 20 files
under `release/local-gate/` (21 are tracked; `README.md` already matches
the docs rule), `.devcontainer/devcontainer.json`,
`.devcontainer/install-sinter.sh`, `install.sh`, and three files under
`.agents/skills/sinter/`.

`release/local-gate/` must not be mapped as one block (audit M-10). The
`local` area means "the shipped binary does not contain it, local suites
only", but some of these scripts decide **how the release binary is built
or whether the frozen artifact is accepted**: `vm/build-remote.sh` runs
`cargo build --locked --release` and sets `CARGO_ENCODED_RUSTFLAGS`;
`vm/relv-remap.sh` defines the path remapping in those flags. A change to
them changes the binary's bytes without touching `src/`. Classification by
role (callers checked with `grep` over the directory):

| Role | Files | Rule |
|---|---|---|
| Build inputs: source transport, build environment, toolchain, flags | `make-source-archive.sh`, `vm/builder-source-verify.sh`, `vm/builder-prepare.sh` (pinned Rust, prerequisites), `vm/build-remote.sh` (build command, rustflags), `vm/relv-remap.sh` (remap flags) | `full_scope` |
| Frozen-artifact identity and inspection (decide whether the built bytes are accepted) | `verify-artifact.sh`, `vm/builder-inspect.sh`, `vm/b9-inspect.py`, `vm/builder-record.sh`, `vm/builder-collect.sh`, `vm/remote-sha256-manifest.sh` | `full_scope` |
| Shared by the builder and the gate (sourced or used as the step runner) | `run-local-gate.sh` (controller: starts the builder with its parameters), `vm/relv-host-lib.sh` (sourced by every builder script), `vm/lg-step.sh`, `vm/lg-exec.sh` (run the build step as root) | `full_scope` |
| Step-4 gate only (the gate runs on every release regardless of scope; the binary is not built by them) | `gate-record.py`, `vm/gate-checkout.sh`, `vm/gate-host-prepare.sh`, `vm/gate-host-postreboot-check.sh`, `vm/linux-gate.sh` | `local` |
| Documentation | `README.md` | `docs` (already) |

Proposal:

- Add the 15 build, inspection and shared files above to `full_scope`
  (explicit paths, not a glob, so a new file in the directory is "unknown"
  and full scope until it is classified), and the 5 gate-only files to the
  `local` rule. A change to the gate-only scripts is still reviewed and
  exercised by the next gate run; it does not narrow kit-14 acceptance
  because it cannot change the artifact.
- `.devcontainer/**` and `.agents/**` → `docs`; `install.sh` → a new
  `installer` area that selects the installer suite plus the install-path
  checks of kit 14 on one Ubuntu and one Rocky label (to be decided with the
  acceptance-model owner; until then `install.sh` stays in `full_scope`,
  never "unknown").
- Add a release unit test: every `git ls-files` path matches a rule or
  `full_scope` (no "unknown" in the tree at HEAD). A new top-level directory
  then fails the tests instead of forcing Tier F at release time.
- Changing the table is itself a full-scope change (`full_scope` lists the
  table); the first release after the change therefore stays Tier F. This is
  expected and must be stated in the v1.18.0 tier answers.

### 6.2 L21: tier assessment at step 2

Cause: step 2's `tier_assess.py` needs `--executable` (the ABI triggers),
and the operator waited for the builder. Proposal:

- Step 2 uses a **provisional executable**: a local build of `RC_COMMIT`
  for the release target (the documented cross build, or a build on the
  Linux gate image), recorded with its hash and marked provisional.
  The post-freeze re-assessment (already in RELEASE.md) remains mandatory.
  The provisional binary comes from another toolchain path than the
  builder's, so its ABI triggers may differ: the post-freeze re-assessment
  records the difference explicitly (audit L-16). If the cross build is
  used, its OpenSSL sysroot currently lives in a temporary directory on the
  external disk; it must first be moved to the persistent toolchain area
  (steps 1–2 of the local temporary-data assessment), or the provisional
  build is made on the Linux gate image instead.
- `make_approval_set.py` / the verifier check the order mechanically: the
  step-2 `TIER_ASSESSMENT.json` must carry a `recorded_at` earlier than the
  builder record's start time and must be referenced (by SHA-256) from the
  builder record; a set whose tier record is later than the builder start
  is refused (Owner exception only, recorded).
- The RC preparation checklist (§7) lists "tier record digest" as an output
  of step 2.

### 6.3 L24: audit of 7d5f66c

The Hyper-V adapter commits live on the local branch `work/v1.17.0-gate`
(not pushed). Before the v1.18.0 gate uses them: include 7d5f66c (and any
later adapter change) in one independent infrastructure audit together with
L22 (LOW-4, LOW-R4); record the audited tree hash; the gate run records
`TOOLS_DIRTY=0` and that tree hash. Until then, a gate result produced with
an unaudited adapter is reported as "adapter self-reviewed only".
Preservation before the audit (audit L-17): the branch has 19 unpushed
commits and its worktree lies in a temporary directory on the external
disk. List the branch and that worktree in the Owner's backup list, and
exclude both from any temporary-data cleanup until the commits are pushed
or otherwise preserved.

## 7. Next RC procedure (v1.18.0) — additions to RELEASE.md

| Step | Addition | Tool | Blocks on failure |
|---|---|---|---|
| 1 | Workflow contract test, impact-table coverage test, built-in skill prose test, `child_contract` repeat check (§5.3) are in the source candidate and green | release unit tests, cargo test | yes |
| 2 | `check_versions.py --stage rc`; tier assessment recorded **now** with a provisional executable; digest noted | §2.3, §6.2 | yes |
| 2c (new) | Candidate docs commit `Dc`; `check_versions.py --stage docs`; D-impacted product tests on the host and the Linux VM | §2.4 | yes (return to 1/2) |
| 3 | `check_versions.py --inventory` clean; workflow contract PASS; impact coverage PASS | §2.3, §3.2, §6.1 | yes |
| 4 | Gate as today; the gateway suite with the fixed stub helper; the ETXTBSY repeat loop recorded once | §5.3 | yes |
| 12b | Real `D`: docs checks + D-impacted product tests + full Linux verify-local at `D`; log digest into the approval set | §2.4 | yes |
| 17b | Unchanged (verification of `D` should now be a repeat, not a discovery) | — | — |

None of these needs GCE or paid services. Hosted CI remains optional and
dispatch-only; when it is used as evidence, the coverage job of §4 must be
green.

## 8. RUSTSEC-2026-0374 (unchanged)

`osv-scanner.toml` keeps one exception: `RUSTSEC-2026-0374` (basic-toml
0.1.10, unmaintained, build time only via age 0.13.0 → i18n-embed-fl /
i18n-embed-impl → i18n-config 0.4.8), `ignoreUntil = 2027-01-31`,
re-evaluation when i18n-config > 0.4.8 is published, when age updates, when
a new advisory appears, at the 2027-01-24 review, or at expiry. Read-only
check on 2026-12-02 (crates.io API): age max stable 0.13.0, i18n-config
0.4.8, basic-toml 0.1.10 — no trigger has fired; the lockfile has the same
versions. No extension is proposed; the 2027-01-24 review stays.

## 9. Open decisions for the Owner

Status (2026-12-06, Owner decision OD-9 of the v1.18.0 round 2026-12-06-2:
record the decisions already adopted; anything that needs a new decision or
conflicts with an earlier Owner decision is reported, not decided here). Each
status line names what the tree at work/v1.18.0 `29a3606e` implements; it
changes no rule.

1. L26: option A (no version in the embedded copy) vs B (build-time
   injection) vs D (move at step 2).
   **Status: RECORDED — option A** (implementation note above; the embedded
   resource reference carries no version).
2. L26: adopt sub-step 2c (candidate `D` before freeze) and the full Linux
   verify-local at 12b (moves a cost from 17b to before approval).
   **Status: RECORDED — both adopted** (RELEASE.md §Step 2c and §Step 12b:
   the D-impacted product tests and the full `release/verify-local.sh` on the
   local Linux VM at `D`).
3. L27/L28: let `ci.yml` call `verify-local.sh --only …`; add the coverage
   job with pinned upload/download actions; skip policy (expected-skips list
   vs maximum count).
   **Status: RECORDED — adopted as proposed**: `ci.yml` runs
   `release/verify-local.sh --only …` (contract test
   `release/tests/test_workflow_contract.py`), the coverage job uses
   SHA-pinned `upload-artifact` / `download-artifact`, and the skip policy is
   the committed list `release/expected-skips.txt` (not a maximum count).
4. L29: separate-process writer vs binary-wide writer lock; whether to apply
   it to all 28 surveyed files in v1.18.0 or only to the gateway suite first.
   **Status: RECORDED — separate-process writer** (`tests/common/exec_stub.rs`;
   shared with `src/` and the gateway tests), applied to the surveyed stub
   writers in v1.18.0, not to the gateway suite only. Not part of this record:
   the acceptance runs of §5 (strace check, repeat loops) are evidence items,
   not decisions.
5. L20: the area for `install.sh` (new `installer` area vs `full_scope`).
   **Status: interim only — `install.sh` stays in `full_scope`**
   (`release/acceptance-impact.toml`: "an `installer` area is not decided
   yet"). The choice of a separate `installer` area was not made; it needs
   the acceptance-model owner and is reported to the Owner as still open,
   not recorded as decided.
6. L24: schedule of the infrastructure audit that covers 7d5f66c and L22.
   **Status: not decided — reported.** The register keeps "check together in
   the next infrastructure audit" (V117-L24), and no audited tree hash of the
   adapter is recorded. Until an audit is scheduled and done, §6.3 applies: a
   gate result produced with that adapter is reported as "adapter
   self-reviewed only".
