# Sinter Release Runbook

Operational procedure for cutting a Sinter release. Written so a human or a
coding agent can execute it top to bottom. Placeholders used throughout:

```sh
VERSION=0.4.0            # version being released (no "v" prefix)
TAG=v${VERSION}          # release tag
SOURCE_CANDIDATE=<full hash>  # reviewed implementation commit (step 1)
RC_COMMIT=<full hash>    # exact release-candidate commit (step 2)
```

`SOURCE_CANDIDATE` and `RC_COMMIT` must always be full 40-character commit
hashes, never a branch name or short ref.

## Release state machine

A release moves through these steps strictly in order. Each step consumes
only the outputs of earlier steps; no step feeds back into an earlier one.
A failed gate never "retries in place": it returns to the step named in its
STOP column, and every later output is discarded.

```text
 1. Source candidate fixed        SOURCE_CANDIDATE (clean, reviewed commit)
 2. Version / metadata prepared   RC_COMMIT = SOURCE_CANDIDATE + metadata-only commit;
                                  TIER_ASSESSMENT (Tier F, R or P, §Acceptance tier)
 3. Source validation             read-only checks on RC_COMMIT
 4. Linux validation gate         fmt / clippy / all tests / installer / checker on Linux x86_64
 5. Build artifact                one build from RC_COMMIT on Rocky Linux 9 x86_64
 6. Freeze artifact identity      filename, size, tarball SHA-256, executable SHA-256, SHA256SUMS
 7. Target acceptance             the same frozen artifact on every required target
                                  of the approved tier at its required level
                                  (Tier F: Rocky Linux 9/10, Ubuntu 24.04/26.04
                                  and added targets; Tier R: all 8 supported targets)
 8. Per-target hash re-check      tarball + executable SHA-256 observed on each target
 9. Raw logs                      one sanitized raw log per target
10. Evidence Manifest             generated from the recorded values
11. Evidence bundle               bundle archive + acceptance SHA256SUMS
12. Checker PASS                  release/check_acceptance_manifest.py (full mode)
12b. Docs commit D (local only)   D = RC_COMMIT + docs-only commit, checked locally, not pushed
13a. Staging, draft approval      staged assets, notes, manifests, approval set, D; privacy scan;
                                  the Owner's go-ahead for the draft only
13b. Draft Release (v1.23.0+)     all assets attached to a draft and compared with the staged files
13c. Publication approval         independent audit, then the Owner's final approval of the approval set
14. Tag                           annotated tag → RC_COMMIT, tag push only (main does not move)
15. GitHub Release                the draft, compared once more, is published (immutable from then on)
16. Assets                        exactly the reviewed, staged files, already in the draft
17a. Post-publish read-back       download + checksum read-back, manifest copy in D == asset
17b. Docs commit to main          D on a work branch → verification of D + Start → non-force fast-forward of main
17c. Record                       verification, Start, advisories, docs deploy, site and /webmcp.json version
```

| Step | Allowed changes | Output | GO condition | STOP / return to |
|------|-----------------|--------|--------------|------------------|
| 1 | None (select commit) | `SOURCE_CANDIDATE` | Clean tree, reviewed, pushed | — |
| 2 | Version fields, `Cargo.lock`, `CHANGELOG.md`, README platform text only (no version: the READMEs are version-free) | `RC_COMMIT`, `TIER_ASSESSMENT.md` | Diff `SOURCE_CANDIDATE..RC_COMMIT` touches release metadata only; tier reviewed and approved by the Owner | Unexpected diff → redo 2; tier not approved → hold |
| 3 | None | Source validation report | All §3 checks pass | Any failure → 1 (remediation) or 2 |
| 4 | None | Linux gate log + recorded results | Every step PASS on the Ubuntu 24.04 x86_64 gate host (strict mode) | Any FAIL → 1; **no build, no acceptance** |
| 5 | Nothing in repo | Built executable | Baseline, ABI and provenance checks pass | Failure → 5, or 1 if source is wrong |
| 6 | Nothing in repo | Tarball, `SHA256SUMS`, frozen hashes | Fresh extraction reproduces the frozen executable hash | Mismatch → 5 |
| 7–9 | None (repository and artifact read-only) | Per-target results, raw logs and environment records | Every required target of the approved tier at its required level — `PASS` (full) or `PASS_PROFILE` (compat) — with identical hashes (Tier F: the approved list, at least the four standard labels; Tier R: all 8 labels) | Any target FAIL or hash mismatch → NO-GO, return to 1; a required target that cannot run → §Required targets that cannot run |
| 10–11 | Nothing in repo | Manifest, bundle, acceptance `SHA256SUMS` | Built only from recorded values | Missing value → 7 (re-run), never reconstruct |
| 12 | None | Checker output `OK … (verdict GO)` | Exit 0; or exit 3 `OK … (verdict GO_WITH_OWNER_EXCEPTIONS …)` only under §Required targets that cannot run | FAIL → fix sanitization/assembly (10–11) or return to 7; **no tag** |
| 12b | Creating the local docs commit `D` (parent `RC_COMMIT`, docs allow-list only); **not pushed** | `D`, local docs check log | Local docs checks pass; `D` touches only allow-listed paths | Failure → redo 12b (a new `D`) |
| 13a | None (`D` stays local) | Staged files, approval set (verifier exit 3, pending), scan record, the Owner's go-ahead for the draft | Checker PASS on the staged files; privacy scan without an open hit; the Owner agrees to send the files to GitHub as a draft. **Not a publication approval** | Any doubt → hold |
| 13b | Creating the draft Release and attaching the staged files | Draft, comparison record | Every asset, the checksums, the manifest and the notes identical to the staged files; the draft names the intended tag, and that tag is not on the remote yet | Difference → repair the draft; a changed staged file → 13a |
| 13c | None | Independent audit result; explicit human approval of the approval set `/3` (`/4` for Tier R or Owner exceptions) | Audit without a BLOCKER; the Owner approves the exact staged files and `D` (and, with exceptions, the Owner decision by its SHA-256) | Any doubt → hold; a staged file, `D` or the decision changed → 13a and a new approval |
| 14–16 | Tag push + publishing the draft Release only; `main` is not pushed | Tag, release, assets | §Publish read-backs pass | Partial failure → §Partial publish failure |
| 17a | None | Read-back record | All read-backs match staging; the manifest copy in `D` equals the downloaded asset | Mismatch → incident, do not push `D`, do not force-fix |
| 17b | Push `D` to a work branch, then fast-forward `main` to `D` (no force) | `main` == `D` | Verification of `D` passed (`release/verify-local.sh` on a Linux host for that SHA, log recorded; or a `workflow_dispatch` CI run on it) and Start environment passes; `origin/main` is an ancestor of `RC_COMMIT`; `D^ == RC_COMMIT` | §Failure and recovery after publication |
| 17c | None | Post-publish record | Results recorded | Failure → fix forward with a docs-only commit |

## Invalidation rules

These rules are absolute. They define when an output of the state machine
stops being valid.

- **No tag before acceptance.** Steps 14–16 require steps 7–13 to be
  complete for the same `RC_COMMIT` and the same frozen artifact.
- **No rebuild after freeze or tag.** The artifact frozen in step 6 is the
  only artifact that may be accepted and published. A rebuild — even from
  the same commit — produces a new candidate and restarts at step 5 with
  fresh acceptance.
- **Source, test, or build-input change invalidates the candidate.** Any
  change to `src/`, `tests/`, `Cargo.toml` dependencies, `Cargo.lock`
  (beyond the step-2 version line), the toolchain, or the build baseline
  after step 2 voids every later output. Restart at step 1.
- **Artifact hash change → redo acceptance.** If the tarball or executable
  SHA-256 differs from the step-6 values anywhere, all acceptance evidence
  for that candidate is void. Restart at step 5.
- **Linux gate FAIL → no build, no acceptance.** A macOS (or any non-Linux)
  PASS is never a substitute: Linux-only test suites are compiled out there
  and the installer tests need GNU userland.
- **Any target FAIL → no tag.** Every required target of the approved tier
  must pass at its required level (Tier F: every approved target full; Tier R:
  all 8 at the §Acceptance tier levels). A Tier F or Tier P release lists the
  supported targets it did not run as NOT RUN, never as PASS; NOT APPLICABLE
  and NOT-RUN are never counted as
  PASS.
- **A required target that did not run is never a pass.** It is published only
  under a written Owner decision that names it (§Required targets that cannot
  run); the verdict is then `GO_WITH_OWNER_EXCEPTIONS`, never `GO`. There is
  no silent downgrade of a target or a level.
- **Emulated is never native; one distribution is never another.** A result
  under full-system CPU emulation is recorded `PASS-EMULATED` (environment
  `emulated`) and never reported as native; an aarch64 result never replaces
  an x86_64 one; Rocky Linux results are never recorded as AlmaLinux or RHEL.
- **No tier change without review.** The tier is the one approved at step 2.
  No tier is ever lowered: neither Tier R nor Tier P is a fallback when a
  higher tier's acceptance fails or cannot run; a Tier P candidate that hits
  any T-1 trigger becomes Tier R or F, a Tier R candidate that hits any full
  8-OS trigger becomes Tier F with all eight targets. An approved target is
  never dropped later.
- **The docs commit `D` is bound to the approval.** Any change of `D` after
  the step-13c approval voids the approval. `D` is never pushed to a public
  branch before the Release exists.
- **Checker FAIL → no draft, no tag.** Steps 13a–16 require the full-mode checker to
  pass on the exact staged manifest, bundle archive, artifact, and
  acceptance `SHA256SUMS`.
- **Evidence is complete before human review.** Manifest, bundle, and both
  checksum files exist and verify before step 13a begins.
- **Only reviewed bytes are published.** The draft of step 13b holds
  exactly the staged files, step 13c approves those files, and steps 14–16
  compare the draft with them once more immediately before it is published.
- **Two approvals, never one.** The go-ahead for the draft (13a) allows only
  sending the staged files to a draft. The tag and the publication need the
  separate approval of step 13c, given after the draft was compared and the
  independent audit ended.
- **Nothing is added after publication.** A published Release is immutable: no
  step adds, replaces or removes an asset or moves the tag afterwards. A
  mistake found later is fixed by a new patch version.
- **Never reconstruct evidence.** Missing or lost evidence means re-running
  the step that produces it, never recreating it from memory or summaries.

Real-target testing before step 1 (development or remediation acceptance)
is useful but is not release evidence: release evidence is always produced
in steps 7–12 from the frozen artifact of the current `RC_COMMIT`.

## Steps 1–2 — Source candidate and release preparation

Fix `SOURCE_CANDIDATE`: a clean, reviewed, pushed commit whose remediation
and audits are complete. Then prepare the candidate on top of it. Allowed
changes **only**:

- `Cargo.toml` version → `${VERSION}`
- `Cargo.lock` regenerated consistently (`cargo check`)
- `CHANGELOG.md` new version entry (follow existing section conventions;
  keep claims inside implemented + accepted scope)
- `README.md` / `README.ja.md` supported-platform statements, when the platforms
  change. The READMEs describe the product and name no current release, no
  "What's new" and no acceptance result (from v1.21.0; `check_versions.py`
  refuses them): those belong to `CHANGELOG.md`, the release notes and the
  acceptance evidence
- Other strictly necessary release metadata

Forbidden: production logic, tests (unless a metadata check truly requires
it), unrelated refactors, unrelated dirty files.

The preparation commit must be the direct child of `SOURCE_CANDIDATE`; it
becomes `RC_COMMIT`. Recommended message:

```text
Prepare Sinter v${VERSION} release
```

Stage explicitly (`git add CHANGELOG.md Cargo.toml Cargo.lock README.md
README.ja.md`), never `git add .` / `-A`; verify with
`git diff --cached --name-only` before committing.

From v1.18.0 (`docs/design/v1.18.0/release-hardening.md` §7):

- **Step 1** — `SOURCE_CANDIDATE` has the release unit tests green (they
  include the workflow contract test `release/tests/test_workflow_contract.py`,
  the version tests `release/tests/test_check_versions.py` with the built-in
  Skill wording allow-list, the shard-record tests and the impact-table
  coverage test) and `cargo test` green with the separate-process stub writer
  (`tests/common/exec_stub.rs`).
- **Step 1, measured-environment report** (from v1.19.0) — run
  `python3 -I release/feature_platform_report.py` on `SOURCE_CANDIDATE` and
  compare which features are usable on which supported OS of the released
  architecture (`COLLECT_MEASURED`, `FENCE_MEASURED_OS`, `RPM_FORM_MEASURED`,
  first-party plugin OS profiles) with the design and the Owner's decisions;
  every `FLAG no-released-arch` must be a decided, documented limitation
  (README, CHANGELOG) before the RC. It is a report (exit 0); `--strict`
  exits 1 on a flag.
- **Step 2** — right after `RC_COMMIT` is made, and before anything else:

  ```sh
  python3 release/check_versions.py --stage rc --version ${VERSION} --prev ${PREV} --rev ${RC_COMMIT}   # exit 0
  ```

  With `--rev` every check reads the files of `RC_COMMIT` (`git show`), so it
  may run from any checkout of the repository; without it, the working tree
  is checked. It checks that `Cargo.toml`, `Cargo.lock` and the `CHANGELOG.md` entry name
  `${VERSION}`, that the data built into the binary carries no version (the
  resource reference under `skills/builtin/**` has no `"version"`), that the
  built-in Skill texts (`skills/builtin/**`, the same check as `--skills`)
  name versions only in the allowed forms and no current release, and that every point the docs commit `D`
  owns (`release/version-points.toml`) still names `${PREV}` and that the
  files of those points name `${VERSION}` only as a stable fact (`(vX+)`,
  `since vX`, `added in vX`). Mentions of `${VERSION}` in the documentation
  prose are printed as `review:` lines for step 3 (pages written during
  development may describe the coming release; they are published only with
  `D`). Then record the tier assessment **now**, with a
  provisional executable (§Tier assessment (step 2)), and note the digest of
  `TIER_ASSESSMENT.json`.

### Acceptance tier (Tier F / Tier R / Tier P)

Owner decision of 2026-12-01 (v1.17.0; design
`docs/design/v1.17.0/acceptance-model.md`): Rocky Linux is the EL
representative, the acceptance scope follows the change impact, eligible local
environments come first and GCE is used only where a local environment cannot
verify the property. **Owner ruling of 2026-12-25 (from v1.23.0):** the
standard targets of Tier F are Rocky Linux 9, Rocky Linux 10, Ubuntu 24.04 LTS
and Ubuntu 26.04 LTS. AlmaLinux 9/10 and RHEL 9/10 stay fully supported; they
are added when a change, a defect or a compatibility concern is specific to
them, and otherwise recorded as NOT-RUN under this ruling (never PASS, never
NOT APPLICABLE). No check, safety rule or pass criterion changed, and the
eight-OS templates, kit and evidence stay.

Testing all eight targets with every check is no longer
a mechanical publication condition for every release; it stays the tier for
the triggers below, and the GCE 8-OS method (kit 14) stays available as one
driver for it.

#### Tiers and their target matrix

| Tier (`acceptance_scope`) | Required targets and levels | When |
|---|---|---|
| **Tier F** (`full`) — full acceptance | `rocky9`, `rocky10`, `ubuntu2404`, `ubuntu2604` plus the added targets, every check (`PASS`); all eight when an OS question is open (below) | the default for minor and major releases (from v1.23.0) |
| **Tier R** (`representative`) — impact-assessed representative acceptance | all eight labels: `rocky9`, `rocky10`, `ubuntu2404`, `ubuntu2604` **full** (every check, `PASS`); `alma9`, `alma10` at the compatibility profile `compat-alma`, `rhel9`, `rhel10` at `compat-rhel` (`PASS_PROFILE`) | requested, when AlmaLinux and RHEL need a look but not every check, and no full 8-OS trigger applies |
| **Tier P** (`patch`) | `ubuntu2404`, `rocky9`, the first available of `ubuntu2604`, `rocky10`, `rhel10`, `alma10`, plus the T-3 targets, every check | a patch release with no T-1 trigger, requested |

The levels are fixed in `release/check_acceptance_manifest.py`
(`REPRESENTATIVE_LEVELS`) and in the collector; they are never manifest or
environment input. A compat label may carry a full run (more, never less); a
full label never runs a profile. The compatibility profiles are
`release/acceptance-harness/compat-profiles.json` (versioned; its SHA-256 at
`RC_COMMIT` is pinned in the manifest as `compat_profile`): in version 6
(v1.23.0) `compat-alma` runs 94 of the 158 checks and `compat-rhel` 97
(AlmaLinux's plus the TuneD block) — integrity and platform, the DNF package path, discover and
NetworkManager, DNF repository and module, crypto policy, sysctl, hostname,
timezone, locale, kernel module, PGDG, the firewalld 0.3.0 sequence with
`risk-approved-apply`, residue, the RPM-relevant v1.17.0 checks and the
distribution-dependent v1.22.0 groups. Every
other check is `NOT_RUN` there (never PASS); any change of the profile file is
a reviewed change that selects the full impact scope.

#### Tier assessment (step 2)

At step 2 the operator records the tier assessment with
`release/tier_assess.py` (stdlib only; it reads the repository, the last
release tag, the candidate executable, the reference manifest, the impact
selection, the last full 8-OS manifest and an answers file, and never
overwrites an existing record):

```sh
python3 release/acceptance_impact.py v${PREV}..${RC_COMMIT} --json > impact.json
python3 release/tier_assess.py --repo <repo> --last-tag v${PREV} \
  --source-candidate ${RC_COMMIT} --executable <candidate sinter> \
  --answers tier-answers.json \
  [--reference-manifest <last Tier F or Tier R GO manifest> --releases-since X.Y.Z,...] \
  [--impact impact.json --full8-manifest <last Tier F GO manifest>] \
  --run-date YYYY-MM-DD --request F|R|P --out <STAGING_ROOT>/tier
```

`tier-answers.json` (`sinter-tier-answers/1`) holds the answers a human must
give with evidence: `triggers.os_or_image_change`, for each changed static
crate `static_dependencies.<name>.reached` (`no` only with evidence; anything
else counts as reached), for Tier P `first_available_newer` and
`t3_targets`, and for Tier R the full 8-OS triggers
`full8_triggers.{major_shared_core_change, representative_compat_difference,
arch_specific_defect, audit_requests_full}`. Exit 2 on any input error
(including an impact file made for another diff); nothing is assumed.
`--full8-manifest` must belong to a real earlier release: its version is not
after the last tag, `candidate.tag` is `v<version>` and exists in the
repository, and its `candidate.source_commit` lies in that tag's history,
which lies in the last tag's history. Minor releases since it are counted by
version number as well as by tags, so missing local tags never lower the
count (a major-version gap counts as the full Tier F interval).

`--source-candidate` names the commit that raises the version (`RC_COMMIT`;
the diff is taken from the last release tag to it): the tool refuses a commit
that does not raise the version (exit 2).

It writes `TIER_ASSESSMENT.json` and `TIER_ASSESSMENT.md`: the diff, every
T-1 trigger answered yes/no with its evidence (minor or major version, OS
code, OS or image change, dynamic ABI — `DT_NEEDED`, highest `GLIBC_` and
OpenSSL versions — a reached statically linked SSH, crypto or compression
dependency update, more than 60 days or more than two releases since the
reference release), the T-3 targets, the recorded impact selection, the full
8-OS triggers, and the resulting tier, required targets and `target_levels`.

- **Tier P** results only when P is requested and no T-1 trigger applies
  (a minor or major release is never Tier P). The reference is the last
  Tier F or Tier R `GO` manifest (never one with Owner exceptions).
- **Tier R** results when R (or P) is requested, Tier P is not possible and
  no full 8-OS trigger applies:
  - the impact selection of the same diff (`release/acceptance_impact.py
    --json`) is recorded and maps every changed path (no `unknown` area: an
    unmapped path selects Tier F); its full-scope reasons (shared engine or
    core code, harness, table, sensitive crates) are listed in the record and
    must be addressed by the `major_shared_core_change` answer;
  - every `full8_triggers` answer and `triggers.os_or_image_change`
    (supported-OS list change or a new OS point release adopted) is `no` with
    evidence;
  - the last full 8-OS (Tier F) `GO` manifest is given and fewer than three
    minor or major releases, this one included, were published after it
    (tags `vX.Y.0`): **at least every third minor release is Tier F**.
- **Tier F** otherwise, and whenever F is requested. Its targets (from
  v1.23.0) are the four standard ones plus `additional_targets`
  (`{"labels": [...], "evidence": "..."}` in the answers file). The tool
  requires all eight instead (nothing is assumed) when
  - `triggers.os_or_image_change` or
    `full8_triggers.representative_compat_difference` is not `no` with
    evidence and no AlmaLinux or RHEL target was added for it,
  - `full8_triggers.audit_requests_full` is not `no` with evidence, or
  - Tier R was requested and a full 8-OS trigger refused it.
  The record lists the supported targets that are left out
  (`not_required_targets`); the approval set is refused when the manifest does
  not require every approved target.

The tool never lowers a tier. The independent review checks the record and
the Owner approves the tier; the approved tier and target set are written
into the acceptance run contract (`SINTER_ACCEPTANCE_SCOPE` = `full`,
`representative` or `patch`, `SINTER_P5_TARGETS`; for the GCE kit 14 also
`ACCEPTANCE_SCOPE` and `P5_TARGETS`, both part of the approval string) and
into the manifest (`sinter-acceptance-manifest/2`: `acceptance_scope`,
`required_targets`, `abi`; Tier R also `target_levels` and `compat_profile`;
Tier P `full_reference`; Tier F with a target left out
`not_required_targets`).

Impact selection decides the tier, the native x86_64 needs (§8 of the
design) and the extra verification outside the harness (protocol, Skills,
emulator suites). It never removes a check from a required target of Tier R
or Tier F: every required target runs its whole level on the frozen artifact.

Tier F notes list every supported target that did not run as NOT RUN and say
that its support is unchanged. Tier P notes name the reference release and
its manifest SHA-256 and list
every other supported target as NOT RUN. The supported targets stay the
eight in every tier.

**The step-2 record is made at step 2, with a provisional executable** (from
v1.18.0; V117-L21, design `release-hardening.md` §6.2). Do not wait for the
builder (steps 5–6): `--executable` names a local build of `RC_COMMIT` for the
release target, made either with the documented x86_64 cross build or on the
Linux gate image (§Gate host) with the pinned toolchain, and recorded as
provisional:

```sh
# a build of RC_COMMIT for x86_64-unknown-linux-gnu, outside the repository
sha256sum <provisional sinter>          # record: "provisional", path, SHA-256, how it was built
python3 release/tier_assess.py ... --executable <provisional sinter> --out <STAGING_ROOT>/tier
sha256sum <STAGING_ROOT>/tier/TIER_ASSESSMENT.json   # the tier record digest of step 2
```

- The provisional binary comes from another toolchain path than the builder,
  so its ABI triggers (`DT_NEEDED`, highest `GLIBC_` and OpenSSL versions) may
  differ from the frozen executable's. The post-freeze re-assessment (§Build,
  freeze, and package) stays mandatory and records every difference from the
  step-2 record explicitly; a difference that changes the tier is handled as
  described there.
- A cross build needs its OpenSSL sysroot in a persistent toolchain area, not
  in a temporary directory; if it is not there, build the provisional binary
  on the Linux gate image instead.
- The step-2 `TIER_ASSESSMENT.json` must have been written before the builder
  started: the review compares its `recorded_at` with the builder record's
  start time, and its SHA-256 is quoted in the builder record. A tier record
  later than the builder start is refused unless the Owner records an
  exception. From v1.22.0 this order is checked mechanically by
  `release/tier_order.py` (stdlib only): `tier_assess.py` writes
  `recorded_at`; the Owner's tier approval (`sinter-tier-approval/1`, written
  by the Owner, never by a tool or an agent) names the record's SHA-256, tier,
  scope and targets; `tier_order.py pre-build` must accept both before the
  builder starts and writes `BUILD-START.json` (the local builder,
  `run-local-gate.sh build`, refuses to start without it:
  `SINTER_LG_TIER_RECORD`, `SINTER_LG_TIER_APPROVAL`); and
  `make_approval_set.py` assembles no set for a `/2` manifest unless
  `tier_order.py verify` accepts record ≤ approval ≤ builder start and an
  accepted scope that is not lower than the approved tier (`--tier-record`,
  `--tier-approval`, `--build-start`; an Owner exception,
  `sinter-tier-order-exception/1`, covers the order only and is reported as
  `ORDER_EXCEPTION_OWNER`). A builder driven outside `run-local-gate.sh`
  runs `tier_order.py pre-build` itself before the build.
- Changing `release/acceptance-impact.toml` is itself a full-scope change, so
  the first release after a table change is Tier F.

#### Architecture

- The released artifact is `linux-x86_64`. Every required target executes it
  on **x86_64**. x86_64 under full-system CPU emulation (QEMU TCG) is
  accepted for every functional check; its results are `PASS-EMULATED` and
  its environment is recorded `emulated`. Native x86_64 is required only for
  the design's §8 items: CPU-feature-dependent code paths (for example a
  crypto backend selected by CPU features), native performance claims,
  behaviour that differs under emulation and cannot be decided otherwise,
  cloud-specific behaviour, or an audit that asks for native evidence. The
  step-2 review records whether any applies.
- aarch64 runs (native, an aarch64 build of the same commit) verify OS
  behaviour quickly; they support but never replace an x86_64 result and are
  never release evidence for the x86_64 artifact.

#### Environments

An acceptance run counts as release evidence only in an environment that is
eligible for it (design §4.2: digest-pinned official image, a fresh
copy-on-write overlay per run, host keys pinned before the first connection
and `StrictHostKeyChecking=yes`, platform facts recorded, real root and
systemd, SELinux enforcing on EL, official repositories with their metadata
time, no host shares, reboot/kernel checks only on VMs). In order of
preference:

1. a local disposable VM driven by `run-lima-target.sh` (Lima `qemu`/TCG for
   x86_64, `vz` for aarch64) or any eligible running host driven by
   `run-target-ssh.sh` (an existing physical x86_64 host counts as native);
2. GCE through the kit 14 driver (`run-target.sh`), only for the §8 items or
   when no eligible local environment can run a required target, each time
   with a separate Owner approval of target, VM count, time and cost.

The guest's own platform observation in the raw log
(`== observe platform arch=<a> virt=<v> cpu_tcg=<yes|no>`; `virt=qemu` or a
TCG CPU means emulated) decides native or emulated; the manifest records per
target `environment: {execution, driver}` (`driver`: `gce`, `lima-vz`,
`lima-qemu`, `qemu-tcg`, `ssh`) and the checker refuses any disagreement.
Under emulation the drivers may scale their own waits by a recorded factor;
no pass criterion and no cap inside `acceptance-target.sh` changes.

#### Result vocabulary and the manifest

Per check (design §3, `classify-results.py`): `PASS-NATIVE`,
`PASS-EMULATED`, `N/A` (only per `applicability.json` with the proving log
line), `NOT-RUN` (outside the profile or not reached), `INFRA_FAILURE`,
`PRODUCT_FAILURE`, `HOLD`. Per target in the manifest: `verdict` `PASS` (a
full run) or `PASS_PROFILE` (a compat run), `checks` with
`not_applicable` and, in Tier R, `not_run`, and the `environment`. The
release record (`RELEASE_MANIFEST.md`, release notes) states per (OS,
architecture) the counts of each result, with `NOT-RUN` and emulated results
visible and never folded into PASS.

`PASS-REUSED` (design §7) is never used for a required target of the frozen
artifact: every required check runs on the artifact frozen in step 6 (the
artifact-hash invalidation rule stands). §7 reuse applies to development and
pre-RC acceptance, and in a release only as Tier P's reference release for
the targets it lists as NOT RUN. A partial retry after `INFRA_FAILURE` re-runs
only the affected target of the same candidate (design §7).

#### Required targets that cannot run

A required target that cannot run in any eligible environment (for example
`rhel9`/`rhel10` while no Red Hat subscription path is approved) is **not a
pass and not a reason to change the tier**. The release record lists it
`NOT-RUN` with its reason. Publication then requires an explicit written
Owner decision naming every such target:

- the decision file `sinter-acceptance-owner-exceptions/1` (candidate
  version, `RC_COMMIT`, artifact SHA-256, `acceptance_scope`, the
  `not_run_targets` with their reasons, `decided_by: "Owner"`, `decided_at`
  and the fixed statement of `release/check_acceptance_manifest.py`) is given
  to the collector (`--owner-exceptions`, its SHA-256 enters the evidence
  digest the Owner approval signs) and bundled as
  `owner/owner-exceptions.json`;
- the manifest lists `not_run_targets` and `owner_exceptions` and has the
  verdict `GO_WITH_OWNER_EXCEPTIONS`; the collector's verdicts are
  `PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS` and `GO_WITH_OWNER_EXCEPTIONS`;
- the checker accepts it only with `--owner-exceptions-sha256 <decision
  sha256>` and exits **3**, never 0 (`OK … (verdict GO_WITH_OWNER_EXCEPTIONS;
  NOT-RUN under the Owner decision: …)`);
- the release notes name the NOT-RUN targets under "Known limitations" and
  the Owner's step-13c approval names the decision's SHA-256.

Only Tier F and Tier R take Owner exceptions (Tier P lists its NOT RUN targets
by design). A `GO_WITH_OWNER_EXCEPTIONS` manifest is never a Tier P reference.
A Tier R or exception release is approved through an approval set
`sinter-approval-set/4` (step 13c): the decision is a member of the set, the
verifier reports `PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS` (never
`PENDING_OWNER_APPROVAL` or GO), and steps 14–17b accept the approved digest
only together with `--approved-owner-exceptions-sha256 <decision sha256>`.

## Step 2c — Candidate docs commit `Dc` (from v1.18.0)

The docs commit `D` changes only the docs allow-list (§Step 12b), but product
tests read some of those paths (the built-in resource reference test, the
model walkers over `docs-site/src`, `tests/file_merge.rs`, the installer copy
test). A failure there must be found **before the RC is frozen**, not after
publication. Right after step 2:

1. Create a candidate docs commit `Dc` whose only parent is `RC_COMMIT`, with
   the same allow-list as `D` (by hand; no helper exists yet). `Dc` is never
   pushed and is not the approved `D`.
2. In a temporary worktree on the external disk, checked out at `Dc`:

   ```sh
   python3 release/check_versions.py --stage docs --version ${VERSION} --rc ${RC_COMMIT}   # exit 0 (also: the only parent is RC_COMMIT, Skill wording)
   (cd docs-site && npm ci && npm run check && npm run webmcp:check && npm run tutorial:check && npm run build)
   cargo test --locked --all-features --lib -- skills::tests::m5 model::
   cargo test --locked --all-features --test file_merge
   python3 tests/installer/test_install.py
   ```

   plus every test that `python3 release/check_versions.py --inventory` lists
   as D-impacted, and on the local Linux VM
   `release/verify-local.sh --only unit-tests,installer,examples,tutorial-commands`
   (with `build` first when the binary is not built). Record the logs with
   the `Dc` SHA. Linux VM prerequisites for `verify-local.sh` are listed
   under §Step 12b.
3. A red product test on `Dc` means a product test depends on docs data: the
   fix goes into the RC (return to step 1 or 2), never into `D`.

## Step 3 — Source validation

Read-only verification of `RC_COMMIT`. Fix nothing in this step — failures
go back to step 2 or to remediation (step 1).

```sh
# Fixed state
git rev-parse HEAD                 # == RC_COMMIT
git status --short                 # only pre-existing unrelated dirty files
git tag --list                     # TAG must NOT exist yet

# Lineage
git merge-base --is-ancestor ${SOURCE_CANDIDATE} HEAD
git diff --name-status ${SOURCE_CANDIDATE}..HEAD  # release files only
git diff ${SOURCE_CANDIDATE}..HEAD -- src/ tests/ # MUST be empty

# Version consistency
grep '^version' Cargo.toml                        # ${VERSION}
grep -A1 'name = "sinter"' Cargo.lock
cargo metadata --locked | jq '.packages[] | select(.name=="sinter") | .version'

# Fresh build outside the repo
CARGO_TARGET_DIR=/tmp/sinter-${TAG}-check/target cargo build --locked --release
/tmp/sinter-${TAG}-check/target/release/sinter --version   # sinter ${VERSION}

# Version points, inventory, Skill wording and the workflow contract (v1.18.0+)
python3 release/check_versions.py --stage rc --version ${VERSION} --prev ${PREV} --rev ${RC_COMMIT}   # includes the Skill wording
python3 release/check_versions.py --inventory      # every version-bearing file is in the table
python3 release/check_versions.py --skills --rev ${RC_COMMIT}   # the Skill wording alone (already part of --stage rc)
python3 release/check_workflow_contract.py --report-docs   # exit 0; review the report lines

# Gates (any host; step 4 is still mandatory on Linux)
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets --all-features
python3 release/check_acceptance_manifest.py --template release/acceptance-manifest.template.json
release/verify-local.sh --only versions,release-tests,release-coverage   # shards + record coverage
git diff --check
```

When a dispatched CI run is offered as evidence, its job list must contain
the four shard jobs and `release-tests-coverage`, all green (a hosted test
job must never be skipped silently).

Also review: `CHANGELOG.md` accuracy vs evidence, `README.md` /
`README.ja.md` consistency, supported-platform claims scoped to actual
acceptance references, no stale current-version references
(`rg -n 'v0\.\d|0\.\d\.\d' --glob '!target/**'`), no unexpected release
infrastructure claims.

GO only when every check passes; otherwise NO-GO.

## Step 4 — Linux validation gate (mandatory, before any build)

Run on the gate host, a dedicated, disposable **Ubuntu 24.04 LTS x86_64**
host prepared as described below (native, or a local VM under full-system
emulation: §Gate host), from a clean checkout of exactly
`RC_COMMIT`. Use a checkout path outside any home directory (for example
`/work/sinter`) so the log contains no user paths.

Step reuse (v1.18.1, `release/local-gate/GATE-REUSE.md`): a step whose
recorded inputs, command and environment are proven equal to those of a
passed step of an approved earlier gate run of another commit may be reused
instead of run again; the gate then runs only the other steps (verdict
`PASS-SELECTED`), `checker-test` always runs, and step 12 needs the reuse
decision and `--gate-reuse-sha256`. Without that decision every step runs
for `RC_COMMIT` as described here.

Why Ubuntu 24.04: the gate runs the root test suite in strict mode, where
every integration test must either run or fail. Some of those tests need a
Debian-family host: `tests/package_service.rs` installs and removes packages
with `apt-get`, and `tests/handlers.rs` restarts the host's own `ssh.service`
unit. On a RHEL-family host those tests fail in strict mode, and without
strict mode they would skip and still count as passed. The other supported
distributions are covered by the acceptance of the built artifact (steps
7–9), not by this gate.

A macOS or other non-Linux PASS is **not** a substitute. On macOS the
Linux-only suites (`#![cfg(target_os = "linux")]`) compile to zero tests
and the installer tests need GNU `tar`, `stat`, and `sha256sum`.

From v1.18.0 the gateway suite writes its stub programs through the
separate-process helper `tests/common/exec_stub.rs` (the ETXTBSY race,
V117-L29). Record once per release, on the gate host, a repeat loop of the
gateway `assembly` test binary (`--test-threads 4`, at least 200 runs) with
the number of runs and of `ETXTBSY` failures (must be 0).

```sh
git rev-parse HEAD                    # == RC_COMMIT
git status --short                    # empty
cat /etc/os-release; uname -m; rustc --version; cargo --version
grep -l '^#!\[cfg(target_os = "linux")\]' tests/*.rs   # → linux_only_suites

# The commands are pinned; the checker rejects any other spelling.
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features
python3 tests/installer/test_install.py
python3 -m unittest discover -s release/tests
cargo fmt --manifest-path gateway/Cargo.toml --check
cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings
cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features
```

The `root-test` command pins two variables:

- `SINTER_TEST_STRICT=1` is strict mode. A test whose prerequisite is
  missing (an SSH test input, passwordless `sudo`, a tool such as
  `getfattr` or `script`, the local-sshd opt-in) fails with
  `SINTER_TEST_REQUIRED: <reason>`. Without strict mode it prints
  `SINTER_TEST_SKIPPED: <reason>` to captured stderr, returns early, and
  still counts as passed, so pass counts cannot show that it did not run.
  Only the value `1` enables strict mode.
- `SINTER_TEST_LOCAL_SSHD=1` enables the suites that start a throwaway
  unprivileged `sshd` on loopback: `tests/ssh_keys.rs` (key formats,
  host-key verification, and the SSH algorithm policy negotiated against a
  real server) and `tests/multihost_lab.rs`. Under strict mode these suites
  fail without it.

Together they make a PASS mean that every root integration test ran. Record
and log the command exactly as written, including `env`, which keeps it a
single command whether it is typed into a shell or run by a harness as an
argument vector (the variables also override any value inherited from the
environment). The checker rejects `root-test` evidence recorded with any
other command for every release after v1.1.1; releases up to v1.1.1 keep the
command they were pinned to.

The evidence records only this command. The SSH test inputs below are
runtime configuration of the gate host: never record their values (user
names, key or known_hosts paths, keys) in the Evidence Manifest, and never
put private key material in the log. The checker's sensitive-data scan
applies to everything in the bundle.

The gateway crate (`gateway/`) is not part of the release artifact. It is
validated here anyway so that a release never ships from a commit whose
workspace fails on the reference platform.

### Gate host

In strict mode the gate host needs everything the root integration tests
use; a missing item fails the gate rather than skipping tests:

- Ubuntu 24.04 LTS x86_64 with systemd; a Rust 1.98.1 toolchain with
  `rustfmt` and `clippy`; `build-essential`, `pkg-config`, `libssl-dev`,
  `python3`, `git`. The host is a disposable GCE instance (native) **or** a
  disposable local x86_64 VM under QEMU TCG (full-system emulation, v1.17.0)
  that meets every prerequisite of this list and the eligibility rules of
  §Acceptance tier (official digest-pinned image, fresh overlay, pinned host
  key, no host shares). The gate log records the platform before the first
  step (`systemd-detect-virt`, `lscpu` model name; `qemu` / a TCG CPU =
  emulated) and `RELEASE_MANIFEST.md` states native or emulated. Strict mode
  is unchanged: a test that fails only under emulation (for example a
  timing-dependent one) is an `INFRA_FAILURE` of that gate run — the gate is
  not PASS, nothing is skipped, retried in place or relaxed; a new gate run
  (on a faster or native host) is a new step 4 from the same `RC_COMMIT`.
- A dedicated **non-root** gate user with passwordless `sudo -n` (the
  unprivileged tests refuse to run as root; the privileged ones use
  `sudo -n`). Its home directory and the path above it must carry no ACLs
  or extended attributes (the trust checks refuse them).
- `attr` (`/usr/bin/getfattr`, `/usr/bin/setfattr`) and `acl`
  (`/usr/bin/getfacl`) on a filesystem with user extended attributes, where
  `sudo` can also set `security.*` attributes (a failure to prepare that
  fixture fails the gate);
  `apt-get` with reachable package repositories (`tests/package_service.rs`
  installs and removes `cowsay`, or the package named by
  `SINTER_TEST_PACKAGE`); `script(1)`; the stock masked and static systemd
  units of the image.
- `openssh-server` and the OpenSSH client tools (`sshd`, `ssh-keygen`,
  `ssh-keyscan`, `ssh-agent`, `ssh-add`). The host's own `sshd` listens on
  ports 22 and 2222 through `ssh.service` (not `ssh.socket`); the tests
  probe the secondary port on `127.0.0.1:2222`.
- A second user without sudo, reachable over SSH with the same key.
- The SSH test inputs below, exported in the gate user's environment.

SSH test inputs, by role. The SSH reference target is the gate host itself
over loopback: the tests reach the secondary port and the name `localhost`
on the same machine, so these describe the gate host, not an acceptance
target.

| Variable | Role | Required |
|---|---|---|
| `SINTER_TEST_SSH_HOST` | Loopback address of the gate host's own `sshd` (`127.0.0.1`) | Yes; without it the SSH tests fail in strict mode |
| `SINTER_TEST_SSH_PORT` | Primary `sshd` port | No; defaults to 22 |
| `SINTER_TEST_SSH_USER` | The gate user, who has passwordless sudo on the target | Yes; the default is not a gate user |
| `SINTER_TEST_SSH_IDENTITY` | Path to the private key authorized for both test users | Yes |
| `SINTER_TEST_SSH_KNOWN_HOSTS` | Path to a known_hosts file holding the host keys of the loopback target | Yes; the SSH tests fail without it |
| `SINTER_TEST_SSH_NOSUDO_USER` | The user without sudo, for the sudo-denied test | No; defaults to `sinter-nosudo` |

The key and the known_hosts file are created on the disposable gate host and
never leave it.

The host's own SSH service is its control plane and, in strict
mode, the SSH reference target. After preparing the host, reboot it and,
before the first gate command, confirm that `ssh.service` is active, no
`ssh.socket` is active, and ports 22 and 2222 are owned by the
`ssh.service` main process (a stray sshd from an earlier socket activation
makes later SSH tests fail). Service and handler lifecycle tests use a
dedicated fixture unit, but some tests act on the host's own SSH service:
`tests/package_service.rs` ensures `openssh-server` is installed and the SSH
unit is running and enabled, and `tests/remediation.rs` restarts that unit
through a handler. Run the gate only on a dedicated, disposable Linux host.
The per-commit CI builds the root test binaries but does not run them; this
gate is where the root test suite runs. A gate failure
that disturbs the host's SSH control plane is still a STOP: diagnose it on
the evidence, never retry in place.

Capture the full output of all of the above into one log
(`validation/linux-gate.log` in the evidence bundle), delimiting each step
with `== step <name> start <time>`, `$ <command>` and
`== step <name> rc=<rc> end <time>` lines as the gate harness does, and
record, as they are produced, the `linux_validation` fields of the Evidence
Manifest:
OS name/version/architecture, `RC_COMMIT`, `rustc`/`cargo` versions, start
and finish times, the Linux-only suites, and for each step its name, pinned
command, result, and passed/failed/ignored counts.

GO only when every step PASSes, every Linux-only suite ran at least one
test, and nothing failed. **Any FAIL is a STOP:** no build, no acceptance,
no tag; return to step 1. The checker enforces this record at step 12
(`linux_validation`: pinned commands, all PASS, x86_64, same commit,
finished before acceptance started, Linux-only suites executed). A partial
root test run is not valid evidence: the log's `root-test` section must show
every test harness of the root crate at `RC_COMMIT`, their pass counts must
add up to the recorded `root-test` counts, and `linux_only_suites` must name
exactly the Linux-only suites at `RC_COMMIT`. The checker derives both lists
from the repository with git and cargo, so run it from a clone that contains
`RC_COMMIT`.

## Steps 5–6 — Build once and freeze the artifact

Only after the step-4 gate PASSes.

### Build environments and provenance

Linux x86_64 publishes **one** artifact, built on the oldest supported
baseline (Rocky Linux 9 x86_64, glibc 2.34) and then extracted and executed,
byte-identical, on every supported Linux x86_64 target before release. This
is justified — not assumed — by evidence: the Rocky-9-built binary requires
no glibc symbol newer than `GLIBC_2.34`, needs only
`libssl.so.3`/`libcrypto.so.3`/`libgcc_s.so.1`/`libm.so.6`/`libc.so.6` (no
RPATH; `libm.so.6`, part of glibc, from v1.15.0), and
the exact same bytes were verified to run on Ubuntu 24.04, Ubuntu 26.04,
Rocky Linux 9, and Rocky Linux 10. Never substitute: no macOS binary shipped
as a Linux artifact, no rename-based target spoofing, no stale or
unknown-provenance binaries.

A build on a newer baseline (Ubuntu 26.04 or Rocky 10) is **not** an
acceptable substitute for this artifact: those builds require `GLIBC_2.39`
and will not run on Rocky Linux 9 (glibc 2.34).

Preferred source transport:

```sh
git archive ${RC_COMMIT} -o sinter-${RC_COMMIT}.tar   # exact commit, tracked files only
```

Ship to the build host, extract, and prove identity by comparing per-file
SHA-256s against a local extraction (sort with `LC_ALL=C` — locale collation
differs across hosts):

```sh
find . -type f | sort | xargs sha256sum > sums.txt   # on each side, then diff
```

A real `git worktree`/clone at `RC_COMMIT` is equally acceptable. Uncertain
provenance → do not publish.

Builder environment (v1.17.0): a disposable Rocky Linux 9 x86_64 host —
GCE (native) or a local VM under QEMU TCG (emulated) from the official,
digest-pinned Rocky 9 x86_64 image. Both are the same baseline (glibc 2.34)
and the same pinned toolchain; the build output of an emulated builder is
acceptable because the instructions executed do not change the produced bytes
(the identity, ABI and baseline gates below apply unchanged). Record in the
build provenance the environment (`systemd-detect-virt`, `lscpu` model name,
native or emulated, the image name and SHA-256). Expect the emulated build to
be slow (`-j1` is permitted); a build that fails only from emulation limits
is retried as a new step 5, never patched.

Builder prerequisites: a fresh Rocky Linux 9 image needs explicit
provisioning before the build — `gcc`, `openssl-devel`, `pkgconf`
(`sudo dnf install -y gcc openssl-devel pkgconf`) and a Rust toolchain
(rustup or equivalent). Do not assume these are present.

Record on the build host:

```sh
cat /etc/os-release; uname -m; rustc --version; cargo --version
cargo build --locked --release        # -j1 on low-memory hosts
file target/release/sinter
readelf -d target/release/sinter | grep -E 'NEEDED|RPATH|RUNPATH'
readelf -V target/release/sinter | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1
ldd target/release/sinter
target/release/sinter --version       # sinter ${VERSION}
sha256sum target/release/sinter
```

In steps 7–8, every supported Linux x86_64 target extracts that exact
binary and re-verifies `sha256sum` (must be identical), `ldd`, `--version`,
and a safe non-mutating `plan`. Record the per-target results.

### Build, freeze, and package — mandatory identity gate

Build exactly once on **Rocky Linux 9 x86_64** with
`cargo build --locked --release` (`-j1` is permitted). Record source HEAD,
per-file build-input comparison, OS/version, architecture, rustc/cargo,
`ldd --version` (glibc), and `openssl version`. A different build baseline,
architecture, or maximum required GLIBC above **GLIBC_2.34** is a **STOP**.
Do not substitute Ubuntu 24/26 or Rocky 10 builds.

Immediately freeze the executable SHA-256. Record ELF headers/interpreter,
all symbol-version requirements, DT_NEEDED, and RPATH/RUNPATH. Expected native
interfaces are `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`,
`libc.so.6`, and `ld-linux-x86-64.so.2`, with `OPENSSL_3.0.0` and no
RPATH/RUNPATH. `libm.so.6` is part of glibc; it is expected from v1.15.0
(`sinter discover` computes a Shannon entropy with `f64::log2`).
Unexpected dependencies or unresolved linkage are a STOP pending review.
Do not strip, patch, or otherwise alter the frozen bytes.

From v1.15.0, the step-2 tier assessment is provisional: right after the
freeze and before any acceptance, run `release/tier_assess.py` again with
`--executable` naming the **frozen** executable and a new `--out`. The
manifest's `abi` is this measured value (the checker measures it again from
the artifact and fails a `/2` manifest whose `abi` differs). If the frozen
executable's ABI differs from the reference, or the result is otherwise no
longer the approved tier, the release takes the tier of the new assessment
(Tier R or F): a Tier P or Tier R approval never covers a frozen artifact it
was not assessed on.

Package one canonical archive, record its SHA-256, and prove a fresh
extraction has the frozen executable SHA. Build validation (source/ABI/hash/
smoke) is distinct from runtime acceptance: steps 7–9 execute that exact
extracted artifact on every required target of the approved tier and retain the matrix evidence
and independent OS-state checks tied to the source/hash. Source or test
changes invalidate the candidate (§Invalidation rules); no release without
final production lineage. Record exact tested point releases separately
from supported version lines. No claim that future point releases were tested.

### Artifact naming

```text
sinter-v${VERSION}-linux-x86_64.tar.gz
SHA256SUMS
```

The name records Linux and the architecture class, not a managed-target
distribution. The manifest records the build baseline: the same binary manages all supported Linux
x86_64 targets. New targets that keep the same dependency interface extend
the verification matrix, not the artifact list; a target needing a different
interface gets its own artifact.

### Archive layout

Each tarball contains a single same-named top-level directory:

```text
sinter-v${VERSION}-<platform>-<arch>/
  sinter            # executable, mode 755
  README.md
  README.ja.md
  LICENSE-MIT
  LICENSE-APACHE
  THIRD-PARTY-LICENSES                 # release/third-party/ (from v1.18 on)
  THIRD-PARTY-LICENSES-rust-std.html   # release/third-party/ (from v1.18 on)
```

`THIRD-PARTY-LICENSES` holds the license texts and copyright notices of the
third-party code compiled into the executable (Rust crates, the vendored
libssh2, the zlib that libz-sys builds statically); the Rust standard library's
notices are the toolchain's `COPYRIGHT-library.html`. Both are generated and
checked by `release/third-party/gen_third_party.py` from `Cargo.lock`
(`release/verify-local.sh` step `third-party` fails when they are stale), and
`release/local-gate/verify-artifact.sh` accepts exactly these eight entries
with both documents equal to the commit. After a dependency, feature or
toolchain change, follow `release/third-party/README.md`.

The release SBOM (CycloneDX 1.5, from v1.18 on) is **not** in the archive and
not in `SHA256SUMS`: `release/third-party/gen_sbom.py` writes a candidate from
`RC_COMMIT` before the build and finalizes it only after `verify-artifact.sh`
accepted the frozen artifact (see `release/third-party/README.md`). It is
published as the separate asset `sinter-v${VERSION}-linux-x86_64.cdx.json`; its
SHA-256 and its CycloneDX schema validation are recorded in the release
evidence and carried into the acceptance manifest (step 10).

Never include: `.git`, source tree, `target/`, credentials, SSH keys, tokens,
`opencode.json`, internal audit/remediation/acceptance reports, agent logs,
temporary files.

**macOS packaging warning:** macOS `bsdtar` embeds extended-attribute headers
(`LIBARCHIVE.xattr.com.apple.*`) into archives. When packing on macOS use
`COPYFILE_DISABLE=1 tar --no-xattrs -czf …` (equivalent flags differ across
tools/platforms — always finish by inspecting the archive contents on the
target side; the first v0.2.0 pack needed a repack for exactly this reason).

### Archive verification

For every tarball:

- [ ] `tar tzvf` lists expected files only
- [ ] `THIRD-PARTY-LICENSES` and `THIRD-PARTY-LICENSES-rust-std.html` are present,
      non-empty and byte-identical to `release/third-party/` at `RC_COMMIT`
      (`verify-artifact.sh` checks this)
- [ ] No absolute paths, no `..` traversal
- [ ] Executable bit preserved on `sinter`
- [ ] Fresh extraction on the **intended target** succeeds
- [ ] Extracted `./sinter --version` → `sinter ${VERSION}` on that target
- [ ] `file`/`ldd` confirm architecture and resolvable linkage

### Checksums (step 6)

Generate `SHA256SUMS` **only after the artifacts are final**, then record
the frozen identity: artifact filename, size, tarball SHA-256, and the
SHA-256 of the extracted `sinter` executable.

```sh
shasum -a 256 sinter-v${VERSION}-linux-*.tar.gz > SHA256SUMS   # or sha256sum
shasum -a 256 -c SHA256SUMS                                    # verify
```

Repacking an artifact creates a new candidate: its checksum and any
acceptance evidence are void (§Invalidation rules). Only the installable
`linux-*` artifacts go into `SHA256SUMS`; the acceptance evidence bundle
never does.

## Steps 7–9 — Target acceptance of the frozen artifact

Only after step 6. Run once per required target of the approved tier, at
its level (Tier F: `ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10` and the
added targets, every check; Tier R: all eight labels, Rocky Linux and Ubuntu
every check, AlmaLinux and RHEL with
`SINTER_PROFILE=compat-alma` / `compat-rhel`; Tier P: the step-2 target set),
in an eligible environment of §Acceptance tier (real OS, x86_64 — native or
full-system emulation, recorded — real SSH, real systemd), against the
**exact** tarball frozen in step 6. FakeTarget/FakeExecutor coverage, a
container or an aarch64 run does not substitute for target acceptance.

Step 8 on every target, before any check: copy the tarball, record its
observed SHA-256 and the SHA-256 of the extracted `sinter`, and compare them
with the step-6 values. A mismatch is a STOP (§Invalidation rules).

Minimum matrix per target:

- [ ] `cat /etc/os-release`, `uname -m`, toolchain/runtime versions recorded
- [ ] SSH connect + command exec + stdout/stderr/exit status
- [ ] `sudo -n` works
- [ ] Platform detected correctly (family, distro, backend — no fall-through)
- [ ] `type: package` `state: present` → install → independent verification
      (`rpm -q` / `dpkg -s`)
- [ ] Second present apply: no new mutation (idempotent)
- [ ] `state: absent` → remove → independent verification
- [ ] Second absent apply: idempotent
- [ ] Native package-manager output handled by production parsers
- [ ] file resource: create/update/mode/owner + idempotency
- [ ] service resource: enable/start, disable/stop + idempotency
- [ ] command resource: guard (`creates`) honored
- [ ] Pre-mutation failure reports failed, no false Changed, no mutation
- [ ] Sensitive values redacted in output/diffs/errors
- [ ] `audit --audit-policy strict` exits 8 for a not-auditable command
      (with `audit_policy` in JSON); the default policy is unchanged; the
      command never runs (from v1.9.0)
- [ ] `SINTER_PROGRESS=plain` package apply: only `progress:` lines on stderr,
      stages closed, nothing on stdout; no progress with `--format json` or by
      default on a non-terminal stderr. Package detail words are recorded, not
      judged (from v1.9.0)
- [ ] No residue after operations (temp dirs, snapshots)

Step 9: keep one raw, sanitized log per target, named by its label.

The drivers for these steps are in `release/acceptance-harness/` (see its
README): `run-lima-target.sh` (a fresh local VM per run) and
`run-target-ssh.sh` (an eligible running host) first, and `run-target.sh`
(GCE, kit 14) as the alternative for the §8 cases. All share the same
`acceptance-target.sh` checks; each is configured only through the
environment, refuses to start without every required value, records each
target's boot image, and stops a target on a tarball or raw-log hash
mismatch, a failed preparation step or a failed metadata refresh.
`collect-evidence.py` gathers the runs for the approved scope
(`SINTER_ACCEPTANCE_SCOPE`), lists each target's execution mode and accepts
`PASS_PROFILE` only under Tier R, only for the AlmaLinux/RHEL label's own
profile with its pinned digest.

A check may be NOT APPLICABLE only for a (check, target, reason) listed in
`release/acceptance-harness/applicability.json` and only when the raw log
carries the fixed observation line that proves the reason; the raw verdict
and the checker both verify it. Anything else that does not run is a FAIL.

Report ends with an explicit `GO` or `NO-GO`. Do not remediate during
acceptance — reproduce, preserve evidence, report, stop. Any target FAIL
ends this candidate; a fix is a new candidate from step 1.

## Steps 10–12 — Evidence Manifest, bundle, and checker

Follow `release/ACCEPTANCE_EVIDENCE.md`.

- Step 10: generate the Evidence Manifest from the values recorded in steps
  4 and 6–9 only — never from memory or summaries.
- Step 11: assemble the bundle directory (manifest copy, `harness/`,
  `logs/<label>.log`, `validation/linux-gate.log`), pack it, and write the
  acceptance checksums:

```sh
tar -czf sinter-v${VERSION}-acceptance-evidence.tar.gz sinter-v${VERSION}-acceptance-evidence
shasum -a 256 sinter-v${VERSION}-acceptance-manifest.json \
  sinter-v${VERSION}-acceptance-evidence.tar.gz > sinter-v${VERSION}-acceptance-SHA256SUMS
shasum -a 256 -c sinter-v${VERSION}-acceptance-SHA256SUMS
```

- Step 12: run the checker in full mode on the exact files that will be
  staged. It must print `OK … (verdict GO)` and exit 0 (or, only under
  §Required targets that cannot run, `OK … (verdict GO_WITH_OWNER_EXCEPTIONS
  …)` and exit 3 with `--owner-exceptions-sha256`):

```sh
python3 release/check_acceptance_manifest.py \
  sinter-v${VERSION}-acceptance-manifest.json \
  --bundle-archive sinter-v${VERSION}-acceptance-evidence.tar.gz \
  --artifact sinter-v${VERSION}-linux-x86_64.tar.gz \
  --sums sinter-v${VERSION}-acceptance-SHA256SUMS
```

When `linux_validation_reuse` is in the manifest (step reuse, §Step 4), add
`--gate-reuse-sha256 <decision sha256>`; the checker re-evaluates the decision
and names the reused steps in its `OK` line.

A Tier P manifest (`acceptance_scope: patch`) also needs
`--full-reference <reference Tier F or Tier R manifest>`; the checker verifies
the reference itself (SHA-256, full or representative scope, verdict `GO`,
age, releases since, equal ABI) and never trusts the option alone.

A Tier R manifest (`acceptance_scope: representative`) is checked against the
fixed matrix: every target at its level, the bundled
`harness/compat-profiles.json` equal to `compat_profile` and to the file at
`RC_COMMIT`, each log the label's own (start line and OS line: a Rocky Linux
log never counts for an AlmaLinux or RHEL label), a full run with every
expected check and a compat run with exactly the profile's checks and
`NOT_RUN` lines, and the `environment` of every target equal to the log's
platform observation. A manifest with `not_run_targets` also needs
`--owner-exceptions-sha256 <sha256 of the Owner decision>` and then exits 3
with `verdict GO_WITH_OWNER_EXCEPTIONS` (§Required targets that cannot run);
exit 3 is never read as exit 0.

A checker FAIL is a STOP: **no human review, no tag.** A sensitive-content
finding means sanitizing the logs and rebuilding the bundle (steps 9–11); a
hash, target, or gate finding means the evidence does not support this
candidate (return to step 7, or to step 1).

## Step 12b — Docs commit `D` (local only)

Only after the step-12 checker PASS. On a local branch, create one docs-only
commit `D` whose only parent is `RC_COMMIT`: version references, WebMCP
metadata (`docs-site/src/data/resources.json`, `build-webmcp.ts`), the
installer and dev-container version, the `start.yml` version check, and
`release/evidence/v${VERSION}/acceptance-manifest.json` copied byte for byte
from the staged manifest. `D` may change only these paths (the docs
allow-list): `docs-site/**`, `README.md`, `README.ja.md`,
`.devcontainer/install-sinter.sh`, `.github/workflows/start.yml`,
`examples/start/README*.md` and the manifest copy.

**WebMCP information (Owner decision 2026-12-26, a completion condition of
every release).** `D` brings the WebMCP information of the site in line with
the product: resource types and parameters, tools, search keywords, platforms
with `lastAcceptance` (a target that was not run says
`(NOT-RUN in v${VERSION})`), installation data and the English and Japanese
`reference/webmcp` pages. For each new or changed feature, add its search
terms to the page index and to `SEARCH_TERMS` in
`docs-site/scripts/check-webmcp.mjs`. `webmcp:check` must pass on `D`; what it
cannot compare (the meaning of descriptions and defaults) is read against the
CHANGELOG and recorded.

Check `D` locally only: the documentation `check`, `webmcp:check`,
`tutorial:check` and `build`, and the CI checks that need no Release
(examples, public tree). From v1.18.0 also, before step 13a:
`python3 release/check_versions.py --stage docs --version ${VERSION} --rc ${RC_COMMIT}`
(exit 0; it also checks that `RC_COMMIT` is the only parent of `D` and the
built-in Skill wording), the D-impacted product tests of step 2c on the real `D` (the
final manifest copy changes it), and the full `release/verify-local.sh` on
the local Linux VM checked out at `D`. The VM needs, besides the Rust
toolchain, Python 3, Node and npm for the tutorial steps: GNU `tar`, `stat`
and `sha256sum` (installer), and `shasum` for `release-tests` (the
acceptance harness tests hash with `shasum -a 256`; Debian/Ubuntu ship it
with `perl`, Rocky/RHEL need `perl-Digest-SHA`; without it the step stops
with that reason). `advisories` needs the pinned `osv-scanner`, or is
dispatched as `advisories.yml`. Record the log with the `D` SHA and
its SHA-256 in the review record (the approval set does not carry this
digest yet). A product test that fails on `D` sends the release back to
step 1 or 2; `D` never carries a product fix. Do **not** push `D` anywhere before the Release
exists: it announces the new version, and its dev-container change starts
`start.yml`, which downloads the Release asset and must fail before
publication. Never use the documentation workflow's manual dispatch on a
branch (its deploy job would publish that branch).

## Publication privacy scan (before any push of a branch to be published, and before the draft of step 13b)

From v1.22.0. A file that is clean today can still publish an internal name
through an older commit: `git push` sends every commit of the branch, not
only its final tree, and a removal in a later commit leaves the earlier
version readable. The scan therefore covers everything that is published:

- the Git history that the push or the Release makes reachable: every
  commit in `<published-base>..<branch>` (the base is the commit already on
  the public remote, for example the last release tag or `origin/main`),
  their patches, commit messages and the files of each commit's tree;
- the docs commit `D`, the documentation site build, the release notes, the
  acceptance evidence bundle and every staged asset (archives unpacked);
- images: the public image checks (`release/public-images/`) and the
  image policy; a text scan never clears an image.

Patterns: the internal host names, user names, addresses and local paths of
the environment the release was developed and tested in. **They are never
written into the repository** (not even as a pattern list): the operator keeps
the pattern file outside the repository (mode 0600) or types the patterns in.
The scan is read-only; it changes no commit, branch or file.

```sh
PAT=<outside-the-repository>/privacy-patterns.txt   # one fixed string per line, mode 0600
RANGE=<published-base>..<branch>
# 1. patches and messages of every commit in the range (merges against each parent)
git log -p -m --format='@@commit %H%n%B' "$RANGE" | grep -c -i -w -F -f "$PAT"   # expect 0
# 2. per commit, to locate a hit (prints commit ids and counts only, never the matched text)
for c in $(git rev-list "$RANGE"); do
  n=$(git show -m --format='%B' -p "$c" | grep -c -i -w -F -f "$PAT")
  [ "$n" -gt 0 ] && echo "$c $n"
done
# 3. the tree of every commit in the range (a file kept unchanged since an older commit)
for c in $(git rev-list "$RANGE"); do
  n=$(git grep -l -i -w -F -f "$PAT" "$c" -- | wc -l)
  [ "$n" -gt 0 ] && echo "$c files=$n"
done
# 4. staged assets and the site build: unpack into a scratch directory outside the repository, then
grep -r -l -i -w -F -f "$PAT" <scratch>/ | wc -l                                   # expect 0
```

Report commit ids, file names and counts only; never paste a matched value
into a report, a ledger or an AI prompt. Record the range, the commands, the
pattern file's SHA-256 (not its content) and the counts in the gate ledger.

A hit stops the push or the publication. What happens to history needs an
explicit Owner decision in the Owner's own words; the agent never rewrites
history by itself. The options and their effect:

| Option | Effect | Approval |
|---|---|---|
| Keep the branch private and publish through a squash (or a new commit) onto `main` | the published history no longer contains the commits with the hit; the private branch keeps them; pins to commits of that branch (for example a tutorial pin) must be moved to the published commit first | Owner decision on the publication form; no history rewrite |
| Leave the history as it is | only if the branch is never pushed to a public remote; the hit stays in the private history | Owner decision; record why the hit is acceptable |
| Rewrite the branch history (rebase, filter) and force-push | removes the hit from the branch; every clone, pin and evidence record that names an old commit id breaks | explicit Owner approval for the rewrite and the force-push (AGENTS hygiene policy item 14); never done without it |

For v1.22.0 the Owner chose the first option (2026-12-23): the development branch stays private and a clean
history is made for publication. Procedure: `docs/design/v1.22.0/publication-history-plan.md`.

## Step 13a — Staging and the go-ahead for the draft

Only after the step-12 checker PASS. Assemble outside the repository, under
`<STAGING_ROOT>`: a directory outside the repository with enough free space for
the artifacts and evidence, not in the home directory.

```text
<STAGING_ROOT>/Sinter-v${VERSION}-release-staging/
  sinter-v${VERSION}-linux-*.tar.gz  # → release assets
  SHA256SUMS                      # → release asset
  sinter-v${VERSION}-linux-x86_64.cdx.json      # → release asset (SBOM)
  RELEASE_NOTES.md                # → GitHub Release body source
  RELEASE_MANIFEST.md             # internal review evidence
  evidence/                       # provenance logs, file-hash lists, build envs
  sinter-v${VERSION}-acceptance-manifest.json   # → release asset
  sinter-v${VERSION}-acceptance-evidence.tar.gz # → release asset
  sinter-v${VERSION}-acceptance-SHA256SUMS      # → release asset
```

GitHub Release assets are the tarballs, `SHA256SUMS`, the SBOM
(`sinter-v${VERSION}-linux-x86_64.cdx.json`) and the three acceptance assets
(manifest, evidence bundle, acceptance checksums; see
`release/ACCEPTANCE_EVIDENCE.md`). `SHA256SUMS` lists the tarballs only, so
the installer and the documented checksum command are unaffected.
`RELEASE_MANIFEST.md` and the build `evidence/` directory remain internal
review material and are not published.

### RELEASE_MANIFEST.md required fields

Per artifact: filename, size, SHA-256, build OS, architecture, rustc/cargo
version, source commit, binary type, linkage summary, extraction-verification
result, `--version` result. Overall: release version, RC commit, checksum
verification result, staging timestamp, supported-target matrix.

### RELEASE_NOTES.md structure

```markdown
# Sinter vX.Y.Z
## Highlights
## Supported platforms      (matrix + acceptance reference scoping)
## Downloads                (artifacts + SHA256SUMS + verify command)
## Validation               (concise, evidence-based)
## Known limitations
```

Must not contradict `CHANGELOG.md`/`README.md`/acceptance evidence. No
internal finding IDs, no agent internals, no overstated security guarantees.

### Go-ahead for the draft

Build the approval set (§Approval set, step 13c) from the staged files; its
verifier ends with exit 3, pending. End the publication privacy scan above. Then
ask the Owner for the go-ahead for the draft: a draft is visible only to
accounts with write access, but creating it sends the artifacts to GitHub.
The go-ahead names the tag, the staged files and their checksums. **It is not
the publication approval** and allows neither the tag nor the publication.

## Step 13b — Draft Release (from v1.23.0)

With immutable releases enabled in the repository, a published Release and its
tag can never be changed: no asset can be added, replaced or removed, and the
tag name cannot be used again even if the Release is deleted. Everything is
therefore attached to a **draft** and checked before the publication.

The order, from the freeze to the check:

1. the candidate and the artifacts are frozen (steps 6–12b);
2. the Owner's go-ahead for the draft (13a);
3. the draft is created (13b);
4. all assets are attached (13b);
5. SHA-256, manifest, notes and the intended tag are compared (13b);
6. independent audit (13c);
7. the Owner's final publication approval (13c);
8. everything is compared once more (14–16, items 1–3 and 8);
9. tag, then the draft is published (14–16);
10. read-only checks (17a).

```sh
S=<STAGING_ROOT>/Sinter-v${VERSION}-release-staging
git ls-remote --tags <remote> refs/tags/${TAG}   # expect empty: the draft makes no tag
(cd $S && gh release create ${TAG} --draft --title "Sinter ${TAG}" --notes-file RELEASE_NOTES.md \
  sinter-v${VERSION}-linux-x86_64.tar.gz sinter-v${VERSION}-linux-x86_64.cdx.json SHA256SUMS \
  sinter-v${VERSION}-acceptance-manifest.json sinter-v${VERSION}-acceptance-evidence.tar.gz \
  sinter-v${VERSION}-acceptance-SHA256SUMS)

# compare what GitHub holds with the staged bytes: exit 0 and the last line DRAFT-CHECK OK
release/check_draft.sh $S ${VERSION} ${RC_COMMIT} absent <remote>
```

`release/check_draft.sh` checks every item of this list and stops at the first
failed command; any other result than exit 0 with `DRAFT-CHECK OK` is a STOP, and
no later step starts:

- [ ] `isDraft` is true and the tag does not exist on the remote
- [ ] exactly the six intended assets, none missing and none extra, each
      byte-identical to the staged file
- [ ] in the downloaded copy, both checksum files verify and the manifest names
      `RC_COMMIT`, the version and the artifact SHA-256 of the freeze
- [ ] the draft's tag name is `${TAG}`; the tag object is checked when it is made
      (step 14: it must point at `RC_COMMIT`)
- [ ] the body equals `RELEASE_NOTES.md`

A mistake here is repaired in the draft. A changed staged file voids the
approval set: back to step 13a. **Never publish the draft before its tag is on
the remote**: GitHub would then create a tag by itself, on the default branch.

## Step 13c — Independent audit and publication approval

Only after the draft of step 13b was compared with the staged files. First the
independent audit of the staged files, the draft comparison and `D`; then the
Owner's final approval. The go-ahead of step 13a does not replace it.

### Human review gate

Publishing requires explicit human review of, in order:

1. `RELEASE_MANIFEST.md`
2. `RELEASE_NOTES.md`
3. `SHA256SUMS`
4. tarball contents (`tar tzvf`, spot-run `--version`; the two
   third-party license documents are present)
5. the acceptance manifest, the Linux gate record in it, its full-mode
   checker output, and `sinter-v${VERSION}-acceptance-SHA256SUMS` (with the
   tier, each target's level and native/emulated environment, and any
   Owner exceptions decision and its NOT-RUN targets; for a `/4` approval
   set the verifier prints them as `ACCEPTANCE`, `TARGET`, `NOT-RUN` and
   `OWNER_EXCEPTIONS_SHA256` lines)
6. the comparison record of the draft (step 13b) and the independent audit
   result

The publication privacy scan above must have ended with no hit (or with an
Owner decision recorded for each hit) for the history and every staged file.

No publish until the human confirms all six. The approval covers exactly
the staged bytes; any change to a staged file voids it.

### Approval set (v1.5.0 onward; layout `sinter-approval-set/2` from v1.5.1, `/3` from v1.15.0, `/4` from v1.17.0)

The approval is bound to one digest. Before review, the operator assembles
the approval set under `evidence/approval-set/` in the staging directory with
`release/make_approval_set.py` (its `--collector-fragment` mode prints the
`post_acceptance_collector` object for the bundle's `harness/PROVENANCE.json`
beforehand):

```text
APPROVAL-SET-META.json        version, tag, RC_COMMIT, RC tree, artifact and
                              executable SHA-256, collector facts
acceptance/                   byte copies of the three acceptance assets
collector-record/             the collector (collect-evidence.py), the runtime
                              record every run carried, every collector run in
                              order under runs/NN/ (a failed first result
                              included; the last one with VERDICT.txt), and
                              their SHA256SUMS
docs-commit/D.patch           (/3) `git format-patch -1 --stdout D` of the docs commit
owner-exceptions/owner-exceptions.json
                              (/4 with NOT-RUN targets) the Owner exceptions
                              decision, byte copy of the bundle's
                              owner/owner-exceptions.json
APPROVAL-SET.sha256           canonical member list (not a member itself)
```

From v1.15.0 the set is `sinter-approval-set/3`: `make_approval_set.py
--docs-commit <D> --rc-repo <repo>` adds `docs-commit/D.patch` and the META
fields `docs_commit` and `docs_tree`. `verify_approval_set.py --rc-repo`
checks that `D` exists, its only parent is `rc_commit`, its tree is
`docs_tree`, the patch applied to the RC tree reproduces it, every path it
changes is in the docs allow-list, and its manifest copy is byte-identical to
the approved acceptance manifest. A `/2` set (published releases) still
verifies unchanged. Because the patch is a member, any change of `D` changes
the digest: an approval of an earlier `D` never covers a new one.

From v1.17.0 a Tier R acceptance (`acceptance_scope: representative`) and a
Tier F or Tier R acceptance with NOT-RUN targets under an Owner exceptions
decision need `sinter-approval-set/4`; `make_approval_set.py` chooses it from
the manifest (the options are those of `/3`, `--docs-commit` included), and
every other acceptance keeps `/3` (or `/2`) byte for byte as before — a `/3`
set never carries Tier R or exceptions and a `/4` set is refused for anything
else. `/4` adds the META record `acceptance`: scope, manifest verdict,
required targets, the Tier R `target_levels` and `compat_profile`, per target
the level, profile, verdict and environment (`execution` native or emulated,
`driver`), the NOT-RUN targets with their reasons and the decision's SHA-256;
and, with NOT-RUN targets, the decision itself as
`owner-exceptions/owner-exceptions.json` (taken from the bundle; the tool
refuses one whose SHA-256 differs from the manifest's or that the last
collector run was not given). `verify_approval_set.py` recomputes the record
from the manifest and requires it to be equal; checks the fixed Tier R
matrix, the pinned profile (version and SHA-256 == the bundled
`harness/compat-profiles.json` == the file at `RC_COMMIT`), each target's
level, profile and verdict, the collector's `scope:` and `environment:`
lines, and with `--evidence` each target's environment against the raw log's
platform observation (emulated is never shown as native); with exceptions it
checks the member against the bundled decision and the manifest, the
decision's content (candidate, artifact, scope, targets and reasons, fixed
statement), the manifest verdict `GO_WITH_OWNER_EXCEPTIONS`, the last
collector run `PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS` naming the same
decision, no run, row or log for a NOT-RUN target, and `--checker` then
expects exit 3 with the distinct verdict. A valid `/4` set with exceptions
exits 3 with `RESULT: PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS`; with
`--approved-digest` it exits 0 only when `--approved-owner-exceptions-sha256`
names exactly the decision (the result then reads `… AND OWNER EXCEPTIONS
DECISION (GO_WITH_OWNER_EXCEPTIONS, never GO …)`), and that option is refused
for a set without a decision.

`APPROVAL-SET.sha256` has one `<sha256>  <path>` line per member, sorted by
the UTF-8 bytes of the path, and nothing else; it verifies with
`shasum -a 256 -c`. `APPROVAL_SET_DIGEST` is the SHA-256 of that file. The
set is frozen once the digest is computed: re-packing the bundle archive
changes the digest and needs a new approval.

`release/verify_approval_set.py` checks the set: exactly the listed members,
the canonical list, consistency with the manifest, the bundle's
`harness/PROVENANCE.json` (every bundled harness file is the executed bytes;
publication copies are not accepted for the harness kept in this
repository), the runtime record, the collector record (the collector must be
the runtime-record collector, an earlier run is never GO, the last run is
`PENDING_OWNER_APPROVAL` with one PASS row per label), and the RC (commit,
tree, `Cargo.toml` version, every harness file and the collector at
`RC_COMMIT`); with `--evidence` it reproduces the collector output and every
bundle log from the recorded evidence (the run's `SINTER_PROJECT`,
`SINTER_ZONE` and `SINTER_SPECS`, and `SINTER_SANITIZE_PATTERNS` if the run
used one, must be in the environment for the sanitizer; it runs the RC
collector, never the set's copy, with a minimal environment), and checks that
the append-only `INDEX.tsv` lists exactly the recorded runs, one per label;
with `--artifact` it checks the tarball; with `--checker` (needs
`--artifact` and `--rc-repo`) it runs the full-mode checker. `--expect-rc` and `--expect-version` refuse a set made
for another candidate. Exit 3 means valid but not yet approved
(`PENDING_OWNER_APPROVAL`, never GO); exit 0 only with `--approved-digest`
equal to the current digest. A digest approved for one candidate never
covers a set for another: the set names its RC.

Before review, run it with all of `--rc-repo`, `--evidence`, `--gate-log`,
`--artifact`, `--checker` and `--expect-rc`; a structural run alone cannot
detect a consistently forged set. Any other exit than 3 before the approval,
or than 0 after it, is a STOP.

The Owner records the approval in writing, naming `APPROVAL_SET_DIGEST`,
`RC_COMMIT`, `D` (from v1.15.0), the artifact SHA-256, and the SHA-256 of the staged
`SHA256SUMS`, `RELEASE_NOTES.md` and `RELEASE_MANIFEST.md`; for a `/4` set with
NOT-RUN targets also the decision's SHA-256 (`OWNER_EXCEPTIONS_SHA256`, used
below as `${OWNER_EXCEPTIONS_SHA256}`) and the NOT-RUN targets. The approval
still covers every staged file reviewed above; the digest additionally binds
the acceptance evidence and the collector record, so that none of them can be
replaced after the approval. From v1.15.0 the approval covers the tag, the
Release, the assets, `D` and the fast-forward of `main` to `D`. A matching digest shows which bytes were
approved, not who approved them: that is established by the written record
and the channel it came through. A collector's own approval token does not
replace this record.

## Steps 14–16 — Publish (tag, GitHub Release, assets)

Only after the Owner's final approval of step 13c. All
steps use read-back verification.
These steps push the tag and create the Release only; `main` does not move
until step 17b.

```sh
# 1. Recheck fixed state
git rev-parse HEAD                       # still RC_COMMIT's descendant; tag targets RC_COMMIT
git status --short
git remote -v

# 2. Recheck staging — the exact reviewed bytes
cd <STAGING_ROOT>/Sinter-v${VERSION}-release-staging
shasum -a 256 -c SHA256SUMS              # all OK
shasum -a 256 -c sinter-v${VERSION}-acceptance-SHA256SUMS
python3 <repo>/release/verify_approval_set.py evidence/approval-set --rc-repo <repo> \
  --evidence <acceptance out> --gate-log <step-4 log> \
  --checker <repo>/release/check_acceptance_manifest.py \
  --artifact sinter-v${VERSION}-linux-x86_64.tar.gz --expect-rc ${RC_COMMIT} \
  --approved-digest ${APPROVAL_SET_DIGEST}   # exit 0 (a /3 set also checks D)
  # /4 with NOT-RUN targets: add --approved-owner-exceptions-sha256 ${OWNER_EXCEPTIONS_SHA256}
  # (without it, or with another decision, the verifier exits 1: STOP)
(cd evidence/approval-set && sed -n 's|  acceptance/|  ../../|p' APPROVAL-SET.sha256 | shasum -a 256 -c)
                                         # staged assets == approved copies
python3 <repo>/release/check_acceptance_manifest.py \
  sinter-v${VERSION}-acceptance-manifest.json \
  --bundle-archive sinter-v${VERSION}-acceptance-evidence.tar.gz \
  --artifact sinter-v${VERSION}-linux-x86_64.tar.gz \
  --sums sinter-v${VERSION}-acceptance-SHA256SUMS   # OK … (verdict GO)
  # with NOT-RUN targets: add --owner-exceptions-sha256 ${OWNER_EXCEPTIONS_SHA256};
  # the only success is then exit 3 `OK … (verdict GO_WITH_OWNER_EXCEPTIONS; …)`

# 3. Recheck remote — TAG must not exist; no unexpected divergence
git fetch <remote>
git ls-remote --tags <remote> refs/tags/${TAG}   # expect empty
git status -sb
release/check_draft.sh <STAGING_ROOT>/Sinter-v${VERSION}-release-staging ${VERSION} ${RC_COMMIT} absent <remote>
                                         # exit 0; anything else: STOP, no tag

# 4. (moved to step 17b: main is not pushed here)

# 5–7. Step 14: annotated tag at the exact RC, verify target, push the tag only
git tag -a ${TAG} ${RC_COMMIT} -m "Sinter ${TAG}"
git rev-parse ${TAG}^{commit}            # MUST equal RC_COMMIT
git push <remote> refs/tags/${TAG}
git ls-remote --tags <remote> | grep ${TAG}   # read back: points at RC_COMMIT (peeled ^{})

# 8–10. Steps 15–16: compare the draft once more (a draft can still be changed) and publish it
#       only if that passes. This cannot be undone: from here on nothing can be added.
release/check_draft.sh <STAGING_ROOT>/Sinter-v${VERSION}-release-staging ${VERSION} ${RC_COMMIT} present <remote> \
  && gh release edit ${TAG} --draft=false --verify-tag

# 11. Read back
gh release view ${TAG}                   # tag, title, asset names/sizes
gh api repos/<owner>/<repo>/releases/tags/${TAG} --jq '{draft,immutable}'   # false, true
```

Rules:

- Release tags are **annotated** and must point at the exact `RC_COMMIT`.
  Verify before and after pushing.
- If the tag already exists remotely → STOP. Never force-update a release tag.
  The tag ruleset (`v*`: no update, no deletion) refuses it; creating a new tag stays possible.
- Never `--force` / `--force-with-lease` anywhere in this workflow.
- A v0.2.0-style docs commit after the RC does **not** move the tag target —
  the tag always names the commit the staged artifacts were built from.
- CI and advisories no longer start on pushes (`workflow_dispatch`, and a
  weekly schedule for advisories). For the tag, dispatch Dependency
  advisories on the tag (or run the same pinned osv-scanner locally) and,
  if hosted CI evidence is wanted, dispatch CI on the tag; record the
  results at step 17c.
- CLI exit codes are not proof; verify §Post-publish verification.

## Step 17 — Post-publish verification

### Step 17a — Read-back

Read the release back from GitHub:

```sh
gh release view ${TAG} --json tagName,name,assets
git ls-remote --tags <remote> | grep ${TAG}    # tag → RC_COMMIT
```

- [ ] Tag exists and points at `RC_COMMIT`
- [ ] Release exists with correct title
- [ ] Exactly the intended assets, no extras
- [ ] `SHA256SUMS` downloadable and matches staged copy
- [ ] Fresh-download each asset and check against `SHA256SUMS` and the
      acceptance checksums, and check each acceptance asset against its
      `acceptance/` entry in the approved `APPROVAL-SET.sha256`:

```sh
gh release download ${TAG} -D /tmp/verify-${TAG} --clobber
(cd /tmp/verify-${TAG} && sha256sum -c SHA256SUMS \
  && sha256sum -c sinter-v${VERSION}-acceptance-SHA256SUMS \
  && python3 <repo>/release/check_acceptance_manifest.py \
       sinter-v${VERSION}-acceptance-manifest.json \
       --bundle-archive sinter-v${VERSION}-acceptance-evidence.tar.gz \
       --artifact sinter-v${VERSION}-linux-x86_64.tar.gz \
       --sums sinter-v${VERSION}-acceptance-SHA256SUMS)
# with NOT-RUN targets: --owner-exceptions-sha256 ${OWNER_EXCEPTIONS_SHA256}, exit 3
```

- [ ] The manifest copy in `D`
      (`git show ${D}:release/evidence/v${VERSION}/acceptance-manifest.json`)
      is byte-identical to the downloaded acceptance manifest asset.

A 17a mismatch is an incident: do not push `D`, do not force-fix.

### Step 17b — Docs commit to `main`

```sh
# the D being pushed is the approved one: re-verify the set first (exit 0)
python3 <repo>/release/verify_approval_set.py evidence/approval-set --rc-repo <repo> \
  --expect-rc ${RC_COMMIT} --approved-digest ${APPROVAL_SET_DIGEST}
  # /4 with NOT-RUN targets: also --approved-owner-exceptions-sha256 ${OWNER_EXCEPTIONS_SHA256}
test "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["docs_commit"])' \
  evidence/approval-set/APPROVAL-SET-META.json)" = "${D}"
git push <remote> ${D}:refs/heads/work/v${VERSION}-docs   # a work branch, not main
# verify D: release/verify-local.sh on a Linux host checked out at D (record
#       the log and SHA), or dispatch CI on the work branch and wait for it;
#       dispatch Dependency advisories on the work branch (or run the pinned
#       osv-scanner locally); Start environment must pass where it runs
#       (Start can now download the Release asset)
git fetch <remote>
git merge-base --is-ancestor <remote>/main ${RC_COMMIT}   # exit 0, else §Failure and recovery
test "$(git rev-parse ${D}^)" = "${RC_COMMIT}"
git push <remote> ${D}:refs/heads/main                      # no force: one fast-forward
git ls-remote <remote> refs/heads/main                      # read back: == D
```

The documentation workflow runs once on `main`, with matching versions.

### Step 17c — Record

Record the verification evidence for the tag and for `D` (local script logs
with SHAs, or dispatched CI runs), the Dependency advisories results (dispatch
or local osv-scanner), Start environment, the documentation deploy on
`main`, and the version the site and `/webmcp.json` show.

- [ ] After the deploy, `npm run webmcp:smoke` in `docs-site/` at `D` passes
      against the live site. The release is not complete before that.

## Failure and recovery after publication

| Failure | State | Recovery |
|---|---|---|
| Tag push fails | Nothing public | Read back `ls-remote`; fix and push the tag; never retag a different commit |
| Draft creation or asset upload fails (step 13b), or the audit or the approval of step 13c is refused | Nothing public | Repair the draft and compare every asset again; a changed staged file → step 13a |
| Publishing the draft fails | Tag public | §Partial publish failure: resume the unfinished steps; never delete or move the tag |
| A wrong or missing asset is found after publishing | Release public and immutable | It cannot be replaced. Say so in the notes and publish a new patch version |
| 17a mismatch | Release public, `main` unchanged | Incident; do not push `D`; no force-fix |
| 17b verification of `D` fails | Release public, `main` unchanged | Fix forward with a new `D'` (parent `RC_COMMIT`), a new approval set and re-review of `D'`; the docs keep showing the previous version meanwhile |
| `main` is not an ancestor of `RC_COMMIT` (moved meanwhile) | Release public | No force. Merge `RC_COMMIT` into the new `main` with `--no-ff` and put `D'` on that merge. A new approval set records it as `docs_base` (`make_approval_set.py --docs-base`; the verifier requires a merge with two parents, one of them `RC_COMMIT`, and `D'`'s only parent to be `docs_base`), and the Owner approves it before `D'` is pushed. The merge must be the clean merge of its parents (checked with `git merge-tree --write-tree`, git 2.38 or later); a merge that needs a hand-resolved conflict is refused by the tools and needs a separate Owner decision |
| Documentation deploy fails after 17b | `main` updated | The previous site stays published; fix forward with a docs-only commit |

Until 17b, `main` and the site show the previous version and the Release
page shows the new one as Latest; nothing announces an unpublished version.

## Partial publish failure

Steps 14–17 can partially succeed (e.g. tag pushed but publishing the draft
fails, or the Release exists and `D` is not yet on `main`).

- **Do not blindly retry the whole workflow.**
- Read back remote state first: `git ls-remote`, `gh release view`.
- Resume only the unfinished steps.
- Do not delete or force-update an existing tag to "fix" bookkeeping — treat
  tag existence as ground truth and reconcile forward.

## Abort rules

Do not begin publishing when any of these hold:

- unexpected dirty files, or RC/version mismatch
- any source, test, or build-input change after step 2
- Linux validation gate (step 4) not PASS, or run only on a non-Linux host
- any target FAIL, or any artifact/executable hash that differs from step 6
- full-mode checker (step 12) not PASS on the staged files
- missing/wrong-OS/wrong-arch artifact, extraction or `--version` failure
- checksum mismatch or uncertain provenance
- inaccurate release notes
- remote tag already exists unexpectedly
- tier not approved, or the executed targets or their levels differ from the
  approved set
- a required target not run without the Owner's written decision naming it
  (and the decision's SHA-256), or a checker exit 3 treated as GO
- an emulated result recorded as native, an aarch64 result offered for the
  x86_64 artifact, or a Rocky Linux result recorded for AlmaLinux or RHEL
- the tier assessment of the frozen executable (Steps 5–6) differs from the
  approved tier
- a `/2` manifest whose approval set is not `/3` (the docs commit `D` is
  always part of the approval from v1.15.0)
- any of `fw03-zone`, `fw03-interface`, `fw03-source`, `fw03-reload`,
  `risk-approved-apply`, `fw03-no-residue` not PASS on a target: from v1.15.0
  the matrix runs `sinter approve` and firewalld 0.3.0 on every target, and
  the Owner does not accept a release without them (decision of 2026-11-20)
- the draft of step 13b missing, or an asset or the notes in it different from
  the staged files
- only the go-ahead for the draft (13a) given: no final approval (13c), or the
  independent audit not ended
- `D` changed after the approval, or `D` pushed to a public branch before
  the Release exists
- approval set verification not exit 0 with the approved digest

Abnormalities *after* publish has started → partial-publish procedure above.

## Secrets

- Never log or report GitHub tokens, SSH private keys, or environment secrets
- Never place credentials inside artifacts, manifests, or release notes
- Do not dump credential-bearing command output into reports

## Evidence retention

Keep (no secrets): `RELEASE_MANIFEST.md`, `RELEASE_NOTES.md`, `SHA256SUMS`,
final RC hash, tag, release URL, build-environment summary, and the
acceptance/check reports that authorized the release.

From v1.0.0 candidates on, the acceptance evidence itself is retained
publicly and permanently as release assets (manifest, evidence bundle,
acceptance checksums), with a tracked manifest copy under
`release/evidence/v${VERSION}/`. See `release/ACCEPTANCE_EVIDENCE.md`.

## Future fast path (conditional)

When the process proves stable, a release may compress to:

```text
source validation + Linux gate → build/freeze → acceptance → checker
→ automatic staging verification → human authorization → tag → GitHub Release
→ post-publish verification
```

The fast path may automate steps, never skip or reorder them. (The v1.15.0
move of the `main` push from steps 14–16 to step 17b, and the new steps 12b
and 17a–17c, are a reviewed change of this runbook, not a reordering by a
fast path.)

Prerequisites — all required:

- zero source/test/build-input diff after step 2
- exact RC fixed
- baseline build environment available and exact-artifact verification complete on all required targets of the approved tier
- extraction/run and checksum verification green
- release notes generated and validated
- clean repository state; no unexpected remote tag/release
- **explicit human authorization to publish** — a coding agent must never
  publish on its own judgment

## Reference example — v0.2.0 (do not copy/paste as commands)

Historical proven values, for orientation only:

- Version `0.2.0`, RC `031f09a5507383afd246c98b0994b750f911e64e`
  (accepted implementation `cb4b5d9f96745f09541cc1f799907cb0ad19dee5`)
- Artifacts: `sinter-v0.2.0-ubuntu24.04-amd64.tar.gz`,
  `sinter-v0.2.0-rocky9-x86_64.tar.gz`, `SHA256SUMS`
- Final Release Check: GO; Artifact Staging: READY FOR HUMAN REVIEW
  (v0.2.0 predates the current step order)
- Rocky acceptance reference: Rocky Linux 9.8 x86_64, DNF 4.14.0

## Future candidates (not part of this runbook)

Release CI/GitHub Actions, signing infrastructure, curl installer, Homebrew /
package repositories, documentation site. Evaluate separately; do not assume
existence.
