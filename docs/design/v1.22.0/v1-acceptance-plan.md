# v1.22.0 V1: formal acceptance plan (Phase 2-D)

- Status: **r0 (Phase 2-D, 2026-12-22). Plan and local kit revision only; nothing here was run on a real
  host.** It approves nothing: the VM runs, the RC and every publication step keep their own approvals.
- **Correction (2026-12-23, Phase 3-A).** The line above and the words "not yet run on a real host" in §3.1, §4 and §5
  were true when they were written. The kit has since run on disposable VMs as a **development check**: §4.6 (matrix
  kit) and §5 (EL 8 SSH group). Each stale statement below now carries its own dated correction. None of this is V1.
- Builds on: `phase2b-scope-and-acceptance.md` §3.2 and §4 (8-target kit, OD-P2B-2 revision),
  `v0-plan.md` §8 (V0 results), report 16 of Phase 2-C (V0 harness defects H-1..H-10, OD-V0-1).
- The existing 8-target formal acceptance stays as it is: Rocky 9/10, Alma 9/10, RHEL 9/10, Ubuntu
  24.04/26.04, one VM per target, the frozen RC artifact, `release/acceptance-harness/`, RELEASE.md steps 7-9.
  This plan adds checks; it removes and relaxes none.

## 1. Rules

- **V0 PASS is not V1 PASS.** V0 was a development pre-check of a development build with ad-hoc scripts. V1
  re-runs every property inside the frozen kit against the frozen RC artifact; no V0 line is evidence for V1.
- **v1.21.x exceptions are not inherited.** In particular the formal MCP connection test (CT) exception of
  v1.21.0/v1.21.1 does not carry over; the formal CT is decided again for v1.22.0 (§6).
- **V0 and V1 results stay separate**: separate records, separate counts, never merged into one table.
- Earlier FAIL and HOLD records are never deleted or rewritten (V0: EL8 SYS-CLEAN FAIL, Ubuntu 24.04
  T-UB-07b FAIL, B-99s HOLD stay as recorded). Pre-fix versions of repository files are identifiable in Git
  history; the V0 scripts keep their `*-orig` copies in the Phase 2-C evidence.
- No assertion is loosened to make a check pass. A harness expectation that the product contradicts is
  corrected only when the product's documented behaviour (design text and its tests) supports the correction,
  and the correction keeps the property (for example: judged where the product prints it).
- DNF 5 is out of scope: not claimed, not run. A DNF 5 target is detected by the kit (`dnf` → `dnf5`) and
  gets the "not DNF 4" expectations; no DNF 5 support is inferred from them. Measured DNF versions: EL10
  4.20.0, EL9 4.14.0, EL8 4.7.0 (V0); RHEL and Alma record theirs in V1.
- EL8 stays an SSH target outside the 8-target matrix, in its own group (§5).

## 2. Status vocabulary

| Status | Meaning | Kit evidence |
|---|---|---|
| PASS | the check ran and its fixed expectation held | `== check <id> ok` in a run whose verdict the strict verifier accepted |
| FAIL | the check ran and the expectation did not hold (product or harness; the record says which after analysis) | `== check <id> FAIL` |
| HOLD | the result cannot be accepted yet: a security-relevant anomaly (host identity, raw log integrity), or a state the harness could not restore exactly (recorded, VM disposable) | `classify-results.py` run class HOLD, or a check whose restore is recorded as inexact |
| SKIP | the check could not run its scenario on this host for a reason the check itself states; a SKIP makes the target non-pass | `== check <id> SKIP` |
| N/A | the property does not exist on this target, proven by a logged observation and listed in `applicability.json` | `== check <id> NOT_APPLICABLE <reason>` |
| NOT-RUN | not executed: excluded by an approved profile, not reached, or the run stopped (environment precondition, infrastructure failure); never counted as passed | `NOT_RUN <profile>` lines, a missing line, or a non-pass verdict (`PRECONDITION_MISSING`, `TIMEOUT`, …) |

A run that stops on an environment precondition (§3, K2) has verdict `PRECONDITION_MISSING`: run class
INFRA_FAILURE, every check NOT-RUN (`results.json` gives each the class INFRA_FAILURE), never a product
FAIL. It is never counted as PASS: the raw log verifier, the per-check classes, the collector, the published
manifest and the applicability table have no way to turn it into one, and `release/check_gate_plan.py` reports
a ledger row whose status names it as `NOT-RUN` and open, even when the status starts with PASS or
NOT_APPLICABLE; only OWNER_ACCEPTED closes such a row (`test_acceptance_v122_precondition.py`).

## 3. V0 findings: classification and kit changes

Classes: **product** (Sinter defect), **harness** (check script defect), **environment** (target precondition
or image state). No V0 finding is a product defect.

| # | V0 symptom | Class | Formal kit (Phase 2-D) | V1 rule |
|---|---|---|---|---|
| H-1 | W-EL-06/07 FAIL: removing only the package kept its dependencies | harness | K3: the `v1160-checks` restores of `tuned` and the PostgreSQL bundle remove exactly the packages added since their block started (`v6_pkg_snap`/`v6_pkg_back`; `rpm -e` / `apt-get purge` of validated names, nothing that was there before); `v116-no-residue` compares the whole installed set with the section start (`pkgs=`) | every package check snapshots the installed names before, removes exactly the added set, and verifies equality |
| H-2 | W-EL-90 FAIL: `gpg-pubkey` treated as a package | harness | K3: key imports are excluded from the package set and tracked on their own (`keys=`); a key a block imported is removed exactly (`rpm -e gpg-pubkey-<v>-<r>`), a key that existed before is never touched | same |
| H-3 | T-EL-17 FAIL: run-level notes expected on a refused plan | harness | K4: the same defect was in the formal kit (`v122-writable-half-refused`, `v122-crypto-policy`, `v122-dnf-repository-package-trust-refused` expected the notes in plan output). A refusal that ends a plan prints no run report (`src/engine.rs`: a resource error in plan returns `SinterError::plan`; `tests/writable_parents.rs`; `safe-system-config-edit.md` §4.2). The notes are now asserted in the refused **apply**, which prints a report; plan only records whether they appeared. `v122-crypto-policy` gains a flag-only apply so that note keeps an assertion | refusal text judged in plan and apply; run notes judged where a run report exists |
| H-4 | U-15/16 FAIL: unchanged value and the old refusal text | harness | no kit analogue | U checks declare a value that differs from the account's and expect the lock/aging refusal text |
| H-5 | PT-5-install SKIP: no rpm-build/createrepo_c | environment | no kit analogue | `target-prep.sh` (block `trust-prep`) installs the build tools from the distribution's signed repositories before anything is recorded: on an older image that updates installed packages, which the check itself never does (measured on Rocky 9, 2026-12-23) |
| H-6 | X-EL-50 SKIP: an earlier module loaded `dummy` | harness (ordering) | none needed: the kit's `v116-kernel-module` records whether `dummy` was loaded before and restores it | group order is fixed (§4.3); a group that needs a kernel module absent runs before any group that loads it, or proves the state it needs and SKIPs with the reason |
| H-7 | V0 run script: a comment swallowed `mkdir` | harness (driver) | none: the kit drivers have stand-in tests for every step | — |
| H-8 | EL8 and Ubuntu cloud images lack `attr` (`getfattr`): 29 and 31 FAILs | environment | K1: `target-prep.sh` installs `attr` from the distribution repositories when missing and stops (exit 3) if it is still missing; K2: `acceptance-target.sh` checks `/usr/bin/getfattr` before any check and otherwise stops with `== acceptance precondition MISSING attr:/usr/bin/getfattr`, exit 94; `raw-verdict.py` reports `PRECONDITION_MISSING` (INFRA_FAILURE, not a product FAIL) | `attr` is a documented target requirement; its absence is an environment precondition, except in the target-dependency group (§4.2) where it is the scenario |
| H-9 | Ubuntu: package lists not refreshed before a module that installs packages | environment | K1: on the Debian family `target-prep.sh` refreshes the package lists once (`apt-get update`, bounded) before anything is installed and stops (exit 8) when that fails, the counterpart of the drivers' `dnf makecache` | Sinter never runs `apt-get update` (DESIGN §27); the preparation does. A group that changes APT sources restores them and refreshes the lists before the next group |
| H-10 | T-UB-07b FAIL: apt reports its built-in default `false` once the file is gone | harness (expectation) | no kit analogue yet | the APT trust check accepts `unset` or `false` for `Acquire::AllowInsecureRepositories` after removal (both mean the insecure setting is no longer read); any other value fails |
| H-11 | EL8 SYS-CLEAN FAIL: the runtime mask link `/run/systemd/system/<unit>` stayed on systemd 239 although the cleanup ran `systemctl unmask --runtime` | harness (cleanup) | no kit analogue (M is a new group) | cleanup: `systemctl unmask --runtime -- <unit>`; then verify the `/run` link; if it is still a symlink to `/dev/null` and the check created it (recorded absent before), remove exactly that path, `systemctl daemon-reload`, verify again; record which path removed it; anything else is HOLD |
| H-12 | B-99s HOLD (EL9, EL10): after `setsebool -P` back to the original values, a local customization equal to the original stays | harness (cleanup) | no kit analogue (B is a new group) | before: `semanage boolean -E` (the local customizations as commands) and the canonical digest of `booleans.local`; after, when the digest differs: `semanage boolean -D` and `semanage import` of the recorded extract (restores exactly the customizations that existed, also one that existed before the test), then the running values back with `setsebool` (no `-P`) where they differ; PASS only when the canonical digest, `semanage boolean -l -C` and every running value equal the record; otherwise HOLD with the record. `semanage` (policycoreutils-python-utils) is a precondition of the B group, installed by the preparation and removed exactly afterwards |

The V0 evidence (`audit-artifacts/v1.22.0-phase2c/`) keeps the failing runs and the pre-fix scripts.

### 3.1 Kit changes made in Phase 2-D (local, stand-in tested only)

> Correction (2026-12-23): the matrix kit with these changes has since run on real hosts as a development check (§4.6).
> `v116-no-residue`, `v122-crypto-policy` and `v122-dnf-repository-package-trust-refused` ran there. The profile left
> out the `v116-tuned-*` checks (K3) and `v122-writable-half-refused` (K4): for those the stand-in tests stay the only
> evidence.

| Id | Files | What | Tests |
|---|---|---|---|
| K1 | `target-prep.sh` (block `pkg-prep`) | Debian family: `apt-get update` once (bounded) before any install, stop (exit 8) on failure; `attr` installed when missing, stop (exit 3) when `getfattr` is still missing; the later installs no longer refresh on their own | `test_acceptance_v1220_kit.py` `PackagePrep` |
| K2 | `acceptance-target.sh`, `raw-verdict.py` | environment precondition before any check; exit 94; verdict `PRECONDITION_MISSING` | `PreconditionStop`, `test_acceptance_local.py` (every non-pass verdict is INFRA_FAILURE) |
| K3 | `acceptance-target.sh` (`v1160-checks`) | exact package restore for `tuned` and the PostgreSQL bundle; key imports; `v116-no-residue` compares packages and keys | `test_acceptance_v1160.py` (fake dependency of `tuned`, fake PGDG key; negative controls) |
| K4 | `acceptance-target.sh` (`v1160-checks`) | run notes asserted in the refused apply; recorded only in the refused plan; crypto flag-only apply | `test_acceptance_v1160.py` (the fake prints no notes on a refused plan; DEFECT `notes-missing-in-apply`) |

No check id was added or removed by K1-K4 (`expected-check-ids.txt` unchanged, 116 ids); the expectations of
the three K4 checks moved from plan to apply, and `v116-no-residue` gained two conditions.

## 4. New V1 check group (planned ids)

The ids below are **planned**: they enter `expected-check-ids.txt`, `acceptance-impact.toml` and
`compat-profiles.json` in the same change that implements them in `acceptance-target.sh` with stand-in tests
(the kit derives its expected set from the script; an id without an implementation would fail the consistency
tests). Each group follows the kit rules: disposable names, state recorded before, restored after (also on
failure), NOT_APPLICABLE only through `applicability.json` with a logged proof.

### 4.1 Package side effects (OD-V0-1) — implemented in the kit; development runs only (corrected 2026-12-23, §4.6)

Section `v122-side-effect-checks`, block `v122-pkg-side-effects`; stand-in tests
`release/tests/test_acceptance_v122_kita.py`.

| Planned id | Targets | Expectation |
|---|---|---|
| `v122-pkg-side-effect-apt-plan` | Ubuntu 24.04, 26.04 | `plan` of a package whose `apt-get -s install` removes another one, and of one that only brings dependencies, shows exactly the simulated changes (name, architecture, version), labelled as the plan preview; plan changes nothing |
| `v122-pkg-side-effect-apt-apply` | Ubuntu | `apply` reports the packages actually removed; matches `dpkg-query` before and after in kind, name, architecture and version; `comparison` is `match`, or `partial` only for the architecture of a removal that apt does not print; not refused (option (b): visible, not refused) |
| `v122-pkg-side-effect-dnf-apply` | EL 9/10 (Rocky, Alma, RHEL) | `apply` reports the dependency installs read from DNF's transaction (`dnf_resolution`); matches the `rpm -qa` difference (`match`); plan says that dnf resolves only at apply |
| `v122-pkg-side-effect-mismatch` | Ubuntu | the state changes between plan and apply (the harness installs one of the dependencies the plan predicted, on its own; removing the time daemon instead does not hold, a package that needs one brings it back at once). The product compares only the prediction apply makes right before the change (`moment: before_change`) with the result, never the plan's preview, so its own comparison is `match` here; the harness compares the plan's preview with `actual` and must find exactly that installation as the difference. EL is N/A (`NOT_APT_HOST`): plan resolves nothing on DNF. An output the product cannot read is reported as unknown, never as "no side effect" |

Restore: exactly the added packages removed, the removed ones reinstalled from the distribution archive, set
compared (H-1/H-2 rules). The scenario follows the state found, proven by a logged `apt-get -s install`: the
target preparation installs `chrony` on images that lack it and Ubuntu 26.04 ships it, so there installing
`systemd-timesyncd` removes `chrony`; on a host with `systemd-timesyncd` only, the other direction; otherwise a
pair of small conflicting packages. Ubuntu 26.04 is therefore not N/A; its apt 3 prints a second bracket on such a record (`Remv chrony [4.8-2ubuntu1] [ubuntu-minimal:amd64 ]`), and the check requires that plan and apply still determine the preview. No provable scenario is a SKIP with the
reason, never a guessed expectation. Time synchronisation is restored and compared.

### 4.2 Target dependency guidance — implemented in the kit; development runs only (corrected 2026-12-23, §4.6)

Section `v122-target-dep-checks`, block `v122-target-dep`, all eight targets.

Scenario: `getfattr` missing. Runs as its own step on the same VM: the harness records the installed set,
removes `attr` (only the package; nothing else), runs the step, reinstalls `attr` and verifies the set. The
precondition stop of K2 applies to the rest of the kit, not to this step.

| Planned id | Expectation |
|---|---|
| `v122-target-dep-notice` | one up-front notice that names the tool (`getfattr`), the package (`attr`) and the affected resources; once per run, not per resource |
| `v122-target-dep-unaffected-run` | resources that do not need the tool are planned and applied normally in the same run |
| `v122-target-dep-affected-refused` | the affected resources are refused before any change; the files they name are unchanged |
| `v122-target-dep-local-ssh` | the same notice and behaviour on the local target and over SSH (loopback management path) |
| `v122-target-dep-audit-notice` | `audit` prints the same notice and has it in `target_notices`; the resources it could not inspect are `error` (exit 6), never compliant or drifted |
| `v122-target-dep-bootstrap` | a recipe with a `package` resource for `attr` and then a file: plan exits 0 and defers the file with a reason that names the package resource; one apply installs `attr`, looks again and writes the file; a second apply changes nothing and gives no notice; audit is compliant |
| `v122-target-dep-require-flag` | `apply --require-target-tools` stops with exit 3 before the first change when no earlier resource installs `attr`, and does not stop when one does; `plan` and `audit` refuse the flag (exit 2) |

### 4.4 DNF arch-qualified package names (`NAME.ARCH`, regression fix since v0.4.0) — implemented in the kit

Product change: `package` accepts DNF's `NAME.ARCH` (`DESIGN.md` §27.3), tested against the scripted target
(`tests/pkg_multiarch.rs`). **Implemented in `acceptance-target.sh`** (section `v122-multiarch-checks`, gated
block `v122-dnf-multiarch`, after the v1.17.0 section), with `expected-check-ids.txt` (116 -> 119),
`applicability.json`, `raw-verdict.py` / `check_acceptance_manifest.py` (reason `MULTILIB_NOT_INSTALLABLE`),
`compat-profiles.json` version 4 (the block runs on Alma and RHEL: 55 and 58 checks), `acceptance-impact.toml`
(group `package`), the harness README and `SHA256SUMS`; stand-in tests in
`release/tests/test_acceptance_v122_multiarch.py`. Written before the first real-host run; correction
2026-12-23: run as a development check, not as V1 (§4.6).

Probe: `zlib.i686` beside the host's own `zlib` (a small library with no service). It runs only when dnf's own
dry run `dnf install --assumeno zlib.i686` (cache first, one refresh when the cache is missing) lists additions
only; the harness never adds a repository and never upgrades, downgrades or removes a package that was
installed before. The product installs and removes the probe; the harness observes with `rpm -q` and restores.
Restore (also from the EXIT/TERM trap): one `rpm -e` (never `--nodeps`) of exactly the NEVRAs added since the
snapshot (the i686 dependencies), only when every package of the snapshot is still installed; then the
installed set must equal the snapshot.

| Check id | Targets | Expectation |
|---|---|---|
| `v122-dnf-arch-qualified` | EL with an installable `zlib.i686` | `audit` of `zlib.i686` / `zlib.<host arch>` / `zlib` present: exit 7, drift / compliant / compliant; `plan` of `zlib.i686`: change; `apply`: change, exactly one `zlib-….i686`, the host's zlib unchanged, nothing of the snapshot replaced; a second `apply`: no change; `audit`: exit 0, all compliant |
| `v122-dnf-arch-qualified-remove` | same | `apply` of `zlib.i686` absent: change; only that i686 NEVRA gone, nothing new; the host's zlib unchanged; `audit` compliant; restore leaves the installed set equal to the snapshot |
| `v122-dnf-arch-qualified-unavailable` | every EL host | `apply` of `zlib.s390x` (`zlib.ppc64le` on s390x): exit 5, change none, reason `dnf found no package named …`; installed set unchanged |

NOT_APPLICABLE: Ubuntu `NOT_DNF_HOST` (all three, proved by the `v116-os` line); EL `MULTILIB_NOT_INSTALLABLE`
for the first two, proved by `== observe v122-dnf-multiarch family=redhat probe=zlib.i686 installed=no
transaction=<none|other> source=<cache|refresh>` (no i686 build, e.g. EL 10 or an aarch64 host, or a transaction
that would change installed packages). A probe already installed or an unrecognised dry run fails both checks.

Real-host facts this group confirms (scripted target and stand-in only so far): rpm's absence answer for a
`NAME.ARCH` operand; the `Arch` column of dnf's transaction table for an i686 row; the `rpm -qa` line of an
i686 instance; that the product's `rpm -e` of the i686 NEVRA leaves the x86_64 instance; dnf's no-match text
for `zlib.s390x`; which EL images offer `zlib.i686` with additions only. DNF 5 removal is not claimed.

### 4.3 V0 groups taken into the kit (order within the VM; destructive last)

Order: X (Ansible equivalence; needs `dummy` not loaded) → W → T → A → S → U → M → B → N → C (EL10 weakening)
→ L → side effects (§4.1) → target dependency (§4.2). Planned ids (one per property group; the V0 check list
`audit-artifacts/v1.22.0-phase2c/harness/*.md` is the detailed source):

| Group | Planned ids | Targets |
|---|---|---|
| W | `v122-weak-deps-dnf`, `v122-weak-deps-approval-bound`, `v122-weak-deps-cli-refused`, `v122-recommends-apt` | EL (DNF 4) / Ubuntu; **implemented**; development runs only (§4.6) |
| T | `v122-package-trust-ordinary`, `v122-package-trust-refused`, `v122-package-trust-allowed`, `v122-package-trust-rpm-macro`, `v122-package-trust-apt`, `v122-package-trust-unsigned-install` | EL / Ubuntu (`-apt`); **implemented**; development runs only (§4.6) |
| A (§4.5) | `v122-account-dot-names` | all |
| S (§4.5) | `v122-sysctl-slash-name` | EL |
| U (§4.5) | `v122-user-comment`, `v122-user-lock-aging`, `v122-user-fence-refused` | all |
| M (§4.5) | `v122-service-masked`, `v122-service-masked-refusals` (runtime, vendor, real file, alias; SSH unit) | all |
| B (§4.5) | `v122-selinux-boolean`, `v122-selinux-boolean-unsupported` | EL / Ubuntu |
| N (§4.5) | `v122-nm-mtu-zone`, `v122-nm-checkpoint-rollback` | EL |
| C (§4.5) | `v122-crypto-policy-el10-weaker` | EL 10 (no NO-SHA1 module there; `v122-crypto-policy` keeps its EL 10 expectation) |
| L | `v122-pkg-lock-wait` | EL (dnf lock), Ubuntu (dpkg frontend lock); **implemented**; development runs only (§4.6) |
| X (§4.5) | `v122-ansible-equivalence` (documented Ansible state; Ansible is not run; `dnf_module` only on EL9) | all |

### 4.5 Groups X, A, S, U, M, B, N and C — implemented in the kit (Phase 2-D-R1, 2026-12-23)

**Implemented in `acceptance-target.sh`** (sections `v122-kb-lib`, `-ansible`, `-accounts`, `-sysctl`, `-service`,
`-selinux`, `-nm`, `-crypto`, `-end`, after `v122-multiarch-checks`), with 13 ids in `expected-check-ids.txt`,
`applicability.json` and the proofs in `raw-verdict.py` / `check_acceptance_manifest.py`, `compat-profiles.json` (every
block runs on Alma and RHEL), `acceptance-impact.toml`, `target-prep.sh` (block `kb-prep`), README, `SHA256SUMS`; tests
in `release/tests/test_acceptance_v122_groups.py` against a synthetic host. Correction (2026-12-23): the r0 text said "not yet run on a real
host"; they have since run as a development check (§4.6), **not as V1**.

Order inside the VM: X, A, U, S, M, B, N, C. X is first because it needs `dummy` not loaded (H-6): when `dummy` was
loaded before but is not in use, the block unloads it and loads it again afterwards; in use, the check fails.

| Check id | Expectation (short) | N/A |
|---|---|---|
| `v122-ansible-equivalence` | `sinter convert` of synthetic playbooks reports exactly the expected converted and partial items and never writes an `accept_risk`; after apply the host has the state the Ansible documentation gives for each module (packages without weak dependencies, users and groups, files, links, `lineinfile`/`blockinfile`/`ini_file`, units, mask, sysctl, timezone, repository, booleans); re-apply changes nothing, audit compliant. `kernel_module` in its own run; `dnf_module` on EL 9 only. Ansible itself is not run | — |
| `v122-account-dot-names` | a user and a group with a dot in the name are created, unchanged, audited and removed; a leading dot is a load error | — |
| `v122-user-comment` | set at creation, changed (trailing commas kept), emptied; drift found; `:` is a load error | — |
| `v122-user-lock-aging` | lock keeps the hash and the change date; `false` never unlocks and is reported; aging fields one by one; load errors | — |
| `v122-user-fence-refused` | lock and aging refused for the connecting account and for root; shadow entries unchanged. The declared value differs from the account's (H-4) | — |
| `v122-sysctl-slash-name` | `net/ipv4/conf/<if.with.dot>/...` on a disposable interface: persistent file, running value, after re-creating the interface; the wrong form is a load error | Ubuntu `NOT_RHEL_FAMILY` |
| `v122-service-masked` | mask and unmask, running unit, `state: stopped`, instance, distribution unit; a template is refused with nothing written | — |
| `v122-service-masked-refusals` | runtime mask, vendor mask, local file, alias, SSH unit; load errors; H-11 cleanup | — |
| `v122-selinux-boolean` | persistent and runtime-only values, drift, unknown boolean, no root; the exact restore of H-12 | Ubuntu `SELINUX_NOT_INSTALLED` |
| `v122-selinux-boolean-unsupported` | refused in plan, apply and audit with the reason; nothing created | EL `SELINUX_PRESENT` |
| `v122-nm-mtu-zone` | MTU and zone of a profile on a disposable interface name | Ubuntu `NM_NOT_INSTALLED` |
| `v122-nm-checkpoint-rollback` | a change that cannot be activated is rolled back and verified | Ubuntu `NM_NOT_INSTALLED` |
| `v122-crypto-policy-el10-weaker` | LEGACY needs both halves of `crypto-policy-weaker`; back to DEFAULT needs none | Ubuntu, EL 9 `NOT_EL10_CRYPTO_CASE` |

Two limits, stated instead of hidden:

- Sinter takes a NetworkManager checkpoint only for an approved change that affects the management path. The rollback
  check therefore puts its disposable profile on `lo`, the path of the in-VM loopback connection it uses itself. The
  VM's real interface and its profile are neither named nor changed, and are compared before and after.
- `semanage` comes from the package `policycoreutils-python-utils`. That name was measured on Rocky 9 and 10; for
  Alma 9/10 and RHEL 9/10 it is assumed. If it is wrong the preparation stops (exit 9) and no check runs.

Expected time (V0 measurements of the same steps, not of this code): EL about 2-4 min, Ubuntu about 1-2 min per
target; bound 20 min (`KB_BUDGET`) plus about 5 min of restores. With the groups W, T, L,
side effects and target dependency (18-25 min estimated, 40 min planned; no common bound) the worst case per target is
138.3 min, above the old wait of about 89 min, so the drivers' poll limit went from 280 to 480 (about 152 min) and a
kit's `TMO_TARGET` must be at least 9600 s (README "Time budget"). A normal run is expected to need about 45-75 min.

### 4.6 Development runs of the matrix kit on real hosts (2026-12-23, Phase 2-D-R1)

Disposable Hyper-V VMs, x86_64, one per target; development binary built from `58e92d57`; development profile `dev-r1`,
which runs 86 of the 154 checks (42 of the 45 `v122-*` ids and 44 others) and leaves 68 older checks `NOT_RUN`, among
them the `v116-tuned-*` checks and the three of the `v116-writable` block (`v122-writable-publish`,
`-half-refused`, `-old-form-refused`). Last run of each target, counted again from the saved raw logs:

| Target | Kit commit | PASS | N/A | FAIL | SKIP | NOT-RUN | Earlier runs, kept |
|---|---|---|---|---|---|---|---|
| Ubuntu 24.04 | `04e8921c` | 65 | 21 | 0 | 0 | 68 | — |
| Ubuntu 26.04 | `04e8921c` | 65 | 21 | 0 | 0 | 68 | 63 PASS, 2 FAIL |
| Rocky Linux 9 | `8f3c993f` | 79 | 7 | 0 | 0 | 68 | 76 PASS, 2 FAIL, 1 SKIP |
| Rocky Linux 10 | `04e8921c` | 77 | 9 | 0 | 0 | 68 | — |

The failures and the SKIP of the earlier runs were defects of the kit, corrected in `04a4d2e8`, `04e8921c` and
`8f3c993f`. What these runs do **not** show:

- They are not V1: no frozen RC artifact, no strict verdict of a formal run, a development profile.
- All 154 checks in one run: not done in this phase (done later, §4.7).
- Alma 9/10 and RHEL 9/10: not run (Alma later, §4.7). KVM: not run.

### 4.7 First complete runs of the kit (2026-12-23, Phase 3-B, development)

All 154 checks in one run, without a profile, judged by `raw-verdict.py` with the expected ids and the applicability table.
Disposable Hyper-V VMs, x86_64, one per target; kit of `8591f04c`; development binary of `4107e418` (same `src/`).

| Target | PASS | N/A | FAIL, SKIP, NOT-RUN | Verdict | Kit time |
|---|---|---|---|---|---|
| Rocky Linux 9.9 | 146 | 8 | 0 | PASS | 9 min |
| Ubuntu 24.04 | 132 | 22 | 0 | PASS | 5 min |
| AlmaLinux 9.9 | 146 | 8 | 0 | PASS | 8 min |
| AlmaLinux 10.3 | 145 | 9 | 0 | PASS | 10 min |

- Every one of the 154 checks passed on at least one of the four targets; none was not applicable everywhere.
- This closes gaps that §4.6 left: the three `v122-writable-*` checks and `v116-tuned-*` ran on a real host for the first
  time in this release, AlmaLinux ran for the first time, and the verdict tool judged a complete log (the four runs of §4.6
  had been counted by hand: the tool had been called with wrong arguments there).
- The supplement of §8.3 ran on the same VMs: AlmaLinux 9 and 10 33 PASS each. The first version failed five
  checks on Rocky 9 and Ubuntu 24.04, all of them script defects (a variable name clash, a wrong marker for private key text);
  after the correction, without a relaxed criterion, Rocky 9 gave 33 PASS and Ubuntu 24.04 32 PASS, no FAIL.
- Not covered: RHEL 9 and 10, Rocky 10 and Ubuntu 26.04 as complete runs, KVM. Not V1: no frozen artifact, a development
  binary that still calls itself 1.21.1.

## 5. EL8 SSH-target group (separate)

> Owner decision (Phase 2-D-R1): EL 8 as an SSH target is a **formal** verification target, managed as a group of its
> own. Its result never counts for the 8-target matrix and never replaces a target of it.

> Correction (2026-12-23): this section first said "stand-in tests only, not yet run on a real host". The script has
> since run on Rocky Linux 8 and AlmaLinux 8: 16 of 16 PASS on each ("Runs of the script" below). It is a development
> result, not acceptance of a formal RC. RHEL 8 was not run and stays NOT VERIFIED.

**Implemented** (2026-12-23): `release/acceptance-harness/el8-ssh-group.sh`,
`el8-ssh-expected-ids.txt` (16 ids `el8ssh-*`) and `el8-ssh-verdict.py` (own markers, own verdict words, own result file
`el8-result.json` with `counts_in_matrix: false`); tests in `release/tests/test_acceptance_el8_ssh.py`, including that
`raw-verdict.py` gives no PASS for a log of this group and the reverse. No existing manifest was extended: the matrix
manifest cannot carry this group at all.

Controller: an EL 9 x86_64 VM with the frozen artifact. Target: one disposable Rocky, Alma or RHEL 8 VM over SSH, DNF 4.7,
the host key pinned before the run over a trusted path (no trust on first use).

| Ids | Content |
|---|---|
| `el8ssh-target-dep-notice`, `-target-dep-bootstrap` | §4.2 over SSH: `getfattr` missing on the managed host; `--require-target-tools`; a recipe that installs `attr` first. `attr` is taken away first; if another package needs it: PRECONDITION_MISSING. `libattr` is made current before the package set is recorded: `attr` needs its own version of it, so on an older image the installation updates `libattr` (measured on Rocky 8.10, 2026-12-23), which could not be put back exactly |
| `el8ssh-user-comment`, `-user-lock-aging`, `-user-fence-refused` | U, the same text as in the matrix kit |
| `el8ssh-service-masked`, `-service-masked-refusals` | M, same text, with the H-11 cleanup (systemd 239) |
| `el8ssh-weak-deps`, `-weak-deps-approval` | W: false, true, command line; the approval binds the choice |
| `el8ssh-side-effect-report` | §4.1 on DNF 4.7: not determined at plan; at apply the prediction, the packages really added (name, version, architecture against `rpm`) and `match` |
| `el8ssh-package-trust-refused`, `-package-trust-allowed` | T: `gpgcheck` in `dnf.conf` and in a disposable repository file; both halves; read back through dnf itself |
| `el8ssh-multiarch`, `-multiarch-remove`, `-multiarch-mixed` | `zlib.i686`; an architecture not offered; one recipe with `glibc` and `libstdc++` of both architectures |
| `el8ssh-restored` | packages, `dnf.conf` and names as recorded before |

Mixed multiarch, known environment fact (Rocky 8.10, measured): on an older image the installed x86_64 `libstdc++`
(8.5.0-22) is older than the i686 build dnf picks (8.5.0-31); the RPM transaction then fails with file conflicts, and
plain `dnf install` fails in the same way. The group therefore has a **precondition step**: the harness, not Sinter,
upgrades `glibc*`, `libgcc`, `libstdc++` and `zlib` with dnf from the image's own repositories (recorded as preparation;
no repository is added, nothing is downgraded) and proves that the installed x86_64 versions equal the i686 candidates.
Then the mixed install must succeed, re-apply must change nothing and audit must be compliant. If the alignment is not
proven the three multiarch checks are `PRECONDITION_MISSING`: not PASS and not N/A.

Evidence per distribution, as of 2026-12-23:

| Target | Evidence |
|---|---|
| Rocky 8 (8.10) | development checks only, not V1: V0 (W, T, M, U over SSH); Phase 2-D multiarch (the mixed recipe FAILED on the unaligned image, as above); Phase 2-D-R1 (below). This group as a script (corrected 2026-12-23, was "not run"): 16 of 16 PASS, development run |
| Alma 8 (8.10) | development check only, not V1: Phase 2-D-R1 (below). This group as a script (corrected 2026-12-23, was "not run"): 16 of 16 PASS, development run; it includes W, T, M, U and the single `zlib.i686` case, which were NOT VERIFIED before it |
| RHEL 8 | NOT VERIFIED (no template and no subscription available; no template will be made only for this group) |

Runs of the script `el8-ssh-group.sh` (2026-12-23, Phase 2-D-R1; disposable Hyper-V VMs, Rocky 9 controller, development
binary of `58e92d57`; the images are the converted VHDX files whose provenance is not verified, see the correction below):

| Target | Kit commit | PASS | FAIL | SKIP, N/A | Earlier runs, kept |
|---|---|---|---|---|---|
| Rocky Linux 8 | `8f3c993f` | 16 | 0 | 0 | 13 PASS, 3 FAIL; then 14 PASS, 2 FAIL (kit defects, corrected in `04a4d2e8` and `8f3c993f`) |
| AlmaLinux 8 | `8f3c993f` | 16 | 0 | 0 | — |

This is a development result. The formal run of the group with the frozen RC artifact (§6 step 9) is still to be done.

Phase 2-D-R1 development check made before the script ran (2026-12-23, disposable Hyper-V VMs, Rocky 9 controller, so with images whose provenance is
the VHDX case below), the same on Rocky Linux 8.10 and AlmaLinux 8.10: `attr` is absent on both images. `dnf -y upgrade
glibc libgcc libstdc++` from the distribution repositories aligned x86_64 with the available i686 builds (glibc
2.28-251.el8_10.55.1, libgcc and libstdc++ 8.5.0-31.el8_10, on Alma with the suffix `.alma.1`), shown by `rpm -q` of x86_64
being equal to `dnf -q repoquery --latest-limit 1` of i686. Sinter's mixed recipe (glibc and libstdc++, x86_64 and i686) then gave
exit 0 with changes none/changed/none/changed; re-apply changed nothing; audit exit 0, compliant; the product left the
x86_64 versions unchanged. The same runs
covered the missing `attr` (notice, `--require-target-tools`, bootstrap) and the DNF side-effect report: per distribution 12
of 13 checks passed. The failed one (F4-4) expected the word `unknown` for the change of a resource deferred at plan and got
`none` for the directory and `changed` for the file; the plan itself gave the reason and changed nothing. `el8-ssh-group.sh`
judges the reason and the unchanged host, not that word. This paragraph is about separate check scripts, not about
`el8-ssh-group.sh`, whose runs are in the table above.

> Correction (2026-12-23): r0 said that the Rocky 8 template is "checksum-verified only (signature not verified)". That
> is out of date for the **KVM qcow2 template**: it is byte-identical (SHA-256 `e56066c5…a89c14`, 2,065,760,256 bytes) to
> `Rocky-8-GenericCloud-Base-8.10-20240528.0.x86_64.qcow2` in the distribution's official `CHECKSUM` file, and the
> signature of that file verified (`gpgv`, exit 0) with the Rocky Linux 8 key, fingerprint
> `7051C470A929F454CEBE37B715AF5DAC6D745A60`. The **Hyper-V VHDX** of Rocky 8 is a different file made by conversion: its
> SHA-256 is in no official list and its provenance is **not verified**. A run records which one it used
> (`SINTER_EL8_IMAGE_KIND`); a result from one is not evidence about the other.

EL 10: whether the multiarch checks of the matrix (§4.4) apply is decided only by whether an i686 build is available
to dnf there; Sinter has no EL 10 restriction. Out of scope here: version pins in NEVRA form, APT multiarch, DNF 5.

## 6. Remaining steps before the RC (with dependencies)

| # | Step | Needs |
|---|---|---|
| 1 | Merge the Phase 2-D tracks (kit, package side effects, target dependency guidance, docs) into `work/v1.22.0` | each track's self-review |
| 2 | One Linux x86_64 development build of the merged HEAD | 1 |
| 3 | Limited real-host checks of the two product changes and K1-K4 (development record, not V1): Ubuntu 24.04 (apt side effects, attr missing), one EL 9/10 (DNF report, attr missing), EL8 over SSH | 2, VM approval |
| 4 | Implement the V1 group (§4) in the kit with stand-in tests, from the outputs measured in 3 | 3 |
| 5 | Independent audit of Phase 2-D and of the kit group | 1, 4 |
| 6 | Version bump, CHANGELOG, `release/planned-gates.json` for 1.22.0 (the list in §8.5), SC and RC (RELEASE.md steps 1-3) | 5 |
| 7 | Formal Linux gate (step 4) | 6 |
| 8 | Formal build and freeze (steps 5-6) | 7 |
| 9 | V1: 8-target acceptance with the frozen kit + the EL8 SSH group (steps 7-9); formal CT decided | 8, VM approval |
| 10 | Evidence, privacy scan of everything published (RELEASE.md "Publication privacy scan"), human review, publication gates (OpenStack pin moved to `P1`, `publication-history-plan.md`; public images) | 9 |

## 7. Separately tracked items (state read 2026-12-22; not changed here)

| Item | State |
|---|---|
| ADR 0012 external HTTPS API for plugins | corrected 2026-12-23 (Phase 3-B): Stage 1 (check, describe, install; nothing can run) approved, implemented and in the scope of v1.22.0; Stage 2 and later: direction decided, candidate for v1.23.0, no implementation approved ( `external-api-stage2-readiness.md`) |
| AWS / Cloudflare plugins | corrected 2026-12-23 (Phase 3-A): two separate local repositories, format-2 packages checked by the real Core and by local mock contract tests; cannot run; real cloud use not approved |
| MCP external connection OWNER-ACTIONS | open: waits for the Owner's operations |
| Formal CT (MCP) | HOLD / NOT-RUN; the v1.21.x exception is not inherited; a decision is needed before publication |
| Host lock alias / IP | partly fixed in Phase 1 (trailing `.`, `executor.toml` host validation); equivalence of a name and its IP or another alias unresolved (Owner decision OD-1) |

None of these is part of V0 or of the V1 group above.

## 8. Formal V1, fixed in Phase 3-B (2026-12-23)

This section is the plan to run. §§3-5 keep the reasons and the development record.

### 8.1 Targets

| Group | Targets | Counts for |
|---|---|---|
| Matrix, Tier F | Rocky 9, 10; AlmaLinux 9, 10; RHEL 9, 10; Ubuntu 24.04, 26.04: all 154 checks, no profile | the acceptance manifest |
| EL 8 over SSH | Rocky 8, AlmaLinux 8: 16 checks each. RHEL 8 only if a proper template and subscription exist; otherwise it is written as "NOT VERIFIED" in the release notes and the platform page | its own result file, never the matrix |
| Supplement | one EL 9 and one Ubuntu 24.04 VM of the matrix, after the matrix kit | its own record (§8.3) |

EL 8 is a managed host only. The controller binary is neither run nor claimed there.

Tier F is required: this release changes the kit, `acceptance-impact.toml` and shared Core code (RELEASE.md triggers).

### 8.2 The 154 checks per target

`release/acceptance-harness/applicability.json` is the only list of allowed N/A results. "May be N/A" means: only with the
proof line in the raw log; without it the check must pass. 154 is the sum for every target; the collector refuses a
missing line.

| Target | Always must PASS | May be N/A | of these, by nature of the OS | depends on what the VM offers |
|---|---|---|---|---|
| Ubuntu 24.04, 26.04 | 128 | 26 | DNF 16, NetworkManager 3, TuneD 3, RHEL-only sysctl form 1, SELinux boolean 1, EL 10 crypto case 1 | kernel module 1 |
| Rocky, Alma, RHEL 9 | 143 | 11 | APT 5, "no SELinux" case 1, EL 10 crypto case 1 | kernel module 1, second kernel version 1, i686 build of zlib 2 |
| Rocky, Alma, RHEL 10 | 143 | 11 | APT 5, "no SELinux" case 1, no module streams 1 | the same 4 |

Rule against hidden gaps: the V1 report lists every N/A with its proof line, and every check that was PASS on no target
at all. If such a check exists the result is not GO before the Owner has seen it.

### 8.3 Supplement (`v1-supplement.sh`)

Items the Owner named for V1 that the matrix kit does not contain. The script is kept with the records of this phase, not
in the kit: adding ids to the kit would change its manifest for no gain on six of the eight targets.

| Group | Content |
|---|---|
| S-C | public certificate (PEM, DER, no extension), chain, CA, client certificate, public key, SSH public key: plan, apply, content, owner, mode, SELinux label, re-apply, audit, renewal; backup of public material works; private, encrypted and mixed files are still refused, whatever their name; no private key text anywhere |
| S-F | a format-2 plugin is described, installed and verified; `plan`, `apply`, `audit` and `permit` refuse it by name |
| S-R | start with the published previous release, go forward, go back: files stay compliant, format 1 keeps working, the old release refuses format 2 and the new key `accept_risk` by name, can remove the format-2 plugin; then forward again |
| S-A | the third-party author flow, 41 steps (`linux-author-flow.sh`) |

Artifact dependencies and SBOM are checked on the build side (RELEASE.md steps 5-6) and in the matrix (archive members and
digests); `basic-toml` must be absent from `Cargo.lock` and the SBOM.

### 8.4 Where the Owner's focus items are checked

| Item | Where |
|---|---|
| DNF multiarch | `v122-dnf-arch-qualified*`; `el8ssh-multiarch*` |
| Side effects shown | `v122-pkg-side-effect-*`; `el8ssh-side-effect-report` |
| Missing `attr`, convergence in one apply | `v122-target-dep-*`; `el8ssh-target-dep-*` |
| Safety rules and limited allowance | `v122-package-trust-*`, `v122-writable-*`, `v122-crypto-policy*`, `v122-dnf-repository-package-trust-*` |
| Certificates and public keys | S-C |
| Ansible conversion | `v122-ansible-equivalence` |
| Third-party plugin, whole flow | S-A |
| Format 2 cannot run; format 1 unchanged | S-F, S-R |
| Going back to the previous release | S-R |
| Dependencies and SBOM | build steps 5-6, matrix integrity checks |

### 8.5 Gates to enter in `release/planned-gates.json` at the version bump

The file still belongs to 1.21.1. It is replaced together with the version, in step 6.

| Before | Gate |
|---|---|
| rc | feature and platform statements compared with evidence (`selinux_port` absent, format 2 "cannot run", RHEL 8 "not verified", EL 8 "SSH target only") |
| rc | every `release/verify-local.sh` step on Linux x86_64 at the RC, none left out; the two conditions of `basic-toml` and the image check of synthetic test data included |
| rc | dependency advisories without the RUSTSEC-2026-0374 exception |
| publication | V1 §8.1 complete: matrix, EL 8 group, supplement |
| publication | formal CT decided by the Owner; the v1.21.x exception is not inherited |
| publication | privacy scan of every commit, tree, asset and the site (`publication-history-plan.md` §3) |
| publication | the tutorial's commit is part of the published history (`TUTORIAL_REQUIRE_PIN=1`) |
| publication | image checks; new placements approved by the Owner first |

### 8.6 Host

Either local KVM or local Hyper-V, chosen when V1 starts from the reservations, free memory and templates of that day.
One target runs on one of them, not on both. RHEL templates and subscriptions must be confirmed before the reservation.
