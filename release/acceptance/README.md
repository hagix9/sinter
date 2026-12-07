# v1.18.0 acceptance scripts (MIG and auxiliary checks)

Scripts used by the v1.18.0 formal acceptance plan for the checks that kit 14
(`release/acceptance-harness/`) does not contain. They are versioned so that a
run can name the commit and the SHA-256 of every script it used. Nothing here
runs on its own: each run needs the Owner's approval of its environment, and
this directory adds no CLI option, environment variable or configuration key
to Sinter.

| Path | What |
|---|---|
| `lib/acc_record.py` | One run record per run (`record.json`): run_id, kind, source commit, artifact SHA-256, script SHA-256s, OS / VERSION_ID / arch / virtualisation, start and end, steps with expected and actual values and a verdict, secret-residue result, cleanup result; `record.sha256` written at finish. `check` recomputes the verdict, verifies the sidecar and refuses an artifact name that disagrees with the kind. Tests: `python3 -m unittest discover -s lib` |
| `mig/vm/*.sh` | MIG real-host steps, root inside one disposable guest, synthetic data only. Copied verbatim from the MIG-R1 and MIG-BACKUP-SAFETY evidence; origin and SHA-256 in `mig/vm/PROVENANCE.txt` |
| `mig/run-mig-e2e.sh` | Driver: copies the steps into the guest (Lima or SSH with strict host-key checking), runs them, keeps every log |
| `mig/env-record-mig.sh` | Guest record: OS, arch, kernel, SELinux, package versions, sudo vs sudo-rs, GNU coreutils vs uutils |
| `mig/prepare-measure-source.sh`, `mig/check-measure-patch.py` | Measure-only source for ONE unmeasured environment (see below). Tests: `python3 -m unittest discover -s mig` |
| `checks/ct/` | ChatGPT -> Secure MCP Tunnel -> Sinter chrony pilot: recipe, restore-recipe generator, state record and comparison, configuration samples |
| `checks/check-docs-links.py` | Offline internal link and anchor check of a built docs-site |

## Verdicts

`PASS` (every expected value observed), `FAIL` (a value differs: a product or
harness defect, new candidate), `N/A` (out of scope by design, with the reason
recorded), `NOT VERIFIED` (not run or could not run; never reported as PASS or
N/A), `INFRA_FAILURE` (the environment failed; rerun that target only, keep the
record). A step's exit code alone is not a verdict: the reviewer compares the
log with the expected values of the plan and records the step with
`acc_record.py step`. Safety stops happen at two points:

- at run time, `run-mig-e2e.sh` stops after the step whose log contains
  `YES-LEAK` (bs steps) or secret-like text (private-key header, age secret
  key, crypt hash) and exits 3. It cannot detect a refusal that should have
  happened but did not, nor a leak reported only as a count or file name:
  those are judged from the log;
- at record time, a safety step recorded as FAIL (`acc_record.py step
  --safety`) exits 3 and no further step is accepted.

A run stopped for a secret keeps its evidence directory out of any upload or
report until the Owner has reviewed it.

## Kinds of run

- `formal`: the frozen RC artifact. Only these records count as formal
  acceptance (`acc_record.py check --formal --rc-sha256 <RC sha256>`, which
  also refuses an artifact whose digest is not the RC's).
- `pre-rc`: a candidate before the RC (for example the Tunnel pilot). Its
  results are not carried over to the RC.
- `measure-only`: an isolated build that admits one environment the release
  build refuses. Never published, never release evidence.

## Measuring an environment the gate refuses (MIG)

Release builds refuse MIG secret collection and the expiry fence on every
environment that is not in `COLLECT_MEASURED` (`src/collect.rs`) and
`FENCE_MEASURED_OS` (`src/accounts.rs`). To measure a new one without
widening any release build:

1. `prepare-measure-source.sh <repo> <base-commit> <id> <major> <arch> <out>`
   exports the base commit with `git archive` (no branch, worktree or commit),
   adds the one tuple to both lists, and refuses unless the exported tree and
   the changed tree differ ONLY by that tuple appended at the end of both lists
   (`check-measure-patch.py trees`: every other file is compared byte for
   byte, new and removed files are refused). It records the patch SHA-256 and
   the SHA-256 of every source file. `<id>` is the os-release `ID`: `rocky`,
   `almalinux`, `ubuntu`, `rhel` (not `alma`).
2. The builder guest of the target OS/arch builds `<out>/src`; the binary is
   named `sinter-MEASURE-ONLY-<id><major>-<arch>` and recorded with
   `--kind measure-only`. It stays inside the test guests.
3. `run-mig-e2e.sh` runs the MIG steps with it. Only an environment whose
   every required item passes may be added to the two lists, by a normal
   commit carrying the evidence (ADDENDUM-MIG-R1 §3), audited, before the RC.
4. Equivalence: (a) `check-measure-patch.py git <repo> <gate-commit>^ <gate-commit> <id> <major> <arch>`
   refuses unless the gate commit adds exactly that tuple to the two lists and
   changes nothing else that may be built into the binary (deny by default:
   only tests, docs, release scripts and top-level Markdown are allowed, and
   listed for the auditor). (b) Any product change between the measured base and the gate
   commit's parent — for example the refusal message in `src/accounts.rs`
   that names "Rocky Linux 10 aarch64", which must be updated in its own
   commit, never in the gate commit — is audited as not affecting MIG
   (list it with `git diff --name-only <base> <gate-commit>^`; the checker
   is not used for this range because it always refuses a range that adds
   no tuple).
   (c) The RC built from it is measured again on that environment
   (`--kind formal`).

## Coverage (status at 93dfe2c7)

| Item | Script | Status |
|---|---|---|
| MIG-A1..A9, A12, host keys, residue, sudo I/O | `mig/vm/*` (default steps) | exists (Rocky 10 aarch64 measured); A1 depth 16/17, A4 account checks, A7 disk full, sudo-rs: missing |
| MIG-A0 (refusal on unmeasured environments) | — | missing: run `discover --secrets preview` on a release build in each guest and expect the "has not been measured" refusal with no command run |
| MIG-A10 (tunnel) | — | missing: tool list must not contain MIG tools (CT-3 covers it on the pilot) |
| MIG-A11 (rebuilt host, different host key) | `vm-r1-cases.sh` R1-07 (same host only) | partial: apply on the rebuilt guest and refusal on a third guest missing |
| Backup refusal (#8) | `mig/vm/vm-bs-e2e.sh` (`--steps bs`) | exists (Rocky 10 aarch64); register case (A-01) missing |
| `--selinux-relabel` | — | missing |
| SIGKILL residue | — | missing |
| Environment record | `mig/env-record-mig.sh` | exists (not yet run on a guest; the driver runs it as root) |
| LOW-3 L1..L14 | — | missing (unit tests only) |
| L15 smoke | `release/tunnel-smoke/` | exists |
| NB-1 | kit 14 `acceptance-target.sh` | exists |
| C-1 / C-2 | gate branch adapter | C-1 partial, C-2 (b) commit missing |
| CT-1..CT-14 | `checks/ct/` | recipe, restore generator and state comparison exist; ChatGPT steps are manual |

Scripts marked missing are written and audited before the run that needs
them; their expected values come from the acceptance plan, never from what the
current product happens to do.
