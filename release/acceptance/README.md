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
| `lib/acceptance_summary.py` | v1.18.1 L-89-1: the overall verdict of a multi-target run from its per-target rows (`label tier start seconds driver_rc final sums`, plus not-started and N/A targets): `ALL-PASS` 0, `FAIL` 1, `PARTIAL-PASS` 2, `INDETERMINATE` 3 (inconsistent row, recovery marker), `NOT-RUN` 4. A partial run is never `ALL-PASS`. P2-M01/L01/L02: `--orchestrator-rc` records the orchestrator's own exit status and reconciles it with the rows (an abnormal end is `INDETERMINATE`, a `FAIL` stays `FAIL`); a malformed, repeated or unexpected not-started row is `INDETERMINATE`; with `--json` the summary line is printed only after the JSON is saved (temporary file, synced, linked; never overwritten), else `INDETERMINATE` `json=failed`. A host-specific orchestrator (kept outside the repository) runs it once from its EXIT trap and exits with its code, or 3 when the summary line, code and JSON disagree. Tests: `python3 -m unittest discover -s lib` |
| `lib/acceptance_seal.py` | v1.18.1 P6A-M01: the result seal of one orchestrator run. `write` (the orchestrator's last step) checks that the JSON verdict and exit, the single `ACCEPTANCE-SUMMARY ... json=saved` line, the two-line exit record and the final `ORCHESTRATOR-EXIT` log line agree, then writes `RESULT-SEAL.json` (the run, its verdict and exit, the SHA-256 of every file of the run directory; temporary file, synced, linked, never overwritten, read back). `verify --require-verdict ALL-PASS` is what formal adoption runs: a run without a seal that verifies, a changed, added or removed file, a seal of another run or records that disagree are refused (exit 3). An ALL-PASS JSON alone is never adopted. Tests: `python3 -m unittest discover -s lib` |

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
  key, crypt hash) and exits 3. Since Owner #66 both drivers also stop
  before the first step when a preparation check fails, and after any step
  that exits non-zero, times out, loses its session, misses its end marker
  or could not run a command (rc 126/127, "command not found"); exit 1
  HARNESS_FAILURE, 3 SAFETY-STOP, 4 ENVIRONMENT_FAILURE (`lib/e2e-common.sh`). It cannot detect a refusal that should have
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
   changes nothing else that may be built into the binary or take part in a
   release (deny by default: only tests, docs, `release/acceptance/` and
   top-level Markdown are allowed, and listed for the auditor; the rest of
   `release/`, `.github/` and `submission/` are refused, R2-1). (b) Any product change between the measured base and the gate
   commit's parent — for example the refusal message in `src/accounts.rs`
   that names "Rocky Linux 10 aarch64", which must be updated in its own
   commit, never in the gate commit — is audited as not affecting MIG
   (list it with `git diff --name-only <base> <gate-commit>^`; the checker
   is not used for this range because it always refuses a range that adds
   no tuple).
   (c) The RC built from it is measured again on that environment
   (`--kind formal`).

## Transport (OD-PREP-R1; one contract since OD-PREP-R2)

Both drivers use `lib/guest-transport.sh` with the same contract for
`--guest ssh:<alias>` and `--guest lima:<vm>`, for every command, copy and
fetch: `--guest-known-hosts FILE` holds only the host key read on the guest's
console (lines `<alias> <type> <base64>`, alias `lima-<vm>` or the ssh alias);
the command line forces `StrictHostKeyChecking=yes`, that file as the only
`UserKnownHostsFile`, `GlobalKnownHostsFile=/dev/null`,
`KnownHostsCommand=none`, `HostKeyAlias`, `UpdateHostKeys=no`,
`VerifyHostKeyDNS=no`, `CheckHostIP=no` and `ControlMaster=no`,
`ControlPath=none`, `ControlPersist=no` (no reuse of a multiplexed
connection). `ssh -G` re-reads the final options and the run is refused
before any connection unless all hold. Only a direct connection is allowed:
a resolved `ProxyCommand` or `ProxyJump` refuses the run (OD-MEASURE M-02),
and `ssh:<alias>` must be defined in a dedicated config file passed in
`GT_SSH_CONFIG`. Neither the user's ssh configuration
nor Lima's files are changed (Lima's generated config, which turns the check
off, is overridden; `limactl shell` / `limactl copy` are not used). Tested
without connecting: `lib/test_guest_transport.py`; the real-connection checks
(right key, unknown key, different key) are OD-MEASURE items
(`OD-MEASURE-HANDOFF.md`).

## Coverage (status at 93dfe2c7; OD-PREP rows updated 2026-12-09, OD-PREP-R1 rows updated 2026-12-09; not yet run on any host)

| Item | Script | Status |
|---|---|---|
| MIG-A1..A9, A12, host keys, residue, sudo I/O | `mig/vm/*` (default steps) | exists (Rocky 10 aarch64 measured); A1 depth 16/17 `vm-a1-depth.sh` (`--steps a1`), A4 account refusals `vm-a4-accounts.sh` (`--steps a4`, plan only), A7 disk full `vm-a7-diskfull.sh` (`--steps a7`, on its own size-limited tmpfs, never the guest root fs), sudo-rs `vm-sudors.sh` (`--steps sudors`, Ubuntu; records the real sudo first): written (OD-R2-1, Owner #63), not run; procedure `mig/REQUIRED-FIVE.md`; tests `mig/test_required_five.py` |
| MIG-A0 (refusal on unmeasured environments) | `mig/vm/vm-a0-refusal.sh` (`--steps a0`, release build) | written (OD-PREP), not run; recorded as a gate operation check (ADDENDUM-MIG-R1 :10) |
| MIG-A10 (tunnel) | — (no dedicated real-host test, OD-R2-2) | existing unit/boundary tests re-run on the RC commit + CT Stage 2 as supplementary evidence; mapping and the parts that stay NOT VERIFIED (A10-1 operate names, A10-3 secret-reference refusal, A10-6 kit smoke): plan addendum ODPREP-R2 §2 |
| MIG-A11 (rebuilt host, different host key) | `vm-r1-cases.sh` R1-07 (same host) + `mig/vm/vm-a11-{a,b,c}.sh` (`--steps a11-a/-b/-c --a11-transfer DIR --a11-console-fp SHA256:...`) | written (OD-PREP), remediated (OD-PREP-R1), not run; three guest states built serially by the operator. a11-b needs `--a11-console-ready` (independent console recovery path checked first); the rebuilt host's own keys are backed up and verified before any overwrite, every restore is checked (sha256, owner, mode, SELinux context, key pair, `sshd -t`, restart, strict pinned reconnect), any failure stops with exit 3, keeps the backup and skips cleanup (`mig/A11-RECOVERY.md`); `--allow-overwrite` only on this disposable guest, the refusal without it (B-0) is kept; recovery logic tested by `mig/test_a11_recovery.py` |
| Backup refusal (#8) | `mig/vm/vm-bs-e2e.sh` (`--steps bs`) | exists (Rocky 10 aarch64); register case (A-01) `vm-a01-register.sh` (`--steps a01`): written (OD-R2-1), not run |
| `--selinux-relabel` | `mig/vm/vm-relabel.sh` (`--steps relabel`, measure-only build) | written (OD-PREP), not run; EL only, Ubuntu recorded N/A with the reason; the plan gives no numeric pass rule (observations compared with the design by the reviewer) |
| SIGKILL residue | `mig/vm/vm-sigkill.sh` (`--steps sigkill`, measure-only build) | written (OD-PREP), remediated (OD-PREP-R1), not run; residue compared with the documentation (MIGCLOSE :59); the kill point is a documented choice for the audit. Only the test's own process (PID + start time + exe, descendants only) is killed, re-checked before the kill; outcome lines KILLED / NOT-REACHED / EXITED-BEFORE-KILL / IDENTITY-MISMATCH / TIMEOUT / NOT-RUN (never PASS; the reviewer judges KILLED cases only); every wait bounded (~345 s per case); residue listed before removal; `mig/test_sigkill_lib.py` (the /proc readers are skipped on macOS) |
| Ubuntu branch of `mig/vm/*` | OS helper in `mig/vm/lib.sh` + 8 step scripts | written (OD-PREP), not run on Ubuntu; expected values unchanged (ADDENDUM-ACCPREP :87) |
| Environment record | `mig/env-record-mig.sh` | exists (not yet run on a guest; the driver runs it as root) |
| LOW-3 L1..L14 | `checks/low3/run-low3.sh` + `checks/low3/guest/*` (see `checks/low3/README.md`) | written (OD-PREP), remediated (OD-PREP-R1), not run; tests `python3 -m unittest discover -s checks/low3`; L3 and L5 expectations corrected by plan addendum ODPREP-R1 (L3: exit 2 `approval_vars_mismatch` before contact, approval unused; L5: reboot before apply vs boot change inside apply, the latter unit tests only) |
| L15 smoke | `release/tunnel-smoke/` | exists |
| NB-1 | kit 14 `acceptance-target.sh` | exists |
| C-1 / C-2 | gate branch adapter | C-1 partial; C-2 (b) committed locally on the local-gate branch (8e403ab2), rendered diff byte-identical to the audited one; not applied to the shared adapter or the Windows host |
| CT-1..CT-14 | `checks/ct/` | recipe, restore generator and state comparison exist; ChatGPT steps are manual |

Scripts marked missing are written and audited before the run that needs
them; their expected values come from the acceptance plan, never from what the
current product happens to do.
