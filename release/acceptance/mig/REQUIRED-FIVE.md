# Five plan-required MIG items: acceptance procedure (OD-R2-1, Owner #63, 2026-12-09)

Status: written, not run on any host. Preparation only: no VM was started, no
sinter run against a host, nothing installed. These procedures do not change
any expected value of the plan; where the plan has no rule, that is said and
the reviewer decides against the cited line.

Abbreviations (all under `audit-artifacts/v1.18.0-impl/acceptance-plan/`):
`MIG` = `V1180-FORMAL-ACCEPTANCE-PLAN-ADDENDUM-MIG.md`, `MIG-R1` = `...-MIG-R1.md`,
`MIGCLOSE` = `...-MIGCLOSE.md`, `ACCPREP` = `...-ACCPREP.md`. `design` =
`docs/design/v1.18.0/migration-collect-restore.md`. Line numbers refer to the
files at `work/v1.18.0` e8e428b8 and to the plan files as of 2026-12-09.

The gap these close: ACCPREP :171 ("不足: A1 の深さ 16 / 17、A4 の接続アカウントと uid 0、
A7 のディスク不足、sudo-rs") and ACCPREP :173 ("register の case（A-01）は不足").

## 0. Common rules

- **Builds and environments.** MIG-A1..A9 run only where the measured-environment
  gate admits the environment (MIG-R1 :7-10, :45): a measure-only build
  (ACCPREP §2.2, `--kind measure-only`) before the gate commit, or the RC
  (`--kind formal`) after it. On a build that refuses the environment the
  scripts print the gate refusal and nothing else of the item can be observed:
  record the item NOT VERIFIED for that label (never PASS or N/A, MIG-R1 :10,
  MIGCLOSE :77). Required labels: MIGCLOSE :19-26 (rocky9, rocky10, alma9,
  alma10, ubuntu2404, ubuntu2604 x86_64; rhel per G0-1; aarch64 auxiliary).
  Emulated or ARM64 results never stand for x86_64 (MIGCLOSE :34).
- **Driver.** `mig/run-mig-e2e.sh` in one disposable guest (MIGCLOSE :41,
  :79), strict host-key transport (unchanged `gt_setup`):

      [GT_SSH_CONFIG=<dedicated config, ssh: only>] \
      run-mig-e2e.sh --guest ssh:<alias> | lima:<vm> --guest-known-hosts FILE \
        --binary <guest path of the MASTER sinter> --binary-sha256 <64-hex> \
        --binary-version 'sinter X.Y.Z' --evidence <new dir> \
        --kind measure-only|formal --source-commit <40-hex> --steps <mode>

  Owner #66: the master binary stays outside every directory a step or
  cleanup removes (the driver refuses `/var/tmp/snmige2e-build/...` and the
  other kit paths, exit 2); the driver installs and re-checks the test copy
  `/var/tmp/snmige2e-build/target/debug/sinter` itself. Preparation and step
  failures, exit codes 0/1/2/3/4 and the cleanup rule: header of
  `run-mig-e2e.sh` and `lib/e2e-common.sh`; required guest commands:
  `mig/DEPENDENCIES.md`.

  Modes: `a1`, `a4`, `a7`, `sudors` (setup -> step -> cleanup, like `a0`) and
  `a01` (step only, like `bs`). The driver refuses any `--a11-*` option with
  these modes (exit 2).
- **Output.** Each step prints `EXPECT <case>: <plan text> [<doc:line>]` and
  `OBS <case> ...` lines, never PASS. The exit code of a step is not a verdict.
  The reviewer records each case with `lib/acc_record.py step` (README).
  Synthetic data only (prefixes `snmige`, `snmigea01`); keys, hashes and the
  canary are never printed (counts and yes/no only); the driver's `leak_scan`
  and `YES-LEAK` stop the run with exit 3 (MIGCLOSE :78 fail-fast).
- **Evidence** (per run, in `<evidence>`): `connect.txt`, `env.txt`
  (env-record-mig.sh), `binary.txt` (master and test copy: sha256,
  `--version`, re-check before each step), `scripts.tar.sha256`,
  `scripts.sha256`, `scripts-in-guest.txt`, `01-setup.txt` (with the
  dependency and fixture checks), `<step>.txt` with the wrapper end marker
  `SNMIGE_STEP_END rc=N` and `STEP_RC`, `13-cleanup.txt` (before/after diff),
  `timing.txt`, `driver-result.txt` (`DRIVER_RESULT=<class>`).
- **Duration basis.** No estimate is invented here: the plan's figure is
  40-60 min per OS for the whole MIG E2E (ACCPREP §2.4, file line 88).
  Measure each item from `timing.txt` (`step <name> start` to `step <name>
  rc=`), record it per label, and use the first label's figure for the rest.
  Step time limits in the driver (bounds, not estimates; each above the sum
  of the step's inner sinter timeouts, OD-MEASURE preflight #64): a1 4900 s,
  a4 4000 s, a7 3600 s, sudors 2900 s, a01 8400 s; each sinter call inside a
  step is bounded by `timeout` (600-900 s).
- **End markers (#64 §8).** Each step prints its end marker last (`A1_DONE`,
  `A4_DONE`, `A7_DONE` plus `A7_CLEANUP_STATE=clean`, `SUDORS_DONE`,
  `A01_DONE`). A missing marker (step timeout, lost session, abort) is a
  safety stop: the driver exits 3, skips its cleanup step (the guest script
  may still be running) and the reviewer records the cases of that step
  NOT VERIFIED, never PASS. A `STEP_RC` other than 0 is read the same way
  unless the step printed its marker.
- **Recommended order** per label, one guest, each mode a separate driver run
  with a new evidence directory: `default` (existing) -> `a4` -> `a1` -> `a7`
  -> `a01` -> `sudors` (Ubuntu only). Reason: a4 and a1 change nothing
  outside their own fixtures; a7 needs free RAM and is the only one that
  mounts; a01 runs local applies; sudors creates a second synthetic user. Run
  a7 when no other test uses the guest's memory.

## 1. MIG-A1 depth 16 / 17 (`--steps a1`, `vm/vm-a1-depth.sh`)

| | |
|---|---|
| Basis | MIG :19 (A1 incl. "深さ 16/17"; "期待どおりの終了コード、成果物の内容が inspect の表と一致"); design :151 (depth 17 refuses the root as a whole, exit 4, `depth_exceeded`), :1023 (16 accepted), :801-806 (exit 4 (a): nothing read or published), :1162 |
| Target / applicability | every MIG label (MIGCLOSE :19-26); gate-admitted builds only (§0) |
| Preconditions | `vm-setup.sh` done (driver); `/srv/snmige2e-a1` and `/root/snmige/a1` absent (checked, else exit 3) |
| Steps | trees `deep16` (dirs d1..d16, file at depth 16) and `deep17` (same + file at depth 17; depth = find `%d`); A1-D16 collect deep16 -> inspect with the collection identity -> every path of `find` looked up in the inspect output; A1-D17 collect deep17; A1-D17M both roots in one run |
| Expected | A1-D16: exit 0, artifact published, 0 paths missing from inspect. A1-D17: exit 4, `depth_exceeded`, no artifact, no `.sinter-tmp-*`. A1-D17M: harness expectation exit 4, nothing published (the plan is silent on a mixed run: see "Plan gap"; the reviewer decides) |
| Negative tests | A1-D17, A1-D17M |
| Evidence | `a1-depth.txt` (tree sizes, outputs, inspect table and JSON head, OBS lines) |
| Cleanup | trap removes both trees and the artifacts; driver cleanup step afterwards |
| PASS | all three cases as expected and no leak stop |
| FAIL | any other exit code, a published artifact for D17/D17M, a path missing from the inspect table |
| NOT VERIFIED | gate refusal, timeout, setup not done |
| Plan gap | the plan has no rule for a run mixing a valid root and a depth-17 root (A1-D17M): reviewer decides against design :151, :801-806 |

## 2. MIG-A4 account checks (`--steps a4`, `vm/vm-a4-accounts.sh`)

| | |
|---|---|
| Basis | MIG :22 ("接続アカウント・`--sudo` の呼び出し元・uid 0 は plan で拒否"); design :462-489 (§7.3 RH-1 (a)-(d), fixed message, no override), :1165 (shadow fields before = after) |
| Target / applicability | every MIG label. The RH-1 decision (src/accounts.rs:1899) runs before the measured-OS precondition (:1908), so it may be observable on an unmeasured build too; the plan still counts A4 only on gate-admitted builds (MIG-R1 :45) |
| Preconditions | setup done (`snmigesu`, ctl key); drop-in `/etc/sudoers.d/91-snmige-e2e` absent (checked) |
| Steps | synthetic hash encrypted to the test recipient at once; recipe `user` with `password_hash` + `password_locked: true`; **plan only**: A4-UID0 (root login, user root), A4-CONN (login `snmigesu` without `--sudo`, user `snmigesu`), A4-SUDO (login `snmigesu --sudo`, text and JSON), A4-SUDO-UID0 (`--sudo`, user root), A4-CTRL (root login, user `snmigeu3`, harness control) |
| Expected | each of the four: plan refused (exit 4), the fixed message, reason `uid 0` / `the connection account`; A4-CTRL: no RH-1 message; shadow file and the root, `snmigesu`, `snmigeu3` records unchanged |
| Negative tests | the four refusals; A4-CTRL shows the refusal is specific |
| Safety | apply is never run (a wrongly admitted apply would expire root or the connection account) |
| Evidence | `a4-accounts.txt` |
| Cleanup | trap removes the drop-in (visudo -c recorded) and the recipe directory |
| PASS | the four refusals with the fixed message, A4-CTRL not refused by RH-1, all records unchanged |
| FAIL | a fence change admitted for any of the three accounts, any shadow change |
| NOT VERIFIED | gate refusal, timeout; A4-CONN refused earlier for another reason (an unprivileged login may not read shadow): record the observed reason, reviewer decides against design :474 |
| Not covered | another name with the connection account's uid, a second uid 0 name, (d) undeterminable: unit tests only (src/accounts.rs:2534-2580); listed in design :1165 but not in MIG :22 |

## 3. MIG-A7 disk full (`--steps a7`, `vm/vm-a7-diskfull.sh`)

| | |
|---|---|
| Basis | MIG :25 ("ディスク容量不足" -> "失敗し、何も公開しない（exit 5）、平文の一時ファイルなし"); design :687-688 (free-space rule, exit 5 before any read), :689-691 (ENOSPC aborts), :699-701 (temp removed, nothing published), :810-816 (exit 5 collection / restore-recipe), :1439 (MEDIUM-1) |
| Target / applicability | every MIG label; gate-admitted builds |
| Isolation | two tmpfs (`size=8m`, `size=96m`, source `snmige-a7`) mounted by the step on its own new directories under `/var/tmp`; before every fill `verify_iso` checks source, type, target, size and that `<mount>/out` resolves to the mount, else nothing is written (unit-tested with stubs). The guest root fs and the host are never filled. Requires MemAvailable >= 384 MiB (else exit 3) |
| Where the product writes | the ciphertext temp file and the artifact are created in the directory of `--secrets-output` (src/securefile.rs:272-289, :306-327); restore-recipe writes under `--output-dir`. Both are put on the tmpfs |
| Steps | A7-DF1 output on 8 MiB (free-space rule); A7-DF0 control, same collection on the empty 96 MiB fs; A7-DF2 the 96 MiB fs filled to 4 MiB free while discover waits at its confirmation prompt (free-space check runs before the prompt, src/collect.rs:1999, :2022), then confirmed; A7-DF3 restore-recipe of the DF0 artifact into a full 8 MiB fs |
| Expected | DF1, DF2, DF3: exit 5, no `.age`/sidecar/`.sinter-tmp-*` (DF3: no `restore.yaml`, no staging left), canary found in 0 files (tmpfs, new files in /tmp and /var/tmp); DF0: exit 0 |
| Limitation | a small fs alone only reaches the pre-check (64 MiB margin); the in-write ENOSPC path depends on the check-before-prompt order read from the code. The older design S-10 (discover-enroll-and-secrets.md :1198) puts the image on the controller's external SSD; here the controller is the guest |
| Evidence | `a7-diskfull.txt` (isolation lines, listings, feeder log, OBS lines) |
| Cleanup / safety stop (M-01, Owner #64) | the trap touches only the tmpfs this step mounted and can identify (source `snmige-a7`, type, target, root-owned directory, owner token written at mount time); it first scans `/proc` read-only for processes whose cwd, root or open files are under the mounts or that run the product binary (nothing is signalled); then a plain `umount` with one retry, never a lazy umount; then `rmdir`; then it checks that no `snmige-a7` mount and no mount directory is left. Only then `A7_CLEANUP_STATE=clean` (the work directory with the kept control ciphertext is removed). Anything left or not checkable (umount failed, still mounted, in use, product still running, `/proc` unreadable, foreign or unidentified mount, directory not removable) prints `A7_SAFETY_STOP: <reason>` and `A7_CLEANUP_STATE=SAFETY-STOP`, keeps the mounts, the work directory and the evidence, and exits 3. The driver cleans up only after `A7_CLEANUP_STATE=clean`; without it (safety stop, step timeout, lost session) it records SAFETY and skips its cleanup step. Unit-tested: `mig/test_a7_safety.py` |
| Scan state and work directory (MEDIUM-01/02, Owner #65) | the `/proc` scan has an explicit result `ok` / `unreadable` (no `/proc` or no process entry) / `incomplete` (a live process whose cwd, root, exe or fd list cannot be read, listed by PID); a process that exits during the scan (its entry vanishes), a zombie and a kernel thread (PF_KTHREAD) do not count as unchecked. Unless the result is `ok` with no user, no `umount` and no `rmdir` runs at all (SAFETY-STOP, exit 3). The work directory `/root/snmige/a7` is removed only when it is the one this run created (real directory, root-owned, owner token) and only after every mount check passed; the `rm` exit status is checked and its absence verified afterwards; a failed, partial or unverifiable removal is SAFETY-STOP / exit 3 (no forced or wider removal, no permission change) |
| Console recovery (after a safety stop) | on the guest console as root: read `a7-diskfull.txt` (the reasons); `findmnt -S snmige-a7`; for each listed mount check `ls -l /proc/*/cwd /proc/*/fd 2>/dev/null` for users and stop only test-owned processes by PID after checking their executable; `umount /var/tmp/snmige-a7-small /var/tmp/snmige-a7-big`; `rmdir` both; `rm -rf /root/snmige/a7`; then run `--steps a7` again with a new evidence directory or record NOT VERIFIED. Never a lazy umount as proof of recovery |
| Fill outcome | `fill` reports `FILL-OK` only when the free space reached the target (≤ leave + 1 MiB; exactly 0 for the full 8 MiB fs) after the isolation is re-checked; `FILL-FAILED` / `FILL-NOT-REACHED` make DF2 / DF3 `NOT-RUN` (never an ENOSPC result); an isolation failure is a safety stop (exit 3) |
| PASS | DF1/DF2/DF3 as expected, DF0 exit 0, `FILL-OK` for DF2 and DF3, `A7_CLEANUP_STATE=clean` |
| FAIL | a published artifact or recipe, a temp/staging file left, canary hits > 0, any write outside the tmpfs |
| NOT VERIFIED | gate refusal; DF0 not exit 0 (harness invalid: DF2/DF3 not judged); feeder `PROMPT-NOT-SEEN`; `FILL-FAILED` / `FILL-NOT-REACHED`; DF2 or DF3 `NOT-RUN`; a safety stop (cleanup not verified) |

## 4. sudo-rs (`--steps sudors`, `vm/vm-sudors.sh`, Ubuntu only)

| | |
|---|---|
| Basis | MIGCLOSE :23 (ubuntu2404: record sudo 1.9 or sudo-rs), :24 (ubuntu2604: sudo-rs recording check measured); MIG-R1 :24 (sudo-rs refused by the recording check as unmeasured), :36, :38; MIG :26 (A8); design :277-283 (§5.5: on 26.04 a `--sudo` secret run refuses, exit 3; "a root login is the alternative"), :297, :526-529, :1304-1307 |
| Target / applicability | ubuntu2604 (full), ubuntu2404 (record; SR-02..05 still run as A8-style observations). EL: the step refuses (exit 3, not applicable; sudo 1.9 is `vm-r3-01-recording.sh`). Product rule: the refusal is decided by os-release (ID=ubuntu, VERSION_ID 26*, src/collect.rs:1704), not by the installed binary; the measured-environment gate runs first |
| Steps | SR-00 environment: os-release, arch, `sudo --version`, `/usr/bin/sudo` target, alternatives (`update-alternatives --display sudo/visudo`), owning package, `sudo`/`sudo-rs` package states, sudo.conf Plugin lines; SR-01 preview probe -> gate admitted or refused; SR-02 root login collection; SR-03 `--sudo` with a NOPASSWD drop-in, raw `sudo -n -l` recorded; SR-04 same with `Defaults log_output` only if visudo accepts it; SR-05 synthetic user `snmigesx`: `sudo -n true` before and after `chage -E 1` (setpriv, no sinter) |
| Expected | SR-01 is classified (Owner #65 LOW-01): ADMITTED only with `SINTER_EXIT=0`, wrapper rc 0 and the preview listing the included path; REFUSED only with exit 4 and the gate text ("collection is refused (preview and encrypted alike): ... has not been measured for this feature" or "... could not be determined"); anything else (other error, timeout, no end line) is UNKNOWN = NOT VERIFIED, never read as admitted. gate refused: SR-01..04 show the gate refusal (exit 4) = the observation (MIG-R1 :10, :24); gate admitted on 26.04: SR-02 exit 0, SR-03/SR-04 exit 3 with the sudo-rs message, nothing read; 24.04: as A8 (0, or 3 if undeterminable) |
| Evidence | `sudors.txt` |
| Cleanup | trap removes both drop-ins (visudo -c recorded), `snmigesx` and its group, the work directory |
| PASS (26.04) | SR-00 recorded; on an admitting build SR-02 exit 0 and SR-03 refused exit 3 with nothing read |
| FAIL | a `--sudo` secret read on 26.04 admitted; an artifact from SR-03/SR-04 |
| NOT VERIFIED | not run; gate refusal (record as gate operation check, MIG-R1 :10) |
| Plan gaps | SR-04 (sudo-rs with `log_output`) and SR-05 (PAM account under sudo-rs) have no pass rule in the plan: reviewer decides against MIG-R1 :36, :38 and design :526-529. sudo-rs on 24.04 (if installed) is parsed as sudo 1.9 by the product: no plan rule, reviewer decides against MIG-R1 :36 |

## 5. A-01 backup register case (`--steps a01`, `vm/vm-a01-register.sh`)

| | |
|---|---|
| Basis | MIG-R1 :103 (A-01), :98 (exit 2 `backup_covers_secret`, no store, nothing copied/read/changed; first apply with the secret present or absent; text, JSON, `--verbose`; no secret value or path in the output), :105 (validate warns, exit 0), :106; MIGCLOSE :57 (each MIG label and aarch64) |
| Target / applicability | every MIG label and aarch64. Not gated by COLLECT_MEASURED (backup refusal does not read `measured_env`, ACCPREP §2.1 line 46) |
| Preconditions | `/root/snmigea01`, `/srv/snmigea01` absent (checked); backup store listing taken before |
| Steps | recipes from the audit reproduction (AUDIT-MIGBS.md:52) and src/restore_engine_tests.rs:495-523: sensitive `command` (`/usr/bin/touch <marker>`, `register: g`) -> non-sensitive `file` `/srv/snmigea01/app/k` with `{{ registers.g.stdout }}` (A01-REG) or `{{ resources.gen.changed }}` (A01-RES), `backup.paths: [/srv/snmigea01/app]`; A01-V validate; plan and apply, text/JSON/`--verbose`; A01-EXIST the same with `k` already holding a synthetic canary; A01-CTRL non-sensitive producer (harness control) |
| Expected | A01-V exit 0 with the warning; REG/RES/EXIST: exit 2, `backup_covers_secret`, marker absent (producer not run), `k` not created / unchanged, 0 new backup run dirs, secret path count 0, no canary; A01-CTRL: exit 0, backup taken |
| Evidence | `a01-register.txt` |
| Cleanup | trap removes new backup run dirs only (listing diff), `/root/.sinter` and `/var/lib/sinter` only if absent before, the work and data directories |
| PASS | every refusal case as expected, control not refused |
| FAIL | any apply/plan admitted, a store created, the marker present, `k` changed, the secret path or canary in the output |
| NOT VERIFIED | not run, timeout |
| Plan gap | the secret-path rule of :98 is checked as "the path `/srv/snmigea01/app/k` does not appear"; the backup path itself may appear (AUDIT-MIGBS.md:91) |

## 6. Recovery

Every step removes its own fixtures in an EXIT trap and the driver then runs
`vm-r3-13-cleanup.sh` (a01: its own trap only) whose before/after diff is
the cleanup evidence. If a step is killed by the driver's time limit, run
the same mode's cleanup by hand on the guest console (the trap texts list
what to remove), then discard the guest (MIGCLOSE :78-79).
