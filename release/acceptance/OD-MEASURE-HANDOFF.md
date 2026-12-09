# OD-MEASURE hand-over (prepared in OD-PREP-R2, Owner #63; nothing here has been run)

OD-MEASURE starts only after two things:

- the independent re-audit of OD-PREP-R2 is GO;
- the Owner has approved the OD-MEASURE start.

This file collects what the run needs. The authoritative definitions are the
formal acceptance plan and its addenda:

- MIG, MIG-R1, MIGCLOSE, ACCPREP §2.4 and §6, ODPREP-R1, ODPREP-R2.

Where this file and the plan differ, the plan wins.

## 1. Infrastructure (existing only; no new kind of environment)

| Use | Environment | Plan |
|---|---|---|
| Six OS MIG measurement (pre-RC, `--kind measure-only`) | Shared Windows host, Hyper-V, disposable x86_64 guests: `rocky9`, `rocky10`, `alma9`, `alma10`, `ubuntu2404`, `ubuntu2604` | MIGCLOSE :19-24, ACCPREP §2.4 |
| aarch64 auxiliary (not release evidence) | Lima `rocky10-build` (vz, Rocky 10.2 aarch64), only if the Owner names it | MIGCLOSE :26 |
| RHEL 9 / 10 | NOT-RUN (option A, ODPREP-R2 §3) | — |

- **Cost.** 0 USD. No cloud, no paid API; ACCPREP :88 gives 0 USD. Any
  step that would incur a charge is stopped.
- **Build.** The measurement-only build follows the R2-1 rule
  (`release/acceptance/mig/check-measure-patch.py`). Record whether each run
  used a fresh build or a verified reused artifact, with SHA-256 and
  provenance.

## 2. Order of runs per OS (serial, one guest at a time)

1. `--steps default`. This is the existing E2E: setup, recording, collect,
   inspect, rr, plan/apply, conflict, host keys, R1 cases, residue, sudo I/O,
   cleanup.
2. The five required items (OD-R2-1, `mig/REQUIRED-FIVE.md`), in this order:
   - `--steps a4` (plan-only refusals)
   - `--steps a1`
   - `--steps a7` (own tmpfs; needs MemAvailable ≥ 384 MiB)
   - `--steps a01`
   - `--steps sudors` (Ubuntu labels; it records the real sudo / sudo-rs
     first)
3. The remaining written steps:
   - `--steps bs`, `a0`, `relabel`, `sigkill`
   - `a11-a` → `a11-b` → `a11-c`. These are three serial guest states; see
     §5.
4. LOW-3: `checks/low3/run-low3.sh`. Use the labels the plan names, and L5
   only with `--allow-reboot`.

Every run uses a new evidence directory, which is never overwritten. Verdicts
are recorded by the reviewer with `lib/acc_record.py`; no script prints PASS.

## 3. Linux-only unit tests not run on macOS (run first on the first Linux guest)

Run them on the first suitable Linux guest of the run, before any MIG step.
No VM is created just for these.

```
cd release/acceptance && python3 -m unittest mig.test_sigkill_lib -v
```

- **Expected.** The 13 `LinuxProcReaders` tests are executed, not skipped.
  On macOS they are skipped because there is no `/proc`.
- **Result rules.**
  - Any failure → sigkill step NOT run; fail-fast for that step.
  - If they are skipped on Linux, the result is NOT VERIFIED, not PASS.

## 4. Transport checks on the real connection (T-1..T-4)

The transport contract is tested without a connection by
`lib/test_guest_transport.py`. These four checks need a real server. Run them
once per environment kind (Hyper-V ssh alias, Lima if used) before the first
step, and save the output in the evidence directory.

| Check | How | Expected |
|---|---|---|
| T-1 right key | `--guest-known-hosts` built from the fingerprint read on the guest console; driver start | Connects; `ssh -G` options recorded in the driver output |
| T-2 unknown key | Known-hosts file whose only line is for another alias | Refused by `gt_setup` before connecting (exit 2) |
| T-3 different key | Line for the right alias with a different (synthetic) key | ssh fails host key verification; no command runs; driver exit ≠ 0 |
| T-4 multiplexing | User alias with `ControlMaster auto` / `ControlPath` set and a master already open | `ssh -G` shows `controlmaster false`; no reuse (the master's socket is not used: `-O check` is not consulted, a new connection authenticates) |

- **Never disable host key checking.** A failure stops the run for that
  environment.
- **Hyper-V guests and `--guest ssh:<alias>`.** Use an alias in a dedicated
  config passed with `GT_SSH_CONFIG` (required; the driver refuses without
  it). The user's own `~/.ssh/config` and WebCodex connections are not edited.
- **Direct connection only (M-02, Owner #64).** No ProxyJump and no
  ProxyCommand in this OD-MEASURE: `gt_setup` refuses the run when `ssh -G`
  shows either. The dedicated config holds only the guest alias (HostName,
  Port, User, IdentityFile); host key options come from the driver's command
  line.

## 5. A11 conditions

- **Before `--steps a11-b`:**
  - log in as root on the guest console (Hyper-V console);
  - read the fingerprints there;
  - only then pass `--a11-console-ready`.
- **States and operator actions:** `mig/A11-RECOVERY.md`.
  - Any `A11_HOSTKEY_STATE` other than `clean` (exit 3) stops the run.
  - Cleanup is skipped, the backup at `/var/lib/snmige-a11-hostkey-backup` is
    kept, and recovery is done on the console.
- **Target.** Only a disposable guest (`--allow-overwrite` is used there and
  nowhere else).

## 6. Timing

Each driver writes `timing.txt` with UTC start/end per step, and
`acc_record.py` records times per stage.

- **Estimate.** 40-60 min per OS, 4-6 h serial for six OS (ACCPREP :88). The
  five added items are not separately estimated in the plan; their real
  duration is taken from `timing.txt`.
- **Long steps.** Check progress about every 10 min (local policy): CPU, the
  current step and log growth. Do not judge by elapsed time alone. 10-15 min
  without progress is an investigation trigger, not an automatic kill.

## 7. Fail-fast and safety stop

| Condition | Action |
|---|---|
| Secret-like text in any step output (`leak_scan`, `YES-LEAK`) | Stop the run (exit 3); keep evidence; report |
| `A11_HOSTKEY_STATE` ≠ clean | Stop; no cleanup; console recovery |
| `SIGKILL_PROC_STATE` ≠ clean (TIMEOUT / STOP-IMPOSSIBLE / leftovers) | Stop; no cleanup (the driver skips it); fixtures kept; list the remaining processes |
| A7 isolation check failed (`ISOLATION CHECK FAILED`) or MemAvailable too low | That case aborts before writing; recorded NOT VERIFIED |
| Transport refused or host key mismatch | Stop for that environment |
| Setup did not finish (`SETUP_DONE` missing) | Later steps skipped |
| A guest that does not come back after the L5 reboot | L5-after and cleanup not run; console check |
| Host capacity (disk, memory) below the plan, or another project's work running | Do not start; report |

A timeout, a missed kill point, a skipped case or a missing marker is never
PASS.

## 8. Cleanup

- Each guest script removes its own fixtures in its trap, and the driver runs
  the cleanup step. The exception is a safety stop (§7), where nothing is
  removed until the cause is resolved and recorded.
- Disposable guests are removed by the operator after the evidence is saved
  and its SHA-256 recorded. Only guests created for this run are removed.
- Do not touch:
  - `rocky10-build` (beyond the named auxiliary run)
  - `mkg-*`
  - `sinter-ct-01`
  - other projects' VMs

## 9. Evidence location

- **Per run:** `audit-artifacts/v1.18.0-impl/accprep/od-measure/<run_id>/`
  in the project directory, which is outside the repository. It contains:
  - the driver evidence directories
  - `acc_record.py` records with `record.sha256`
  - `timing.txt`
  - the T-1..T-4 output
  - the Linux unit test log
  - a `SHA256SUMS`
- **Temporary data:** under `Codex/tmp/` on the external SSD.
