# v1.25.0 R2, track A: speed of applies with handlers

Status: implemented and tested as §6 says. Self-reviewed only; no independent audit. Numbers: `r2-perf.md`. Rules: DESIGN §73, §74.

## 1. What was slow

R1 recorded an owed handler once for every resource that notifies it. For one changed file with one handler that is three more commands on the target (`put intent`, `put owed`, `drop`; four for a
`service` handler, which is also asked for its `InvocationID`). Each `put` syncs the new file and then its directory, each `drop` syncs the directory. A hundred files with one handler gave
300 to 400 more commands and 500 syncs, all for one run of one handler.

## 2. What changed

A handler that several resources of a recipe notify has **one** entry for all of them (DESIGN §74.1a).

| | R1, n files changed | R2, n files changed |
|---|---|---|
| before the changes | `put intent` before each | `put intent` before the first |
| after them | `put owed` after each | `put owed` after the last |
| after the handler | `drop` for each | one `drop` |

The entry names the digests of all resources that notify the handler, at most 1,000 (more resources: one entry for each 1,000). A handler with a single notifying resource works exactly as in R1.
The file format gained the line `for <digest>`; R1 and R2 are development states and v1.24.0 has no record, so no released version reads or writes the old form. R2 reads the entries of R1.

## 3. Why the promise still holds

- **Durable before the change.** The first `put intent` still happens in `TargetFs::mutation_permit`, before the first mutating command of the first resource that changes, and its failure still
  keeps the resource unchanged. For a later resource the same entry is on the host already, synced, and names that resource too. What is left out is writing the same fact again.
- **Not cancelled too early.** Only `owed` carries an `InvocationID`, by which a later start of the service cancels the handler. While another resource of the recipe can still change, the entry
  stays `intent`, which only another boot cancels. If one of the changes failed, or its end is unknown, it stays `intent` for good, as R1 kept that resource's own entry.
- **Not removed too early.** It is removed only when the handler has succeeded, and handlers run after all resources. If the first resource turns out to be unchanged, the entry is removed and written
  again before the next change.
- **Found again.** The next apply finds the entry through any of its resources, also when the recipe has lost the others or only a part of it is applied. A recipe with none of them leaves it alone, also
  when it has a handler of the same name.
- **No fsync was removed or postponed.** The record's own steps (new file, `sync`, rename, `sync` of the directory) are unchanged.

Differences from R1 that an administrator can see:

1. After a cut in the middle of several changes a `service` handler can run once more than strictly needed: a start between the cut and the next apply does not cancel it, because the entry is still `intent`. (In R1 the entries of
   the finished resources were cancelled, that of the unfinished one was not.)
2. It is enough that **one** of the named resources is as declared. If exactly the resource that was changed is skipped by the next apply, R1 kept the entry for a person (exit 5); R2 runs the handler.
3. The report names the handler and the run, not the resource (`resource` is null in JSON).

Not done, and why:

| Idea | Why not |
|---|---|
| key the entry by the handler alone | an unrelated recipe with a handler of the same id would find it and end with exit 5 |
| name only the first resource | a recipe without that resource would not find the entry: exit 0 although a handler is owed |
| write the entry without waiting for the disk | the entry could be lost in a power cut that keeps the change |
| one helper process as root for the whole run | a new trust boundary |
| fewer commands for the file itself | track B's area; it is the largest part of the time (`r2-perf.md`) |

## 4. When the host lock opens by itself

Not changed in R2; measured because it decides who has to act after a cut. Rocky Linux 9 and Ubuntu 24.04, same result, root by `sudo`, cut in the middle of a command (`lockopen.py`, each way once).

| start and end | record names a login session | measured |
|---|---|---|
| SSH, controller killed | yes | opens when the command has ended |
| SSH, the session on the target killed | yes | opens at the next apply |
| cron on the host itself, only `sinter` killed | no | opens when the command has ended |
| cron on the host itself, all processes killed | no | **by hand** (or a restart) |
| systemd service on the host itself: `sinter` killed, `systemctl stop`, all killed | no | **by hand** (or a restart) |

Reason: `applylock.sh` knows two proofs without a restart, the end of a `session-*.scope` and process groups that its holder noted. A service has no session, and systemd ends the holder with the rest, before it can note anything.
From the code only, not measured: CI systems (over SSH as SSH, on the runner itself as a service), EL 8 (cgroup v1, no session is recorded). Documented in `reference/cli.md` (EN and JA).
A possible later step, which needs its own review: note the cgroup of the service as well. Its absence would prove the same as that of a session; the next start of the same unit has the same path, so that case would still need the hand.

## 5. Ubuntu 26.04: a limitation, the product is not changed

**Superseded by `r2-sync.md`** (Owner ruling after IA-R2-01): the product is changed. The text below is kept as the state before it.

`sync -- FILE` of its `uutils coreutils 0.10.0` calls `sync()` for the whole host (measured with `strace`; `r2-perf.md` §4). Each entry that is written or removed therefore waits for all unwritten data of the host. The promise holds, the time does not: a small change takes about twice as long as with v1.24.0, more on a host that writes a lot.

| Change considered | Decision |
|---|---|
| `sync -d` for the new entry file, the directory as now | Safe: `fdatasync` covers content and size, and the entry is renamed after it. But the `sync` of the directory that follows still writes the whole host, so the wait remains (reasoned, not measured). Not worth a new script and new power cuts now |
| `sync -d` for the directory | No: that `fdatasync` makes a rename durable is not promised, and nothing here proves it |
| `sync -f` (one file system) | Durable, but the same wait on a host with one file system |
| fewer, later or unwaited syncs | No: gives up the promise |

It ends when Ubuntu ships a version with the correction of the main branch. One point is open and belongs to the next version: `sync()` reports no write error, so on a failing disk an entry could be taken for written; the first change of the table would close that for the content of the entry.

## 6. Checks

On this Mac: `owed_engine` 31, `owed_script` 7, `applylock_engine` 12, `applylock_script` 22, `handler_ca_trust` 19, `handler_command` 22, `handler_types` 11, `host_lock_statement` 3, library tests with `owed`, `handler`, `approv`, `lock` in their name 219: all passed, none ignored. The whole library suite was not
finished (stopped by the limit of 1,500 s on a loaded machine, no failure seen until then).

On disposable guests with the R2 program (921ce595), Rocky Linux 9 and Ubuntu 24.04, root by `sudo`. `cut.py` puts a wrapper around `sync`, `mv` and `rm` of the guest and cuts the run before and after each durable step. After each cut it asks: does every handler that is due have its entry; is the audit not clean; does the next
apply make up for the handler and leave no entry; is each service or command run counted.

| Test | Result, each OS |
|---|---|
| killed (SIGKILL of all processes of the run), every step, `command` handler | 192 checks good; 2 faults of the test: it counted its own clean-up command as a step |
| the same, `service` handler | 185 good, 1 open: see below |
| the same, both handlers | 265 good, 1 open: see below |
| repeated with the corrected test: `command` 18-19, `service` 15-19, both 23-27, before and after each step | 109 good, 0 faults; the same on Rocky Linux 10 and Ubuntu 26.04 |
| connection cut (its `sshd` killed), every step, `command` and `service` | 147 and 147 good, 0 faults |
| power cut after steps 4, 8, 9, 15, 22, 24 of a run with both handlers | 6 of 6 good |
| start of the service in between; only one of the resources applied; another recipe; another definition | 12 good, 0 faults |

- The open check: the audit ended 0 although an entry was there, before the removal of the entry of a service whose restart had succeeded. That is DESIGN §74.4. The corrected test accepts it only with the proof: every entry is of a service, `owed`, of this boot, and the running service has another `InvocationID`. It was so both times.
- Earlier runs of the test itself failed and are kept: a first run ended at its time limit (3,400 s) with 36 refusals `host_lock_unfinished` on each OS, because it started Sinter as a systemd service (§4) and did not do what the message says; the first connection test had an error in its wrapper; a unit's start limit stopped one run on Ubuntu.

### Findings of the independent code review of 45e7bddc, corrected after the measurements

Only the report changed, not what is written or when, so the measured program (921ce595) stands for the times. Each has a test in `owed_engine` that failed before the correction.

1. Of two entries of one handler, one settled and one left, the one that was left was missing in the report although the run ended `apply_failed`. The report compares entries by their key now.
2. An entry of several resources was called "a handler of another recipe" when the recipe has them but they do not notify the handler any more. The first of them is named now, with what to do.
3. A record longer than the 1 MiB that is read stopped the run with the reason "exit status 0". It says now that the answer is too long.

## 7. Not verified

- EL 8 targets, RHEL and AlmaLinux: neither time nor cuts. CI systems: the lock after a cut.
- `mix` before and after steps 1 to 22 was run only with the first form of the audit check, which passed there.
- A real network: only loopback SSH was measured. `r2-perf.md` says what a round trip adds, by calculation.
- More than 1,000 resources with one handler on a real host (engine test with 1,001 only), and 1,000 files in the measurement.
- The connection cuts for recipes with two kinds of handlers (`mix`); each kind alone was cut at every step.
- An entry for a single resource in a recipe where several resources notify the handler: engine test only.

## 8. Hand-over

Candidates for the next version, none of them in v1.25.0 (Owner decision of 2026-12-27: no sessions ahead, no further reduction of commands in this version):

1. **Fewer commands for each file.** 47 commands for a new file in every version, 24 of them `getfattr` and `getfacl` of the parent directories. By far the largest part of the time (`src/resources.rs`, track B's area).
2. **Sessions opened ahead**, so that the login shell's start files run while the present command does. A study with the OpenSSH client (200 times `sudo stat`): Rocky 9 54 ms to 15-17 ms for each command with 3 ahead, Ubuntu 24.04 12.6 to 8-9 ms. It needs one more fixed text on the
   target that takes a command line from its input; DESIGN §20 excludes that today, so it is an Owner decision.
3. **No second write of an entry whose handler is not a service.** Only an `InvocationID` ever cancels, so `intent` and `owed` mean the same for `command` and `ca_trust`. One command and two syncs less for each handler; a tried change is in
   `audit-artifacts/v1.25.0/r2/a/next-version-second-write.patch` (two tests count the writes and would change).
4. A cut or a power cut can leave a `.sinter-stage.*` directory beside a managed file. Nothing removes it later. Old behaviour, seen again in the power cuts; harmless, but it stays.
