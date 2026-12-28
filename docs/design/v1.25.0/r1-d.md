# v1.25.0 R1, track D: what the host lock promises, owed handlers, fault tests

Follows [host-lock-and-owed-handlers.md](host-lock-and-owed-handlers.md). The
design of the lock and of the record of owed handlers is unchanged; so are both
fixed scripts and their digests.

## 1. What the lock promises (IA-01)

`applylock::LIMITS` is the one statement: root and root, and the same ordinary
account and itself, exclude each other; an ordinary account's run is refused as
a rule while root's is active; root's run that starts during an ordinary
account's, different ordinary accounts, Sinter before v1.25.0, other tools and
manual work are **not** excluded.

- `sinter apply --help` and `sinter backup restore --help` print it. The CLI
  reference and the Skill `sinter-safe-apply` carry it word for word, in English
  and Japanese. README, CHANGELOG, platforms page, guides and DESIGN §73.2a name
  what is not excluded.
- Removed: the heading "One apply per host at a time" and its links, "two of
  them cannot change it at the same time", and the sentence that a terminal
  apply takes no lock on the host.
- `tests/host_lock_statement.rs` keeps the texts together and refuses the old
  promises. The WebMCP data and search terms promise nothing about the lock.

## 2. An owed handler is never a normal state

| Where | Before | Now |
|---|---|---|
| `plan` | `handlers_pending`, `handlers_owed`, own text section; exit 0 | the same: a plan with something to do is exit 0 |
| `apply` that leaves a handler **its recipe notifies** owed since an earlier run (another definition, a skipped resource, a runner's approval without it) | `success`, exit 0 | `apply_failed`, exit 5; the summary lists it under `HANDLERS NOT RUN` |
| `apply` on a host with an entry only another recipe can make up for | named, exit 0 | the same: otherwise the first recipe of a bundle would keep the second from running |
| `apply` whose handler ran, but whose entry could not be removed | named, exit 0 | the same; it runs again next time, and an audit exits 8 |
| `audit` with an `owed_handler` finding, also "the record cannot be read" | exit 0, or 8 with the strict policy | exit 8 with every policy (6 and 7 come first) |
| JUnit | skipped, or failure with the strict policy | failure |
| Ordinary account on a host without a machine id | exit 0 | the same: no record can exist there |

No value was added to a closed JSON set: `apply_failed` with 5 and `no_drift`
with 8 were possible pairs already.

**Visible to the operator.** A Tunnel apply never makes up for an owed handler
(it was not in its approval). On a host where its recipe has one, it now ends as
failed, and the hosts after it are not started, until an apply on the terminal
has made up for it.

`command` handlers: the documentation no longer speaks of "twice" but of "more
than once", and says that running exactly once is not promised.

## 3. Fault tests on real Linux

Disposable x86_64 VMs, two at a time, each a controller and a target; a
development check, not the formal acceptance. The binary was built on Rocky
Linux 9 from this branch.

| Test | Rocky Linux 9 | Ubuntu 24.04 |
|---|---|---|
| Accounts: root with `--sudo`, root itself, two ordinary accounts, locally and over SSH; all 49 orders against the statement | as stated | as stated |
| Two controller machines, both orders, and waiting with `--host-lock-wait` | passed | passed |
| Two machines applying at once, 31 runs that changed something | not run with this target | never two at a time |
| Restore of an encrypted copy while an apply is active | refused | refused |
| Apply while a restore of an encrypted copy is active | refused; the restore ends well | the same |
| Only the lock process ends | the run changes nothing more, exit 6 `host_lock_lost`; others stay out | the same |
| The connection ends, the command goes on; with and without `use_pty` | nobody else runs beside it; opens when the command has ended; the handler is owed and runs once | the same |
| The controller is killed while a `command` handler runs | owed, runs again | the same |
| Power cut with the lock held, after the change, before the handler | next apply not held up, handler runs once | the same |
| Power cut in the middle of many changes | every changed file had its entry; the handler ran once | every changed file had its entry; the handler ran once |
| Record: damaged, empty, cut off, open mode, link, second name, unknown file, directory with wrong mode, owner or a link | exit 3, nothing changed, record not touched, audit 8 | the same |
| Record: read-only, full file system, no free inode | exit 5, nothing changed | the same |
| Entry cannot be removed | the handler ran, the entry is named, audit 8; the next run makes up for it | the same |
| Owed handler in plan, apply, audit; JSON, text, JUnit | as in section 2 | the same |
| Terminal approval older than the owed handler | refused before any change | the same |
| `Restart=`, socket activation, killed during a restart, `ca_trust` | passed | passed |
| `the_real_check_judges_the_whole_configuration_and_changes_nothing` | passed | passed |

What the tests showed besides:

- **After the lock process alone was killed in a local run**, the record stays
  as long as the login session lives. The refusal names the file to remove. This
  is the approved design: the end of the commands is not proven.
- **An audit without `--sudo` does not see root's record** and exits 0. The
  reference says so.
- **Each entry costs several `fsync`.** On these VMs an apply of 400 files that
  each notify a handler took 186 s to finish on Ubuntu, and more than 500 s on
  Rocky Linux 9. A recipe with few notifying resources does not notice it.
- **A file written right before a power cut can be there without its new
  content.** `file` does not sync its content (DESIGN: power-loss durability is
  not guaranteed). The entry was always there, and the next audit or apply
  found the file. On EL 8, 27 of 43 new files were empty after the cut; the next
  apply wrote them.

Ubuntu 26.04 passed all 120 checks on one machine as well. On it
`the_real_check_...` fails: its `visudo` (sudo-rs) refuses `Defaults \` with the
setting on the next line, which the test expects to be accepted. Sinter follows
the `visudo` of the host, so it refuses such a file there: safe, but the test
needs a case for sudo-rs.

### Failures on the way

No defect of Sinter was found here. Mistakes of the test script: `attr` was not
installed on Ubuntu; `/var/backups` was missing on Rocky Linux; the restore was
stopped before it had the lock; a group-writable directory in the test of the
ordinary account; a 500 s limit that was too short; the EL 9 binary needs OpenSSL
3 and does not start on EL 8. The terminal approval was expected to run and to
leave the handler; it is refused before any change, which is stricter, and the
documentation says so now. The first run of each is kept with the evidence.

### EL 8 (Rocky Linux 8, cgroup v1, systemd 239)

With a binary built there all 120 checks passed, and so did `the_real_check_...`.
As designed, a run cut off with its command still going keeps the host closed
until a restart or until the record is removed; nobody ran beside the command.
A power cut of an EL 8 target passed too.

## 4. Not verified

- An apply asked for over MCP or the Tunnel while a terminal apply runs, and a
  runner on a real host with an owed entry: tested with stand-ins only. It needs
  a set-up runner with signed approvals.
- Power loss on real hardware; the VMs were switched off by the hypervisor.
- AlmaLinux and RHEL; other architectures.
- The website was not built here (no packages are installed); its data checks
  and the tutorial check passed.

## 5. For the Owner

1. Is `apply_failed` (exit 5) right for an apply that did all its changes but
   leaves a handler of its recipe owed, also for a Tunnel apply, which then stops
   the next hosts? The other way is a new status value, which the closed JSON
   contract of 1.x does not allow.
2. `file` and `template` do not sync the content they write, so a power cut can
   leave an empty file. Syncing would cost time on every change. Not changed.
3. The cost of the entries for recipes with hundreds of notifying resources: one
   entry per resource is part of the approved design. Not changed.

## 6. Tests and the record of the machine (after the merge)

The first whole Linux suite of the merged tree failed: an `audit` of the tests
ended with exit 8, because the machine really had owed handlers. Two tests of
`remediation` run the program itself with a handler that cannot succeed, so
their entries stayed in the account's record. Every later audit on the machine
said so, as intended. Tests that use the library run without a lock on the host
and record nothing.

- `OwedOfRecipe` (`tests/common`) removes on drop, so also after a failed
  assertion, only the entries that this recipe makes. It works out their names
  as Sinter does, and refuses a recipe whose names another process could make.
  One test checks that its entry is really there first.
- No test program both leaves such an entry and audits the machine, and Cargo
  runs the test programs one after another. Two runs of the suite at the same
  time on one machine could still see each other's entry for a moment.
- `assert_success` now says what failed, with warnings and owed handlers.

### A service that `enable` left inactive

`package_service` failed once in the same suite and gave no reason. The cause
is older than this version. `systemctl enable ssh` on Ubuntu 24.04 links the
alias `sshd.service`. systemd already holds that name as a not-found unit,
because `cloud-init.service` is ordered before it. At the reload both states
belong to one unit, and which of them stays is decided anew at each start of
systemd. Measured without Sinter, on 40 starts of systemd with three attempts
each: `ssh.service` always stayed active on 21, and always became `inactive` on
19, each time with its process still running. `systemctl start` put it right in
all 57 cases.

Sinter had seen the service running before `enable`, so it did not look again
before deciding about the start, reported `service is inactive`, and the next
apply started it. DESIGN says that it looks again. Now the same apply starts
such a unit, with a note. Test:
`a_unit_that_enable_leaves_inactive_is_started_in_the_same_apply`. A unit with
`enabled: true` and no declared state is left as systemd reports it.

The failed run itself kept no reason, so that this was its cause is a
conclusion: on another machine the same test failed with this message, and never
with a different one. On 20 starts of systemd the test failed 13 times before
the correction and never after it.

### A plan that did not refuse a missing unit

`missing_service_deferred_in_plan_with_present_package_dep` failed once in ten
rounds. Between the change and the reload of a `systemctl enable`, systemd
reports `NeedDaemonReload=yes` for every unit, also for one that does not exist
(measured), and the plan is then deferred, as designed. Another test of the same
program enables a unit at that time. The test now takes the service lock, as do
four others that wrote real units without it. The failure did not come back in
over 300 runs of the old test either, so this cause is likely, not proven.

### Result on Ubuntu 24.04

At 8bf89c42, in one machine: whole suite 6081 passed, 0 failed, 5 ignored;
clippy for all targets and features clean; then ten rounds of the programs that
apply for real, without cleaning in between, all passed. After the suite and
after each round no entry was left, neither of the account nor of root. The
tests were built without debug information, because the disk of the host was
too slow for the usual build.
