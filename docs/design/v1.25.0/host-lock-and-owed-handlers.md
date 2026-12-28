# v1.25.0 track D: host lock, owed handlers, quality items

Status: implemented; tested on the development Mac and, on 2026-12-26, on Rocky Linux 9 and 10 and Ubuntu 24.04 and 26.04 (§7).
Self-reviewed only; no independent audit.

The designs are `../v1.24.0/apply-lock.md`, `../v1.24.0/handler-reconvergence.md` and `../v1.24.0/quality-items.md`; the rules are DESIGN §73 and §74.

## 1. What is there

| Part | State |
|---|---|
| Lock on the managed host for `sinter apply` (each recipe of a bundle), `sinter runner` and so MCP and tunnel applies, `sinter backup restore` plain and encrypted | done |
| `--host-lock-wait`, `--allow-no-host-lock`, `error.code` | done |
| Record of owed handlers: `src/owed.sh`, `src/owed.rs`; apply, plan, approval, audit, text and JSON report | done for `service`, `ca_trust`, `command` |
| `mig_r1_negative_corpus` accepts a marker inside base64 text, with synthetic positive and negative cases | corrected; passed on Linux (Ubuntu 24.04) on 2026-12-26 |
| Refusal of the Tier R inventory names the exit status of `git archive` or `cargo metadata`, no path and no output | done; the cause of the one old failure stays unknown |
| Check in a real Jenkins | prepared as `jenkins-junit-check.md`, not run |

## 2. Where the implementation differs from the design

- **Plugin handlers are not recorded.** The design names three kinds. A plugin restores what its reload did not load, or finds it at the next run (DESIGN §38.19).
- **MCP, `sinter serve` and the runner's re-plan do not read the record.** Reading runs a fixed shell script, and those paths may run no shell. That is a trust boundary, so it was
  left as it is. Consequence: a tunnel plan does not show an owed handler, and the runner's apply leaves it owed and says so. Letting them read needs an Owner decision (§3).
- The entries are read by a command of their own at the start of a run, not by the lock script: one more round trip per plan, apply and audit.
- An owed handler that an approval does not list stays owed and the run goes on. It is not counted as a failed handler, but the run is no success: it ends `apply_failed`, exit 5 (changed in track D of R1, DESIGN §74.5a).
- Of a sensitive handler only type and action are compared, since the digest of a short secret could be guessed. A changed argument is not noticed.
- A plan or audit without `--sudo` sees the account's own entries, not root's.

## 3. Owner decisions open

The recommended option is implemented for each. The order is that of the designs.

| | Implemented | To change it |
|---|---|---|
| OD-C1 | every apply needs the lock | `Engine::new_locked` in `main.rs` |
| OD-C2 | exit 3 with `error.code`, no new exit code | `applylock::coded` |
| OD-C3 | `--allow-no-host-lock` for a host that cannot give a lock | remove the option |
| OD-C4 | an ordinary account's run never holds up root | `applylock.sh` |
| OD-H1 | a record on the target | `Engine::connect` (no ledger) |
| OD-H2 | stop before the change when it cannot be recorded | `TargetFs::mutation_permit` |
| OD-H3 | a handler with another definition is left to the operator | `Engine::owed_due` |
| OD-H4 | `command` handlers take part; they can run twice after a cut | `owed::recorded` |
| OD-H5 | an entry is dismissed by removing its file on the target | a new command |
| new | may MCP and the runner's re-plan run the read-only `list` of `owed.sh`? Not implemented | a change of what `src/mcp_boundary_tests.rs` allows |

## 4. NOT VERIFIED

What §7 lists as not covered. The tests on the Mac use stand-ins for `flock` and
GNU `stat`; `/proc`, control groups and root are played there, and the engine
tests use the scripted target.

## 5. To run on real Linux

On Rocky Linux 9 and 10, Ubuntu 24.04 and 26.04, as controller and as target; and an EL 8 host as SSH target (cgroup v1, systemd 239). As an ordinary account, as root, and with
`sudo` with and without `use_pty`.

Existing tests first:

```sh
cargo test --locked --test applylock_script --test applylock_engine --test owed_script --test owed_engine --test backup_restore --test handlers
SINTER_TEST_STRICT=1 cargo test --locked --lib executor::ssh_lock_tests      # with SINTER_TEST_SSH_* set
SINTER_TEST_SSH_ONE_SESSION=1 cargo test --locked --lib executor::ssh_lock_tests   # sshd with MaxSessions 1
python3 release/gate_not_run_items.py   # rust:mig_r1_negative_corpus, with cloud-init's example file in the list
```

Lock, with the release binary:

1. Two applies from two controllers under two names of one host: the second ends with exit 3, `host_lock_busy`, and changes nothing. Two hosts at the same time: both succeed, with overlapping run times.
2. With `--host-lock-wait 60` the second starts when the first has ended.
3. During a long `command`: `kill -9` of the controller; the network cut without closing. The lock is free or `unfinished` as designed, `unfinished` ends when the command has ended, and how long each takes.
4. All channels of one connection are in one `session-*.scope`; it goes away after the last command. The same with `sudo` and `use_pty`. On EL 8 only a restart or the removal of the record opens the host: record how a timeout behaves.
5. A root apply during an ordinary account's, and the reverse.
6. No `flock`, and `MaxSessions 1`: `host_lock_unavailable`; with the option the run goes on and says so.
7. `sinter backup restore`, plain and encrypted, while an apply runs, and an apply while a restore waits at its question (it must not be held up).
8. v1.24.0 beside v1.25.0 in both orders: neither is held up, as documented.
9. An apply requested through MCP and the runner while a terminal apply runs.
10. Time added per run, over SSH and locally, for 1, 10 and 100 resources.
11. SELinux enforcing: no denial for `/run/sinter-apply` and `/var/lib/sinter/owed`; labels of both (`ls -Z`, `ausearch -m avc`).
12. The texts of `kill -s 0` in `dash` and `bash` for "no such process" and "not permitted".

Owed handlers, with a real unit:

13. `InvocationID` after `restart`, `reload`, `systemctl kill` with `Restart=`, socket activation, and a stop and start; also with systemd 239.
14. `kill -9` of the controller after the file was replaced, during the restart, and right after it. The next plan shows the handler, the next apply runs it once, or not when the service has started since.
15. The same for `reload`, `ca_trust` on both OS families, and a `command` handler.
16. A restart of the host between the two runs.
17. `sync FILE` and `sync DIRECTORY` of the installed coreutils; the entry is there after a power cut of the VM right after the change.
18. `/var/lib/sinter/owed` full, read-only, with another owner or mode: refused before the change and not repaired.
19. An approval made before the handler was owed; a tunnel apply on a host with an entry (it stays owed and is named).
20. `sinter audit` with and without `--sudo` on a host with an entry, in text, JSON and JUnit.

## 6. Changes after the review of the integrated branch (2026-12-26)

A review that did not write the code found no blocker, one high, five medium
and five low points. What changed:

| Point | Before | Now |
|---|---|---|
| Only-reading commands | announced to the lock process like any other, so a run cut off during a `stat` over SSH kept the next one out where no login session can be seen | not announced; only `run_mutating` is |
| Runner report | no `host_lock` and `handlers_owed` | both; the public form without free text |
| Session scope | recorded although it cannot be seen below the cgroup root (a container): its absence would later pass for a proof | recorded only when it is there |
| Directory above | `/run` with mode 1777 refused, with no way around | accepted when it is root's and sticky |
| No machine id | every apply of an ordinary account that notifies a handler stopped | the same, with the way out in the message: `systemd-machine-id-setup`, or `--allow-no-host-lock` for one run without a record |
| Ordinary account's record | in `~/.sinter`, whose mode an earlier version may have left group-writable | in `~/.sinter-owed` |
| Last look before a removal or a link | came before the entry of the handler was written | comes after it |
| Entry of an earlier definition | overwritten by the next change | kept, with the new one beside it |
| Failure before any change | left an `intent` entry, so a handler could run for nothing | removed, unless it was there before |
| Entry or record that disappears while it is read | `unsafe-entry`, `unsafe-root-record` | read as gone |
| Run that ends with an error | did not say that its lock leaves a record | says so |
| `--host-lock-wait` of an ordinary account | root's record was looked at before the wait only | and after it |

The Linux run of the same day found one more: a server with `MaxSessions 1`
counts the session of the lock process a moment longer than its channel lives,
so the command after the refusal could fail. Sinter now waits for the session
(up to 10 seconds). The fault tests then showed the same for every following
command, with v1.24.0 as well: Sinter did not work on such a server. A session
that the server refuses is now asked for again for up to 2 seconds. Nothing was
started on it, so no command runs twice.

## 7. Results on real Linux (2026-12-26)

A development check, not the formal acceptance. Disposable x86_64 VMs, one per
OS, each its own controller and its own target over SSH and locally; a binary
built on Rocky Linux 9 from the commit that asks again for refused sessions.

| OS | Checks passed | Failed | Apply cut off by a restart of the host, then the next apply |
|---|---|---|---|
| Rocky Linux 9, SELinux enforcing | 57 | 0 | the handler ran once |
| Rocky Linux 10, SELinux enforcing | 57 | 0 | the handler ran once |
| Ubuntu 24.04 | 57 | 0 | the handler ran once |
| Ubuntu 26.04 | 57 | 0 | the handler ran once |

- Items of §5 covered: 1 (two names of one host), 2, 3, 5, 6, 8, 10, 11, 12 and 16. SELinux
  recorded no denial.
- Covered in part: 7 (plain restore during an apply), 13 (restart, reload, kill and
  start), 14 (`kill -9` after the change, before the handler), 15 (`reload` and
  `command`), 17 (`sync` only), 18 (mode, owner, read-only), 20 (JSON).
- **Network cut without closing:** the controller gave up after 314 s with exit 6, and the
  host still refused with `host_lock_busy`. Ending the dead login session opened it.
- An unchanged apply took up to 0.32 s longer than with v1.24.0 (1 to 100
  resources; other work ran on the machine, so these are reference values).
- Not covered: 4 on EL 8, 9 and 19 on a host, the other parts of 7, 13 to 15, 17, 18 and 20 (tested
  only with stand-ins, if at all), a power cut, two separate controller machines,
  AlmaLinux and RHEL. Later fault tests closed most of these: [r1-d.md](r1-d.md).
