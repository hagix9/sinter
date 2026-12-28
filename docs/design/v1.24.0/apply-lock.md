# v1.24.0 track C: the lock of an apply on its target host

Status: design and first stage, development only. Not released, NOT VERIFIED ON A REAL HOST. Source: register §77.6 A
(twelve points), v1.23.0 Phase 2-R2 report §3. The plan of the other tracks is `design.md`; this track is a condition of
none of them.

## 1. Problem and rule

Two `sinter apply` runs can change one host at the same time (`src/engine.rs` takes no lock; `src/operate/hostlock.rs`
only excludes runners that share one lock directory). Rule from here on: **an apply changes a host only while it can show
that no other Sinter apply of this version, started with the same authority, is active there and that no command of an
earlier one is left. When it cannot show that, it stops before its first change.** `plan`, `audit` and every other
read-only run take no lock and are never held up. Locks belong to one host: applies to different hosts stay parallel.

## 2. What a lock on a second SSH channel protects, and what not

A process on the target that holds `flock` on a second channel of the run's own SSH connection:

| Protects | Does not protect |
|---|---|
| from every other apply that takes the same lock, from any controller, any inventory name or address, local or SSH | from an older Sinter, another tool or a person |
| without a stale lock: the kernel drops it when the process ends | after the connection is lost: the lock goes, **a command that was running on the target does not** (sshd sends no signal to a command without a terminal) |
| | against its own loss: if only the lock process is ended, the run would go on unlocked unless it looks |

The two gaps on the right are the reason why `flock` alone is not the design. Three parts close them:

1. **A run record** beside the lock, `apply.run`, written before the lock is granted and removed only when it is known that
   no command of the run is left. A lock that is free while a record is there means "cut off", not "finished".
2. **Begin and end marks.** The controller writes `B` to the lock process before each command and `E` after it, once it knows how the
   command ended. The mark travels in the same connection before the command does, so whatever cuts the connection, the lock process has
   read `B` if the command can have started. No answer is waited for; there is no extra round trip per command.
3. **The run watches its lock.** Before each command that may change something, the mark must still go through; otherwise
   the command is not sent, no mutation permit is given any more, and the run ends `indeterminate` (6).

## 3. The parts on the target

One fixed script, `src/applylock.sh`, under the limited exception of DESIGN §20 (constant text, digest pinned by a test, every value an
argument). It runs as `/bin/sh -c <script> sh ...` with the run's own identity, through `sudo -n` when the run uses it, and
stays until the run ends. Nothing is installed and nothing stays resident: it is a process of the run.

| Run | Directory | Excludes |
|---|---|---|
| root (root login, `--sudo`, root locally) | `/run/sinter-apply` (root, 0755) | every other root run on the host |
| ordinary account | `~/.sinter-apply` (the account, 0700); file names carry a digest of the machine id, so a home shared by several hosts does not serialize them | every other run of this account on this host; it is also refused while a root run is active or its end is unknown |

`apply.lock` (0600) is only ever locked. `apply.run` (0644 for root) holds: run id, boot id, start time of PID 1, the login session's control group,
the lock process's PID, the start time, the state and, after a cut, the process groups that were left. No host name,
user name, recipe or command.

Checks before the lock is taken: the parent and the directory are real directories, owned by root or the account and not
writable by others; the lock and the record are plain files of the run's account with one name; the locked file is still the file at that
path. Anything else is refused (`host_lock_unsafe`), never repaired.

## 4. The twelve points

1. **Changes that go on after the SSH connection is lost.** The lock process reads end of input. If a command was running
   (`B` without `E`) or an earlier command had an unknown end (a timeout, `Completion::Indeterminate`), it leaves the record in place
   with the state `cut` or `left`, then ends. The next apply takes the lock, finds the record and stops
   (`host_lock_unfinished`) unless one of these proves that nothing of that run is left:
   - the host was restarted since (boot id, or the start time of PID 1 for a container);
   - the run's login session (`session-*.scope`, cgroup v2) no longer exists: the kernel removes a control group only when no process is
     in it, and every channel of one SSH connection is in the same one;
   - the process groups noted for a local run have no member (`kill -s 0` answers "No such process"; "not permitted" is no
     proof).
   Then it goes on, says so, and re-observes everything as every apply does. Elapsed time is never a proof.
   Not followed: work handed to another service (a job of systemd, a D-Bus service). Those belong to that service, as today.
2. **Controller killed.** The same as 1: the kernel closes the connection or the pipe. Between two commands no command is running and the
   record is removed. A network that fails without closing leaves the lock process alive until sshd notices
   (`ClientAliveInterval`, TCP keepalive); until then other applies are refused as busy. Safe, but it can take long; the message gives the PID.
3. **Release is not completion.** Three different facts: the lock is free (`flock`), no command is left (no record), the run
   succeeded (only the run's own report). Taking the lock after another run never says that run succeeded.
4. **Root and ordinary accounts.** Real mutual exclusion would let any local account stop root's applies by holding a file
   open. That is refused as a design. An ordinary run therefore looks at root's record when it starts and is refused; a root run is not held up by an
   ordinary one. A root run that starts later than an ordinary run is not excluded: residual risk R1. An ordinary run can
   only change what its account can change at any time without Sinter, which a root run must withstand anyway (§23.2).
   Two different ordinary accounts have two locks and do not exclude each other. The lock is therefore not complete mutual exclusion (DESIGN §73.2a).
5. **Local and SSH.** Same script, same directory, same identity rule. Local: a child process with a pipe instead of a channel.
6. **Runner and ordinary apply.** The runner keeps its controller-side locks (`runner.rs`, taken before the claim) and its apply takes the
   target lock like any other. Order everywhere: runner store lock, runner host locks, target lock; the target lock is taken for one
   host at a time and never waited for by a runner, so no cycle is possible.
7. **Different controllers.** Decided on the target, so names, addresses and host keys do not matter.
8. **Re-observation and approval.** §5.
9. **Recovery from an unknown result.** The refusal names the run and the start time, and gives the way: look on the target whether something of it still runs, then remove
   the record, or restart the host. Removing a file on the target is a deliberate act of an administrator there; no
   option of Sinter, MCP, tunnel or runner does it.
10. **No `flock`** (or no second channel, `MaxSessions 1`; or no `/run`). Exclusion cannot be shown: refused (`host_lock_unavailable`). So
    that such a host stays manageable (DESIGN §1.6), `sinter apply --allow-no-host-lock` runs without a lock there, and says so in text and JSON. It
    allows only that: busy, unfinished and unsafe stay refused. CLI only; never a default, a project setting, MCP or
    runner. `flock` is in util-linux, which the eight supported systems install by default.
11. **Older Sinter.** It neither takes nor sees the lock. It cannot be detected. All controllers of a host must be updated before
    the lock can be relied on; until then the v1.23.0 advice (one apply per host, serialized outside) stays valid.
12. **Machine-readable conflict.** Exit code 3 (as every "nothing was changed, the target cannot be used now" today) and an
    added `code` in the JSON error:

| `error.code` | Meaning | Retry later without a person |
|---|---|---|
| `host_lock_busy` | another apply is active | yes |
| `host_lock_unfinished` | an earlier one was cut off and something of it may be left | only a proof of point 1 clears it |
| `host_lock_unavailable` | the target cannot give a lock | no |
| `host_lock_unsafe` | directory, lock or record is not as Sinter makes it | no |
| `host_lock_lost` | lost during the run, exit code 6 | no |

    With `--format json` a single-host run prints a document with this error as well (before: nothing on standard output). No
    new exit code: systems that know 3 keep working. A separate code for "busy" is an Owner decision (OD-C2).
    `--host-lock-wait SECONDS` (default 0, at most 3600) waits for `busy` only.

## 5. Order in one apply

1. Checks without contact; an approval is spent (`risk_gate`, runner claim). Unchanged.
2. With an approval: the read-only re-plan, on a connection of its own, without a lock. Unchanged.
3. Connect. With an approval: host name and boot id must be those of the re-plan.
4. **Take the lock.** On a refusal nothing was changed.
5. Facts, probes and capabilities (without an approval), so they are read under the lock.
6. Connection-risk gate, backup, resources, handlers, daemon-reload. Every resource is observed again right before it is changed; with
   an approval each is compared with the approved plan first (`approved_plan::check_dispatch`), now under the lock. A
   change by another run between 2 and 4 is therefore refused as a mismatch, not overwritten.
7. **Release, and wait for the answer**, so that the next recipe of a bundle finds the lock free.

An approval that meets a conflict in step 4 stays spent. Moving the spending behind the contact would open a window for using one
approval twice; not proposed.

A backup is a change on the target and is made under the lock.

## 6. Loss during the run

A lost lock (process ended by someone, connection replaced after a NetworkManager checkpoint, `SshExecutor::reconnect`) is not
taken again: another run may have been in between. Read-only commands still work; every further mutation is refused; the
run ends `indeterminate` even if everything before it succeeded. There is an unavoidable moment between the check and the command.

## 7. First stage and what it leaves out

In the first stage: all of §3 to §6 for `sinter apply` and the runner. Since v1.25.0 also `sinter backup restore`, plain and
encrypted: the lock is taken after the answer, so nobody is held up by an open question, and before the first change. The newest copy is
chosen again under it; a restore whose lock is lost after the replacement ends indeterminate.
Not in it: following children that detach themselves from their process group in a local run; a heartbeat that
detects a dead network sooner; the state for lost handlers (`handler-reconvergence.md`).

A command that timed out over SSH counts as one that may still run. Where there is no proof from a login session (cgroup v1, as EL 8 by default,
or no systemd session), the host then stays closed for apply until someone removes the record or restarts it. That follows from "stop when
exclusion cannot be shown"; how often it happens has to be watched.

The library constructors without a lock (`Engine::new` and others) stay for plan, audit and tests; a test checks that the CLI and
the runner use the locking ones for every apply.

How it was tested so far: the script text with sh, dash and bash; the local executor with a really killed controller; the SSH executor against an
OpenSSH server on the loopback of a macOS machine as an ordinary account (`executor::ssh_lock_tests`: conflict, release, a cut connection, a
killed lock process, `MaxSessions 1`), with stand-ins for `flock`, `stat` and `/proc`; engine and runner on the scripted target. **Nothing has
run on Linux yet**: no real `flock` program, no real root, no `sudo`, no systemd session.

### Coexistence with an older Sinter

| Active | Starts | Result |
|---|---|---|
| v1.25.0 or later | v1.25.0 or later | the second is refused |
| v1.25.0 or later | older | **not protected**: the older one sees nothing and goes on |
| older | v1.25.0 or later | **not protected**: the new one gets the lock and cannot notice the older one |
| older runner | older runner, same lock directory and pinned key | the controller-side lock of the runner, as before |

With an approval, or for a resource that is observed right before its change, a change by the older one may show up as a mismatch.
That is chance, not protection. Test: `an_older_sinter_is_neither_held_up_nor_noticed`.

## 8. Risks and what must be measured on real hosts

- R1: root run starting after an ordinary run (point 4). R2: older Sinter, other tools, people. R3: an administrator who removes
  `apply.lock` during a run splits the lock.
- To measure on the four acceptance systems, and on an EL 8 SSH target: `sudo` keeps the pipe and the session scope (also with `use_pty`);
  one scope for all channels; the scope disappears after the last command; behaviour on a cut connection and a killed controller;
  time added per run; SELinux denials for `/run/sinter-apply`; `kill -s 0` texts of dash and bash.

## 9. Owner decisions

- OD-C1: lock required for every apply (recommended, implemented) or optional at first.
- OD-C2: exit code 3 with `error.code` (recommended) or a new exit code for "busy".
- OD-C3: `--allow-no-host-lock` as described (recommended), or no way without a lock.
- OD-C4: an ordinary account's run never holds up root (recommended).
