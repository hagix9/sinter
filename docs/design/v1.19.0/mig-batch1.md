# v1.19.0 batch 1, stream A1: MIG safety items

Status: implemented on `work/v1.19.0-b1-a1` (local commits, not pushed, not
measured on a real host). Base: `work/v1.19.0` = 08282110 (v1.18.1 main).
Commits: 0001ce5c (F-12), 54303218 (F-13), 11cca37a (F-11), 686e7098
(F-10, F-09), 8825669f (V19-MIG-14), 6852a0ac (derived wording).
Scope: V19-MIG-20 (open LOW findings of the v1.18.0 MIG-E final audit),
V19-MIG-14 (keyscan check, RR-MIG-01), the derived refusal wording (approved
condition 5) and the runbook for verifying one more measured tuple.

Unchanged by this batch (Owner condition): the values of `COLLECT_MEASURED`
(`src/collect.rs`), `FENCE_MEASURED_OS` (`src/accounts.rs`),
`RPM_FORM_MEASURED` (`src/discover.rs`) and every plugin OS profile; the
measured-environment gate, OS detection, the recipient allow-list, secret
classification, the shadow refusal, the backup refusal, the overwrite refusal
and the no-secret-in-logs rules.

References: the v1.18.0 design `docs/design/v1.18.0/migration-collect-restore.md`
(§7.3, §8.4, §8.5, §23.8), the MIG-E final audit (findings F-09..F-13) and
the MIG residual risk ledger (RR-MIG-01, RR-MIG-04).

## 1. V19-MIG-20: open LOW findings

| ID | Finding | Result | Change |
|---|---|---|---|
| F-12 | restore-recipe emitted a uid 0 alias (uid 0, name not `root`) as an ordinary `user` (no `uid:` line), so apply would create an ordinary account of that name | fixed | The alias is not emitted and its hash is not re-encrypted. It is flagged in the recipe header (`# ACCOUNTS NOT RESTORED (...)` / `#   user NAME (uid 0)`), on stderr (`not restored account NAME: uid0_alias_not_restored: ...`) and in the report (`users[].refused = "uid0_alias_not_restored"`, `resource: null`). `root` and ordinary accounts are unchanged. The report's `user_N` ids now follow the emitted users (they coincided before because every account was emitted). |
| F-13 | design §8.4 says "plan repeats the list" of privileged paths; not implemented | fixed (implemented) | A typed public warning in plan and apply for every `file`, `directory` or `link` whose change is not `none` and whose path lies below a privileged location of §8.4 (`PrivilegedPath { root }`), and for every changing `user` whose literal `group` / `groups` name a group of `PRIVILEGED_GROUPS` (`PrivilegedAccount { group }`). The text names only the fixed root label (for example `/etc/sudoers.d`, `authorized_keys*`, `/etc/cron*`), never the path, so a sensitive resource discloses nothing new. It applies to every recipe, not only generated restore recipes. |
| F-09 | write-error injection only at `FileOut::write`; finish / flush / fsync / rename not covered; the cause of the write-call variance unrecorded | fixed (coverage) | Test seams `TEST_FLUSH_FAIL` (final flush of the buffered ciphertext file, ENOSPC) and `securefile::FAIL_PUBLISH_STEP` (`Sync` = EIO before the fsync, `Rename` = ENOSPC before the no-replace rename). Each is shown fatal: exit 5, nothing published, no temporary file left, no plaintext in the message. The encryption finish writes its last chunk through `FileOut::write` and was already covered by the per-call injection. Variance: see §1.1. |
| F-10 | no signal check between the preflight and the TTY confirmation | fixed | `check_stop()` before the preflight, after the preflight and after the confirmation (the read restarts under `SA_RESTART`, so a signal during the prompt is now acted on when the answer arrives). A stop at any of these points reads no secret and writes nothing. |
| F-11 | "run apply again" does not recover when `password_aging` is absent (step 5 restores the expiry observed just before step 1, which on a re-run is the fence's own) | fixed (wording) | A separate failure note when no `password_aging` is declared: running apply again keeps the fence's expiry; declare `password_aging` with the intended `expire_date` and run apply again; still never `chage -E -1` by hand. Behaviour is unchanged. Only hand-written recipes are affected (restore-recipe always emits the aging). |

### 1.1 F-09: write-call variance

The count of `FileOut::write` calls of the same artifact differs between runs
(30 to 40 recorded in commit 2d69e74a). The calls come from age's
`StreamWriter`, which hands each encrypted 64 KiB chunk to `write_all`, and
from the header and the last chunk. `FileOut` forwards each call to a
`BufWriter` and returns its count. A chunk larger than the buffer goes to the
file directly, and `write_all` repeats the call when the file system accepts
fewer bytes than offered. The run time is also recorded in the records, so
their sizes, and with them the chunk boundaries, shift slightly. The share of
each cause was not measured. The test therefore keeps its tolerance: every
point that is reached must fail closed, and most points must be reached. The
new seams do not depend on the call count.

## 2. V19-MIG-14: keyscan check (RR-MIG-01)

Design: v1.18.0 design §23.8 ("a keyscan comparison that refuses collection
on a mismatch is a v1.19.0 candidate", candidate G of the OD-R1-4
investigation).

With `--allow-private-keys`, after the existing `sshd -T` HostKey set and the
existing symlink refusal:

1. `sshd -T` (the same output): every `hostkey` path, and the listener: the
   first IPv4 `listenaddress` (`0.0.0.0` as 127.0.0.1), else the first IPv6
   one (`[::]` as ::1). No usable `listenaddress` refuses; no default is
   guessed.
2. `/usr/bin/ssh-keygen -y -P "" -f <path>` as root for each HostKey: the
   public half, derived on the target. The private key never leaves it, and
   `-P ""` never prompts.
3. `/usr/bin/ssh-keyscan -T 10 -p <port> <address>`: the keys the running
   daemon offers. Only `HOST TYPE BASE64` lines on standard output are used.
   Exit 0 and at least one key are required.
4. Decision: the configured set (type and blob) must equal the offered set.
   A key that is configured but not offered refuses (no reload after a
   HostKey change, two keys of one type, HostKeyAlgorithms). So does a key
   that is offered but not configured (`-h` / `-f`, another configuration).
   The message gives the two counts and the operator action (reload sshd),
   ends with "private keys are not collected", and is a preflight refusal:
   nothing is read or written.
5. Fail closed: a failing or unusable `ssh-keygen` / `ssh-keyscan` / `sshd -T`
   output refuses the same way ("could not be confirmed").

Limits (unchanged from the investigation): only the TCP listener named by
`sshd -T` is asked, so other sshd instances and socket-activated listeners
are not covered. One key per type is offered, so a configuration with two
keys of one type is refused rather than checked. The check cannot locate the
private half of a key the daemon offers but the configuration does not name
(it refuses instead). `hostkeys-00@openssh.com` is not used.

The two argv forms are new. The v1.18.0 observation used `ssh-keyscan
127.0.0.1` on Rocky 10.2 aarch64, not this exact product form. They are NOT
VERIFIED on a real host until the runbook of §4 runs them (item K below).

### 2.1 Findings of the Rocky 10 x86_64 measure-only run (2026-12-14)

- K-0 (fixed in 8ea760f4): `sshd -T` lists the default HostKey paths even
  when no key file exists there (a cloud-init host with an ed25519 key only).
  sshd skips a missing file, so the check now skips a listed path that does
  not exist. A path that exists but yields no public key still refuses, and
  a key the daemon offers without a file is still "offered but not
  configured".
- PerSourcePenalties (Owner decision 2026-12-15: wait, then retry once).
  OpenSSH 9.8 and later penalize a source address that opens connections
  without authenticating; the keyscan of one collection put 127.0.0.1 under
  a penalty (16 s measured, OpenSSH 9.9) and the next collection's keyscan
  was refused. When the keyscan gives no answer (the command fails, or it
  prints no host key line), the check waits `KEYSCAN_RETRY_WAIT_SECS` (30 s,
  in one-second steps that honour a stop request) and asks once more. A
  truncated output, a malformed line or a key set that differs is never
  retried, and there is never a second retry. When the retry gives no answer
  either, the refusal names the PerSourcePenalties cause. The retry is NOT
  VERIFIED on a real host (the measurement ran before it).

### 2.2 MIG14-R1 (independent re-audit of the retry, 2026-12-15)

- M02, what is retried: every keyscan output is classified by its content,
  whatever its exit status (`keyscan_outcome`). Only `NoAnswer` is retried:
  a normal exit (any status), complete UTF-8 output and no line but blank or
  `#` comment lines. A normal exit 0 with host key lines is `Keys` (parsed;
  a malformed line refuses there). Everything else is `Anomalous` and
  refused at once without a wait: a failure that still printed lines
  (malformed, a differing key set or even the configured keys), a truncated
  standard output or standard error, output that is not UTF-8, a signal or
  an indeterminate completion. A retry output is classified the same way.
- M01, nothing stale after the wait: the check keeps a `HostKeyState` (the
  whole `sshd -T` output, the listener, every listed HostKey path with the
  full `stat` record of its file or its absence, and the derived public
  keys). Before the retry it runs `sshd -T` again, takes the state again and
  refuses unless it is equal ("changed during the wait"). Each existing
  HostKey file must also still be a regular file whose (dev, inode) is in the
  forbidden set's host key set (`plan.host_keys`, MIG-R1 audit B-01): a file
  replaced or a path that appears during the wait refuses ("not the file
  classified as a host key"), so the inode classification of private keys
  stays the one the keyscan confirmed.
- L01: the wait checks the stop request once per second step, in tests the
  same loop without the sleep; a stop at any step ends the run before the
  re-check: no second `sshd -T`/`ssh-keygen`, no retry, no secret read, no
  artifact.
- Limit: one wait and one retry per collection; a third keyscan never runs.
- Tests: `collect::tests::mig14_r1_keyscan_retry_is_narrow_rechecked_and_stoppable`
  (classification table; five anomalous combinations end to end; recovery;
  two missing answers and the limit; an anomalous retry; six state changes:
  `sshd -T` paths, listener, other output, public key, file rewritten in
  place, file replaced, and an absent path that appears; a stop at the first
  and last step of the wait). Two targeted mutants (the state comparison
  removed; a failure with lines treated as no answer) both fail the test.

### 2.3 F-B2-1: the entry check under two identities (batch 3, audit B2-A-M02)

Finding (Rocky 10 x86_64 measure-only run): with a HostKey in a root-only
(0700) directory, collecting a file of an ordinary user failed with exit 4
and `unreadable` (a partial artifact). The entry check ran one `stat` over
the entry and every path of the forbidden set under the entry's reading
identity (the owning account through `setpriv`). That account cannot stat
the HostKey path, the whole answer was unusable, and the entry was refused.
The v1.18.0 design (§5.1 table, "entry check before a read") already says
that the forbidden set is stat'ed as root; the combined call did not.

Change (Owner-approved, safety unchanged):

- The entry is stat'ed alone, under its reading identity, as before. The
  file itself is still stat'ed and read only as that identity.
- Right after it, the forbidden set (`plan.forbidden_ops` without the entry
  path) is stat'ed again under the connection identity, as the preflight
  takes it. Every object found there that is not a classified host key
  (`plan.host_keys`) is added to the run's forbidden inodes, so a replaced
  forbidden object is followed by its new inode; host key inodes are never
  forbidden.
- A re-check that fails or is incomplete (an operand not reported, a
  diagnostic other than "No such file or directory", truncated or malformed
  output, a status that contradicts the output) is never taken as "nothing
  forbidden": it ends the run (exit 5, nothing published). After a read, the
  bytes read are cleared first.
- A failed `stat` of the entry itself is `unreadable` before the read and
  `changed_during_read` after it, as before.

Order and gaps: both checks run before the read and again after it, and the
verdicts are taken only after both. The re-check follows the entry `stat`,
so the forbidden inodes compared with are at least as recent as the entry
record. The two calls were never atomic (one `stat` process also visits its
operands one after another); the split widens the interval but adds no case
the after-read comparison does not close:

- a forbidden object replaced between the entry `stat` and the re-check and
  linked over the entry: the re-check records the new inode, the read takes
  it, and the after-read `stat` of the entry finds it forbidden
  (`forbidden_inode`);
- the same right before the read (after the re-check): the after-read entry
  `stat` differs and the following re-check records the new inode
  (`forbidden_inode`);
- the same after the read, before the second entry `stat`: the new inode is
  known only from the re-check that follows that `stat`, which is why the
  re-check runs second (`forbidden_inode`; with the other order the entry
  would still be refused, as `changed_during_read`).

Tests (`collect::tests`): `f_b2_1_a_root_only_host_key_does_not_make_user_files_unreadable`
(the user file is collected; in the command log the reading account stats
only its own entry, one operand per call, and the forbidden set including the
root-only HostKey is stat'ed only as the connection, after each entry
`stat`), `f_b2_1_a_failed_or_incomplete_forbidden_recheck_publishes_nothing`
(denied and incomplete re-check before and after the read: exit 5, nothing
in the output directory, no read before / one discarded read after),
`f_b2_1_forbidden_objects_replaced_around_the_split_check_are_refused` (the
three orders above, and a replaced forbidden object alone that refuses no
unrelated entry and no host key). The scripted target does not model `stat`
permissions per identity, so the real-host failure itself is shown through
the identity of each call in the log; the fix is NOT VERIFIED on a real host
until the MIG items are measured again on a commit that contains it. Two
targeted mutants (a failed re-check taken as "nothing forbidden"; the
re-check run before the entry `stat`) both fail these tests.

## 3. Derived refusal wording (approved condition 5)

`collect::measured_env_text(list)` renders a measured list as
"<OS name> <major> <arch>", joined with ", " (known names: Rocky Linux,
AlmaLinux, Red Hat Enterprise Linux, CentOS Stream, Fedora, Ubuntu, Debian;
any other `ID` as the `ID` itself). The fence refusal
(`accounts.rs`, `fence_precondition_refusal`) uses it instead of the
hard-coded "(Rocky Linux 10 aarch64)". With the current lists the
user-visible text is byte-identical (tested). The collection gate refusal
never named the list and is unchanged. A future tuple addition changes only
the list. `check-measure-patch.py` still checks that the list is the only
change.

## 4. Runbook: verify one tuple on a disposable x86_64 VM (not run)

Example tuple `("rocky", "9", "x86_64")`. Every step needs its own Owner
approvals (host reservation, VM creation, running a dev binary on the target;
PLATFORM-AND-HOST-PLAN §5.5). Use the hosts and image rules of that plan §5
(a local shared Hyper-V or KVM host, one disposable guest per label).

### 4.1 Build a dev binary from current product source plus the tuple only

```sh
# on the Mac, in the repository (nothing in it changes)
BASE=$(git rev-parse <commit under test>)
OUT=<CODEX_ROOT>/tmp/v1190-mig-measure/rocky9-x86_64      # new directory
release/acceptance/mig/prepare-measure-source.sh . "$BASE" rocky 9 x86_64 "$OUT"
# prepare-measure-source.sh already runs: check-measure-patch.py trees "$OUT/orig" "$OUT/src" rocky 9 x86_64
python3 -I release/acceptance/mig/check-measure-patch.py trees "$OUT/orig" "$OUT/src" rocky 9 x86_64
```

- Expected: exit 0. The tuple is appended as the last element of both
  `COLLECT_MEASURED` and `FENCE_MEASURED_OS`; every other file is
  byte-identical. Keep `measure.patch`, `SOURCE-SHA256SUMS` and
  `MEASURE-SOURCE.txt`.
- Build in a builder guest of the target OS and architecture (Rocky 9
  x86_64) from `$OUT/src` with `cargo build --locked`. Name the binary
  `sinter-MEASURE-ONLY-rocky9-x86_64` and record its SHA-256 with
  `lib/acc_record.py --kind measure-only`. The binary never leaves the test
  guest and is never published or used as release evidence.
- The source for this batch must include the batch-1 commits (keyscan check,
  F-10/F-12/F-13), so that the measured product source is the one that will
  be committed (widening condition 4).

### 4.2 Run the existing MIG items in one disposable guest

Driver (unchanged):

```sh
[GT_SSH_CONFIG=<dedicated config>] release/acceptance/mig/run-mig-e2e.sh \
  --guest ssh:<alias> --guest-known-hosts <file> \
  --binary <guest path of the master binary> --binary-sha256 <64-hex> \
  --binary-version 'sinter X.Y.Z' --evidence <new dir> \
  --kind measure-only --source-commit "$BASE" --steps <mode>
```

| Item | Mode / step | Expected evidence |
|---|---|---|
| A. gate pass + unmeasured refusal | `--steps a0` with a release build: refusal text `rocky 9 on x86_64 has not been measured for this feature`; then `default` with the dev binary: no gate refusal | `a0-refusal.txt` OBS lines; `04-collect.txt` without the gate text |
| B. encrypted collection | `default` steps `02-recording`, `04-collect` | artifact + sidecar, `sha256` recorded, exit 0, no plaintext canary in any log (`12-sudoio`) |
| C. inspect | `default` step `06-inspect` | inspect listing matches the collected entries, no content |
| D. restore-recipe | `default` step `07-rr` (and `05b`/`05d` for host identity) | recipe + report; NEW PRIVILEGED PATHS listed; a uid 0 alias, if present, flagged `uid0_alias_not_restored` (F-12) |
| E. fence | `--steps a4` (`vm-a4-accounts.sh`, `vm-a4h-hashes.sh`) | refusals for the connection account, the `--sudo` invoker and uid 0; fence steps 1-5 on synthetic accounts |
| F. shadow refusal | `default` step `05e-r1-cases` (forbidden shadow family) | refusal OBS lines; nothing of `/etc/shadow` in the artifact |
| G. backup refusal | `--steps bs` and `--steps a01` | `backup_covers_secret` refusal before any change |
| H. write-error handling | `--steps a7` (tmpfs disk full) | exit 5, nothing published, no temporary file left |
| I. plan and apply of the recipe | `default` steps `08-plan`, `09-apply`, `10-conflict` | typed `privileged_path` warnings in plan (F-13), on_conflict refusal |
| J. SELinux (EL only) | `--steps relabel` in enforcing, permissive and disabled | the three states recorded; not run on Ubuntu |
| K. keyscan check (new) | `default` step `04-collect` with `--allow-private-keys` (already in `05b`/`05d`) | agreement: collection proceeds, `ssh-keygen -y` and `ssh-keyscan` in the command log. Mismatch: add a synthetic HostKey drop-in without reload and expect the refusal `1 configured but not offered`; remove the drop-in and run `sshd -t`. A new small step is needed for the mismatch case; the existing kit has none |
| L. signal before confirmation | optional, local unit tests cover it | — |

Ubuntu labels also run `--steps sudors`. MIG-A1 (`--steps a1`) and MIG-A11
(`a11-a/b/c`) follow REQUIRED-FIVE.md and A11-RECOVERY.md unchanged.

Rules: each step prints `EXPECT` / `OBS` lines, never PASS. The reviewer
records each case with `lib/acc_record.py step`. An item that cannot be
observed is NOT VERIFIED, never PASS or N/A. Emulated or aarch64 results
never stand for x86_64. Afterwards stop and remove only the task's own guest
and reservation, and check twice that it is off.

### 4.3 The eight widening conditions (PLATFORM-AND-HOST-PLAN §4.3)

1. Add exactly one `(os_id, major, arch)` tuple at a time: no family,
   wildcard, blanket permit or skipped OS detection.
2. Real-host evidence: every required MIG item of ACCPREP §2 PASS on that
   tuple's real host (the v1.18.0 odm-c70..c75 measurements are prior
   evidence only, never reused as PASS).
3. Product-source check: a dev binary built from current product source with
   only the tuple added (checked with `check-measure-patch.py`) passes the
   target MIG tests on that host: gate pass and unmeasured refusal, encrypted
   collection, inspect, restore-recipe, fence, shadow refusal, backup
   refusal, write-error handling. SELinux states on EL only.
4. The MIG-path diff between the measured source and the committed source is
   0, or an independent audit confirms it has no effect.
5. Refusal-wording updates in a separate commit, audited in (b). With §3 of
   this document no wording change is needed any more; the list change alone
   is the commit.
6. RHEL is not added until measured on RHEL itself. AlmaLinux and Rocky
   results are not transferred.
7. The existing safety boundaries are unchanged: recipient allow-list,
   secret classification, host key and machine-id, known_hosts pinning,
   backup refusal, overwrite refusal, no secrets in logs, file permissions.
8. Before publication, reconcile the list, the supported OS table, the
   evidence and the CHANGELOG before the RC (V19-REL-13).

## 5. RR-MIG-04 (Owner decision, behaviour unchanged)

Facts for the decision (no code change in this batch):

- `--rebuilt-host-recovery SHA256:T` pins the recipe to the rebuilt
  target's current host key T as the operator verified it on the console.
  At plan/apply the target's key must be T, or the recorded source key S
  once restored. Any third key is refused. The machine-id is not compared
  (a rebuilt host has a new one).
- What binds the identity is the operator's known_hosts entry (strict host
  key check of the executor), the `--target-host` label equal to the source
  label, and the console-read fingerprint. No cryptographic proof shows that
  the rebuilt machine is "the same host". A machine that presents T (the
  operator pinned the wrong key, or T leaked) receives the source host
  identity.
- Plan and apply show a typed WARNING that names the pinned and the current
  key and says that the same-host identity is not proven cryptographically
  (W-01).
- Real-host status: MIG-A11 (rebuilt host with a different key) has the kit
  (`vm-a11-a/b/c.sh`, A11-RECOVERY.md). The ledger records the Owner decision
  as pending until MIG-A11 succeeds on a real host. This batch neither runs
  nor changes it.
- Options: accept as documented after a successful MIG-A11; or require
  additional binding (for example a source-signed transfer token), which is
  a design change outside this batch.
