# v1.17.0 design: SSH observation batching (performance S1)

Status: **IMPLEMENTED on `work/v1.17.0-ssh`, NOT RELEASED** (2026-12-01).
DESIGN §69 points here. Candidate S1 of `performance-ci-acceptance.md` §1.3
("batched read-only observation ... prototype with equivalence tests and
security review; adopt only with measured gain on Linux").

## 1. Problem

Over SSH every target command is its own exec channel: about three to four
network round trips. Plan and audit are almost entirely small read-only
commands, so their wall time is round trips. Measured before this change on
the Air-internal Lima VM (Rocky 10 aarch64, connecting user not root, mixed
recipe in `/var/tmp`): plan 1.84 commands per resource, audit 1.09, about
9–14 ms each (§5).

| Resource type (paths absent, in the shared `/var/tmp`) | plan | audit |
|---|---|---|
| file / directory / link | 2 `stat` (entry gate; plan repeats it for the parent check) | 1 `stat` |
| package (`rpm -q`) | 1 | 1 |
| service (`systemctl show`) | 1 | 1 |
| user / group (`getent -s files`) | 1 | 1 |
| sysctl (`test -x` + `sysctl -n`) | 2 | 2 |

Already implemented before this change and not duplicated here: one SSH
session per run (no ControlMaster needed: libssh2 channels on one session),
the account lookup memo (WP-P1), the shared parent walk per directory
(L-1/L-2) and the batched parent walk (Path C), parse-once (L1).

## 2. Design

### 2.1 Mechanism: a batch is many unchanged commands in one exec

A batch runs N commands of **one shape** (same program, same argv except the
last argument, same working directory, environment and time budget) inside
one remote `/bin/sh -c <constant script> sinter-observe-batch <item>...`.
For every item the script runs the item's exact command text — the text
`build_remote_command_with` produces for the item request without its last
argument, every word single-quoted, including `env -i -C <cwd> <env>` — with
the item appended as `"$a"`, standard input from `/dev/null`, and returns:

```
I <k>
O <base64 of the item's stdout> <status of that encoder>
E <base64 of (the item's stderr, LF, its exit status)> <status of that encoder>
...
Z <n>
```

The controller rebuilds each item's `Output` (exit status, stdout, stderr)
and keeps it in a cache keyed by the item's **exact request** (program,
argv, cwd, environment, time budget). The resource code then runs unchanged:
its own wrapper builds the same request, finds the answer, consumes it, and
interprets it with the existing strict contract (`interpret_stat`,
`PackageBackend::classify_observation`, `lookup`, the sysctl and service
parsers). No interpretation code was changed; `src/platform.rs` is untouched.

### 2.2 What is batched

| Kind | When | Request built by |
|---|---|---|
| package query (`rpm -q --queryformat %{NAME} --`, `dpkg-query -W -f=${Status} --`) | before the first resource | `TargetFs::package_query_sensitive` (captured, not dispatched) |
| `systemctl show --property=… --` | before the first resource | `systemctl_show_sensitive` |
| `getent -s files passwd|group` | before the first resource | `account_getent` |
| `sysctl -n --` | before the first resource | `sysctl_read` (also checks the name grammar) |
| `lstat` of a file, template, directory or link path (`stat -c … --`) | right after the parent walk of its directory opened it as the invocation's own identity | `inspect` |
| `test -x <program>` | memo per run (one ask per program) | `executable_present` |

The requests are obtained by calling the very wrapper the resource calls,
in a *capture* mode that records the request instead of dispatching it
(`TargetFs::capture_request`). A later change to a wrapper's argv therefore
changes the batched request with it; a request that no longer matches is
simply a cache miss (the ordinary command runs).

Not batched (ordinary per-resource path): sensitive or derived-sensitive
resources; resources with `when`; names that are not static literals; the
follow-up queries (NSS-wide `getent`, `dpkg-query` instances, `sha256sum`,
link text, xattrs, ACLs, hard link counts, the plan's second entry gate);
anything inside another account's tree (setpriv identity) or in a directory
read without following links (DESIGN §63); every other resource type.

### 2.3 Where it is on, and where it is never on

On: `sinter plan` and `sinter audit` (and the MCP host plan/audit tools)
over SSH. Conditions, all required: the `TargetFs` is read-only (no mutation
permit can exist), the executor is SSH, no fault injection, and
`SINTER_OBSERVATION_BATCH` is not `0|off|false|no` (diagnostic switch).

Never: apply (including its pre-mutation checks, TOCTOU re-checks, backup and
restore), local targets, the runner's read-only re-plan of an approved Tunnel
apply (`src/operate/runner.rs`) and the re-observation of `apply --approval`
(`src/main.rs`). Those two call `with_observation_batching(false)`
explicitly, so the approval re-observation stays exactly as before.

### 2.4 Safety properties (all mandatory; tests in §4)

1. **Strict framing and identification.** Item index, record order, record
   count and the end record are checked; any missing, duplicated,
   reordered, extra, truncated or malformed record, a non-strict base64, an
   encoder failure, a non-ASCII byte, a non-zero script status, any stderr
   of the script itself, or a truncated capture rejects the whole batch.
2. **Per-item status.** Each item keeps its own exit status. Statuses
   126–255 (shell reports of "cannot execute", "not found" and signals) and
   outputs at or above the single-command capture limit are not accepted:
   that item is observed again by its own command.
3. **Fallback only to the existing path.** A rejected batch or refused item
   leaves nothing cached; the per-resource command runs and decides. A batch
   never produces a result of its own, so an anomaly can only cost time.
4. **No injection.** The script is a constant; only the quoted item command
   prefix is substituted (built from Sinter's own constants and the target's
   home, every word single-quoted). Items are positional parameters used only
   as `"$a"`; a NUL in an item is never batched.
5. **Encoder proof.** The script first proves the encoder is GNU
   `base64 -w0` (`printf ab | base64 -w0` is exactly `YWI=` with no line
   feed); otherwise it exits 97 and the batch is rejected (macOS `base64`
   ends with a line feed: proven to fail closed in the tests).
6. **Bounds.** ≤ 128 items and ≤ 48 KiB of item text per batch (the remote
   line stays far below Linux's 128 KiB single-argument limit, since sshd
   passes it to the login shell as one argument); the response is bounded by
   the 1 MiB capture limit; budget 300 s like a single observation.
7. **Sensitive values.** Sensitive resources are never batched, so their
   values never appear in a batch command line or its log; their own commands
   stay redacted as before.
8. **Cache lifetime.** One read-only run; each answer serves one identical
   request once, so a repeated observation runs again. The foreign read-only
   channels (plugin observations, the PostgreSQL role query) drop the cache
   before they run. No mutation can happen while it exists (read-only target).
9. **Order.** Batching changes no resource order; results are produced in
   dependency order by the unchanged loop.

### 2.5 Freshness and other observable differences

- An answer is taken at the start of the run (or when the directory's walk
  opened it) instead of right before its resource. The window is the
  duration of one read-only run (seconds after this change). Plan and audit
  never mutate; apply re-observes everything per resource.
- Prefetching may read a fixed-query observation for a resource that the
  loop later does not observe (a failed dependency in plan, a pending
  systemd manager change). These are the same read-only commands.
- Target-side logs: one `sh` exec (and, with `--sudo`, one sudo log line)
  per batch instead of one per command. A sudo policy that refuses
  `/bin/sh` makes every batch fail: it falls back to single commands.
- `ExecStats` and the command log count the batch as one `sh` command.
- Some shells print a "Killed" job report on their own stderr when an item
  dies of a signal: the batch is rejected (fail closed) and re-observed.

## 3. Rejected / left for later

- Pipelined channels (N2): libssh2 opens one channel at a time per session.
- Batching `sha256sum`, link text or xattrs: they follow links or read
  content; they must stay behind the entry gate's verdict (§63, FS-2).
- The plan's second entry gate in a shared directory (1 `stat` per path):
  a deliberate live re-check; serving it from the batch would remove a
  check, so it stays (future candidate only with a security review).
- Package classification (RA2-01) is being revised separately; the batch
  only carries the raw query, so the revision applies unchanged.

## 4. Tests

- `src/obsbatch.rs` unit tests: exact reconstruction (binary, no trailing
  newline, empty), missing / duplicate / reordered / extra / swapped records,
  every truncation prefix, failed or noisy batches, malformed base64 and
  statuses, non-ASCII, shell statuses and oversized items refused
  individually, hostile items only as positional parameters, shape grouping.
- `tests/observation_batch.rs` (scripted target): batched plan and audit equal
  unbatched ones (text, JSON and result structures) for every batched type,
  present and absent; refused entry identical; nine malformed-response kinds
  each fall back to exactly the unbatched command sequence with identical
  output; item statuses 126/127/137/255 re-observed singly; a failing query
  stays the same failure; hostile path names are items, not script text;
  sensitive and conditional resources never batched; apply never batches;
  switch-off and fault injection disable it; one answer serves one identical
  request once; dependency order unchanged; 300 items split into bounded
  batches and long names respect the byte bound.
- `tests/obsbatch_shell.rs`: the real script under the local `sh`, `dash` and
  `bash` versus the same commands run singly (hostile paths, binary output,
  both streams, statuses 0–130, a signal, stdin); over SSH on a real target
  (`#[ignore]`, run on the Rocky 10 VM, PASS).

## 5. Measurements

See the evidence directory
`audit-artifacts/v1.17.0-rc-2026-12-01/ssh/` (project records). Air-internal
Lima VM `rocky10-build` (Rocky 10.2 aarch64, native vz, 4 vCPU), connecting
user not root, before = `eea618b`, after = this branch, release builds,
interleaved runs.

Remote commands per run after setup (real SSH, `ExecStats`; files and
directories absent in the shared `/var/tmp`, packages installed):

| Recipe | plan before | plan after | audit before | audit after |
|---|---|---|---|---|
| mixed 10 (50 % file, 25 % dir, 25 % package) | 27 | 19 | 19 | 11 |
| mixed 100 | 184 | 86 | 109 | 11 |
| mixed 1,000 | 1,759 | 767 | 1,009 | 17 |
| 8 types round robin, 100 | 170 | 65 | 131 | 26 |
| file 1,000 | 2,009 | 1,017 | 1,009 | 17 |
| package 1,000 | 1,000 | 8 | 1,000 | 8 |
| service / group / user 10 | 10 | 1 | 10 | 1 |
| sysctl 10 | 30 | 12 | 30 | 12 |

Wall time, p50 / p95 seconds (interleaved before/after runs; 9 reps for
n = 10, 7 for mixed 100, 5 for 1,000 mixed and single-type 100, 3 for the
other 1,000 cases). The host was shared with other agents' builds during
part of the runs; interleaving spreads that load over both binaries.

| Recipe | plan before | plan after | audit before | audit after |
|---|---|---|---|---|
| mixed 10 | 0.460 / 0.632 | 0.389 / 0.429 | 0.400 / 0.449 | 0.318 / 0.487 |
| mixed 100 | 1.834 / 1.855 | 1.173 / 1.260 | 1.239 / 1.271 | 0.532 / 0.564 |
| mixed 1,000 | 16.57 / 17.43 | 8.92 / 9.75 | 10.17 / 11.05 | 3.34 / 4.24 |
| 8 types, 100 | 2.466 / 2.620 | 1.389 / 1.449 | 2.208 / 2.457 | 0.945 / 1.076 |
| file 100 | 4.025 / 5.633 | 2.690 / 4.024 | 2.388 / 2.453 | 0.868 / 0.958 |
| directory 100 | 1.846 / 3.507 | 1.114 / 2.539 | 1.578 / 1.858 | 0.559 / 0.749 |
| link 100 | 2.628 / 2.743 | 1.593 / 1.743 | 1.020 / 1.040 | 0.385 / 0.411 |
| package 100 | 1.295 / 1.565 | 0.685 / 0.727 | 1.295 / 1.318 | 0.695 / 0.748 |
| sysctl 100 | 1.609 / 1.716 | 0.327 / 0.338 | 1.621 / 1.688 | 0.350 / 0.366 |
| group 54 | 0.512 / 0.600 | 0.196 / 0.220 | 0.506 / 0.581 | 0.201 / 0.262 |
| user 34 | 0.370 / 0.402 | 0.182 / 0.234 | 0.381 / 14.65 (one stall) | 0.177 / 0.203 |
| service 15 | 0.277 / 0.297 | 0.210 / 0.233 | 0.279 / 0.294 | 0.221 / 0.226 |
| file 1,000 | 14.51 / 17.15 | 8.51 / 9.91 | 8.68 / 11.11 | 1.88 / 2.37 |
| package 1,000 | 12.59 / 13.18 | 5.89 / 6.74 | 11.84 / 11.96 | 5.63 / 5.64 |

- Controller CPU and max RSS are unchanged within resolution (mixed 1,000:
  plan 0.25 → 0.15 s CPU, RSS 24.9 → 23.8 MiB).
- Bytes on the wire (one connection, both directions): mixed 100 plan
  153 → 100 KB, audit 94 → 41 KB; mixed 1,000 plan 1,377 → 834 KB, audit
  783 → 241 KB.
- Apply is not batched: mixed 100 apply / converged apply show no
  regression (p50 40.9 → 38.7 s fresh, high variance from the shared host);
  plan and audit of the converged state (files present) 4.97 → 2.72 s and
  4.21 → 2.73 s.
- `SINTER_OBSERVATION_BATCH=0` behaves as the old binary (mixed 100 plan
  p50 5.76 s vs before 6.21 s vs batched 3.96 s, measured under heavy host
  load).
- Equivalence: plan and audit JSON, exit code and stderr of the before and
  after binaries are byte-identical for 14 recipes (including 1,000-resource
  ones) and for a recipe with broken items (unknown sysctl, missing service,
  user and package: plan exit 4 with the same error, audit exit 6).
- The remaining plan cost of path resources is the deliberate second entry
  gate `stat` (§3); package 1,000 is bounded by the target running 1,000
  `rpm -q` processes (≈ 5.6 s inside the VM).

## 6. Interfaces added

- `sinter::obsbatch` (script, framing parser, scripted-target helpers).
- `Executor::observation_batching`, `Executor::batch_item_command`.
- `Engine::with_observation_batching(bool)`, `Engine::observation_batching()`.
- `FakeTarget::with_observation_batch()`, `with_batch_tamper(BatchTamper)`
  (scripted targets take part only when a test asks, so every other test
  keeps its exact per-resource command sequence).
- Environment `SINTER_OBSERVATION_BATCH=0` turns batching off (diagnostic).
