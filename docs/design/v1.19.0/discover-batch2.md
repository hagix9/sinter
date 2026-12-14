# v1.19.0 batch 2, stream C1: RPM package-config (gated) and the exclusion report

Status: implemented on `work/v1.19.0-b2-c1` (local), awaiting independent
audit. Base: `discover-batch1.md` (A2 batch 1) §3–§4,
`docs/design/v1.18.0/discover-enroll-and-secrets.md` §5.2–5.3 and the S0
row of §14, `docs/design/v1.18.0/migration-collect-restore.md` §13–§14.

| Item | Result |
|---|---|
| V19-MIG-03 package ↔ config, RPM side | **部分実装 (partially implemented)**: code and tests present, **disabled** on every OS version until the Owner-approved measurement adds a tuple to `RPM_FORM_MEASURED` (empty, unchanged) |
| V19-MIG-02 RPM manual packages | groundwork only: same gate, better refusal text; no tuple added, no new dnf form |
| V19-MIG-23 exclusion report of plain discover | implemented (summary by reason + next step per path class) |

Not changed: `COLLECT_MEASURED`, `FENCE_MEASURED_OS`, `RPM_FORM_MEASURED`,
the nginx profile, the secret classification of discover and of encrypted
collection, the Debian package-config path, the default `sinter discover`
commands. No crate was added. No CLI option was added; `src/main.rs` is not
changed.

## 1. RPM package-config: the gate

`--profile ...,package-config` on the Red Hat family runs the RPM code only
when `(ID, major version, architecture)` of the target is in
`RPM_FORM_MEASURED` (the gate of v1.18.0 MIG-E5; batch 1 §4 proposed a
separate list for the ownership/verify forms, this batch uses the existing
one as instructed; a separate list can still be introduced when the
measurement records different results per form).

Today the list is empty, so on Rocky Linux / RHEL 9 and 10 (x86_64 and
aarch64) the run:

- runs **no** `rpm` command (and, as before, no `dnf` command);
- records `unsupported profile package-config` with the cause and the next
  step: *"RPM association is not enabled yet: its read-only rpm forms are
  not measured on rocky 10 x86_64, so no rpm command was run and nothing was
  compared with its package. Instead, name each configuration file you
  changed with --include-path PATH (files profile) and review it"*;
- adds the warning *"package-config: no configuration file was compared with
  its package on this host; an empty association list does not mean that
  nothing changed"*, so an empty `associations: []` in the provenance or the
  snapshot is never read as "unchanged".

The `packages` profile refusal on the same hosts now also says what to do:
*"... not measured on this OS version, so no dnf command was run; declare
the packages you need as package resources in the recipe yourself"* (the
substring "not measured" is kept).

Other OS families (neither Debian nor Red Hat): `unsupported` with the
family named and `--include-path` as the alternative.

Tests switch the gate on with a test-only tuple
(`TEST_RPM_MEASURED_TUPLES`, `#[cfg(test)]`), which goes through the same
`(ID, major, arch)` comparison as the real list; mismatching ID, major
version, architecture, or a `10.2` instead of `10` major leave the gate
closed (tested).

## 2. RPM package-config: forms and states (when enabled)

Fixed argv, operand after `--`, built in one place
(`DiscoverQuery::rpm_argv`) and used both for the command and for the
provenance record. Paths must pass `valid_include_path` and contain no glob
character; package names must pass `valid_package_name` (no leading `-`).
The target side refuses anything else without running a command (tested).
No write form exists (`-i`, `-U`, `-e`, `--rebuilddb`, `--setperms`,
`--setugids`, `--restore` are never built).

| Question | Form | Provenance digest |
|---|---|---|
| owner of an `--include-path` | `rpm -qf --qf '%{NAME}\n' -- <path>` | none |
| configuration files of a manual package | `rpm -qc -- <pkg>` | SHA-256 of the list |
| what differs from the package | `rpm -V --nodeps --noscripts --nomtime -- <pkg>` | none (it tells which files changed) |

The packages are those of the `packages.dnf-userinstalled` collector (so
both gates must be open); at most 1024 packages, 4096 configuration files.
`rpm -V` runs once per package that has configuration files; answers are
cached per run.

Strict parsing (any deviation → the package or the path is `unconfirmed`):

- `rpm -qf`: exit 0, empty stderr, every line a package name; the same name
  repeated (architecture instances) counts once; two names → unconfirmed.
  `admin_added` only for exit 1, empty stderr and exactly
  `file <path> is not owned by any package`. A missing file, a diagnostic,
  other text → unconfirmed.
- `rpm -qc`: exit 0, empty stderr; each line an absolute normalized path;
  exact repeats merged; the single line `(contains no files)` or empty
  output → no configuration files. Anything else → the package is
  unconfirmed (`unsupported package-config <pkg>` with `--include-path` as
  the next step).
- `rpm -V`: empty stderr; exit 0 with empty stdout (nothing differs) or exit
  1 with lines; each line `<9 attribute columns> [marker] <path>` (columns
  `SM5DLUGTP`, `.` or `?` per position) or `missing [marker] <path>`.
  `T` in the mtime column (despite `--nomtime`), unknown letters, a letter
  in the wrong column, a path with a space, one path with two different
  verdicts, any other exit → the whole answer is unreadable.

State of each configuration file (`role: conffile`); no content is read by
Sinter for the comparison:

| Condition | State | Candidate |
|---|---|---|
| secret-like name (`secret_name`) | `unconfirmed` (no verdict given) | no |
| verify answer unreadable | `unconfirmed` | no |
| absent, reported `missing` | `package_file_missing` | no |
| absent, not reported `missing` | `unconfirmed` | no |
| present, reported `missing` | `unconfirmed` | no |
| symbolic link / not a regular file | `unconfirmed` | no |
| not readable by others | `unconfirmed` (no verdict given) | no |
| not reported | `package_default` | no |
| `S` or `5` | `package_modified` (reason names the attributes) | yes, via `collect_file` (all exclusions apply) |
| `?` in `S`/`5`, no `S`/`5` | `unconfirmed` | no |
| only `M`, `U`, `G`, `L`, `D`, `P` | `package_modified`, "(content unchanged)" | yes, via `collect_file` |

An `--include-path` (`role: included_path`) gets the owner and, when the
path is a configuration file of that package, the state above (without a
second candidate). Owned but not a configuration file → `unconfirmed`
("owned, but not a configuration file of the package").

## 3. V19-MIG-23: exclusion report of plain discover

Before: plain discover recorded each excluded file as
`unsupported file <path>: excluded: <reason class>` but did not say how to
carry it over. Encrypted collection already reported its own exclusions
(`sinter: discover: excluded ...` and the per-reason totals); that is not
duplicated.

Now, only when at least one file was excluded (reason starting with
`excluded: `), `Engine::discover` appends warnings (printed by the existing
`sinter: discover: warning:` lines, stored in the provenance and snapshot
`warnings`):

1. a summary: `excluded N file(s) from the plain recipe (<reason> <count>,
   ...); only their paths and reasons were recorded, nothing of their
   content`;
2. one line per path class, using the path rules of encrypted collection
   (`collect_class`), naming the paths (at most 8; then "and N more (see the
   unsupported list)"):
   - ordinary file: `--secrets preview --secret-purpose restore (or deploy)
     --include-secret PATH`, then `--secrets encrypt --recipient AGE1
     --secrets-output FILE.age` (with `--sudo` when only root can read it);
   - private key: the same with `--allow-private-keys`, root login or
     `--sudo`;
   - host identity: `--allow-private-keys --allow-host-keys
     --secret-purpose restore`, root login or `--sudo`, host addressed by its
     inventory name;
   - shadow family: never collected; `--include-password-hash NAME` for an
     account's password hash;
   - password databases, `/proc`, `/sys`, `/dev`, `/run`: never collected.

A path that is itself secret-like (fails the content classifier) is shown
as `<withheld path>`, a path over 256 bytes as `<long path>`; every line
passes the content classifier, so `snapshot explain` shows it rather than
withholding it, and stays far below the snapshot reader's 8 KiB text limit
(tested). Runs without exclusions produce no new warning. Exclusions that
are not about content (`absent`, `larger than 64 KiB`, association
`unconfirmed` entries) are not part of this report.

## 4. Tests

`src/discover_b2_tests.rs` (scripted target, synthetic data):

- gate closed on Rocky 9/10 × x86_64/aarch64: refusal text (cause, OS
  tuple, next step), warning, `associations: []`, no `rpm`/`dnf` command;
- tuple matching (ID, major, arch, `10.2` vs `10`);
- enabled path (test-only tuple): every state of §2, candidates only for
  changed readable plain files, secret-like / owner-only files not read,
  glob path not sent, argv and digests in the provenance, round trip, no
  canary in any output, exactly 5 rpm commands, all of the three read-only
  forms;
- undeterminable answers (truncated `-qc`, `-V` exit 2, `-qf` diagnostic,
  two owners) → `unconfirmed`, nothing emitted;
- parsers of the three forms (accepted and refused inputs);
- argv builder and target-side refusal of unusable operands;
- MIG-23 report: reasons and counts, the four path classes and their
  options, canary absent, classifier-clean lines, no report without
  exclusions, withheld/long paths, cut lists, non-content entries ignored;
  hint classes follow `collect_class`.

`src/discover_assoc_tests.rs`: the batch 1 RPM fence test now checks the
gated refusal on Rocky 9 and 10 (the enabled path moved to the new file).

## 5. Needs real-host verification (before any tuple is added)

The measurement of `discover-batch1.md` §4.2 (OD-B1A2-1), for each of the
three rpm forms, plus:

- the exact `rpm -qf` "not owned" text and exit code, and the answer for a
  missing file, on EL9 and EL10;
- `rpm -qc` for a package without configuration files and for multilib
  pairs;
- `rpm -V` column layout of `missing` and attribute lines, `%ghost`
  configuration files (not verified for content by rpm: they may appear as
  `package_default`; the measurement must decide whether ghosts need a
  separate form or must be excluded), files excluded by `install_langs` /
  `--nodocs`, non-root runs (`?` columns), and that `--noscripts` prevents
  `%verifyscript`;
- the time of one `rpm -V` per manual package over SSH.

## 6. Left open

- V19-MIG-02 / V19-MIG-03 (RPM): Owner decision OD-B1A2-1 and the
  measurement; only then a tuple and the enabling commit (with evidence
  path).
- V19-MIG-23: the accounts profile does not yet say that password hashes
  are never read by plain discover (it would add a warning to almost every
  default run); candidate for the integrator to decide.
- `--profile` help text in `src/main.rs` still says "package-config (Debian
  family ...)", which stays accurate while the RPM side is disabled.
