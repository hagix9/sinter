# v1.19.0 batch 2, stream C2: `sinter snapshot diff`

Item: **V19-MIG-08** (`sinter snapshot diff OLD NEW`). Status: implemented on
`work/v1.19.0-b2-c2`, self-reviewed, not independently audited. Batch 3
(stream D1, `work/v1.19.0-b3-d1`) corrected audit finding **B2-A-M01**: the
result is now `same`, `different` or `not_determined` (§5), and the
collections outside the compared fields are matched entry by entry (§3);
self-reviewed, not independently audited.

Sources: `docs/design/v1.18.0/discover-enroll-and-secrets.md` §8 (D2 snapshot
differences, D5) and §6.1 (read-time checks), the batch 1 note
`snapshot-batch1.md` (§2 read-time checks, §6 deferred items) and the backlog
entry V19-MIG-08 (migration check only, not monitoring; Sinter sends no
notifications).

Owner decision (OD-DSC-3, settled with B2-A-M01): `same` exits 0,
`different` exits 7 (the existing drift code), `not_determined` also exits 7.
No new exit code is used. The constant is `snapshot_cli::diff::EXIT_DIFFERENT`.

## 1. Command

```text
sinter snapshot diff OLD NEW [--format text|json] [-q|--quiet] [--cross-host]
```

Offline: no host, no `ssh`, no recipe, no variables file, nothing written.
The code is `src/snapshot_cli_diff.rs` (a child module of `snapshot_cli`) and
one subcommand variant in `src/snapshot_cli.rs`.

## 2. Inputs

Both files are read with exactly the checks of `snapshot verify` (batch 1 §2:
no final symbolic link, regular file owned by the user, not writable by group
or others, one hard link, 64 MiB, strict JSON, closed keys, every item re-checked
as discover checks it, content re-classified). A failure of either is exit 2
and names the file. Linked artifacts are not opened (this is `verify`'s job).
In addition, a snapshot that records one path as two kinds (for example a
file and a directory; `verify` accepts it because the source keys differ) is
refused by `diff` (exit 2): its comparison would hide a difference.

Two snapshots of different host labels, or of a different OS id, OS version or
architecture, are refused (exit 2) unless `--cross-host` is given; the message
names both values and the option. The Sinter version that wrote a snapshot is
shown and never a reason to refuse.

## 3. What is compared

Identity: packages and units by name, groups and users by name (a group and a
user of the same name are different items), files, directories and symbolic
links by path in one key space (a path that changes kind is one change,
`field: kind`).

| Area | Compared | Not compared |
|---|---|---|
| packages | presence (manual set) | versions (not stored in a snapshot) |
| units | presence (enabled unit files) | runtime state (not stored) |
| groups | presence, gid | — |
| users | presence, uid, group, home, shell | GECOS, shadow (never collected) |
| files | presence, kind, mode, owner, group, content (equal or not) | content text: never shown |
| directories | presence, kind, mode, owner, group | — |
| links | presence, kind, target | — |

The collections that are not resources are matched entry by entry (never by
count alone). An entry that is not matched on the other side **could not be
compared**: it does not count as a difference, but it makes the result
`not_determined` (§5).

| Collection | Matched by | Not matched means |
|---|---|---|
| encrypted artifacts | artifact id and ciphertext SHA-256 (the file name is a location and is ignored); never decrypted | another ciphertext under the same id, or an id on one side only |
| not taken in (`unsupported`) | kind, key and reason, as a multiset | an entry on one side only (also when the counts are equal) |
| warnings | text, as a multiset | a warning on one side only |
| associations | the full stored record (kind, owner, path, role, state, candidate, source_key, reason, handler_candidate), as a multiset | a record on one side only, or any one stored field differs |

The snapshot reader keeps every stored key of an association (`AssocRef` in
`src/snapshot_cli.rs`, extended in batch 3; the strict checks are unchanged),
so identical association records are `same` and a record with any field
changed is `not_determined`. Associations stay outside the compared areas:
they are unconfirmed configuration records written by an opt-in profile, not
resources, and none becomes a resource of the candidate recipe.

Interpretations accepted by the coordinator (batch 3):

- An entry that matches on both sides (for example the same item not taken
  in, with the same kind, key and reason) is observed in neither snapshot
  and does not by itself make the result `not_determined`; the count is
  shown.
- Collector records (argv, exit status, output digest) are provenance and
  are not compared.

Not in scope, listed every time (text and JSON `not_in_scope`): package
versions, unit preset, unit runtime state and file §5.2 state. D2 §8 lists
"preset deviation" for units and "§5.2 state" for files; the single-file
snapshot stores none of these, so they are observed in neither snapshot and
do not decide the result (`affects_result: false`). Collector records
(argv, exit status, output digest) are provenance and are not compared. The content
comparison is exact equality of the stored (classifier-accepted) text; no
digest of it is printed.

## 4. Output

Text: one header line per snapshot (file, host, collection time, OS, writer
version, SHA-256), the `--cross-host` reason when used, a note when NEW was
collected before OLD, then per area in a fixed order (packages, units, groups,
users, files, directories, links) lines `+ key (fields)`, `- key (fields)`,
`~ key: field old -> new`, and `~ path: content differs (content is not
shown)`, then the compared scope per area (`compared:`), one line per
collection of §3 (`none in either snapshot`, `all the same (basis)`, or the
counts with `N not comparable`, the reason, and one `-`/`+`/`~` line per
entry that is not matched), the
`not in scope:` line, and

```text
summary: 8 differences (1 added, 1 removed, 6 changed), 1 items unchanged
result: different (exit 7)
```

or `summary: no differences (N items unchanged)` with `result: same (exit 0)`,
or `summary: nothing compared differs (N items unchanged), but K entries could
not be compared` with `result: not_determined (exit 7): not reported as the
same, because something could not be compared`. The words "no differences"
are printed only for `same`. A change counts once per
field. Items are ordered by area, key, then field (the order of the table
above), independent of the order inside the snapshots.

JSON (`--format json`), schema `sinter-discover-diff/1`, stable keys:
`old`/`new` (file, sha256, host, collected_at, sinter_version, os, counts),
`cross_host`, `different`, `summary` (differences, added, removed, changed,
unchanged), `items[]` (`area`, `key`, `change` = added/removed/changed,
`field` or null, `old`, `new`; for an addition or removal the side is an
object of the item's fields with `content_bytes` instead of content; for a
content change both are null), `not_compared` (artifacts with counts and
`identical_ciphertext`; not-taken-in, warnings, associations; kept unchanged
for compatibility). Added in batch 3: `result` (`same`, `different`,
`not_determined`), `determined` (false only for `not_determined`),
`exit_code`, `summary.not_comparable`, `compared_scope[]` (`area`,
`compared`), `not_comparable[]` in the order artifacts, not_taken_in,
warnings, associations (`area`, `basis`, `reason`, `old`, `new`, `same`,
`count`, `entries[]` with `change`/`old`/`new`), and `not_in_scope` (`items`, `reason`,
`affects_result: false`). `different` keeps its meaning: a compared field
differs.

`--quiet` prints nothing on stdout (errors still go to stderr); it excludes
`--format`.

Every value from a snapshot is shown through the `explain` rule:
terminal-sanitized, and `<withheld: secret-like text>` when the discover
content classifier would not take it in.

## 5. Exit codes

| Result | Condition | Exit |
|---|---|---|
| `same` | no compared field differs, and every entry of §3's collections is matched | 0 |
| `different` | at least one compared field differs | 7 |
| `not_determined` | no compared field differs, but at least one entry could not be compared | 7 |

Text, JSON and `-q` give the same exit code. 2 invalid snapshot, refused
comparison, bad option; 5 a file could not be read (as `verify`). An
undetermined comparison never exits 0.

## 6. Deferred (reported)

| Design item | State |
|---|---|
| D2 §8 `--identity FILE` (decrypt both artifacts in memory, report same/different) | not implemented; artifacts are "not compared" |
| D2 §8 `--lang ja` | not implemented (English only, like the rest of the CLI) |
| unit preset deviation, file §5.2 state | not in the snapshot format; not compared |
| several snapshots / multi-host (D3) | not implemented |
| OD-DSC-3 confirmation | settled (B2-A-M01): same 0, different 7, not_determined 7 |

## 7. Tests

`src/snapshot_cli_tests.rs` (snapshots from the real writer
`discover::snapshot`, synthetic data): identical snapshots (text, JSON, quiet,
exit 0); every change kind in fixed order with a content canary never shown in
text or JSON; order independent of stored order; reversed direction; a
secret-like link target withheld; two hosts and two OS versions refused without
`--cross-host`, accepted with it, the writer version ignored; artifacts with the
same id and digest (exit 0, also under another file name), another digest and
an artifact on one side only (each `not_determined`, exit 7); items not taken
in that differ with equal counts, only in the reason, and by multiplicity;
warnings that differ; identical associations (`same`, also with a candidate
and source key) and associations that differ in reason, handler candidate,
source key or state, or are on one side only (`not_determined`), with a
secret-like reason withheld; the reader keeping all association fields; the fixed scope and not-in-scope lines; a compared difference
wins (`different`); a canary and secret-like warning and key withheld in
uncompared entries; text, JSON and quiet exits equal in every case; both
inputs checked like `verify` (forged `applied`, open mode). `tests/snapshot_cli.rs`: the binary's
exit codes 0/7/2, `-q`, JSON, `--cross-host`, `-q` with `--format` refused, an
unknown format, a missing file, `diff` in `snapshot --help`, and
`not_determined` (unsupported entry, artifact digest, artifact on one side)
exiting 7 in text, JSON and `-q` with `same` exiting 0.

Platform: macOS ARM64 native only. The command reads local files only; no
Linux-specific code. Linux NOT VERIFIED in this batch.
