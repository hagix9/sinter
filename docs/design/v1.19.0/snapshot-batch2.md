# v1.19.0 batch 2, stream C2: `sinter snapshot diff`

Item: **V19-MIG-08** (`sinter snapshot diff OLD NEW`). Status: implemented on
`work/v1.19.0-b2-c2`, self-reviewed, not independently audited.

Sources: `docs/design/v1.18.0/discover-enroll-and-secrets.md` §8 (D2 snapshot
differences, D5) and §6.1 (read-time checks), the batch 1 note
`snapshot-batch1.md` (§2 read-time checks, §6 deferred items) and the backlog
entry V19-MIG-08 (migration check only, not monitoring; Sinter sends no
notifications).

Owner decision: the exit code for "differences found" is **7**, as the design
proposes (OD-DSC-3, "7, the existing drift code"). OD-DSC-3 is still listed as
open in the design's decision table; the integrator must have it confirmed
before release (changing it is one constant, `snapshot_cli::diff::EXIT_DIFFERENT`,
and the tests that name it).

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
| encrypted artifacts | an artifact with the same id and ciphertext SHA-256 in both is identical | everything else: "not compared (encrypted)", never decrypted, not a difference |
| not taken in, warnings, associations | counts shown | items (use `snapshot explain`) |

D2 §8 lists "preset deviation" for units and "§5.2 state" for files; the
single-file snapshot stores neither, so neither is compared. The content
comparison is exact equality of the stored (classifier-accepted) text; no
digest of it is printed.

## 4. Output

Text: one header line per snapshot (file, host, collection time, OS, writer
version, SHA-256), the `--cross-host` reason when used, a note when NEW was
collected before OLD, then per area in a fixed order (packages, units, groups,
users, files, directories, links) lines `+ key (fields)`, `- key (fields)`,
`~ key: field old -> new`, and `~ path: content differs (content is not
shown)`, then the artifact and "not compared" lines and

```text
summary: 8 differences (1 added, 1 removed, 6 changed), 1 items unchanged
```

or `summary: no differences (N items unchanged)`. A change counts once per
field. Items are ordered by area, key, then field (the order of the table
above), independent of the order inside the snapshots.

JSON (`--format json`), schema `sinter-discover-diff/1`, stable keys:
`old`/`new` (file, sha256, host, collected_at, sinter_version, os, counts),
`cross_host`, `different`, `summary` (differences, added, removed, changed,
unchanged), `items[]` (`area`, `key`, `change` = added/removed/changed,
`field` or null, `old`, `new`; for an addition or removal the side is an
object of the item's fields with `content_bytes` instead of content; for a
content change both are null), `not_compared` (artifacts with counts and
`identical_ciphertext`; not-taken-in, warnings, associations).

`--quiet` prints nothing on stdout (errors still go to stderr); it excludes
`--format`.

Every value from a snapshot is shown through the `explain` rule:
terminal-sanitized, and `<withheld: secret-like text>` when the discover
content classifier would not take it in.

## 5. Exit codes

0 no difference; 7 differences; 2 invalid snapshot, refused comparison, bad
option; 5 a file could not be read (as `verify`). An encrypted artifact that
cannot be compared never makes the exit code 7.

## 6. Deferred (reported)

| Design item | State |
|---|---|
| D2 §8 `--identity FILE` (decrypt both artifacts in memory, report same/different) | not implemented; artifacts are "not compared" |
| D2 §8 `--lang ja` | not implemented (English only, like the rest of the CLI) |
| unit preset deviation, file §5.2 state | not in the snapshot format; not compared |
| several snapshots / multi-host (D3) | not implemented |
| OD-DSC-3 confirmation | exit 7 implemented as proposed; Owner confirmation pending |

## 7. Tests

`src/snapshot_cli_tests.rs` (snapshots from the real writer
`discover::snapshot`, synthetic data): identical snapshots (text, JSON, quiet,
exit 0); every change kind in fixed order with a content canary never shown in
text or JSON; order independent of stored order; reversed direction; a
secret-like link target withheld; two hosts and two OS versions refused without
`--cross-host`, accepted with it, the writer version ignored; artifacts with the
same and a different ciphertext digest (exit 0 both); both inputs checked like
`verify` (forged `applied`, open mode). `tests/snapshot_cli.rs`: the binary's
exit codes 0/7/2, `-q`, JSON, `--cross-host`, `-q` with `--format` refused, an
unknown format, a missing file, and `diff` in `snapshot --help`.

Platform: macOS ARM64 native only. The command reads local files only; no
Linux-specific code. Linux NOT VERIFIED in this batch.
