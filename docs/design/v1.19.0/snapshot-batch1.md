# v1.19.0 batch 1, stream A3: offline discover snapshot commands

Items: **V19-MIG-06** (`sinter snapshot verify`, `sinter snapshot explain`)
and **V19-MIG-07** (`sinter snapshot render`). Status: implemented on
`work/v1.19.0-b1-a3`, self-reviewed, not independently audited.

Sources: `docs/design/v1.18.0/discover-enroll-and-secrets.md` §6.1–§6.3
(D2: snapshot, read-time checks, untrusted input rule, offline commands)
and `docs/design/v1.18.0/migration-collect-restore.md` §13 item 2 (the
single-file snapshot `sinter-discover-snapshot/1` that superseded the
directory layout for v1.18.0) and §14.2 (D2 partial; offline commands
deferred to here).

## 1. Scope of this batch

The snapshot format is unchanged: `sinter-discover-snapshot/1`, one JSON
file written by `sinter discover --snapshot FILE` (`src/discover.rs`,
`snapshot()`). Nothing in the writer changes. The new code is
`src/snapshot_cli.rs` (lib) and one subcommand variant plus one dispatch line
in `src/main.rs`.

`snapshot` is a new top-level command that never connects (D2 §6.3). It is
not an MCP tool, not reachable through `sinter serve` or the tunnel (the MCP
tool registry is a fixed list; nothing was added to it).

## 2. Read-time checks (all three commands)

- The file is opened with `O_NOFOLLOW | O_NONBLOCK` (final component; see
  §6), must be a regular file owned by the running user, not writable by
  group or others, with `nlink == 1`, at most 64 MiB (D2 §6.1). Failure:
  exit 2 with what to change (`chmod 600`, own file).
- Strict JSON: duplicate keys refused at any depth, no floating point
  numbers, no trailing data.
- `schema` is checked first: anything other than
  `sinter-discover-snapshot/1` is refused (exit 2) with the advice to use
  the Sinter version that wrote it or write a new snapshot (D2 §6.3: older
  Sinter refuses a newer schema).
- Closed key sets at every level; `applied` must be `false`;
  `collected_at` RFC 3339 UTC; text fields bounded and free of control,
  line-separator, bidirectional and invisible format characters.
- `ir[]`: the type is one of the seven types the writer produces
  (`package`, `service`, `group`, `user`, `file`, `directory`, `link`), with
  the exact `with` key set of that type. Each `with` value is decoded from
  the writer's encoding (`discover::quote` double-quoted string,
  `true`/`false`, canonical decimal integer) and must re-encode to exactly
  the stored text; the kind per key is fixed (for example `gid` integer,
  `enabled` boolean).
- Untrusted input rule (D2 §6.2): every item check of direct generation runs
  again on the stored item: package and unit names, account names and
  paths, normalized absolute paths, numeric owner/group, four-digit mode,
  link targets, the `{{` refusal, `secret_name`, and the content classifier
  on file content (a stored "clean" content that the classifier now refuses
  is refused; the content is not shown in the message).
- Consistency: id `<prefix>-<name>` as the writer forms it; ids unique;
  `source_key` equals `<kind>:<name or path>`; each item appears once; the
  resource's `collector` is the one the writer uses for that type and is
  listed in `collectors[]`.
- `artifacts[]`: at most 64; `artifact_id` 32 lower-case hex, unique;
  `ciphertext_sha256` 64 lower-case hex; `file_name` null or a plain name
  (no `/`, not starting with a dot).

## 3. `sinter snapshot verify FILE`

Runs §2, then for each linked artifact whose file name is recorded and that
exists **beside the snapshot**: the same file checks as for the snapshot
(and the artifact size cap of `restore_recipe`), a binary age header to
recipients (`secrets::inspect`, no decryption), the ciphertext SHA-256, and,
when `<artifact>.meta.json` is there, the sidecar's id, digest and size. A
mismatch is exit 2 ("do not restore from it"). A missing artifact is
reported as `NOT CHECKED` with the `--expect-sha256` value to use, and does
not fail the command (the procedure tells the operator to keep the artifact
digest elsewhere; the artifact may legitimately be stored apart).

Output (text):

```text
snapshot verify: OK web01.snapshot.json (sinter-discover-snapshot/1, written by sinter 1.18.1, sha256 <hex>)
host web01, collected 2026-12-06T00:00:00Z: 7 resources, 2 not taken in, 1 warnings, 1 encrypted artifacts
artifact 0123…cdef: ciphertext SHA-256 and age header match (no sidecar)
integrity only: a snapshot is not signed; keep it in a private directory
```

Exit: 0 valid, 2 invalid or refused, 5 read failure. Nothing is written.

## 4. `sinter snapshot explain FILE [--format text|json]`

Runs §2 (not the artifact checks), then prints: snapshot schema, writer
version and SHA-256; host label (never an address); collection time;
"nothing was applied"; OS facts; manual packages; enabled units; groups
(gid); users (uid, group, home, shell — the same personal data a recipe
holds, GECOS never collected); files (path, mode, owner, group, **content
size only**); directories; symbolic links; every item not taken in with kind,
key and reason plus a count per reason; warnings; linked artifacts by id,
file name and ciphertext SHA-256 (contents are not in the snapshot and are
not shown); the next step (`render`, and `secrets restore-recipe` with
`--expect-sha256`).

Every free text from the snapshot is terminal-sanitized and is **withheld**
(`<withheld: secret-like text>`) when the discover content classifier would
not take it in. The writer never stores secrets; this protects against a
forged or damaged snapshot.

`--format json` prints schema `sinter-discover-snapshot-explain/1` with the
same information (counts, lists, `reasons` map). `--lang ja|en` of D2 §6.2
is not implemented (English only, like the rest of the CLI output).

## 5. `sinter snapshot render FILE --output PATH`

1. Output check before reading: the name is printable ASCII, not a dot
   file; the path does not exist (a symbolic link included); the directory
   is a real directory owned by this account and not writable by group or
   others. Exit 2 otherwise ("never overwrites; choose a new name").
2. §2 on the snapshot.
3. The recipe text is produced by the existing writer
   `discover::render_yaml` from the stored IR (no second generator), plus
   comment lines inserted before `version: 1`: rendered offline from a
   discover snapshot, the snapshot SHA-256, the count of items not taken in,
   and one line per linked artifact (id, file name, ciphertext SHA-256, and
   that it is restored with `sinter secrets restore-recipe
   --expect-sha256`). The existing header ("candidate recipe: NOT APPLIED",
   "review every resource") stays first.
4. The existing `discover::round_trip` loads the text with the recipe
   loader in a private directory beside the output; it must give back
   exactly the stored resources (exit 4 otherwise, nothing written).
5. Output check again, then `securefile::publish_new` (mode 0600, exclusive,
   never a replacement).

No provenance file is written: the provenance of a snapshot is the snapshot
itself, named in the header by its SHA-256. No vars or inventory candidate is
written (the design specifies none for render). Nothing is applied, planned
or contacted; `.age` files are not copied (the single-file snapshot links
artifacts by id and digest instead of holding `secrets/*.age`).

Exit: 0 written, 2 invalid snapshot or refused output, 4 candidate did not
load back, 5 write failure.

## 6. Deferred or limited (reported to the Owner)

| Design item | State |
|---|---|
| D2 §6.1 "no symbolic link in any path component" (fd walk) | final component only (`O_NOFOLLOW`); parent components are followed. The parent of the *output* must be a real directory owned by the user. |
| D2 §6.1 directory layout, `MANIFEST.sha256`, `secrets/*.age` carried into render output | not applicable: superseded by the single-file snapshot (migration §13); the artifact check of `verify` replaces the manifest/secret_ref check for linked artifacts |
| D2 §6.2 `render <SNAPSHOT>…` with several snapshots, `--output-dir`, `--against` | not implemented (multi-host D3/S2 deferred) |
| D2 §6.2 `explain --lang ja|en` | not implemented |
| D2 §8 `snapshot diff` | not implemented (D5) |
| Free-text fields (`unsupported`, `warnings`) as closed enums | bounded safe text instead (the writer's reason list may grow); secret-like text is withheld by `explain` |
| Authenticity | none: digests detect damage or substitution only when the operator keeps the digest elsewhere (D2 §6.2) |

## 7. Tests

`src/snapshot_cli_tests.rs` (unit, synthetic data, snapshots produced by the
real writer `discover::snapshot`): every value decodes; render equals the
direct writer output plus comment lines only; canonical scalar decoding;
unknown schema; 30+ structural refusals; content re-classification with a
canary never echoed; duplicate keys, trailing data, size cap; explain text and
JSON (no content, withheld secret-like warning); render writes once, mode
0600, loads with the recipe loader, refuses overwrite, symbolic link output
and open directory; input file checks (mode, hard link, symbolic link,
missing, directory); artifact digest match/mismatch/missing/not age; empty
discovery. `tests/snapshot_cli.rs` drives the binary: exit codes and that
`--help` lists the commands.
