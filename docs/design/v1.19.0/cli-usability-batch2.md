# v1.19.0 design: daily CLI usability, batch 2 (stream C2)

Status: **IMPLEMENTED on `work/v1.19.0-b2-c2`, not released, not independently
audited.** Register entries: V19-UX-16 (part: connection-free inventory
listing, misuse guidance for a missing recipe, `--quiet` where it fits),
V19-UX-01 (policy: fewer repeated inputs, simpler target selection). Batch 1 is
`cli-usability-batch1.md`; DESIGN §39 and §40 stay authoritative and need the
additions of §5.

## 1. `sinter inventory list [SELECTOR…]` (V19-UX-16)

Shows what an inventory holds, and what a selector would select, without
connecting. It was not present before (checked: no `inventory` command, no
`--list-hosts`; `validate` with a selector reads the inventory but needs a
recipe and prints counts only).

```text
$ sinter inventory list @web
inventory: /work/hosts.yaml (auto-detected)
selector: @web
hosts (2):
  web01  address 192.0.2.11  groups web
  web02  address 192.0.2.12  port 2222  user deploy  groups web
groups (2):
  db: db01
  web: web01, web02
nothing was contacted (read from the inventory file only)
```

Which inventory (the order of a run with a selector, DESIGN §39.3, §40.1,
§40.4, without a recipe):

1. a project file with `environments`: `--env NAME` lists the inventory that
   environment is bound to (`--inventory`, if also given, must be that same
   file: `environment_inventory_mismatch`). Without `--env` it is
   `environment_required`, unless `--inventory` is given (listing a file is
   harmless; a run still needs `--env`);
2. `--inventory PATH` (no fallback);
3. the project file's `inventory`;
4. detection in the current directory (`hosts.yaml` … `inventory.toml`; only
   one may exist; parent and home directories are not searched).

`--config PATH` and `--no-config` work as for plan. An inventory named by the
project file is held to the rules of a detected one (`check_named_file`, no
`known_hosts`, no relative `identity_files`), as in a run. `--env` without a
project file with environments is `environment_not_configured`.

Selector: the grammar and checks of plan (batch 1 §1), evaluated as for a
recipe without `targets`: `@all` only when written, the same hints ("did you
mean web01?", "write @all"), exit 2 for anything undefined. Listed are the
selected hosts in inventory order; the group list is always complete.

Shown per host: name, address (the host name when omitted), port and user
when set, groups, `management_path loopback` when declared. Not shown:
`known_hosts` and `identity_files` paths, variables. JSON (`--format json`):
schema `sinter-inventory-list/1` with `inventory`, `inventory_source`
(`--inventory`, `project file`, `auto-detected`), `selector` (the arguments),
`hosts[]` (`name`, `address`, `port`, `user`, `groups`, `management_path`
`ssh`|`loopback`), `groups` (name → members) and `contacted: false`.

Exit: 0 listed; 2 no inventory, an invalid inventory, an undefined selector
item, an environment error or an unknown format. Nothing is contacted, `ssh -G`
is not run, no variables file and no recipe are read.

## 2. Next step for a recipe argument that names no file (V19-UX-16)

When the recipe argument resolves to a path that does not exist, the loader's
message stays first (`cannot read recipe X: No such file or directory`) and
one hint is added, in this order:

| situation | added text |
|---|---|
| the argument starts with `@`, `host:` or `group:`, holds `,`, or is a bare name without a recipe extension while a later argument ends in `.yaml`/`.yml`/`.toml` | "the first argument is the recipe and every further argument a selector: write the recipe first (for example: site.yaml web01 @db)" |
| no recipe extension, and `NAME.yaml`, `.yml` or `.toml` exists beside it | "no extension is added to a recipe name: did you mean site.yaml?" |
| a recipe file in the same directory within edit distance 1 (names up to 6 characters) or 2 | "did you mean site.yaml?" (at most three, in name order) |

Nothing else changes: the hint is text only, the exit code stays 2, no
extension is ever added and no other file is used. Without a hint the message
is exactly as before. The directory scan reads at most 4096 names of the
argument's own directory, ignores dot files and names that are not UTF-8, and
shows names sanitized.

## 3. `--quiet`

`sinter snapshot diff -q` prints nothing and answers by exit code (0/7/2, see
`snapshot-batch2.md`). For plan, apply and audit `--quiet` is **not** added in
this batch: what a quiet run may leave out (privilege notes, left-over notes,
PARTIAL lines) is part of the display specification of V19-UX-05, which needs
the Owner's decision.

## 4. Not done in this batch (reported)

| Item | Reason |
|---|---|
| plan shows all validation errors at once | the recipe loader (`src/model.rs`, outside this stream) stops at the first error by design; collecting more needs loader changes and a fail-closed review of partial models. Deferred. |
| V19-UX-05 rest (summary changed/unchanged/warnings/errors, colour) | the display specification needs an Owner decision (backlog: 要（表示仕様）); the existing `summary:` and `status:` lines are read by acceptance scripts (`grep summary:`) and pinned by tests. Colour already follows `NO_COLOR`, `TERM=dumb` and non-TTY (`src/style.rs`). Deferred. |
| `--quiet` for plan/apply/audit | with V19-UX-05 (above) |
| misuse hint for an inventory group written as a list (`web: [web01]` instead of `web: { hosts: [...] }`) | the message comes from `src/inventory.rs` (outside this stream); candidate for the next batch |
| shell completion | needs `clap_complete` (a new crate) |
| facts display without a run | needs a connection; not "connection-free" |

## 5. DESIGN.md / documentation additions needed at integration

- CLI reference: `sinter inventory list [SELECTOR…] [--inventory P] [--env N]
  [--config P | --no-config] [--format text|json]` (§1).
- §39.3 (or the selector section): "to see what a selector selects without
  connecting, use `sinter inventory list SELECTOR`".
- §40.2: the hint of §2 (text only; the "no extension is added" rule is
  unchanged).

## 6. Verification

macOS ARM64 native only: `tests/cli_usability_batch2.rs` (inventory list text,
JSON, selector, hints, missing inventory, `--inventory`, project file
inventory, `--no-config`, environments: required, bound, unknown, mismatch;
missing-recipe hints for plan, audit, validate and apply, no hint when nothing
is near, an existing recipe unaffected; a logging `ssh` in `PATH` that is never
called). Linux NOT VERIFIED (no Linux-specific code). Independent audit: NOT
DONE.
