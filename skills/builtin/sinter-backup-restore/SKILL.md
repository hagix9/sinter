---
name: sinter-backup-restore
description: "What Sinter backups are and are not, and how recovery works. Covers the recipe backup declaration (paths, directory, resources), where apply stores copies on each target, what is copied and refused, backups in plan, audit and partial runs, and the rule that Sinter never restores, rotates or deletes backups — recovery is a new recipe, plan and apply by a human. Use when a recipe declares backup, when someone asks to roll back or restore after an apply, or when a backup failure stopped an apply."
license: Apache-2.0 OR MIT
---

# Backups and recovery

Japanese: [references/ja.md](references/ja.md).

## The rule

- A backup is a **copy taken on the target before apply changes anything**.
- **Sinter never restores automatically**, and never rotates or deletes
  backups. A backup is not a rollback (DESIGN §36 forbids automatic rollback
  or restore). A failed apply leaves earlier changes in place.
- Recovery is a human decision: write or adjust a recipe that describes the
  state you want back, then validate, plan and apply it with the CLI, and
  audit afterwards.
- MCP tools never take, list or restore backups.
- Encrypted collection and restore for migration (v1.18.0+:
  `sinter discover --secrets encrypt`, `sinter secrets restore-recipe`) is a
  separate, local-CLI-only feature: it is not a backup, not a
  database-consistent backup and not a point-in-time snapshot, and its
  restore is also a reviewed candidate recipe that a human plans and applies.
  It is not available through MCP, WebMCP or the tunnel.

## Declaring backups

```yaml
backup:
  directory: /var/backups/sinter/web        # optional store for this file's paths (v1.10.0+)
  paths:
    - /etc/nginx/nginx.conf
    - path: /var/lib/app/data
      resources: [migrate]                  # v1.16.0+: only for partial runs
    - path: /var/lib/pgsql/data/postgresql.conf
      directory: /var/backups/sinter/pg     # a store of its own (v1.10.0+)
```

- Paths are static and absolute; `/` is rejected; paths may come from
  included files but must be unique; overlapping paths are refused.
- Store precedence: the path's `directory`, the file's `backup.directory`,
  the project file's `backup.directory`, the default store.
- `timestamp` (v1.23.0+, also in the project file): `true` stores below
  `<store>/<host>/<run-id>/`; `false` stores each state once below
  `<store>/<host>/`: the original name is always the newest copy, an older one
  is `<name>.<YYYYMMDD-HHMMSSZ>`, and nothing is added when nothing changed.
  Without it: `<store>/<run-id>/` as before. Existing copies are never moved.

## What apply does

- Copies every declared path before the first resource runs, into
  `/var/lib/sinter/backups/<run-id>/<original path>` with `--sudo`, or
  `~/.sinter/backups/<run-id>/<original path>` of the target user otherwise
  (or the declared store). Each host keeps its own copy.
- `<run-id>` is `<UTC timestamp>-<random>`, shared by all hosts of one
  invocation, suffixed per recipe in a bundle.
- Files, directories (recursively) and symlinks (as links) keep mode, ACLs,
  ownership and timestamps; other extended attributes and SELinux labels are
  best effort.
- A path that does not exist is recorded as `absent` (since v1.14.1 also when
  its parent directory does not exist yet).
- As root, a regular file in another account's directory is read as that
  account and copied (v1.10.0+). Refused: directories there, links, foreign
  or multiply linked files, setuid / setgid files, files over 1 GiB, files that
  change while read, anything directly in `/tmp`.
- If any needed backup fails, apply stops before any resource runs (exit 5)
  and names the kept partial run directory.
- Backup content never appears in output.
- v1.18.0+: plan and apply refuse, before contacting any host, a backup
  path that overlaps a known secret (exit 2, `backup_covers_secret`, no
  override): a file a resource of the run writes as a secret, or the host's
  own secrets (`/`, `/etc`, `/etc/ssh`, shadow files, `.ssh`, `private`,
  key-like names). `audit` is not refused.
- This is not a secret detector: it does not classify directory contents and
  can miss secrets written by earlier runs, commands, plugins or packages,
  hard links, bind mounts, or secrets under other names (`.pgpass`, for
  example). The store is plaintext and Sinter offers no encrypted backup.
  Before declaring a path, make sure it holds no secret; never widen a path
  to get past a refusal; keep secrets in an encrypted backup of your own.
- **A file copy is not a database backup.** Use the database's own tools for
  a live database.

## Plan, audit and partial runs

- `validate` checks the declaration only.
- `plan` lists each path with its store (`BACKUP <path> [planned]`) and copies
  nothing. Read the stores before running someone else's recipe.
- `audit` ignores backups.
- Partial runs (v1.16.0+): a declared backup that nothing that runs can need
  is not taken and is reported `skipped` (`SKIPPED_BY_USER`).
- JSON: `backup.run_id`, `backup.directory`, `backup.entries[]` (`path`,
  `status` `planned` / `backed_up` / `updated` / `unchanged` (v1.23.0+) /
  `absent` / `skipped`, `kind`,
  `destination`).

## Recovery procedure to describe

1. Observe first: run `sinter audit` (or `sinter_audit_host`) or `sinter plan`
   against the affected target to see the current state. After an
   indeterminate apply (exit 6) this is mandatory before anything else.
2. Find the copy: the apply output and JSON name the run directory on the
   target. Only someone with access to that host can read it; do not ask for
   its content in the conversation, especially for sensitive files.
3. Express the wanted state as a recipe: for example a `file` resource whose
   `source` is a controller-side copy the person retrieved, a `package` with
   the wanted `state`, a `service` state. Use typed resources; do not suggest
   copying files back with shell commands on the host.
4. Validate, plan, review the plan, and let the person apply with the CLI
   (with the approval flow if connection-risk resources are involved).
5. Audit the result.

Cleaning up old backups is the host owner's task; Sinter does not delete
them.
