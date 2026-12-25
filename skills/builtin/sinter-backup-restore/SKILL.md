---
name: sinter-backup-restore
description: "What Sinter backups are and are not, and how recovery works. Covers the recipe backup declaration (paths, directory, resources, timestamp, recipients), where apply stores copies on each target, what is copied, encrypted and refused, backups in plan, audit and partial runs, listing copies and putting one file back with the CLI, and the rule that Sinter never restores on its own, rotates or deletes backups. Use when a recipe declares backup, when someone asks to roll back or restore after an apply, or when a backup failure stopped an apply."
license: Apache-2.0 OR MIT
---

# Backups and recovery

Japanese: [references/ja.md](references/ja.md).

## The rule

- A backup is a **copy taken on the target before apply changes anything**.
- **Sinter never restores automatically**, and never rotates or deletes
  backups. A backup is not a rollback (DESIGN §36 forbids automatic rollback
  or restore). A failed apply leaves earlier changes in place.
- Recovery is a human decision: put one file back with `sinter backup restore`
  (v1.24.0+, local CLI only), or write or adjust a recipe that describes the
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
  `<store>/<host>/<run-id>/`; `false`, the default since v1.24.0, stores each
  state once below `<store>/<host>/latest/`: the original name is always the
  newest copy, an older one is `<name>.<YYYYMMDD-HHMMSSZ>`, and nothing is
  added when nothing changed. Older versions stored below `<store>/<run-id>/`
  by default, and `false` had no `latest`. Existing copies are never moved.
- `recipients: [age1...]` (v1.24.0+, also in the project file; public keys
  only): a single secret file is kept encrypted as `<name>.age`. `encrypt: true`
  on a path entry asks for it for any other file.

## What apply does

- Copies every declared path before the first resource runs, into
  `/var/lib/sinter/backups/<host>/latest/<original path>` with `--sudo`, or
  `~/.sinter/backups/<host>/latest/<original path>` of the target user otherwise
  (or the declared store). Each host keeps its own copy.
- With `timestamp: true` there is a directory per run instead of `latest`:
  `<run-id>` is `<UTC timestamp>-<random>`, shared by all hosts of one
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
  path that overlaps a known secret (exit 2, `backup_covers_secret`), unless
  it is exactly one secret file and `recipients` is given (v1.24.0+): a file a resource of the run writes as a secret, or the host's
  own secrets (`/`, `/etc`, `/etc/ssh`, shadow files, `.ssh`, `private`,
  key-like names). `audit` is not refused. An important file that is not
  secret (sudoers, `sshd_config`, `passwd`, PAM) needs no encryption.
- This is not a secret detector: it does not classify directory contents and
  can miss secrets written by earlier runs, commands, plugins or packages,
  hard links, bind mounts, or secrets under other names (`.pgpass`, for
  example). Every copy that is not marked `(encrypted)` is plaintext.
  Before declaring a path, make sure it holds no secret; never widen a path
  to get past a refusal; name the secret file itself with `recipients`.
- **A file copy is not a database backup.** Use the database's own tools for
  a live database.

## Plan, audit and partial runs

- `validate` checks the declaration only.
- `plan` lists each path with its store (`BACKUP <path> [planned]`, since v1.24.0 with `-d`) and copies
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
2. Find the copy: `sinter backup list HOST [--path PATH]` (v1.24.0+), or the
   destination in the apply output. Only someone with access to that host can read it; do not ask for
   its content in the conversation, especially for sensitive files.
3. For one file or link the person can run `sinter backup restore PATH HOST`
   (`--from` for another copy, `--age-identity` for an encrypted one). It asks
   as the approval mode says, backs up the present file first and restarts no
   service. A sudoers or sshd_config file is checked first (`visudo`, `sshd -t`).
   Correct the recipe too, or the next apply writes its content again.
4. Otherwise express the wanted state as a recipe: for example a `file` resource whose
   `source` is a controller-side copy the person retrieved, a `package` with
   the wanted `state`, a `service` state. Use typed resources; do not suggest
   copying files back with shell commands on the host.
5. Validate, plan, review the plan, and let the person apply with the CLI
   (with the approval flow if connection-risk resources are involved).
6. Audit the result.

Cleaning up old backups is the host owner's task; Sinter does not delete
them.
