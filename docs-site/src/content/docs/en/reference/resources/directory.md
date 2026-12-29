---
title: directory
description: Ensure a directory exists with the desired metadata.
---

**Purpose:** ensure a directory exists (or is absent) with the desired owner,
group, and mode.

## Synopsis

```yaml
- id: appdir
  type: directory
  with:
    path: /opt/myapp
    mode: "0755"
    owner: root
    group: root
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `path` | yes | string (absolute path) | — | Managed directory path. |
| `state` | no | string | `present` | `present` or `absent`. |
| `owner` | no | string | — | Owner name. |
| `group` | no | string | — | Group name. |
| `mode` | no | string | — | Quoted four-digit octal, e.g. `"0755"`. From v1.20.0 also an expression of `item` and variables ([shared conventions](/en/reference/resources/#shared-conventions)). |
| `parents` | no | boolean (literal) | `false` | Also create the missing parent directories. See [Missing parents](#missing-parents). |
| `archive` | no | string (absolute path) | — | From v1.25.0. Archive on the managed host that the directory is made from: .tar, .tar.gz, .tgz, .tar.xz or .txz; needs sha256. Unpacked once; an existing directory is never replaced. Links that lead out, hard links, special files, setuid bits, unsafe or repeated names and results over the limits are refused before anything is at the path. Not below /etc and other places of the OS, not with parents or on_conflict, not over MCP or the tunnel. See [Unpack an archive](#unpack-an-archive). |
| `sha256` | with `archive` | quoted string | — | Required with archive: SHA-256 of the archive, 64 hexadecimal digits. |
| `strip_top` | no | boolean (literal) | `false` | Only with archive: the archive has exactly one top directory, and what is in it becomes the content of path. |
| `max_bytes` | no | integer | `1073741824` | Only with archive: largest unpacked size in bytes, at most 17179869184 (16 GiB). |
| `max_entries` | no | integer | `100000` | Only with archive: largest number of entries, at most 1000000. |
| `timeout_seconds` | no | integer | `300` | Only with archive: time limit of unpacking, 1 to 3600. |
| `on_conflict` | no | string (literal) | `replace` | *v1.18.0+.* `refuse`: when the object exists and differs, `plan` reports a conflict and `apply` fails this resource before any change. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |
| `selinux_relabel` | no | boolean (literal) | `false` | *v1.18.0+.* `true` marks the directory for a read-only SELinux type check: `audit` compares the type of the current label with the policy default and reports a difference as drift on `selinux_type`; after a `/usr/sbin/restorecon` command of the same recipe, `apply` checks that the marked paths reached the policy type. Never changes a label by itself. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |

## Expected behavior

- `present`: creates exactly that directory — the parent must already exist,
  unless `parents: true` is set.
- `absent`: removes the directory. Refuses non-empty directories and
  non-directory objects.
- Metadata is preserved when `owner`/`group`/`mode` are omitted.

## Missing parents

By default a missing parent directory is an error: Sinter does not create
directories you did not ask for. With `parents: true` the directory is created
together with every missing directory above it:

```yaml
- id: data
  type: directory
  with:
    path: /srv/app/var/data
    owner: app
    group: app
    mode: "0750"
    parents: true
```

```toml
[[resources]]
id = "data"
type = "directory"
with = { path = "/srv/app/var/data", owner = "app", group = "app", mode = "0750", parents = true }
```

- `owner`, `group` and `mode` apply to the declared directory only
  (`/srv/app/var/data`).
- Each missing parent (`/srv/app`, `/srv/app/var`) is created with mode `0755`,
  owned by the account the change runs as (root with `--sudo`). Declare a
  `directory` resource of its own for a parent that needs other metadata.
- A parent that already exists is never changed — not its mode, not its owner.
- Parents are created one at a time, top down, each only after Sinter's
  [parent-path check](/en/reference/resources/file/#trust-boundary) accepted
  everything above it. A file or symbolic link in the path, or a parent that
  other accounts can write to, is refused and nothing is created below it.
- `plan` creates nothing and lists the directories `apply` will create.
- If a later step fails after a parent was created, the resource fails and the
  result names the directories that were created.
- `parents` must be written as `true` or `false` (no expression). It has no
  effect with `state: absent`: only the declared directory is removed.
- `file`, `template` and `link` never create a parent directory. Put a
  `directory` resource before them.

## Unpack an archive

From v1.25.0. A directory can be made from an archive on the managed host.
Usually a `file` with [`url`](/en/reference/resources/file/#download-url) or
`source` brings the archive there, and a `link` names the version in use:

```yaml
version: 1
resources:
  - id: app_archive
    type: file
    with:
      path: /opt/dist/app-1.4.tar.gz
      url: https://dl.example.com/app-1.4.tar.gz
      sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  - id: app
    type: directory
    with:
      path: /opt/app-1.4
      archive: /opt/dist/app-1.4.tar.gz
      sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
      strip_top: true
      owner: root
      group: root
    depends_on: [app_archive]
  - id: app_current
    type: link
    with: { path: /opt/app, target: /opt/app-1.4 }
    depends_on: [app]
```

- **Only a new directory is made, and it is never replaced.** The archive is
  copied, checked, listed and unpacked in a private directory beside `path`, and
  the finished tree gets its name in one step. After any failure, a failed write
  to the disk included, nothing is at `path`. For another version, use another directory and change the link.
  Every unpacked file is confirmed on the disk, so the time grows with the number of files.
- **A second run compares.** Sinter writes the file `.sinter-unpacked` into the
  directory: the SHA-256 of the archive and a digest over every name, content,
  owner, mode and link. `plan`, `apply` and `audit` compute it again. A file that
  was changed, added or removed, another archive, owner or mode, or a missing
  record is a difference: `audit` reports drift; `plan` and `apply` fail and
  leave the directory as it is. So keep data that programs change (logs, caches)
  in another directory. ACLs, extended attributes, SELinux labels and file times
  are not compared. The whole tree is read each time.
- **Refused before anything is at `path`:** another SHA-256; absolute names and
  names with `..`; symbolic links that lead out of the directory, or whose text
  goes above it on the way; every hard
  link; devices and other special files; setuid, setgid and sticky bits; a name
  that appears twice; names with a control character, a backslash or bytes that
  are not UTF-8; more than `max_entries` entries; more than `max_bytes`,
  whatever the size of the archive; a damaged archive. The message says which,
  without the name.
- **Owner and mode.** Everything belongs to `owner` and `group` (default: the
  account the change runs as), never to an owner named in the archive. `mode`
  is that of the directory itself (default `0755`). Below it the modes of the
  archive are kept, without write permission for group and others.
- **SELinux.** Every directory, file and link gets the type that the policy names for
  its final path, before the tree is at its place. Labels are not part of the
  comparison, so a later `chcon` is no change; `audit` compares the type of the
  directory itself only.
- **As root, an account without rights unpacks.** Without root, your account does.
- **Below a directory of another account** (such as `/home/app`) root works as that
  account, which then owns the tree and the record. The comparison finds later
  changes, but that account could also write a new record. For a directory that
  the account must not be able to change, use a parent owned by root.
- **Needs** `tar`, `gzip` or `xz` on the managed host, and room for the archive a
  second time and for the result. `zip` and other formats are not supported.
- **Not** below `/etc`, `/boot`, `/usr` (except `/usr/local`, `/usr/share` and
  `/usr/src`) and other places of the OS, below a hidden directory, or in a
  directory that other accounts can write to. Not together with `parents` or
  `on_conflict`, and not over MCP or the tunnel.
- An apply that is killed can leave a directory `.sinter-unpack.*` beside `path`.
  It is not used again; remove it.

## Idempotency

Fully idempotent.

## Failure behavior

- Missing parent directory → failure, unless `parents: true` is set.
- Unexpected symlink in the path → rejected before mutation.

## Platform notes

Applies to all supported targets. Directory creation uses the same parent-path
trust boundary as [`file`](/en/reference/resources/file/#trust-boundary).
A directory directly in a directory others can write to (also one that
`parents: true` would create there) is refused, also with the allowance
[`writable-parent`](/en/reference/recipe-format/#writable-parent): that
exception covers only whole files. Audit observes a directory whose direct parent others
can write by `lstat` only, with a note.

## Related

[file](/en/reference/resources/file/) ·
[link](/en/reference/resources/link/)
