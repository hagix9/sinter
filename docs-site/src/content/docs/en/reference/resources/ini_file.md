---
title: ini_file
description: Manage declared keys in named sections of one INI-style file and keep every other byte.
---

:::caution[Partly verified on real hosts]
Setting, removing and adding keys, a second run without change, drift in
`audit` and the refusal of an ambiguous file were measured on all eight
supported platforms (x86_64) with a disposable file: on RHEL and AlmaLinux 9 / 10
with the v1.20.0 release artifact, on Ubuntu 24.04 / 26.04 and Rocky Linux 9 / 10
with a v1.20.0 development build. That an existing file keeps its SELinux label
after the replacement, and how the program that reads the file parses the
result, are not yet measured on real hosts. Anything Sinter cannot read with certainty is refused, never
assumed.
:::

**Purpose:** set or remove individual keys in named `[section]`s of one
existing INI-style file (an application's `.ini`, `/etc/my.cnf.d/*.cnf`, a
`smb.conf` without indented keys, ...). Only the declared keys are managed;
every other key, section, comment, blank line and the order of the file stay
byte for byte.

## Synopsis

```yaml
- id: app-ini
  type: ini_file
  with:
    path: /etc/app/app.ini
    settings:
      - { section: main, key: workers, value: "4" }
      - { section: main, key: legacy_mode, state: absent }
```

```toml
[[resources]]
id = "app-ini"
type = "ini_file"

[resources.with]
path = "/etc/app/app.ini"
settings = [
  { section = "main", key = "workers", value = "4" },
  { section = "main", key = "legacy_mode", state = "absent" },
]
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `path` | yes | string (absolute path) | — | The file. Same rules as `file.path`; it must be static (variables, no facts or registers). |
| `settings` | yes | list | — | 1–256 entries, each `{ section, key, value }` (state `present`, the default) or `{ section, key, state: absent }`. |
| `create` | no | boolean | `false` | Whether a file that does not exist may be created, with every declared section. |
| `create_sections` | no | boolean | `false` | Whether a missing section of an existing file may be added at the end of the file. |
| `owner` | no | string | — | Owner name. Unset keeps an existing file's owner. |
| `group` | no | string | — | Group name. Unset keeps an existing file's group. |
| `mode` | no | string | — | Quoted four-digit octal, e.g. `"0600"`. Unset keeps an existing file's mode. From v1.20.0 also an expression of `item` and variables ([shared conventions](/en/reference/resources/#shared-conventions)). |

- `section`: 1–64 characters of `[A-Za-z0-9_.:@+ -]`, not starting or ending
  with a space. `key`: 1–128 characters of `[A-Za-z0-9_.-]`. Both must be
  literal: they identify what the resource owns. Keys outside a section
  (sectionless files) are not supported.
- `value`: a string (quote numbers and booleans), one line, may be empty
  (`key=`), no leading or trailing space, no control character (also no tab),
  no Unicode line or paragraph separator and no bidirectional control. It may
  come from a variable; a sensitive variable makes the resource sensitive.
- `state: absent` removes the key and its continuation lines. A key that is
  already absent, also in a missing section or a missing file, is no change.
  An empty value, `state: absent` and an undeclared key are three different
  things: an undeclared key is never touched.
- A `(section, key)` pair may appear only once in `settings`.

## Expected behavior

- Each managed section is read strictly with the same reader as
  [`dnf_repository`](/en/reference/resources/dnf_repository/). It is refused
  (in plan, apply and audit) when the section has two headers in the file, a
  key appears twice in it, a line of it is neither blank, a comment (`#` or
  `;` in column one), `key=value` nor an indented continuation line directly
  after a key, or a key differs from a managed key only in letter case. A
  line anywhere in the file that starts with `[` but is not a `[name]` header
  is refused too. Sections you do not manage are not validated. Refusals
  name line numbers, never file content.
- Consequences of the strict reader: indented keys (common in `smb.conf`),
  valueless options (`skip-name-resolve` in MariaDB), `!include` lines,
  repeated keys (systemd units, WireGuard `[Peer]`) in a managed section are
  refused, never guessed.
- The file must be valid UTF-8 without NUL bytes and without CR line
  endings, at most 256 KiB, a regular file (a symlink is refused, never
  followed) with one name only (a second hard link is refused).
- A key whose value differs is replaced in place. It keeps the separator
  ` = ` when it was written that way; otherwise it is written `key=value`. A
  missing key is added after the section's last key, with the separator of
  the section's first key (` = ` or `=`). Values are compared as text
  without surrounding blanks; a multi-line value is replaced by the one
  declared line.
- A missing file is refused unless `create: true` (then the declared
  sections are written; `owner`, `group`, `mode` apply). A missing section
  of an existing file is refused unless `create_sections: true` (then it is
  added at the end of the file after one blank line). Settings that are all
  `absent` never create anything.
- The edited text is read back strictly before anything is written; every
  managed key must have the declared state.
- An existing file keeps its owner, group, mode and SELinux label unless
  `owner`, `group` or `mode` is declared. The change goes through the same
  code as a [`file`](/en/reference/resources/file/) resource: parent path
  checks, staging, atomic replacement, a content re-check (the file must
  still be the bytes Sinter read) and verification.
- A second apply with the same input changes nothing; plan, apply and audit
  report the same keys.
- **Only managed keys are displayed.** Plan shows, for each managed key that
  differs, `[section] key: <value in the file>` → `[section] key: <declared
  value>` (`(not set)`, `(absent)`, `(the section does not exist)`, `(the
  file does not exist)` where there is no value). Lines the resource does not
  manage are never shown.
- The diff and audit details are redacted as a whole when the resource is
  sensitive, when the file (before or after) holds a `password`, `username`,
  `proxy_password`, `proxy_username` or `sslclientkey` key or a URL with
  credentials in any section, or when a managed key's name looks like a
  credential (it contains `pass`, `secret`, `token`, `credential`, `apikey`,
  `api_key`, `private` or `auth`, or is `user` / `username`). Set
  `sensitive: true` for anything else that must not be shown.
- DNF, YUM, RPM and NetworkManager configuration (refused before v1.22.0)
  are ordinary paths: for example `install_weak_deps` in `/etc/dnf/dnf.conf`,
  `/etc/dnf/automatic.conf`, `/etc/dnf/plugins/*.conf` or
  `NetworkManager.conf`. A change that would switch package signature checking
  off (`gpgcheck`, `repo_gpgcheck`, `pkg_gpgcheck`, `localpkg_gpgcheck` or
  `sslverify` false, or removing one that was true) in a DNF file is refused
  in plan and apply by the content rule
  [`package-trust`](/en/reference/recipe-format/#package-trust-v1220) unless
  the resource declares `accept_risk: [package-trust]` and the run passes
  `--accept-risk package-trust`. The check reads the file with the same parser
  as the edit. For repositories and connection profiles,
  [`dnf_repository`](/en/reference/resources/dnf_repository/) and
  [`nm_connection`](/en/reference/resources/nm_connection/) remain the
  recommended types (they judge the repository's signature checking and the
  connection risk).
- One `ini_file` per path: a second `ini_file`, a `file`, `template`,
  `directory`, `link`, `systemd_timer`, `sysctl` or `file_merge` on the same
  path, or a path that `timezone`, `locale` or `kernel_module` owns, is a
  validation error in either order.
- In a directory other accounts can write to, `ini_file` is refused, also
  with the allowance `writable-parent` (it covers whole files only).
- Audit: compliant when every managed key has its declared state and every
  declared `owner`, `group`, `mode` matches. A missing file or section is
  drift for each `present` key (audit does not apply `create`). An
  unreadable, oversized, symlinked, hard-linked or ambiguous file is an
  error, never drift.
- Not available through MCP or the ChatGPT tunnel (v1.19.0).

## Supported systems

Every supported target (the edit is Sinter's own; no program on the target
parses the file).

## Examples

MariaDB server settings in a drop-in file that must already exist:

```yaml
version: 1
resources:
  - id: mariadb-tuning
    type: ini_file
    with:
      path: /etc/my.cnf.d/server.cnf
      settings:
        - { section: mysqld, key: max_connections, value: "200" }
        - { section: mysqld, key: bind-address, value: "127.0.0.1" }
        - { section: mysqld, key: old_passwords, state: absent }
```

A new application file with two sections, readable by its group only:

```yaml
version: 1
resources:
  - id: app-ini
    type: ini_file
    with:
      path: /etc/app/app.ini
      create: true
      owner: root
      group: app
      mode: "0640"
      settings:
        - { section: main, key: workers, value: "4" }
        - { section: log, key: level, value: info }
```
