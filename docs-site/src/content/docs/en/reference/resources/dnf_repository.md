---
title: dnf_repository
description: Manage the declared keys of one DNF repository section in a .repo file, without weakening package signature checking.
---

:::caution[Partly verified on real hosts]
One repository with the options of v1.19.0 was written, read back by DNF with
the same values, applied again without change, audited and removed on RHEL and
AlmaLinux 9 / 10 (v1.20.0 release artifact) and on Rocky Linux 9 / 10 (v1.20.0
development build), x86_64. `enabled: false` was used: downloading from such a
repository, and other combinations of options, are not measured. Anything Sinter
cannot read with certainty is refused, never assumed.
:::

**Purpose:** declare one DNF repository: the `[id]` section of a `.repo` file
under `/etc/yum.repos.d/`. Sinter manages only the keys you declare in only
that section, and keeps every other section, key, comment and blank line of
the file byte for byte.

## Synopsis

```yaml
- id: crb
  type: dnf_repository
  with:
    name: crb
    file: /etc/yum.repos.d/rocky.repo
    enabled: true
```

```toml
[[resources]]
id = "crb"
type = "dnf_repository"

[resources.with]
name = "crb"
file = "/etc/yum.repos.d/rocky.repo"
enabled = true
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `name` | yes | static string | — | Repository id (the section name): `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`. `main` is refused (it is DNF's own configuration section). |
| `state` | no | string | `present` | `present` or `absent`. |
| `file` | no | static string | `/etc/yum.repos.d/<name>.repo` | The file that holds the section: a plain file name directly inside `/etc/yum.repos.d/` that ends in `.repo`. |
| `description` | no | string | — | The section's `name=` key: one line, 1–256 bytes. No control characters, no Unicode line or paragraph separators (U+0085, U+2028, U+2029) and no bidirectional controls (U+202A–U+202E, U+2066–U+2069). |
| `baseurl` | no | string or list | — | `baseurl=`. |
| `mirrorlist` | no | string | — | `mirrorlist=`. |
| `metalink` | no | string | — | `metalink=`. |
| `enabled` | no | boolean | — | `enabled=1` or `enabled=0`. |
| `gpgcheck` | no | boolean | — | Only `true` is accepted: `gpgcheck=1`. |
| `repo_gpgcheck` | no | boolean | — | Only `true` is accepted: `repo_gpgcheck=1`. |
| `gpgkey` | no | string or list | — | `gpgkey=`. |
| `excludepkgs` | no | string or list | — | `excludepkgs=` (since v1.19.0): package names or globs. |
| `includepkgs` | no | string or list | — | `includepkgs=` (since v1.19.0): as `excludepkgs`. |
| `priority` | no | integer | — | `priority=` (since v1.19.0): 1–99, lower wins. |
| `cost` | no | integer | — | `cost=` (since v1.19.0): 0–1000000. |
| `module_hotfixes` | no | boolean | — | `module_hotfixes=1` or `0` (since v1.19.0). |
| `skip_if_unavailable` | no | boolean | — | `skip_if_unavailable=1` or `0` (since v1.19.0). |
| `metadata_expire` | no | integer or string | — | `metadata_expire=` (since v1.19.0): seconds (`-1` for never), a number followed by `s`, `m`, `h` or `d`, or `never`. |
| `countme` | no | boolean | — | `countme=1` or `0` (since v1.19.0). |
| `timeout` | no | integer | — | `timeout=` (since v1.19.0): seconds, 1–86400. |
| `retries` | no | integer | — | `retries=` (since v1.19.0): 0–1000. |
| `proxy` | no | string | — | `proxy=` (since v1.19.0): `_none_` or an `http`, `https`, `socks4`, `socks4a`, `socks5` or `socks5h` URL without user or password. |

- `name` and `file` may use variables but not facts or registers.
- With `state: present`, at least one of the fields from `description` to
  `proxy` is required. `state: absent` allows only `name` and `file`.
- Only declared keys are managed. A key of the section that you do not
  declare is left alone and is never drift. `baseurl`, `mirrorlist` and
  `metalink` are alternatives: declaring one does **not** remove the others
  from the section.
- To manage a repository that a distribution file defines (for example `crb`
  in `rocky.repo`), set `file` to that file. If the section is not in the
  file and no `baseurl`, `mirrorlist` or `metalink` is declared, the resource
  fails and says to set `file`.
- URLs (`baseurl`, `mirrorlist`, `metalink`): `https://`, `http://` or
  `file:///`, printable ASCII without spaces, at most 2048 bytes, no
  backslash. `$releasever`, `$basearch` and other `$var` tokens are allowed.
  A URL with credentials (`user@host` or `user:password@host`) is refused:
  credentials in repository URLs are not supported.
- `gpgkey`: `file:///` or `https://` only. An `http://` key URL is refused,
  because the key that packages are checked against must not arrive over an
  unauthenticated channel.
- Entries of `baseurl` and `gpgkey` may not contain a comma (DNF splits list
  values at commas); a list has at most 32 entries.
- A value built from a sensitive variable makes the resource sensitive: its
  diff and audit details are redacted.
- Options (since v1.19.0): each is managed only when declared; a recipe
  without them behaves exactly as before. `excludepkgs` and `includepkgs`
  entries are 1–256 characters of `[A-Za-z0-9_.+*?:~^@[]-]` (no space or
  comma; give several as a list, at most 256); they are compared as entries
  separated by spaces or commas and written on one line separated by
  spaces; an empty list writes an empty value. Integers are compared by
  value (`priority=010` equals `10`), booleans by meaning, `metadata_expire`
  as seconds (`1h` equals `3600`). The field `exclude` is refused (use
  `excludepkgs`), and a declared `excludepkgs` is refused when the section
  uses DNF's alias `exclude`; a declared option whose name the section also
  has in another letter case is refused.
- Credentials are never accepted: `username`, `password`, `proxy_username`,
  `proxy_password`, `sslclientkey` and `sslclientcert` are validation errors,
  and so is a `proxy` URL with a user or password. Writing `proxy` counts as
  changing the package source (see below). TLS options (`sslverify`,
  `sslcacert`), bandwidth options and `ip_resolve` are not managed.

## Signature checking is not weakened without the allowance

- `gpgcheck: false` and `repo_gpgcheck: false` need the administrator
  allowance [`package-trust`](/en/reference/recipe-format/#package-trust-v1220)
  (from v1.22.0; refused outright before): without
  `accept_risk: [package-trust]` on the resource, a literal `false` is a
  validation error when the recipe is loaded; with it, plan and apply also
  need `--accept-risk package-trust`, and the plan lists the allowance. A
  `false` from a variable is decided at plan and apply.
- A section that Sinter creates gets `gpgcheck=1` when `gpgcheck` is not
  declared, and `enabled=1` unless `enabled` is declared.
  Creating a section requires `baseurl`, `mirrorlist` or `metalink`.
- An edit that enables a repository (`enabled: true` while the section has
  `enabled=0`, no `enabled` key or an unusable value), or that writes
  `baseurl`, `mirrorlist`, `metalink` or `proxy`, is refused in plan unless the
  section has an explicit `gpgcheck=1` after the edit or the allowance
  `package-trust` is in effect (declared and enabled; the run lists it).
  Declare `gpgcheck: true` to turn it on in the same change. In the file, `1`,
  `true` and `yes` (any letter case) count as on.
- A repository that is already enabled with `gpgcheck=0` (or without a
  `gpgcheck` key) and that the resource does not enable or re-point is not
  Sinter's decision: there is no error, and plan, apply and audit carry a
  note that signature checking is not on for it.
- Sinter writes the `gpgkey=` setting only. It does not download, import
  (`rpm --import`) or trust a key. Deploy a key file with a `file` resource;
  DNF itself imports the configured key when a package from the repository
  is first installed.

## Expected behavior

- Sinter reads the repository **file**; it does not ask DNF. The following
  are therefore not observed: command-line overrides (`--enablerepo`,
  `--disablerepo`, `--setopt`), a second definition of the same repository id
  in another file, and DNF 5 override directories.
- **Other files are not looked at.** Creating or removing a repository does
  not check whether another file under `/etc/yum.repos.d/` defines the same
  id. In particular, after `state: absent` removed a signature-checked
  definition, a definition of the same id in another file (possibly with
  `gpgcheck=0`) is what DNF uses from then on. Check with
  `grep -l '^\[<id>\]' /etc/yum.repos.d/*.repo` when an id may be defined
  more than once.
- The file must be valid UTF-8 without NUL bytes and without CR line endings,
  at most 256 KiB, and a regular file (a symlink is refused, never followed)
  with one name only: a file with more than one hard link is refused in
  plan, apply and audit, because the replacement would leave the other name
  with the old content.
- Only the repository's own section has to be readable with certainty. It is
  refused when: the id has two section headers in the file; a key appears
  twice in the section; a line of the section is neither blank, a comment
  (`#` or `;` in column one), `key=value`, nor an indented continuation line
  directly after a key; a key differs from a managed key only in letter case.
  A line anywhere in the file that starts with `[` but is not a `[id]` header
  is refused too. Refusals name line numbers, never file content.
- An existing key is replaced in place and keeps its position; a missing key
  is added after the section's last key. A key is rewritten only when its
  value differs: booleans are compared by meaning, lists as sequences of
  entries, so different spacing or line breaks alone are not a change. A list
  is written one entry per line.
- A new file contains exactly the new section, owner `root:root`, mode
  `0644`. An existing file keeps its owner, group and mode. A new section in
  an existing file is added at the end.
- `state: absent` removes the section: its header and everything up to its
  last key. Comments above the header, and blank or comment lines after the
  last key, stay. The file itself is never deleted, even when no section is
  left. A missing section or file is nothing to do.
- The change goes through the same code as a
  [`file`](/en/reference/resources/file/) resource: parent path checks,
  staging, atomic replacement and verification. A file that changed between
  observation and replacement is not overwritten: the SHA-256 the target
  reports for the file must be that of the bytes Sinter read, and the file's
  identity is checked again right before the rename. A write that lands in
  the last moment between that check and the rename is not detected.
- **Only declared keys are displayed.** Plan shows, for each declared key
  that differs, its value in the file and the declared value (`enabled: 0`
  → `enabled: 1`), `state` for a section that is created or removed, and
  for a new section the declared keys. Audit details name declared keys
  only. A line of the file that this resource does not manage — another
  section, an undeclared key, a comment — is never shown.
- The value a declared key has in the file **is** shown (for example the
  current `baseurl` when `baseurl` is declared and differs). If that URL
  carries an access token in its path or query string, set `sensitive: true`
  on the resource.
- If the file holds a `password`, `username`, `proxy_password`,
  `proxy_username` or `sslclientkey` key, or a URL with credentials
  (`user@host`), in any section, the diff and the audit details are redacted
  as a whole. A token in the path or query string of a URL is not recognised
  as a credential.
- Sinter does **not** refresh repository metadata after a change. A
  `package` resource that depends on the repository acquires metadata itself
  when it installs.
- Two `dnf_repository` resources with the same `name`, or a `dnf_repository`
  whose file is also the path of a `file`, `template`, `link` or `directory`
  resource, are validation errors. Several repositories in one file are
  allowed.
- A [`file_merge`](/en/reference/resources/file_merge/) or
  [`ini_file`](/en/reference/resources/ini_file/) on the same file as a
  `dnf_repository` is a validation error, in either order of declaration.
  From v1.22.0 they may edit other repository files and DNF configuration;
  every writer of those files is checked by the content rule
  [`package-trust`](/en/reference/recipe-format/#package-trust-v1220), so a
  partial edit cannot switch signature checking off without the allowance.
- Changing a repository file needs root (connect as root or use `--sudo`);
  plan says so.
- Audit: compliant when the section exists and every declared key has the
  declared value, or when the section is absent for `state: absent`. Drift
  names each differing field (`enabled`, `gpgcheck`, `baseurl`, …; `state`
  for a missing or unwanted section; a missing file is drift). An unreadable,
  oversized, symlinked or ambiguous file, a refused parent directory and an
  unsupported host are errors, never drift.
- Not available through MCP.

## Supported systems

DNF 4 only: Rocky Linux, RHEL and AlmaLinux 9 and 10. Refused clearly on
hosts whose package manager is not DNF (Ubuntu, Debian) and on DNF 5 hosts
(`/usr/bin/dnf` linking to `dnf5`). A host whose `/usr/bin/dnf` is not a
symbolic link to a DNF 4 program is refused as well: Sinter does not guess.

## Examples

Enable a repository that the distribution defines:

```yaml
version: 1
resources:
  - id: crb
    type: dnf_repository
    with:
      name: crb
      file: /etc/yum.repos.d/rocky.repo
      enabled: true
```

Define a signed third-party repository, then install from it. The key file
is a `file` resource; check its fingerprint before you ship it.

```yaml
version: 1
resources:
  - id: example-key
    type: file
    with:
      path: /etc/pki/rpm-gpg/RPM-GPG-KEY-example
      source: repo/RPM-GPG-KEY-example
      owner: root
      group: root
      mode: "0644"

  - id: example-repo
    type: dnf_repository
    depends_on: [example-key]
    with:
      name: example
      description: Example packages
      baseurl: https://repo.example.com/el$releasever/$basearch/
      gpgcheck: true
      gpgkey: file:///etc/pki/rpm-gpg/RPM-GPG-KEY-example

  - id: example-app
    type: package
    depends_on: [example-repo]
    with:
      name: example-app
      state: present
```

The same repository in TOML:

```toml
[[resources]]
id = "example-repo"
type = "dnf_repository"
depends_on = ["example-key"]

[resources.with]
name = "example"
description = "Example packages"
baseurl = "https://repo.example.com/el$releasever/$basearch/"
gpgcheck = true
gpgkey = "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-example"
```

Disable a repository, and remove another:

```yaml
version: 1
resources:
  - id: no-crb
    type: dnf_repository
    with:
      name: crb
      file: /etc/yum.repos.d/rocky.repo
      enabled: false

  - id: no-example
    type: dnf_repository
    with:
      name: example
      state: absent
```

```toml
[[resources]]
id = "no-crb"
type = "dnf_repository"

[resources.with]
name = "crb"
file = "/etc/yum.repos.d/rocky.repo"
enabled = false

[[resources]]
id = "no-example"
type = "dnf_repository"

[resources.with]
name = "example"
state = "absent"
```
