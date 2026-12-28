---
title: file
description: Manage a regular file's content and metadata.
---

**Purpose:** ensure a regular file exists with the desired content, ownership,
and mode — or is absent.

## Synopsis

```yaml
- id: motd
  type: file
  with:
    path: /etc/motd
    content: "managed by sinter\n"
    mode: "0644"
    owner: root
    group: root
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `path` | yes | string (absolute path) | — | Managed file path. |
| `state` | no | string | `present` | `present` or `absent`. |
| `content` | no | string, or `{ secret: <path> }` | — | Literal content, or an encrypted secret (see [sinter secrets](/en/reference/secrets/#using-a-secret-in-a-recipe)). Mutually exclusive with `source`. |
| `source` | no | string | — | Controller-side file copied to `path`; relative paths are resolved against the recipe file's directory. Mutually exclusive with `content`. Read once per load when a run first needs it (from v1.18.0): at most 16 MiB (64 MiB for all controller files of one load), never truncated, refused when it changes while read; an approval path (`--approval`) also refuses a symbolic link. |
| `url` | no | string | — | From v1.25.0: `https` address the managed host downloads the content from; needs `sha256`. Mutually exclusive with `content` and `source`. See [Download](#download-url). |
| `sha256` | with `url` | quoted string | — | SHA-256 of the content, 64 hexadecimal digits. |
| `max_bytes` | no | integer | `104857600` (100 MiB) | Only with `url`: largest accepted content, at most 8 GiB. |
| `timeout_seconds` | no | integer | `300` | Only with `url`: time limit of the download, 1 to 3600. |
| `owner` | no | string | — | Owner name. |
| `group` | no | string | — | Group name. |
| `mode` | no | string | — | Quoted four-digit octal, e.g. `"0644"`. From v1.20.0 also an expression of `item` and variables ([shared conventions](/en/reference/resources/#shared-conventions)). |
| `validate` | no | map | — | Command run against the staged file before publication (`program`, `args`, `timeout_seconds`). (`{{ staged }}` places the staged path inside an argument; since v1.5.1) |
| `on_conflict` | no | string (literal) | `replace` | *v1.18.0+.* `refuse`: when the object exists and differs, `plan` reports a conflict and `apply` fails this resource before any change. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |
| `selinux_relabel` | no | boolean (literal) | `false` | *v1.18.0+.* `true` marks the file for a read-only SELinux type check: `audit` compares the type of the current label with the policy default and reports a difference as drift on `selinux_type`; after a `/usr/sbin/restorecon` command of the same recipe, `apply` checks that the marked paths reached the policy type. Never changes a label by itself. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |
| `source_host` | no | map | — | *v1.18.0+.* Only on a `file` whose `content` is a secret reference; written by `sinter secrets restore-recipe` for SSH host keys. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |

## Expected behavior

- `present`: creates or updates the file. Content is published atomically by
  rename; existing metadata is preserved when `owner`/`group`/`mode` are
  omitted.
- `absent`: removes the file if it is a regular file. Refuses to remove other
  object kinds (directories, symlinks, devices) as a file.
- Parent directories must already exist and pass the trust-boundary check;
  unexpected symlinks in the path are rejected.
- A file that really changes a systemd manager input (a unit file, drop-in,
  alias/mask/`.wants`/`.requires` link, or `system.conf`) makes Sinter run
  `systemctl daemon-reload` automatically before the next service or handler
  that needs it, and at the end of a successful apply. See
  [service](/en/reference/resources/service/#automatic-manager-synchronization).

## Pre-publication validation (validate)

```yaml
- id: sshd_conf
  type: file
  with:
    path: /etc/ssh/sshd_config.d/60-app.conf
    content: "PermitRootLogin no\nMaxAuthTries 4\n"
    owner: root
    group: root
    mode: "0600"
    validate:
      program: /usr/sbin/sshd
      args: ["-t", "-f"]
      timeout_seconds: 60        # optional, default 300
```

`validate` runs a command against the **staged** file — the content Sinter has
built but not yet published — and only publishes it if the command exits 0. The
command is executed as `program args... <staged-file>`, argv-only (no shell), as
the operation's own identity, and never sees the production path. Use a tool's
non-applying syntax check:

| Software | `validate` |
|----------|-----------|
| OpenSSH | `program: /usr/sbin/sshd`, `args: ["-t", "-f"]` |
| sudo | `program: /usr/sbin/visudo`, `args: ["-cf"]` |
| rsyslog | `program: /usr/sbin/rsyslogd`, `args: ["-N1", "-f"]` |
| Samba | `program: /usr/bin/testparm`, `args: ["-s"]` |

These commands check the staged file **as a configuration on its own**. For a
drop-in (`sshd_config.d/*.conf`, `rsyslog.d/*.conf`) that is not the whole
configuration: the check proves the drop-in parses, not that the full
configuration that includes it is valid. Where the tool can check the main
configuration together with the staged file, prefer that (for example
`httpd -t -c "Include {{ staged }}"` below, which needs v1.5.1).

- On a non-zero exit, a signal, or a timeout the content is **not published**
  and the destination is left exactly as it was; a timeout or lost response is
  reported as indeterminate (the file is still unchanged).
- `program` must be an absolute path. `program`/`args` may interpolate
  `vars`/`facts`. A value derived from a `sensitive` variable makes the
  resource sensitive, and the validation command's output is then never shown.
- Without `validate`, the file is published exactly as before. From v1.24.0
  `/etc/sudoers` and the files in `/etc/sudoers.d` are then checked with
  `/usr/sbin/visudo -cf` all the same, so install sudo first.

### sudoers on Ubuntu 26.04 (sudo-rs)

Ubuntu 26.04 uses sudo-rs, whose `visudo` refuses some content the original sudo
accepts. Ordinary rules work: users and groups, `NOPASSWD:` for named commands, aliases,
and settings such as `secure_path`, `env_keep`, `use_pty` or `timestamp_timeout`. These are
refused, and nothing is written:

- a last line without a newline at its end (write `content` with `|`, or end it with `\n`);
- settings that sudo-rs does not know, such as `logfile`, `log_output`, `requiretty`,
  `syslog` or `mailto`;
- regular expressions, wildcards in the arguments of a command (except a last argument
  `*`), digests of commands, netgroups, and hosts named by address;
- `LOG_OUTPUT:`, `MAIL:` and similar tags, `TIMEOUT=`, `NOTBEFORE=`, `INTERCEPT:`, `ROLE=`;
- Windows line ends, and text that is not UTF-8.

From v1.25.0 the message names such a cause and says that the check is that of sudo-rs. To
keep content that only the original sudo knows, switch the host to it, which Ubuntu
offers as an alternative, and apply again:

```bash
sudo update-alternatives --set sudo /usr/bin/sudo.ws
```

Keep a root session open while you do that. sudo-rs reads `/etc/sudoers-rs` instead of
`/etc/sudoers` when that file exists; Sinter does not manage or check it as sudoers.

### Placing the staged file inside an argument (`{{ staged }}`)

`{{ staged }}` is new in v1.5.1; earlier versions reject it as an expression
error (`bare names are not allowed`).

Some checkers need the file path as part of an argument rather than as a
separate last argument — `postgres` only accepts `--config-file=PATH`. Write
`{{ staged }}` (blanks inside the braces are allowed) where the staged path
belongs; it is replaced by the staged file's path, and the path is then **not**
appended at the end:

```yaml
    validate:
      program: /usr/bin/postgres
      # -C must be the first argument when postgres runs as root
      args: ["-C", "port", "-D", "/var/lib/pgsql/data", "--config-file={{ staged }}"]
```

- Only `validate.args` may contain `{{ staged }}`; it may appear in several
  arguments. In `program` it is a load error, and anywhere else it is not a
  placeholder (`staged` is not a variable).
- The command is still argv-only; the placeholder never introduces a shell.
  `\{{ staged }}` is the literal text `{{ staged }}`.
- A value interpolated into an argument cannot create a placeholder.

| Software | `validate` |
|----------|-----------|
| PostgreSQL (`postgresql.conf` or a `conf.d` drop-in) | `program: /usr/bin/postgres`, `args: ["-C", "port", "-D", "<data dir>", "--config-file={{ staged }}"]` (PGDG: `/usr/pgsql-17/bin/postgres`) |
| Apache httpd (a `conf.d` file, checked with the full configuration) | `program: /usr/sbin/httpd`, `args: ["-t", "-c", "Include {{ staged }}"]` |

## Download (`url`)

From v1.25.0. The managed host downloads the file itself, and Sinter accepts it
only when its SHA-256 is the one in the recipe:

```yaml
- id: exporter_archive
  type: file
  with:
    path: /opt/dist/node_exporter-1.9.1.tar.gz
    url: https://dl.example.com/node_exporter-1.9.1.linux-amd64.tar.gz
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    max_bytes: 52428800
    owner: root
    group: root
    mode: "0644"
```

- **Nothing is downloaded when the present file already has this SHA-256.** The
  server is not contacted then. To install another version, change `url` and
  `sha256` together.
- **`plan` and `audit` never download.** They compare the present file with
  `sha256`. `plan` shows the address, the digest and the limit; whether the
  server has the file is known only at `apply`.
- **A failure changes nothing.** Another content, a larger one, an error status,
  a lost connection or the time limit: the present file stays, and the message
  says which it was. The content is written to a private directory beside the
  destination and gets its place, with owner and mode, in one step. `validate`,
  `on_conflict` and backups work as for every file. There must be room for both
  files.
- **`https` only**, also after a redirect (at most 5), with TLS 1.2 or later.
  The certificate is checked with the trust store of the managed host. This
  cannot be turned off. For a private CA, install its certificate there first.
- **The managed host needs `/usr/bin/curl`** (package `curl`) and a direct way to
  the server. Proxy variables and `.curlrc` files of the host are ignored: there
  is no proxy support. As root, `curl` runs under an account without rights.
  One attempt is made. When the host cannot reach the server, download on the
  controller and use `source`.
- **No credentials.** A URL is visible in the process list of the host and in
  outputs, so one with a user name, a password, a query (`?`) or a fragment, or
  made from a `sensitive` value, is refused. Sinter cannot recognise a secret in
  the path of a URL: do not use such an address.
- **Not for package manager configuration** (`/etc/yum.repos.d`, `/etc/apt` and
  others that decide which packages are trusted): their content must be known in
  `plan`. Not available over MCP or the tunnel.
- `url` and `sha256` may use variables and facts, for example the version or
  the architecture.

## Secret content

```yaml
- id: api_key
  type: file
  with:
    path: /etc/app/api.key
    content: { secret: secrets/api.key.age }
    owner: root
    group: root
```

The file's bytes come from an encrypted [age](https://age-encryption.org/v1)
file in your repository instead of the recipe text. Create it with
[`sinter secrets encrypt`](/en/reference/secrets/). Key points; the full
contract (identity discovery, passphrases, limits) is on
[sinter secrets](/en/reference/secrets/#using-a-secret-in-a-recipe):

- **Reference.** A static **relative** path, resolved against the directory of
  the recipe file that contains it (an included recipe uses its own directory),
  never against the working directory. Refused: an absolute path, a `.`, `..` or
  empty component, a backslash, a control character, `{{ }}` interpolation, any
  symbolic link below that directory, a target that is not a regular file, or a
  value that is not exactly `{ secret: <path> }`. `content` and `source` stay
  mutually exclusive. Only `file.content`, `user.password_hash` and
  `postgresql_role.password_verifier` accept one.
- **`validate`** checks the reference and that the file is a well-formed age
  file. It never decrypts and needs no key.
- **`plan`, `apply`, `audit`** decrypt the secret in memory, compare it with the
  target by SHA-256, and publish it as **exact bytes** (binary data, NUL bytes
  and the absence of a trailing newline are preserved; at most 16 MiB). No
  plaintext temporary file is written on the controller, and the content
  reaches the target on standard input, never on a command line.
- **Always sensitive**, whatever `sensitive:` says: the content diff is shown as
  redacted, diagnostics are redacted, and a **new** file defaults to mode
  `0600` (an existing file keeps its metadata unless you declare it).
- **No key, no change (fail closed).** If no identity is available (or a
  passphrase cannot be typed), `plan` fails (exit 4), `apply` fails that
  resource and stops the run, and apply never writes a partial file; `audit`
  reports `ERROR` for a file that exists on the target and `DRIFT` for one that
  does not. `state: absent` needs no key.
  The cause is printed once on standard error; the report itself stays
  redacted. Run `plan` first to learn about a missing key before anything
  changes.
- **Limits.** 16 MiB per secret, and the write must finish within the 300 second
  command deadline (see [Limits](/en/reference/secrets/#limits)). MCP manifest
  tools refuse secret references (see [Core MCP](/en/reference/mcp/)).

## Idempotency

Fully idempotent — content, mode, and ownership that already match produce no
mutation.

## Failure behavior

- Unsafe parent paths or unexpected symlinks → failure before mutation.
- Unsupported security metadata (ACL/xattr/SELinux context) that Sinter cannot
  preserve causes a refusal rather than silent loss.
- **SELinux type** (*v1.25.0+*, earlier versions left the type of the parent
  directory). A **new** file, directory or link, made by any resource type, gets the type that the policy of the
  host names for its path, with the local rules of `semanage fcontext`. A file has it
  before it is at its path. Nothing needs to be declared, and hosts without SELinux see
  no difference. An **existing** object keeps its label, also one you set with
  `chcon`; Sinter runs no `restorecon` on it. When the type cannot be found or set, the
  result has a note. `audit` shows every managed path whose type is not the one of the
  policy ([`selinux_type`](/en/reference/cli/#selinux_type)).
- **A power cut** (*v1.25.0+*): the content is on the disk before the new file takes the
  name. A file that existed therefore has its old or its new content afterwards, never an
  empty or partial one. Which of the two is not promised: a change of the last seconds can be
  lost, also one that Sinter reported as done. Run `apply` again after a power cut.
- Diff output shows content changes unless the resource or content is
  sensitive — then it shows `redacted`.
- A `content: { secret: … }` whose key is unavailable fails before any change
  (see [Secret content](#secret-content)).

## Trust boundary

Applies to all supported targets. A managed path is observed only through a
parent chain Sinter has accepted, and it refuses rather than guessing.

- A parent must be a real directory owned by root (or, without `--sudo`, by
  the connecting user) and not group- or other-writable, unless it is a shared
  directory; the path must not cross a directory owned by a third account.
- **Shared directories** (`/tmp`, `/var/tmp`): a directory others can write is
  accepted as a parent when it is owned by root (without `--sudo`, also by the
  connecting user) and has the **sticky bit**. Inside it Sinter manages only
  entries owned by root. A new file is created exclusively — content, owner,
  mode and extended attributes are fixed on a private staging file, which is
  then hard-linked at the final path — so a name another account took first is
  never replaced (the resource fails and a rerun converges). Directly in `/tmp`,
  below a directory of another account, the operation runs as that account but
  only when the recipe sets `owner` to that account; otherwise it is refused in
  `plan` and `apply`.
- **Root managing an unprivileged account's directory** (a root login or
  `--sudo`): a path such as `/home/alice/page` is accepted when the first
  untrusted ancestor is a plain directory of an unprivileged account (not
  group- or other-writable, no ACL, nothing below it owned by a third account,
  no symlink). Sinter's file operations there run as that account (`setpriv`;
  capabilities dropped), so the account's tree cannot be used to make root
  write elsewhere. `setpriv` (util-linux) is required on the target for this
  case.
- **setgid directories**: staging a `file` or `link` in a directory with the
  setgid bit is refused before anything is written (a directory created there
  would inherit the group, so Sinter could not prove it is its own). Directories,
  metadata-only changes and removals there are managed as before.
- Directories others can write without the sticky bit, shared directories owned
  by another account, and shared directories inside another account's tree stay
  refused.
- **Writable directories with the allowance**: a resource can declare
  [`accept_risk: [writable-parent]`](/en/reference/recipe-format/#writable-parent)
  for a directory others can write without the sticky bit, and the run enables
  it with `--accept-risk writable-parent`. Run as root, the directory is then
  accepted as the direct parent for creating, replacing
  or removing the whole file only; a change of owner, group or mode alone and
  `validate` stay refused there, the existing file must be root's with one hard
  link and at most 256 KiB (and still the same file when it is read), and every
  result notes the directory. Plan never shows the existing content of a file
  there (only the sizes, with the note "content diff not shown: …"): another
  account could have renamed any file into that name.
- **Audit** observes a path whose only problem is a direct parent others can
  write (listed or not) without following links (`lstat`, and the content read
  with `dd iflag=nofollow` between two `lstat`s that must agree, up to 256 KiB),
  and reports compliant or drift with a note; everything else stays an error.

## Related

[template](/en/reference/resources/template/) ·
[directory](/en/reference/resources/directory/) ·
[link](/en/reference/resources/link/)
