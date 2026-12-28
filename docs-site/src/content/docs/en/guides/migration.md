---
title: Migration and recovery (encrypted collection and restore)
description: Collect selected files, directories and password hashes from an existing server into one age-encrypted artifact with sinter discover, and restore them onto the same or another server with sinter secrets restore-recipe, plan, apply and audit.
---

*New in v1.18.0 (released). The linux-x86_64 binaries up to v1.19.0 refuse encrypted collection and the expiry fence on every supported OS; from v1.20.0 they work on the measured ones; see [Supported platforms](#supported-platforms).* Encrypted
collection and restore take an existing server under Sinter's management and
move what it needs — configuration, application secrets, SSH user keys,
selected password hashes and, for the same server only, its SSH host keys —
to a new or rebuilt server. Everything is collected into **one age-encrypted
artifact**; restore turns the artifact into a **candidate recipe** that you
review and run with the ordinary `plan`, `apply` and `audit`.

:::caution[Local CLI only]
Secret collection and restore are run **only by an administrator on the
controller, with the local CLI** (`sinter discover --secrets …` and
`sinter secrets inspect` / `restore-recipe`). They are **not available through
MCP, Documentation WebMCP, `sinter serve`, the ChatGPT tunnel or Tunnel
apply**, and a restore recipe (it holds secret references) is refused by MCP
and by the tunnel. Nothing in this feature widens what those interfaces may do.
:::

## What it is and what it is not

- It is a **generic** collector for files and directories you name, plus the
  password hashes of local users you name. There is no product-specific
  collector; `/etc/nginx/`, `/etc/letsencrypt/…`, `/opt/myapp/config.toml`
  and `~/.ssh/` all go through the same options.
- It is **not a backup product**, **not a database-consistent backup** and
  **not a point-in-time snapshot** of a running server. Files are read one
  after the other; files created or removed during the run may or may not
  appear, and live databases are not made consistent. It is also not a disk
  image or bare-metal recovery. Move databases and large archives with tools
  made for them.
- Generated recipes are **candidates**: nothing is applied automatically and
  the source host is never changed (discover runs on a read-only connection).

## Default: no secret is collected

`sinter discover` without `--secrets` behaves exactly as before: plaintext
discover never emits secret content (see
[discover](/en/reference/cli/#discover-since-v1150)). Encrypted collection is a
separate, explicit mode (`--secrets encrypt`), and even then:

- only the files, directories and local accounts you name are read
  (`--include-secret`, `--include-password-hash`);
- **SSH private keys** (and any other private key Sinter recognises) are
  collected only with **`--allow-private-keys`** — for an individual file
  (`/home/alice/.ssh/id_ed25519`) and for a whole directory
  (`/home/alice/.ssh/`) alike. Without it, an explicitly named key refuses the
  run before contact, and a key found inside a directory is left out and
  listed. `--allow-private-keys` needs a root login or `--sudo` (the sshd
  host key set is read with `sshd -T`, see
  [SSH host keys](#ssh-host-keys-same-server-only)). What Sinter recognises
  as a private key, and what it cannot, is listed under
  [Key detection and its boundary](#key-detection-and-its-boundary);
- **SSH host private keys** (`/etc/ssh/ssh_host_*_key`) need an **additional**
  permission, `--allow-host-keys`, together with `--allow-private-keys` and
  `--secret-purpose restore` (see [SSH host keys](#ssh-host-keys-same-server-only));
- every encrypted collection asks for a **confirmation on the terminal**
  (`/dev/tty`, never standard input): the host label, the SSH host key
  fingerprint, purpose, permissions, the private-key and host-key paths found,
  every user, the recipients in full and the output path. You type `yes` and
  the last 8 characters of each recipient. There is no `--yes` and no
  non-interactive mode.

**Collection permission and restore permission are separate.** An artifact
collected with `--allow-private-keys` still yields no private-key entry at
restore unless `restore-recipe` is given `--allow-private-keys` again (the
same for `--allow-host-keys`), and restore can never widen what collection
permitted.

## How plaintext is handled

- **Encryption happens on the controller**, in memory, with the standard
  `age` format to the recipients you name. The managed host needs **no age
  installation** and receives **no key**: the age identity (private key) is
  never sent to any host. The host is read over the existing SSH connection
  (strict host-key check) with fixed read-only commands; symbolic links are
  never followed.
- **No plaintext temporary file** is written anywhere (not on the host, not on
  the controller, not under `TMPDIR`) and there is **no plaintext fallback**
  when something fails. On the controller only ciphertext reaches the disk: a
  `.sinter-tmp-<pid>-<nanos>` file in the output directory that is published
  under the final name without replacing anything, or removed on failure.
- Plaintext is never written to stdout, logs, JSON, diffs, errors or records.
  Paths of failed or excluded entries are printed only to the terminal
  (stderr) and stored inside the encryption; they are not written to any
  plaintext file.
- One entry at a time (at most 16 MiB) is held in a zeroized buffer on the
  controller. Memory is not disk: swap, hibernation and crash dumps are only
  mitigated (core dumps off; on Linux the process is non-dumpable). Use
  encrypted swap and no hibernation on the controller.
- The target writes nothing for the collection, but a recorder on the target
  could keep a plaintext copy. Before the first secret read
  (`--secrets encrypt`) Sinter checks for session recording; when recording
  is detected **or cannot be ruled out**, the run stops with exit 3 and
  nothing is read:
  - `tlog` as the login shell of the connecting account (and of root on a
    root login) and SSSD session recording: checked on every connection.
  - sudo I/O logging, with `--sudo` only. sudo-rs (Ubuntu 26.04) is refused
    as not measured. `/etc/sudo.conf` may load only the
    stock `sudoers_policy`, `sudoers_audit` and `sudoers_io` plugins (any other
    plugin refuses). Whether `sudoers_io` records anything is decided from
    the invoker's read-only `sudo -n -l`: any `log_input`, `log_output` or
    `log_subcmds` Default (global, or for a user, host, runas user or
    command) or a `LOG_INPUT:` / `LOG_OUTPUT:` tag refuses, and output that
    cannot be parsed refuses as undeterminable.
  - Without sudo (a root login, or a login without `--sudo`) `/etc/sudo.conf`
    is not read: no sudo plugin runs for the collection's commands, so the
    package default `Plugin sudoers_io` line does not refuse such a run.
  - Known limitation: with `--sudo` and `log_output` enabled, the
    sudo-wrapped fact observations that run before the check (no secret
    content) are themselves recorded by sudo; the check still refuses before
    any secret is read.

## Collect

```sh
# a migration of one server: configuration, an application secret, one
# user's .ssh, and two users' password hashes
sinter discover web1 --sudo \
  --secrets encrypt --secret-purpose restore \
  --include-secret /etc/nginx \
  --include-secret /opt/myapp/config.toml \
  --include-secret /home/alice/.ssh --allow-private-keys \
  --exclude-secret '**/*.bak' \
  --include-password-hash alice --include-password-hash deploy \
  --recipient age1<your-recipient> \
  --secrets-output ./web1-2026-12-06.age \
  --output ./web1-base.yaml --snapshot ./web1.snapshot.json \
  --procedure ./web1-procedure.txt
```

- `--include-secret PATH` names a file **or a directory** (walked
  recursively, at most 16 levels below it); repeatable. Absolute paths;
  spaces and non-ASCII (for example Japanese) names are allowed; no globs.
- `--exclude-secret PATTERN` is a glob relative to the roots (`*`, `?`,
  `[…]` within one component, `**` as a whole component); exclusion wins.
- `--secrets preview` walks the selection without reading any content and
  without the recording check or the terminal confirmation. It prints one
  line per entry, `preview: <kind> <size> <class> <decision> <path>`
  (`<decision>` is `collect` or the exclusion reason; the class is by path
  only), then `preview: content checks run at collection; nothing was read
  or written`. It cannot be combined with `--secrets-output`, `--snapshot`
  or `--procedure`.
- Excluded and failed entries are listed on stderr by path and reason,
  followed by one summary line counting the exclusions by reason. From
  v1.21.1 a `*.pem` or `*.der` file that holds only public certificates,
  CRLs or public keys is collected as plain, so a directory of public CA
  certificates (for example under `/etc/pki`) needs no permission; before,
  the name rule listed them as `permission_missing`. A private key under
  such a name still needs `--allow-private-keys`. `--secrets preview` reads
  no content and still shows such files by their name.
- The run writes the artifact `FILE.age` (mode 0600, never over an existing
  file) and its plaintext sidecar `FILE.age.meta.json` (artifact id, format,
  version, time, recipients, ciphertext SHA-256 and size; **no host, path,
  user name or plaintext digest**). It **prints the ciphertext SHA-256**:
  record it somewhere other than the artifact's directory (see
  [Authenticity](#authenticity-and-mix-ups)).
- `--output` (the plaintext candidate recipe of ordinary discover) is optional
  when `--secrets-output` is given. `--snapshot FILE` writes one
  `sinter-discover-snapshot/1` JSON file (the ordinary discover result plus
  the artifact's id, file name and ciphertext digest). `--procedure FILE`
  writes a migration and recovery procedure text (English and Japanese) from
  fixed templates. Neither contains a secret, a path of an encrypted entry or
  a user name of an encrypted selection.
- **Recipient allow-list.** Every encrypted collection (`--secrets
  encrypt`, whatever the selection and permissions) needs the root-owned file
  `/etc/sinter/discover-recipients` on the controller (macOS:
  `/private/etc/sinter/discover-recipients`) listing every recipient (one
  `age1…` per line); a missing, empty, unsafe or malformed file, or a
  recipient not listed, refuses the run before contact (exit 2), so nothing is
  read. `restore-recipe` re-encrypts only to recipients of the same file,
  checked before anything is decrypted. There is no option or variable to move
  it. The allow-list is an additional layer: it does not replace
  `--allow-private-keys`, and it is what keeps content the rules below cannot
  classify going only to recipients you listed.

### Exit codes of an encrypted collection

| Code | Meaning |
|---|---|
| 0 | Every selected entry was collected (policy exclusions, such as a private key without permission inside a directory, are allowed and listed). |
| 2 | Usage or refused selection (for example a forbidden path, a key without permission, a missing allow-list), before contact. |
| 3 | Connection or host key failure, or recording detected / undeterminable on the target. Nothing was read. |
| 4 | (a) A selected root or user is missing or forbidden on the host, or a preflight refusal on the host (OS or architecture not measured or not determinable, `--allow-private-keys` without root, the sshd HostKey set not determinable, a symbolically linked host key, `/etc/machine-id` unreadable for a host-key collection): nothing was read and nothing published. (b) One or more entries failed while collecting (changed during the read, unreadable, over a limit, content needing a missing permission): the artifact **is** published, marked `partial` inside the encryption, and stderr starts with `PARTIAL ARTIFACT: <n> entries failed`. |
| 5 | Operation failed (encryption, disk, SSH loss, interruption, run limit): **nothing published**. |

A `partial` artifact is never presented as complete: `inspect`,
`restore-recipe`, the recipe header and the restore report all start with the
partial banner. Re-run the collection after fixing the cause; there is no
automatic retry.

## SSH user keys (`.ssh`)

- Individual files (`id_ed25519`, `authorized_keys`, `config`,
  `known_hosts`, `*.pub`, certificates) and the whole `.ssh` directory are
  collected with the same options. Public files need no permission; private
  keys need `--allow-private-keys` (classification fails closed: any file
  below `.ssh` or `.gnupg` that is not a known public name, `id_*`, `*.key`
  and similar, and content that looks like a private key anywhere;
  see [Key detection and its boundary](#key-detection-and-its-boundary)).
- Files inside another account's home are read **as that account**, so a
  user cannot make Sinter read something that user could not read already.
- At restore, `.ssh` rules are checked: the `.ssh` directory owned by the
  account and not group/other-writable, private keys not group/other-readable,
  `authorized_keys` and `config` not group/other-writable, and the owner
  matching the home directory's owner after mapping. A violation refuses
  that entry.
- Out of scope: SSH agent sockets, live sessions, keys in memory and keys
  inside hardware tokens.
- *Since v1.19.0*, `--allow-private-keys` also checks that the host keys the
  sshd configuration names are exactly the keys the running sshd offers
  (`ssh-keygen -y` on the target derives each public key; `ssh-keyscan` asks
  the listener `sshd -T` names). A key configured but not offered (sshd not
  reloaded after a HostKey change) or offered but not configured refuses the
  collection before anything is read: reload sshd and run again. With OpenSSH
  9.8 or later a previous scan can put the controller's address under
  `PerSourcePenalties`; when the scan gets no answer, Sinter waits 30 seconds,
  checks that nothing changed and asks once more, then refuses. This retry is
  not yet verified on a real host.

## SSH host keys (same server only)

Host private keys identify the **server** to every client. Sinter treats them
separately from user keys:

- **What is a host key.** `/etc/ssh/ssh_host_*_key` and `/etc/krb5.keytab`;
  every `HostKey` of the effective sshd configuration (`sshd -T`, read as
  root whenever `--allow-private-keys` is given; if it cannot be read the
  collection is refused, never relaxed); private key material of any format
  anywhere under `/etc/ssh` (DER included); and an OpenSSH private key whose
  embedded public key is the source host key Sinter connected to, wherever it
  lies. Such a file is never collected or restored as an ordinary private key.
  A host key that is a symbolic link refuses the collection (its target could
  not be bound). Not determinable, so not covered: a HostKey of another sshd
  instance or of `sshd -h`, a keytab moved with `default_keytab_name`, a host
  key path configured differently on the target, and a key the running sshd
  still uses after its configuration changed without a reload (`sshd -T`
  reads the configuration on disk; Sinter does not compare it with the
  running daemon: the public keys a running sshd offers can be listed
  read-only, for example with `ssh-keyscan` (one key per algorithm, and not
  where its private half lies), but Sinter does not do this yet). Before a
  host-key collection, therefore: reload sshd after any HostKey change, and
  do not start sshd with `-h` or `-f` (for example through `OPTIONS` in
  `/etc/sysconfig/sshd`). A key outside `/etc/ssh` that `sshd -T` does not
  list and that is not an OpenSSH-format key matching the connected host key
  is a private key, not a host
  identity: name such files yourself or exclude them with
  `--exclude-secret`.
- **Collection** needs `--allow-private-keys` **and** `--allow-host-keys`
  **and** `--secret-purpose restore`, and a host addressed by a specific
  inventory name (refused under `--host`, whose label is the generic
  `cli-host`, and under `inventory-host`). The SSH host key fingerprint and
  `/etc/machine-id` of the source are recorded inside the encryption; when
  `/etc/machine-id` cannot be read, the collection is refused.
- **Restore** needs `--allow-private-keys --allow-host-keys` again, purpose
  `restore`, `--target-host` equal to the source's label **and**
  `--confirm-source-host-key SHA256:…` equal to the recorded fingerprint
  (shown by the confirmation and by `inspect`). There are two separate paths:
  - **Same host** (default): `plan` requires the target's SSH host key to be
    the recorded source key and compares the recorded machine id with the
    target's: only `match` is accepted. A different host key, a different
    machine id, an unreadable target machine id, or an approval path refuses
    before any change (the value is never shown).
  - **Rebuilt host** (`restore-recipe --rebuilt-host-recovery SHA256:…`, the
    rebuilt machine's current host key as you verified it in `known_hosts`):
    the recipe is pinned to that key (`source_host.recovery`), and `plan`
    refuses a host whose key is neither that key nor the recorded source key
    (the source key is accepted so that a reapply after the host keys were
    restored passes). The machine id is **not** compared (a rebuilt
    machine has a new one), and `plan` and `apply` print a `WARNING:
    rebuilt-host recovery` line (without `--verbose`; also in the JSON
    output under `warnings`) that names the key the target presents: the
    pinned rebuilt key, or the recorded source key once the host keys are
    back (the pinned key is then shown separately). Sinter cannot prove
    cryptographically that the target is the same server; the binding is your
    `known_hosts` entry and the pinned key.
- The class of each entry is decided from the recorded class, the source
  path, the **mapped target path** and the content, and the strictest wins.
  A host key is never written to another path (`--map-path` →
  `host_identity_remapped`), and a key mapped onto a host key path
  (`/etc/ssh/ssh_host_*_key`, `/etc/krb5.keytab`, any key under `/etc/ssh`)
  is a host key at the target and follows these rules.
- Host keys are for **same-server migration or recovery only**. They are
  **never restored for a clone, an additional server or purpose `deploy`**.

:::danger[Shared host keys]
Restoring SSH host private keys makes the new server indistinguishable from
the old one to every client. Use it only when the old server is retired or
being replaced; **never run both with the same keys** (clients cannot tell
them apart, so an attacker holding either copy can impersonate the other);
never for clones or additional servers; rotate the keys when the old machine
may be compromised.
:::

When the rebuilt machine has a new host key, update `known_hosts` for its
label deliberately before `plan`, and give that key to
`--rebuilt-host-recovery`; a recipe cannot do that for you. A recipe you edit
by hand is your own declaration: Sinter checks `source_host` when it is
present, but a hand-written `file` resource without it is an ordinary file.

When a run replaces the host key with another one, the next connection may
already see the new key, before anything restarts `sshd`. Ubuntu 24.04
(OpenSSH 9.6) reads the key file again for each connection; Rocky Linux 10
(OpenSSH 9.9) keeps the old key until `sshd` restarts. With the old key in
`known_hosts`, Sinter then stops with exit 3 before it changes anything. Update
`known_hosts` with the restored key, which you recorded at the source, and run
again. In a `bundle`, a later recipe for that host opens a new connection and
can stop for the same reason: put the host keys in the last recipe.

Verified on a real host (Rocky Linux 10.2 aarch64 with SELinux enforcing,
v1.18.0 development line): collection of an explicitly named host key, and
same-host recovery to the original path (`plan`, `apply`, `audit` and a
second `apply`, with the recorded fingerprint and a matching machine id);
the key, its mode, owner and SELinux context were unchanged. On that host
`/etc/ssh` carries `security.sehash` (the digest `restorecon` records;
`restorecon -R -D` of EL 8 records it as `security.restorecon_last`, trusted
the same way from v1.21.1); the parent-directory check trusts these attributes
and the SELinux label by exact name only, and still refuses ACLs, `trusted.*` and every other
`security.*` attribute. The machine-id mismatch
refusal was shown on that host with a synthetic machine id.

From v1.20.0 the recovery of a *rebuilt* host was verified too, on 2026-12-19
on x86_64 (Rocky Linux 9 / 10, AlmaLinux 9 / 10, Ubuntu 24.04 / 26.04): the
recorded host key replaced the different key of the rebuilt machine, with
content, mode, owner and SELinux context (where SELinux is in use) as recorded;
a further `apply` with the restored key changed nothing; and a third machine
was refused. RHEL was not verified.

## Password hashes

- Only for **local users you name**: `--include-password-hash NAME`
  (repeatable, at most 64). Sinter reads one `getent -s files shadow NAME`
  record per user. **`/etc/shadow` is never collected as a file**, also not
  through a parent directory (`--include-secret /etc`), a symbolic link, a
  hard link, a bind mount or a backup copy: `shadow`, `gshadow`, `shadow-`,
  `gshadow-`, `nshadow`, `opasswd`, package and editor backups
  (`.rpmsave`, `.bak`, `~`, …), `/var/backups/*shadow*` and compressed copies
  are refused by name; the identities (device and inode) of the live files
  are refused wherever they appear; and file content in shadow or gshadow
  format is refused before encryption. The content rule matches real shadow
  and gshadow lines, not configuration files that merely contain colons: a
  shadow line has 3 to 9 fields, a name without blanks, a crypt string, a
  lock form or (with 9 fields) an empty second field, and only numeric or
  empty fields after that; a gshadow line has exactly 4 fields with
  comma-separated member lists.
- A missing user stops the run before any secret read (exit 4, nothing
  published).
- Only `$y$` (yescrypt) and `$6$` (sha512crypt) hashes are carried, byte for
  byte. Sinter never analyses, guesses or converts a hash.

| Source password field | Carried? | After restore |
|---|---|---|
| `$y$…` / `$6$…` | yes (encrypted) | the hash is set; `password_locked: false` |
| `!$6$…`, `!!$y$…` (locked) | yes, the hash **without** the `!`; the lock is a separate field | the hash is set and the account is **locked** (`usermod -L` writes a single `!`) |
| other formats (`$1$`, `$5$`, bcrypt, DES) | no | not restored; the report says to reset the password |
| `!`, `!!`, `*` (no password) | no | a new account is created without a password (locked); an existing account's field is not touched |
| empty | no | not restored; the account will **not** allow password-less login (authentication change, reported) |

- **Aging and expiry** (shadow fields 3–8: last change, minimum, maximum,
  warning, inactive, expiry) are carried and restored with
  `password_aging`. An **expired account stays expired** (from v1.25.0 the recipe
  says `expires: expired` for it, not the day in the past) and a
  password-expired account stays password-expired.
- **Sinter never unlocks an account.** A target account locked with a
  different hash and a desired `password_locked: false` is refused.
- **The expiry fence.** Changing the hash, lock or aging runs, in this order:
  `chage -E 1` (the account is expired, no login of any kind), `chpasswd -e`,
  `usermod -L` when locked, `chage -d -m -M -W -I`, and `chage -E <recorded>`
  last. No intermediate state is password-loginable. A failure leaves the
  account **expired**; fix the cause and **re-run `apply`** to lift the fence.
  Do not lift it by hand with `chage -E -1`: that could leave a new hash
  unlocked.
- **Refused accounts (known limitation).** The password, lock and aging of
  **root (any uid 0 account)**, of **the account Sinter connects as**, and of
  **the `--sudo` invoker** cannot be restored by Sinter — the fence would
  lock Sinter out of the host in the middle of the change. Plan refuses them
  without an override (also when the connection account cannot be
  determined) and changes nothing. Restore those passwords by connecting with
  another administrative account, or at the console with `chpasswd -e`,
  `usermod -L` and `chage`.
- `password_locked` and `password_aging` are applied only on operating
  systems where the `chage` / `usermod -L` forms were measured:
  Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64 and, from v1.21.1, Rocky Linux 8 and AlmaLinux 8 on x86_64 as SSH targets (8.10 measured; not RHEL 8) and, from v1.22.0, RHEL 9 / 10 on x86_64 (9.9 and 10.3 measured).
  Elsewhere the user is refused and the hash is not
  applied either (a restore that dropped the lock or expiry would widen
  login).
- `/etc/shadow` is never written directly; restore goes through the `user`
  resource and the OS tools.

## Inspect the artifact

```sh
sinter secrets inspect ./web1-2026-12-06.age                       # no key needed
sinter secrets inspect ./web1-2026-12-06.age --identity ~/.config/sinter/identity
```

Without `--identity`: the sidecar, the age header and the ciphertext SHA-256.
With `--identity`: a full streaming decryption and validation in memory, then
the table of entries (path, kind, mode, owner, size, class) and accounts
(state, lock, format) — **never file content or hashes**. `--format json`
gives counts and reason codes. Exit 2 for a wrong identity, a damaged or
truncated artifact.

## Restore

```sh
sinter secrets restore-recipe ./web1-2026-12-06.age \
  --identity ~/.config/sinter/identity \
  --expect-sha256 <ciphertext digest recorded at collection> \
  --target-host web1-new \
  --recipient age1<your-recipient> \
  --allow-private-keys \
  --output-dir ./restore-web1
sinter plan  --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter apply --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter audit --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter apply --inventory hosts.yaml ./restore-web1/restore.yaml --sudo   # again: no change
```

`restore-recipe` is **offline**: it never contacts a host and never extracts
anything. It decrypts in a stream, validates the whole artifact, re-encrypts
every carried file and hash to the explicit `--recipient`s into
`secrets/*.age`, and writes into a new `--output-dir` (must not exist; mode
0700/0600) the candidate recipe `restore.yaml` and `restore-report.json`.
Nothing is published before the artifact was read to its end and validated.

- The candidate recipe has `targets` set to `--target-host`, and uses
  `directory`, `file` (`content: { secret: … }`, `sensitive: true`), `link`,
  `group` and `user` resources. Its header comment starts with the partial
  banner (if any) and **NEW PRIVILEGED PATHS** (paths below `/root`,
  `/etc/sudoers*`, `authorized_keys*`, `/etc/ssh`, `/etc/pam.d`,
  `/etc/systemd`, cron, `/etc/profile.d`, `/etc/ld.so.*` and uid 0 users);
  review those first.
  *Since v1.19.0*, an account with uid 0 whose name is not `root` is never
  emitted as an ordinary user: it is listed under `ACCOUNTS NOT RESTORED`,
  on stderr and in the report (`uid0_alias_not_restored`). `plan` and
  `apply` of any recipe also print a warning for each change below such a
  privileged location and for each user added to a privileged group; the
  warning names the location (for example `/etc/sudoers.d`), not the path.
- **Existing data is protected.** Every file, directory and link is emitted
  with `on_conflict: refuse`: when the target object exists and differs,
  `plan` reports a conflict and `apply` changes nothing for it. Give
  `--allow-overwrite` to emit `on_conflict: replace`; the report then lists
  what may be replaced. Nothing is deleted, no directory is replaced as a
  whole, and there is no recursive `chmod` or `chown`.
- **Mapping.** `--map-path SRC=DST` (whole path components), `--map-owner`,
  `--map-group`, `--owner-by-id` (numeric ids instead of names),
  `--select PATH` (only entries at or below a source path), `--users
  existing-only` (no `user`/`group` resources).
- **Refused by default:** setuid/setgid bits (`--allow-setid` emits them),
  file capabilities (never restored), paths that leave their root after
  mapping (`..`, absolute escapes), duplicates, type clashes, `/proc`,
  `/sys`, `/dev`, `/run`, forbidden shadow paths. A crafted or damaged
  artifact is refused as a whole (exit 2).
- `--secret-purpose deploy` narrows a `restore` artifact for a new,
  different server: host keys and user password entries are dropped and
  listed. A `deploy` artifact can never be widened to `restore`.
- `--selinux-relabel` marks every restored file and directory with
  `selinux_relabel: true` and adds one `restorecon -v -- <paths>` command
  resource per restored root that names exactly those paths (not recursive, so
  unmanaged files under the root are never relabelled). `apply` then checks
  that each path reached the policy-default SELinux type, and `audit` keeps
  comparing it (see [Restore fields](/en/reference/recipe-format/#restore-fields-v1180)).
- `restore-recipe` exit codes: 0 written; 2 usage, invalid or mismatched
  artifact, missing pin, refused permission; 5 operation failed. Nothing is
  published in either error case.

### Authenticity and mix-ups

age gives confidentiality and integrity against anyone without a
recipient's private key, but **no sender authenticity**: anyone who knows a
recipient's public key can create a valid artifact. Therefore
`restore-recipe` requires a pin, `--expect-sha256` or `--expect-artifact-id`:

- **`--expect-sha256 HEX`** with the **ciphertext digest** you recorded
  elsewhere at collection time is the defence against a forged or
  substituted artifact.
- **`--expect-artifact-id HEX`** only prevents mix-ups between your own
  artifacts. The id is in the plaintext sidecar, so a forger can copy it;
  with this pin alone Sinter prints "artifact authenticity is not checked
  (mix-up check only)". The same holds for a digest taken from a sidecar next
  to the artifact.

The digests Sinter prints and records are **ciphertext** digests (of the
`.age` files). Plaintext digests of secrets are never published; the
integrity check over the plaintext stays inside the encryption.

### What the restore output contains

The output directory holds ciphertext (`secrets/*.age`) and **plaintext
metadata** — paths, owners, modes, user names, uids, lock and aging values —
but never secret content or hashes. Keep it private. A `restore-recipe`
killed with SIGKILL (or a crash) can leave a `.sinter-restore-staging-…`
directory, and a killed collection a `.sinter-tmp-…` file; both hold only
ciphertext and such metadata, and Sinter never deletes them automatically:
remove them yourself.

### Backups

A restore recipe has no `backup`. An ordinary backup is plaintext on the target,
so Sinter refuses a backup that overlaps a secret it knows about. If you add `backup.paths` that cover a
restored secret file (the path itself or a directory above it), `validate`
warns, and `plan` and `apply` **refuse the recipe** (exit 2) before anything
happens on the target: no backup store is made, nothing is copied, no secret
is read and nothing is changed. This holds on the first apply and on every
later one, whether the file exists yet or not. There is no override and
Sinter does not leave the file out of the backup silently: name exactly that
file and `backup.recipients`, so that it is kept encrypted (from v1.24.0), remove the path
from `backup.paths`, or list narrower paths that leave the secret out. See
[backups that overlap known secrets are refused](/en/reference/recipe-format/#backup).
The check covers known secrets only; it is not a secret detector, and every
other copy is plaintext. Do not declare a wider directory to get around a refusal,
and read the limits there before you declare any backup.

## Attributes

| Attribute | Collected | Restored | Notes |
|---|---|---|---|
| name, directory structure, kind (file, directory, symlink) | yes | yes | `file`, `directory`, `link` |
| owner and group (names and numeric ids) | yes | yes | names by default; mapping options; a name the target lacks fails in plan |
| mode (incl. sticky) | yes | yes | setuid/setgid refused by default |
| symlink target (relative, absolute, dangling, cyclic, out of the root) | yes | yes | kept as text, never followed; absolute and out-of-root targets are flagged |
| modification time | yes | **no** | reported as not preserved |
| hard links | yes (groups) | **no** | restored as independent copies; reported. Each link path is classified with the content of the group: a key linked under `/etc/ssh` is a host identity at that path. Which link carries the data follows the walk order; when the stricter path comes first and is not permitted, the whole group is excluded, otherwise only that link |
| POSIX ACL | yes | **no** | reported |
| extended attributes | yes | **no** | reported |
| SELinux label | yes | **no** | policy default / inheritance; optional `--selinux-relabel`; reported |
| file capabilities | yes (presence) | **never** | the entry is restored without them and flagged |

Attributes that were not restored are listed per entry in
`restore-report.json`; Sinter never reports them as preserved. Device files,
FIFOs, sockets and anything below `/proc`, `/sys`, `/dev`, `/run` are never
collected; a walk stays on one filesystem.

## Atomicity and partial failure

- Each file is published atomically on the target.
- There is **no multi-file transaction**. A failed `apply` leaves the
  resources before the failure applied; the apply result names every
  resource with its outcome, and a partial restore is never reported as
  complete. Re-run `apply` after fixing the cause: objects that are already
  equal are unchanged.
- At collection, a file that changes while it is read is discarded and
  listed (`changed_during_read`, exit 4 (b)).

## Limits

| Limit | Value |
|---|---|
| one file | 16 MiB (a larger file cannot be collected; explicitly named: refused before it is read; inside a directory: excluded as over the limit) |
| plaintext per artifact | 256 MiB |
| entries (files, directories, links) | 10 000 |
| metadata per artifact (names, attributes, exclusions, accounts) | 64 MiB |
| depth below a root | 16 (a deeper tree refuses that root) |
| roots / exclusions / users | 128 / 128 / 64 |
| path / path component | 4096 / 255 bytes |
| recipients | 1–16 |
| one read | 120 s |
| whole collection | 4 h, then abort (nothing published) |
| free space at the output | planned bytes + 1 % + 64 MiB, checked before reading |

No option raises a limit. Splitting by root into several artifacts helps the
totals, never a single file over 16 MiB.

## Supported platforms

The supported targets stay those of
[Supported Platforms](/en/compatibility/platforms/); the controller may also be
macOS. For this feature these were measured on real hosts (native
virtualization): **Rocky Linux 10 on aarch64** (v1.18.0) and, from v1.20.0,
**Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64** (2026-12-19), and from v1.21.1 **Rocky Linux 8.10 and AlmaLinux 8.10 on x86_64** (Hyper-V, SELinux enforcing, 2026-12-21; as SSH targets: the released controller needs glibc 2.34, and RHEL 8 is not measured). From v1.22.0 the expiry fence, but not encrypted collection, was also measured on **RHEL 9.9 and RHEL 10.3 on x86_64** (Hyper-V, SELinux enforcing, 2026-12-24).
Ubuntu is admitted by its full version, the others by the major version. Encrypted collection (`--secrets preview|encrypt`) and the
expiry fence of `password_locked` / `password_aging` check the target's OS
id, major version and architecture against the measured list before any of
their commands runs, and refuse elsewhere (`… has not been measured for this
feature`); an OS or architecture that cannot be determined is refused the
same way. Encrypted collection on RHEL, the expiry fence on RHEL 8 and, on aarch64,
everything except Rocky Linux 10 are therefore refused until they are
measured. On Ubuntu 26.04 `sudo` is sudo-rs, for which the recording check
refuses a collection with `--sudo`. The
user-installed RPM package list is **not verified** and not collected on the
Red Hat family (`unsupported profile packages`).

## Key detection and its boundary

The same rules classify a file at collection and at `restore-recipe` (on the
source path, the mapped target path and the content):

- **By name:** below `.ssh` or `.gnupg` (except the public names), `id_*`,
  `*.key`, `*.pem`, `*.p8`, `*.pk8`, `*.der`, `*.p12`, `*.pfx`, `*.pkcs12`,
  `*.jks`, `*.jceks`, `*.ks`, `*.keystore`, `*.bks`, `*.bcfks`, `*.uber`,
  `*.pvk`, `*.ppk`, `*.keytab`, and the base names `keystore`, `key3.db`,
  `key4.db`, `secring.gpg`, `secring.skr`.
- **`*.pem` and `*.der`, from v1.21.1:** unless the file is below `.ssh`,
  `.gnupg` or a directory named `private`, or named `id_*` or like an SSH
  host key, its content decides. It is plain only when it holds nothing but
  public certificates (one or a chain), CRLs or public keys: PEM text with
  LF or CRLF line ends, or one whole DER certificate, CRL or public key with
  its full structure and no private key inside it at any depth. Anything
  else, also an unknown or corrupt block, stays a private key. Certificates
  are not checked for trust, expiry or signature.
- **By content:** any armoured private key (`-----BEGIN … PRIVATE KEY-----`
  of every type, OpenSSH, PGP, the ssh.com `---- BEGIN SSH2 ENCRYPTED PRIVATE
  KEY ----`, any case, without an END line or with CRLF), PuTTY key files, age
  and age-plugin identities, WireGuard `PrivateKey =`, Kerberos keytabs, Java
  JKS / JCEKS, Microsoft PVK, SSH 1 key files, NSS `key4.db` / `key3.db`, DER
  PKCS#1 / PKCS#8 / SEC1 keys and encrypted PKCS#8 (PBES1, PBES2, PKCS#12
  PBE), also with bytes appended, PKCS#12 / PFX (DER or BER), the same inside
  a UTF-16 text, and base64-wrapped keys (a kubeconfig `client-key-data`, a
  Kubernetes Secret, a property, a wrapped or indented block).
- **Not detected** (so collected as plain unless a name rule applies): a
  Bouncy Castle BKS / BCFKS / UBER store or a PKCS#11 token file under
  another name, a proprietary or unknown key store, a multi-prime RSA key or
  a DER key with non-minimal length encoding, a key written as hex or in
  UTF-32, a key after other binary data, a certificate and a key joined in
  one base64 value, an OpenPGP binary secret key outside
  `.gnupg`, a compressed or archived key, base64 inside base64, URL-safe
  base64, base64 key text that starts after more than eight words or more
  than 512 characters of other text in the same run (for example after a
  long comment line without punctuation), a Kerberos keytab whose first
  entry was deleted (a hole) or a version 1 keytab, and raw key bytes
  without any structure. Arbitrary content cannot
  be proven key-free; this boundary is why the recipient allow-list is
  required for every encrypted collection. Name the files you need and use
  `--exclude-secret` for a tree you do not want to collect.

## See also

- [CLI reference: discover](/en/reference/cli/#discover-since-v1150) and
  [secrets](/en/reference/cli/#secrets)
- [Encrypted secrets](/en/reference/secrets/)
- [`on_conflict`, `password_locked` and `password_aging`](/en/reference/recipe-format/#restore-fields-v1180)
