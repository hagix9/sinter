# v1.24.0 design: backups, approval setting, output levels

Status: development, not released. Base: main `29ff1b17`. Owner instruction of 2026-12-25. Tracks A and B are the
release; C and D are postponable and never a condition of A and B.

## A. Backup and restore

A1. Default. `backup.timestamp` absent means `false`. Whether a backup is taken at all does not change: only declared
`backup.paths`. Layouts below a store (default store, project store, recipe store, per-path store: unchanged rules):

- `timestamp: false` or absent: `<store>/<host>/latest/<absolute path>`; the copy that was the newest gets
  `<name>.<YYYYMMDD-HHMMSSZ>[-n]` beside it, only when content or a restore-relevant attribute changed.
- `timestamp: true`: `<store>/<host>/<run-id>/<absolute path>` as in v1.23.0, byte for byte the same paths.
- The run layout of v1.22 and earlier (`<store>/<run-id>/...`) is no longer written. Nothing existing is moved,
  converted or deleted; every old layout stays readable and restorable.
- v1.23.0 `timestamp: false` wrote `<store>/<host>/<path>` without `latest`. Those copies stay where they are; the first
  v1.24.0 run starts `latest/`. Host marker, records and lock stay at `<store>/<host>/`; the fixed script gets the
  relative path `latest/<path>`, so its record logic is unchanged.
- The host directory is the inventory name, never a group, so a change of groups keeps the history.
- No getfattr on the target: today the copy is kept again at every run ("could not be compared"). As the default this
  would grow without end, so for a single regular file the source identity of A3 also proves "unchanged".

A2. Encrypted backups. `backup.recipients: [age1...]` (public keys only; recipe document, else project file).

- A declared path is *encrypted* when it is exactly a file a resource of the run writes as a secret (`secret_writes`,
  which covers sensitive and age-sourced resources), or a single file whose name or content the existing classification
  calls secret (`.key`, `private/`, a `.pem` with a private key ...), or the path entry says `encrypt: true`.
- No recipients: the present refusal `backup_covers_secret` stays, and its text names `backup.recipients`. Never a
  plaintext fallback, never a warning instead of an error.
- Still refused with recipients: a directory that contains a secret (declare the file itself), shadow files, a secret
  whose path is unknown before the run (unless every backup of the run is encrypted), a symbolic link or other
  non-regular file, a file in another account's tree (refused today as well).
- A secret of another recipe in the same run: refused as today unless the path is encrypted in the declaring recipe
  (`encrypt: true`); the message says so.
- How: the controller reads the file over the existing connection into zeroized memory (size limit of the secrets
  module), encrypts it to the recipients, and writes only ciphertext to the private stage on the target as `<name>.age`.
  No plaintext in a store, stage, temporary file, log, JSON or error on either side. No private key is needed for a
  backup and none is ever sent to a target.
- Attributes: the fixed script copies owner, group, mode, times, ACL, xattrs and SELinux label of the source to the
  `.age` file with `cp --attributes-only --preserve=all --no-dereference`-equivalent, so `ls -l` in the store shows
  them, the existing comparison sees an attribute change and `age -d` alone gives the plain content back.
- The source is checked before and after (dev, inode, ctime, size, mtime); a change in between fails the backup.
- `X` encrypted and `X.age` declared as an ordinary path collide: refused up front; across runs the records tell a plain
  copy from an encrypted one and refuse to mix them.
- A plaintext copy an earlier version made of a path that is encrypted now is reported (path only), never deleted.

A3. Same or not, without a plaintext digest. The record of a copy stores the source's device, inode, ctime (ns), size and
a digest of the recipient set (public data). Same identity, and that ctime at least 2 seconds older than the moment it was
recorded on the target's clock: the file was not written or changed in any attribute since; UNCHANGED, no new copy.
Anything else: a new copy is kept. Known limits, to be documented: rewriting the same content gives another copy; root can
forge ctime by setting the clock. No hash, HMAC or length beyond what the ciphertext shows is stored.

A4. Restore: `sinter backup list` (read-only) and `sinter backup restore PATH`.

- Connection options as `plan`/`apply` for one host (inventory name or `--host`, `--sudo`, ...). `--from <file on the
  target>` names any copy, of any layout, also `.age`; without it the newest `latest/` copy in the store.
- `list` shows for one host each path, its newest copy, dated copies, encrypted or not. No content.
- `restore` handles a regular file or a symbolic link. A directory copy is refused with the exact `cp -a` advice.
- Encrypted: `--identity`/passphrase options and rules of `sinter secrets decrypt`; decrypted in controller memory,
  sent to the target over the connection as `file` writes a secret today.
- Order: verify the copy; prepare the new file, complete with content and attributes, under a private temporary name in
  the destination directory; back up the present file into the same store (encrypted when the copy was encrypted or the
  present file is secret; needs recipients then, else refuse unless `--no-backup` is given); rename atomically; verify.
  Any failure before the rename leaves the destination untouched and removes the temporary file.
- Shows what it will do, then follows the approval mode of B1: `auto` asks nothing; `confirm` asks `[y/N]`, and for a file the
  connection-risk rules know (sshd configuration, firewall, network ...) the 4-character code. `--mode` as in `approve`.
- Parent walk, ownership and symlink rules of §23 apply to source, store and destination. It runs no service action and
  says so. Not available over MCP or the tunnel.

A5. Counts: a backup never adds to CHANGED (as today). `plan` writes nothing.

### A6. sudoers and other important or secret files (Owner instruction 2026-12-25; required for v1.24.0)

**Principle.** That a file is important is no reason to refuse its backup. What
decides is whether a plaintext copy would expose a secret:

| Kind | Examples | Backup | Restore |
|---|---|---|---|
| ordinary | `/etc/chrony.conf` | plain | as A5 |
| important, not secret | `/etc/sudoers`, `/etc/sudoers.d/*`, `/etc/ssh/sshd_config`, `/etc/passwd`, `/etc/group`, `/etc/pam.d/*`, `/etc/fstab`, `/etc/crypttab`, `/etc/nftables.conf`, `/etc/firewalld/*` | plain; no `sensitive`, no recipients needed | after the check of its kind, where there is one |
| secret | an application file declared `sensitive`, a TLS or SSH private key | encrypted (A3), refused without recipients | as A5 |
| important and secret | `/etc/shadow`, `/etc/gshadow`, SSH host keys, a `sensitive` sudoers file | encrypted when exactly that file is declared, refused without recipients | encrypted, and the check of its kind |

There is no separate mechanism for sudoers: store, layout, history, encryption,
attributes and approval are those of A1-A5. The Owner's reported refusal has to
be reproduced with v1.23.0 and its cause named (expected: `backup_covers_secret`
for a file a `sensitive` resource writes, for a directory that contains such a
file, or for every path when a secret's place is unknown).

**A declared directory that contains a known secret file** stays refused, since a
directory copy is not encrypted. The message names what to declare instead. An
encrypted directory copy is not part of v1.24.0.

**Check before a restore changes anything.** A small fixed table maps a
destination to its check; no recipe, copy or option can name a program.

- `/etc/sudoers`, `/etc/sudoers.d/*`: the candidate alone with `visudo -cf`, and
  the whole configuration as it would be with the candidate in place, in a
  private directory of root, never by changing the real files. The present
  configuration need not be valid (a broken one is a reason to restore). No
  `visudo`, an include that cannot be followed, or any failure: refused, nothing
  changed. Owner and mode must be ones sudo accepts.
- `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*`: the same with `sshd -t`.
- Everything else: no check. The preview says so for a file of the table above.
  A dedicated consistency procedure for the account files or PAM is not part of
  v1.24.0.

**Keeping the administrator's access.** For sudoers, replacing the file, checking
the real configuration (`visudo -c`) and, when Sinter came in through sudo,
checking that the connecting account can still use `sudo -n`, happen in one root
process that puts the previous file back when a check fails. A later sudo call
could not do that: the access may be gone. A copy that is valid but takes the
connecting account's access away is therefore not restored either.

**Apply.** A `file`, `template` or `file_merge` resource that writes one of the
two sudoers places without a `validate` of its own is checked with `visudo -cf`
before it is published. A declared `validate` is used as it is.

**Approval.** A restore of sudoers or sshd_config counts as dangerous: `confirm`
asks for the 4-character code, `auto` asks nothing. Every check above holds in
both.

**Output.** Normal output stays one line per result; which check ran is shown
with `-d`, its command and its answer with `-dd`, never file content.

## B1. Approval mode in the project file

Owner decision of 2026-12-25 (second instruction; replaces the first version of this section).

```yaml
approval:
  mode: auto      # or confirm; also strict, short
```

- `auto`: no question and no code, also for a dangerous request (connection risk, accepted risk). Works without a
  terminal: CI/CD, scheduled and unattended runs. It automates the approval, nothing else.
- `confirm`: asks; a dangerous request asks for the 4-character code (as in v1.23.0).
- Order, the first one that is set explicitly wins, no "stricter wins": 1. command line; 2. project file (`sinter.yaml`);
  3. the user's own `config.toml`, a default only; 4. `confirm`.
- The effective mode and where it came from are shown in text and in JSON, and stored with the approval record.
  In text it is one short line before the first change of a run, `approval: auto (./sinter.yaml)`; always for `auto` from a
  project file, never as a warning paragraph or an extra step. JSON and JUnit stay free of text lines.
- Unattended: with `auto` no step of plan, approve and apply waits for input or for somebody's approval; an apply that needs
  an approval obtains it itself, through the same request, digest, binding, expiry, single use and ledger. In any
  other mode without a terminal the command stops at once with a clear error and never waits.
- `auto` never gets around: privilege and trust checks, validation, target limits, backups, integrity and digest checks, a
  plan that changed between approval and apply, an allowance that must be given (`--accept-risk`), a refused operation,
  the management-path checks, the locks. A refusal is the same in every mode.
- An invalid value, an unknown key or a settings file that fails its trust checks (regular file, no symbolic link, owned
  by this user or root, not writable by group or others, same for its directory) is an error, never another mode, and also
  when a source of higher priority already decided for the project file; the user's own file is read only when it decides.
- A recipe, bundle, included file, variables file, inventory, host or plugin cannot set it. MCP and tunnel paths, tunnel
  approvals (`--sign`, `--cosign`), run cancellation and plugin confirmations do not read it: no AI path gains anything.
- `sinter backup restore` follows the same mode.

## B2. Output levels

`plan` and `apply` take the options `audit` has: `-d`/`--detail`, `-dd`/`--full-detail`. `--verbose` stays and means
`-dd` for them. The level changes text only: never what is observed, decided, written, the exit code, JSON or JUnit.

- Normal: one header line per execution with host; one line per resource, `STATUS  id [type]`, the present status words;
  for a failure the full reason; what a reader must not miss: `needs root`, files left on the target, public warnings,
  used risk allowances, a package install that removes or replaces packages, missing target programs, rejected things;
  handlers that ran, one line each; partial-run, verification and approval lines; the closing summary. A resource that
  is OK or SKIPPED has no second line. Backups: one line with counts, only when something was copied, updated or failed.
- `-d`: reason per resource, before/after (diff, current/desired), backup source and destination, package effects,
  target facts, install options, target resolution table.
- `-dd`: known/unknown and disposition, every note, unchanged backups, anything else shown today.
- Everything today's normal output shows must be reachable at `-d` or `-dd`. Redaction is the same at every level.
- A diff left out in normal output is hinted once per run at the end: `details: -d, -dd`.
- `audit` output does not change.
