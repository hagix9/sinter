# Migration and recovery examples (v1.18.0+)

Encrypted collection and restore move what an existing server needs to a new
or rebuilt server: `sinter discover --secrets encrypt` collects the files,
directories and password hashes you name into one age-encrypted artifact, and
`sinter secrets restore-recipe` turns the artifact into a **candidate**
recipe that you review and run with `sinter plan`, `apply` and `audit`.
Secret collection and restore are **local CLI only**: they are not available
through MCP, Documentation WebMCP, `sinter serve`, the tunnel or Tunnel apply.

| File | What it shows |
|------|---------------|
| `restore-new-host.yaml` | Migration to a new server: an application directory, a secret config file, a symbolic link, one user's `.ssh` (including a private key) and that user's password hash with its lock state and aging. No SSH host keys. |
| `recover-same-host.yaml` | Recovery of the same server (same inventory name) including an SSH host key bound to the source machine with `source_host`. |

Both files are the shape `restore-recipe` writes. Normally you generate them;
they are here to show what to expect and to review. Every `secrets/*.age`
file is written by `restore-recipe` (re-encrypted to the recipients you name)
and none is shipped, so these files validate only after you create those
files. All host names, user names, ids and the fingerprint are placeholders.

What to know before using the feature (details in the guide
"Migration and recovery" of the documentation):

- Default: nothing secret is collected. SSH private keys need
  `--allow-private-keys` at collection **and** at restore. SSH host keys
  additionally need `--allow-host-keys`, purpose `restore` and the same host
  label, and are never restored for a clone or an additional server: two
  servers with the same host keys cannot be told apart by clients.
- Password hashes only for named users; `/etc/shadow` is never collected as
  a file. Sinter never unlocks an account, and the password of root (uid 0),
  of the account Sinter connects as and of the `--sudo` invoker cannot be
  restored by Sinter. `password_locked` / `password_aging` are applied
  only on Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64.
- `on_conflict: refuse` protects existing data; nothing is deleted and there
  is no recursive `chmod` / `chown`. There is no multi-file transaction:
  re-run `apply` after fixing a failure.
- ACLs, extended attributes, SELinux labels, modification times, hard links
  and file capabilities are collected but **not restored** (reported per
  entry).
- Not a backup, not a database-consistent backup, not a point-in-time
  snapshot. Measured on real hosts: Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64 (the expiry fence, from v1.22.0, also RHEL 9 / 10 on x86_64). Encrypted collection and the expiry fence refuse every OS and
  architecture that is not measured; the released x86_64
  binaries up to v1.19.0 refuse them on every supported platform.
