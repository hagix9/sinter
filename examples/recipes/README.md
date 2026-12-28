# Official recipes (RHEL family since v1.5.1; platform-neutral since v1.19.0)

Complete recipes for Rocky Linux / RHEL 8, 9 and 10. Each file starts with a
comment that explains what it does and why; `facts.os.version_major` selects
per-release steps. EL8 is an SSH **target** only (run Sinter from EL9/EL10 or
Ubuntu). File resources need the `attr` package on the target.

| File | What it sets up |
|------|-----------------|
| `python-el8.yaml` | Python 3.6, 3.11 (+ pip), 3.12 on EL8 by their real package names |
| `postgresql-os.yaml` | PostgreSQL 16 from the OS, validated config, SCRAM `pg_hba.conf`, a role |
| `postgresql-pgdg17.yaml` | PostgreSQL 17 from PGDG with a pinned key and repository files; `initdb` guarded by a `postgresql_data_dir` probe (v1.18.0+; plain CLI plan, apply and audit only, refused on approval paths) |
| `epel-crb.yaml` | EPEL + CRB/PowerTools and packages from each |
| `signed-repo.yaml` | Any signed RPM repository (replace the key and URL first) |
| `apache-htpasswd.yaml` | httpd with Basic authentication from a secret htpasswd file |

Platform-neutral recipes (v1.19.0; Ubuntu 24.04 / 26.04 and the RHEL family
9 / 10, existing resource types only):

| File | What it sets up |
|------|-----------------|
| `kernel-module-deny.yaml` | Strict prevention of loading one kernel module: an `/etc/modprobe.d` file with `install <module> /bin/false` and `blacklist <module>`. `kernel_module` with `state: blacklisted` writes only the `blacklist` line, which does not stop an explicit `modprobe`, a dependency load or an already loaded module; the comment lists what neither does (unloading, `insmod`, the initramfs) |
| `systemd-timer.yaml` | A periodic job: a oneshot `.service` written by `file` and a `systemd_timer` (daily `OnCalendar`, `Persistent`, randomized delay) that is enabled and started |
| `journald-storage.yaml` | A persistent journal with disk usage limits: a drop-in in `/etc/systemd/journald.conf.d` (`directory` + `file`) and steps that create `/var/log/journal`, restart `systemd-journald`, flush and check, so that the journal is on disk right after the apply (v1.21.0+). After a failed step, apply it again: the steps start over, and `audit` reports drift until they are done. Plain CLI only (commands and probes). `audit` does not compare the merged values or the usage |

Platform-neutral recipes since v1.20.0 (existing resource types only; not yet
measured on a real host, each file says what is open):

| File | What it sets up |
|------|-----------------|
| `many-directories-and-services.yaml`, `many-directories-and-services.toml` | Many directories, unit files and services from one list each, with the common values written once and single exceptions. The two files are the same recipe |
| `chrony-source.yaml` | One additional time source: a file in `/etc/chrony/sources.d` on the Debian family, a marked block in `/etc/chrony.conf` on the Red Hat family, checked with `chronyd -p` before it is published (v1.21.0+). Existing sources stay |
| `rsyslog-dropin.yaml` | The messages of one facility in a log file of their own: a file in `/etc/rsyslog.d` with a restart handler |
| `logrotate-app.yaml` | A rule in `/etc/logrotate.d` for that log |

Recipes since v1.25.0 for the features of that version (the features were
checked on real hosts, these files only with `sinter validate`):

| File | What it sets up |
|------|-----------------|
| `contractor-account.yaml` | An account with an end date (`expires` of `user`) |
| `selinux-web-content.yaml` | A directory and a port for a web server under SELinux enforcing (`selinux_fcontext`, `selinux_port`; Red Hat family 9 / 10) |
| `app-from-archive.yaml` | An application from a tar archive: download and unpacking with a SHA-256 (replace the addresses and digests first) |

`../bundles/postgresql-pgdg17/` builds the same PGDG server as a bundle of
seven small recipes (repository, module, package, initdb, directory, config,
service) with the newer types (`dnf_repository`, `dnf_module`,
`creates_accounts`). The whole bundle can be planned and audited on a host
where nothing is installed. Its `04_initdb.yaml` declares the same probe, so
the bundle is for the plain CLI too, not for an approval path.

Secrets are not shipped. Create them before applying:

- `secrets/app-verifier.age` — the SCRAM-SHA-256 verifier of the PostgreSQL
  role `app` (see the `postgresql_role` reference for a one-line generator),
  encrypted with `sinter secrets encrypt`.
- `secrets/htpasswd.age` — an htpasswd file (`htpasswd -niB <user>`), encrypted
  the same way.

```sh
sinter validate examples/recipes/postgresql-os.yaml
sinter apply examples/recipes/postgresql-os.yaml --host <host> --sudo
sinter apply examples/recipes/postgresql-os.yaml --host <host> --sudo   # no change
sinter audit examples/recipes/postgresql-os.yaml --host <host> --sudo
```
