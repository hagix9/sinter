# Changelog

All notable changes to Sinter are documented in this file.

## [Unreleased]

## [1.25.0] - 2026-12-29

### Added

- `sinter apply`, `sinter backup restore` and `sinter runner` take a lock on the managed host, whichever controller, name or address they use. A second run as root, or of the same ordinary account, is refused before any change with exit code 3 and `error.code` `host_lock_busy` in JSON; `--host-lock-wait SECONDS` waits. An apply that was cut off while a command was running keeps the next one out (`host_lock_unfinished`) until nothing of it is left on the host. A host that cannot give a lock (no `flock`, or `MaxSessions 1` in sshd) is refused (`host_lock_unavailable`) unless `--allow-no-host-lock` is given. It is not complete mutual exclusion: a run of an ordinary account is refused as a rule while root's is active, but a root run that starts during an ordinary account's is not, and runs of different ordinary accounts do not exclude each other. Sinter up to v1.24.0 is not detected in either direction, so update all controllers of a host; other tools and manual work are not excluded. Applies to different hosts stay parallel.
- A handler that did not run because its apply stopped or was cut off, or that failed, is made up for by the next `sinter apply`. An apply records on the host, before the change, that a handler will be owed, and removes the record when the handler succeeded. Resources that notify the same handler share one record, so many of them cost no more than one. Only a record causes this, never a file time. A service that has started since is left alone. `plan` lists such handlers (`handlers_pending`, `handlers_owed` in JSON), `audit` reports them as `NOT_CONFIRMED [owed_handler]`. An apply that cannot read the record is refused before any change (`handlers_owed_unknown`). Not for plugin handlers, runs with `--allow-no-host-lock`, MCP and the tunnel. **A `command` handler can run more than once** when an apply is cut off, also by a lost connection, before its success was recorded; Sinter does not promise that it runs exactly once. An apply that leaves such a handler of its own recipe owed (another definition, a skipped resource, a Tunnel approval without it) ends as `apply_failed` (exit 5), and an audit that finds one exits 8 with every policy.
- `file` with `url` and `sha256`: the managed host downloads the content itself over `https`, and it is accepted only with that SHA-256. Limits for size (`max_bytes`) and time (`timeout_seconds`), at most 5 redirects, certificates always checked. A failed or different download leaves the present file as it was; nothing is downloaded when the file already has the digest, and never by `plan` or `audit`. Needs `/usr/bin/curl` on the managed host; no proxy, no credentials in the URL. Not available over MCP or the tunnel.
- `directory` with `archive` and `sha256`: a new directory is made from a tar archive (plain, gzip or xz) on the managed host. The archive is checked, listed and unpacked in a private directory, as root by an account without rights; links that lead out, hard links, special files, setuid bits, unsafe or repeated names and results over `max_bytes` or `max_entries` are refused before anything is at the path. A record with a digest of the whole tree lets later runs see every change; an existing directory is never replaced. Not available over MCP or the tunnel.
- `user` takes `expires`: the day from which an account cannot be used (`2027-04-01`, from 00:00 UTC), `never`, or `expired` for now. It is the expiry of the account, not of the password. A date that is not in the future is refused unless the host already has it. Root, the account Sinter connects as and the account that called `sudo` never get an end, nor does the last usable administrator in a run as root without `sudo`. Same platforms as `password_aging`; refused through the tunnel.
- New resource types `selinux_fcontext` (one local SELinux file context rule; with `relabel: true` also the labels of the existing files, in one bounded tree and without following links) and `selinux_port` (the SELinux type of a port or range), for Rocky Linux, RHEL and AlmaLinux 9 and 10. Only local rules are added, changed or removed. A target or port that the policy itself gives to another type is refused, where `semanage` would cover it without a word; so is a file target that would go before more specific rules of the policy, a `.ssh` directory or a whole tree of the operating system. A host without SELinux, with SELinux disabled or without `semanage` is an error, never "no change"; the mode is never changed. Not available through MCP and the tunnel.
- **Reading an external HTTPS API, only in a Sinter built with the cargo feature `api`** (`cargo build --release --features api`). The released programs do not have it: they contain no HTTPS code for plugins and refuse `--api`. `sinter validate`, `plan` and `audit` take `--api PROFILE` with a recipe of one external API plugin that uses `bearer` tokens and JSON. Only `GET` is sent, to the hosts of the profile in `~/.config/sinter/api.toml`, after the owner of the token was confirmed; differences are shown, and an incomplete or ambiguous answer is `not determined`, never "no difference". `apply`, MCP, the tunnel and the runner refuse such a plugin as before.
- With the same cargo feature `api`: **reading S3 buckets of an AWS Emulator on the same machine** (existence and versioning) with a plugin that uses `aws-sigv4` and XML answers. The profile needs `emulator = "https://127.0.0.1:PORT"`; only a literal loopback address, the account `000000000000` and a key made by the emulator are accepted. AWS itself is never contacted. Only 404 with `NoSuchBucket` is "absent"; a refusal or an answer that is not understood completely is `not determined`.
- **Only in a Sinter built with the cargo feature `api-emulator-write`** (it includes `api`; the released programs have neither): `sinter apply --api PROFILE` makes S3 buckets of an AWS Emulator on the same machine, sets their versioning and deletes them, with a plugin such as `aws_s3`. The code that writes can only connect to a literal loopback address; AWS is never contacted. Every request is shown and approved in the approval mode, the state is read again directly before and after each write, and a write whose answer is lost is never repeated (exit code 6). The profile must admit writes (`attest_writes`), and a bucket is deleted only when the recipe declares it absent, the profile has `allow_delete = true` and nothing at all is in it.
- Plugin format 2: `extract.list` (a value from the one match of a search), `read_only` types and `within` (a name must belong to the zone of the profile), with the capabilities `api.list@1`, `api.read_only@1` and `api.within@1`. Every Sinter checks them. Existing plugins and their operation digests do not change.
- Guide [Faster SSH runs](https://sinter.fulltrust.co.jp/en/guides/ssh-speed/): an optional setting that an administrator can make on RHEL-family targets. Sinter never makes it.

### Changed

- **SELinux: what Sinter makes gets the type of the policy.** A new file, directory or link, also a downloaded file, an unpacked archive and a restored file, has the type that the policy with its local rules gives its path before it is at that path. Before, it kept the type of its parent directory, and on Rocky Linux 9 nginx answered 403 to a page below `/srv/www`. Existing objects keep their label; `backup restore` no longer takes the label of the copy. When the type cannot be set, the result has a note. Hosts without SELinux see the same commands as before.
- `sinter audit` shows managed paths whose SELinux type is not the one of the policy, as `NOT_CONFIRMED <path> [selinux_type]` and in the JSON `checks`. The exit code stays 0; with `--audit-policy strict` it is 8. A declared `http` check still is what shows that a service answers.
- `sinter convert ansible` no longer calls a task partial because it makes a file outside `/etc` (`selinux_type_not_set`).
- **A recipe that worked may be refused:** `password_aging.expire_date` of `user` now has the protections of `expires`, also together with `password_hash`. A day that is not in the future is refused unless the host already has it; write `expires: expired` and leave `expire_date` out. A value of 0 or after the year 9999 is refused when the recipe is read. The last usable administrator is protected in a run as root without `sudo`. `expires` can now stand beside `password_aging` with `password_hash`; `sinter secrets restore-recipe` writes it for an account that had expired.
- The last administrator is found more strictly, for both ways: the account of the run counts only while it stays usable itself, members of an administrator group that the same recipe removes do not count (the account of the run included, over SSH and with `sudo` too), nor do accounts that an earlier recipe of the bundle locks or ends. `max_days` with `inactive_days` that would end the last administrator at once is refused.
- The account that called `sudo` is protected like the connection account when Sinter runs under `sudo` on the host itself: it is not locked, ended, removed or taken out of a group.
- A sudoers file refused by the `visudo` of sudo-rs (Ubuntu 26.04) now gets a message that names the implementation and, for known differences from the original sudo, the cause (a missing newline at the end, a setting it does not know, and others). The check itself is as before.
- `sinter convert ansible` writes out loops over literal lists (`loop`, `with_items`, `with_list`, `with_dict`, `dict2items`) as one resource per item, and replaces plain references (`{{ name }}`, `{{ name.key }}`) to literal play variables by their value. Play variables are used only when nothing in the playbook can override them; filters, expressions, facts and variables named like a secret stay unconverted, with the reason. Several `ini_file` options of one file from one loop become one resource.
- `sinter convert ansible` converts `template` tasks whose template needs no Jinja2, or only literal play variables, to `file`, and `authorized_key` tasks that add public keys to the `.ssh` directory and one line per key. Other templates are reported with the variables they use, and frequent modules without a counterpart (`firewalld`, `command`, `debug` and others) with a hint. Removing keys (`state: absent`, `exclusive`) is not converted.
- `sinter convert ansible` converts a `when` that only compares the OS family, the distribution or its major version (also joined with `and`, `or` or a list) to `when:`; every other condition is still reported. A resource whose owner belongs to a group converted from the same playbook is no longer refused.
- `sinter convert ansible` converts tasks inside a `block` that only groups them, arguments written as `key=value`, symbolic modes that set user, group and others (`u=rw,g=r,o=r`), `copy` and `template` into a directory (`dest: /etc/app/`), and the `sudoers` module (a file in `/etc/sudoers.d`, checked with `visudo`). `lineinfile` with a regexp such as `^KEY=` is converted as partial.
- `sinter convert ansible --firewalld-plugin` converts tasks of the `firewalld` module to resources of the first-party plugin `firewalld` 0.3.0, which must be installed; `--plugin-root` names its root. A task that changes only the running firewall is not converted, because the plugin always writes the permanent configuration too. Without the option nothing changes, except that the report names it.
- `sinter convert ansible` lets a service depend on the packages before it (`depends_on`), so `sinter plan` of the recipe also works on a host where the package is not installed yet.
- `sinter convert ansible` marks the removal of a package as partial (`package_dependents_not_removed`): Ansible also removes what depends on it, Sinter stops with an error. It says what stays when an account or a kernel setting is removed.
- `sinter convert ansible` finds handlers by `listen`, and handler names with a loop item (`notify: Restart {{ item }}`).
- The report of `sinter convert ansible` has `summary.levels`: how many items gave output, how many have the same meaning, and that nobody checked on a host whether the recipe reaches the purpose of the playbook.
- `sinter convert ansible` converts `expires` of `user` (seconds to the UTC day, `-1` to `never`; a day that is not in the future is reported), `community.general.sefcontext` to `selinux_fcontext` and `community.general.seport` to `selinux_port` (both partial: Sinter refuses to cover a rule of the policy with another type), and `get_url` with an `https` address and a literal SHA-256 to `file` with `url` and `sha256`. `restorecon -R` right after the `sefcontext` task of exactly its tree becomes `relabel: true`. A `get_url` without that digest and every `unarchive` stay unconverted; the report says what to write.
- `sinter convert ansible` converts `password_expire_min`, `password_expire_max`, `password_expire_warn` and `password_expire_account_disable` of `user` to `password_aging`, with the same numbers. An age or an end for `root` is reported (`user_root_never_expires`), because Sinter always refuses it.
- `examples/from-ansible/`: eight recipes for purposes of playbooks that are not converted, such as a program from an archive, vendor repositories with their key, a web directory with SELinux, and mounts.
- `sinter convert ansible` names the existing way in its report for more modules without a counterpart (mounts, packet filters, cron, limits, SSH client, logrotate, APT sources and others).
- `release/ansible-cases.json` lists 174 real cases from official Ansible sources with the goal, what Sinter can do today and the cause of each gap, and keeps apart whether every task has output, whether the meaning is the same, whether the recipe reaches the goal, and whether that was seen on a real Linux host; `release/ansible_cases.py` checks it, computes the figures and writes the overview.

### Fixed

- `user` with `expires` or `password_aging.expire_date`: with `--local --sudo`, a `SUDO_UID` left over in the shell no longer stands for the account of the run when the last administrator is judged.
- **A failed write to the disk is no longer taken for success (affects v1.24.0 on Ubuntu 26.04).** The `sync FILE` of Ubuntu 26.04 (uutils coreutils 0.10.0) ends with 0 also when the disk did not take the data. On a host with a failing disk, v1.24.0 could therefore report a backup of the kind that keeps history only for changes as stored, or a restored sudoers file as finished, although it was lost at the next restart. On every system, v1.24.0 also ignored a failure to put only the **name** of such a backup or sudoers file on the disk. Sinter now asks the GNU program that Ubuntu 26.04 installs as `gnusync`. Where no GNU `sync` works, it uses other calls, which can miss a failure (see the known limitations). A backup that was not confirmed is made again by the next run. A backup that v1.24.0 made is taken as it is. Nothing is installed or configured on the host. Ordinary files and templates were not affected.
- A file written just before a power cut could be empty afterwards. The content is now on the disk before the file takes its name, so a file that existed has its old or its new content. Which one is not promised.
- The built-in Skills named 22 built-in resource types while v1.24.0 has 24; they now name all 26. The Japanese Skill reference now also lists `selinux_boolean` and has the text for `package` `env`.
- MCP: a `tools/call` message without an `id` no longer calls the tool. Nobody gets its answer, but before, it could contact a host or record an apply request.
- MCP: the host tools delete the staged manifest before they contact the target. Before, a server killed during `sinter_plan_host` or `sinter_audit_host` left the manifest in the temporary directory.
- MCP: a manifest with `password_locked` or `password_aging` of a `user` is refused, as the documentation says. Before, without `password_hash`, plan and audit of a host read the shadow record with a profile that has sudo and showed the lock and the aging values, never the hash.
- MCP: when the staging directory cannot be made, the answer no longer names it.
- Tunnel Apply: the errors of the request tools no longer name the store or the recipe directories of the controller. For a published file that cannot be used, the reason is on the server's stderr.
- Tunnel Apply: `sinter_get_recipe` refuses a file that declares anything `sensitive`, or that cannot be parsed. Before, it returned the text with the value. A plain secret without that mark cannot be recognised and is still returned; the documentation now says so.
- Tunnel Apply: at most 100 cancellation wishes for runs that do not exist are kept. Before, a client could write any number of them.
- `sinter convert ansible` no longer reads an unquoted IPv4 address or a version such as `1.2.3` as a number, so variables and arguments with such values are converted.
- `sinter convert ansible` no longer counts a `file` task with `state: absent` as completely converted. Ansible removes whatever is at the path, also a directory with its content; Sinter removes a regular file only and refuses the rest. The item is now partial, and not converted when the playbook itself uses the path as a directory.
- `sinter convert ansible` no longer says that Ansible's `copy` and `template` create missing parent directories. They do so only for a destination that ends with `/`.
- The runner's store lock and host locks are released explicitly. Before, a program started at the same moment could keep a released lock held for an instant, and the next runner or approval was refused as busy.
- The documentation of `sinter audit --format junit` now says what Jenkins makes of an empty results file that a result has a history only within the same recipe and host, and where the second Jenkins example goes in a pipeline.
- The release test runner writes the reason of a failed test at once, so a run that is stopped does not lose it.
- `service` with `state: running` and `enabled: true`: a running unit that systemd reports as `inactive` once it is enabled is started in the same apply. Before, that apply failed and the next one started it. On Ubuntu 24.04 this could happen to `ssh`, whose alias `sshd.service` is linked by `enable`; whether it does is decided anew at each start of systemd.

### Known limitations

- The released artifact is x86_64 only. EL 8 is an SSH target only: the released controller needs glibc 2.34. RHEL and AlmaLinux 9 / 10 are supported, but the formal acceptance of this release did not run on them (NOT-RUN), and the new features were not tested on RHEL.
- The released program contacts no external API: plugins of format 2 can be checked, signed, installed and removed, but not run. Reading needs a build of your own with the cargo feature `api`. With such a build, Cloudflare was verified on the real service for reading settings and DNS records only (not for more than 100 records or a rate limit). Real AWS was never contacted.
- Third-party plugins are installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.
- `package-trust` judges the content that Sinter writes. It is not a guarantee about the packages of the whole system: removing a configuration file, commands and changes made outside Sinter are not judged.
- DNF 5, version pins in package names (`NAME-VERSION`) and APT foreign architectures are not supported.
- The lock on the managed host is not complete mutual exclusion: different ordinary accounts, Sinter up to v1.24.0, other tools and manual work are not held back. Do not manage one host with v1.24.0 and this release in turn: v1.24.0 knows neither the lock nor the mark of a backup that was not confirmed. An apply on the host itself that is cut off under systemd or cron can leave the lock held until its programs have ended.
- Tunnel Apply host lock: one machine written under two names with a different pinned host key for each is not seen as one host. Use one name per machine or pin the same key (see the Tunnel apply guide).
- A handler can run once more after an apply was cut off. Its record is not kept for plugin handlers, runs with `--allow-no-host-lock`, MCP and the tunnel.
- On Ubuntu 26.04 a small change with a handler takes about 30 % longer than with v1.24.0 (one file, measured: 0.63 s to 0.82 s), because each record and backup is confirmed on the disk. An unpacked archive takes longer the more files it has, for the same reason.
- Finding a failed write to the disk is supported only with a working GNU `sync` on the managed host; every supported system has it in its normal installation (on Ubuntu 26.04 as `gnusync`). Without it Sinter does not stop and can miss a failure: it may then report a backup or another file as stored although it is not on the disk. On Ubuntu 26.04 with a failing disk, 4 of 120 failures were missed without the GNU program and none of 120 with it. A disk that confirms a write and loses it afterwards cannot be found out. Failing disks were tested on Ubuntu 26.04 and Rocky Linux 9; the release notes name the file systems.
- Only the end of an account is refused for the last administrator. Locking it, changing its shell, and removing the account, its membership or its group are not stopped.
- A new file gets the SELinux type of the policy for its path. Where it needs another type, for example for a container, declare `selinux_fcontext`. Hosts in permissive mode were not tested.
- Backups: a secret in a file with an ordinary name is not recognised (say `encrypt: true`); a directory is never encrypted as a whole; an encrypted copy is compared by the state of its source, so rewriting the same content keeps one more copy; runs that use one store wait for each other for up to 120 seconds, then the backup fails and nothing is changed.
- `sinter backup restore` puts back one file at a time. Account files must be restored as a set that fits together, which is not checked. The `visudo` and `sshd -t` checks cover the files in the usual places of these programs, not files included from elsewhere. When the host stops in the moment between the replacement of a sudoers file and the last check, the new file stays without the check of your own access (see the CLI reference for the way back).
- A secret that is not marked `sensitive` is not recognised and is returned through the tunnel.
- A repository's own `approval.mode: auto` applies to whoever runs Sinter in it. The mode and its source are shown before anything starts; read the project file of a foreign repository first, or use `--mode confirm`.
- `checks:` work with `sinter audit` in the CLI only. A check says what was observed at that moment; it is not monitoring, and nothing is reported about parts without a check.
- Hosts of one run are applied one after the other. There is no built-in parallel, batch or canary mode; the guide on applying in stages shows the way with separate runs.
- `sinter convert ansible` gives a starting point: read its report and check the result with `sinter plan`. Of 174 real cases, 20 were converted with the same meaning. Roles, imports, several plays and Jinja2 expressions are not converted.
- Encrypted collection is refused on RHEL 8 / 9 / 10, the expiry fence on RHEL 8, and both on every other system that is not measured.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- The release notes give the result of the formal acceptance test of ChatGPT through Secure MCP Tunnel. Without a passed test there, treat that connection as not verified.

## [1.24.0] - 2026-12-26

### Added

- Encrypted backups: `backup.recipients` (age public keys, in the recipe or the project file). A single file that Sinter knows as a secret, and any path with `encrypt: true`, is then backed up as `<name>.age`. The controller encrypts in memory; no plaintext and no private key is written on or sent to the host. Without recipients such a path is refused as before, never copied in plaintext. Each of `/etc/shadow`, `/etc/gshadow` and the SSH host keys can be declared like this. Directories with secrets, links and files in another account's directory stay refused. Rewriting the same content keeps another copy, because no digest of a secret is stored.
- `sinter backup list` shows the copies on one host, of every layout. `sinter backup restore PATH` puts one file or symbolic link back, plain or encrypted: it checks the copy, prepares the new file, backs up the present one and then replaces it in one step. It asks as the approval mode says (`--mode`, else the configured mode, else `confirm`), only `auto` works without a terminal, and it restarts no service. Not available over MCP or the Tunnel.
- `approval.mode` in the project file (`strict`, `short`, `confirm`, `auto`). The first of these that names a mode decides: `--mode`, the project file, your own `~/.config/sinter/config.toml`, else `confirm`. The project file and its directory must belong to you or root and not be writable by others, also with `--config`; a file that fails a check, or has an unknown key or mode, stops the command, also when `--mode` decides. A recipe, bundle, included file, variables file, inventory, target or plugin cannot set it. Sinter up to v1.23.0 refuses a project file with this field.
- `auto` works unattended (CI, timers): it asks nothing for any request, needs no terminal, and `sinter apply` makes, approves and uses the approval it needs by itself. Digest, binding, expiry, single use, ledger, `--accept-risk` and every refusal are as with `--approval`. `sinter apply --mode MODE` sets the mode for one run. MCP and tunnel approvals never use this setting. **Note:** a cloned project's files belong to you, so the checks do not show who wrote `approval.mode: auto`; read the project file first, or use `--mode confirm` or `--no-config`.
- The mode and what named it are shown before an operation (`approval: auto (./sinter.yaml)`), are the field `approval` in the JSON of `apply`, and are kept in the approval record and the ledger. `sinter approve --show-mode` shows them without a request. `sinter approve` takes `--config` and `--no-config`.
- `sinter plan` and `sinter apply` take `--detail` (`-d`) and `--full-detail` (`-dd`), as `audit` does. `--verbose` means `-dd` for them.

- Restoring a sudoers or sshd_config file checks it first (`visudo -cf`, `sshd -t`), alone and in the whole configuration, without touching the real files. A sudoers file that turns out invalid in place, or that takes `sudo` away from the connecting account, is put back at once by the same process. `-d` and `-dd` show the checks.

### Changed

- A `file`, `template` or `file_merge` that writes `/etc/sudoers` or a file in `/etc/sudoers.d` without `validate` is now checked with `/usr/sbin/visudo -cf` before it is published. Install sudo before such a resource; without `visudo` it fails.
- A backup next to a secret whose file Sinter does not know (a sensitive `hostname`, `locale`, `timezone`, `tuned`, `crypto_policy`, `nm_connection`, `dnf_module` or `selinux_boolean`, a `postgresql_role` with `password_verifier`) is refused only where that resource can write. Before, it was refused for every path, also for `/etc/sudoers`.
- When a backup fails after some paths were copied, the JSON record names the directory that keeps those copies (`backup.directory`, `backup.directories`) in the default layout too.
- Storing a copy waits only for that copy to reach the disk, not for everything other programs write to the same file system.
- `/etc/security/opasswd` (old password hashes) is judged on the host: a plain backup of it or of `/etc/security` is accepted while the file is absent or empty, and refused when it holds something; its content is never read for a plain copy, so a hash written during the copy is not kept either. Its other files can be declared one by one, and the file itself is kept encrypted with `backup.recipients`.
- **The default layout of backups.** Without `backup.timestamp`, copies now go to `<store>/<host>/latest/<path>`, and each state is kept once: the newest copy under the original name, older ones with a date, nothing added when nothing changed. Up to v1.23.0 every run made `<store>/<run-id>/<path>`. For a directory per run write `timestamp: true` (`<store>/<host>/<run-id>/<path>`, unchanged).
  - From v1.22 or earlier, or v1.23 without `timestamp`: the old `<store>/<run-id>/` directories stay as they are; new copies go to the new place. Scripts that look for copies by path must be adapted.
  - From v1.23 with `timestamp: false`: copies were at `<store>/<host>/<path>`, now there is `latest/` in between. The old ones stay; the first run makes one new copy.
  - Nothing is moved, converted or deleted, and `sinter backup list` and `restore` read all layouts.
  - A directory backed up by one recipe and a file in it by another are refused in the default layout, since both would have the same place. Give one its own `directory`, or use `timestamp: true`.
- `sinter approve` without a setting asks for `y` (`confirm`); before, for 16 hex digits (`strict`). A request that can cut the management connection or accepts a risk asks for the 4-character code. To keep the old behaviour pass `--mode strict` or set the mode in a file; scripts that drive a terminal and type the digits need it.
- `auto` no longer asks for a code for such a request, also when your own `config.toml` sets it.
- `sinter approve` reads the project file of the current directory: a broken or untrusted one stops it (`--no-config` ignores it).
- The text output of `plan` and `apply` is shorter. Without an option it shows the host, one line per resource, failures with their full reason, warnings, used risk allowances, what a package install removes, handlers that ran or were left out, and the closing summary; the header names the host. Differences, target facts, reasons of unchanged resources, backup paths, the settings in effect and the target resolution table are shown with `-d`; notes, `known/…` and the `summary:` and `status:` lines with `-dd`, which holds everything v1.23.0 showed. **Scripts that read the text of a plan or apply must pass `-dd` or, better, use `--format json`.** What Sinter observes and does, exit codes, JSON, and the output of `audit` are unchanged.

### Known limitations

- The released artifact is x86_64 only. EL 8 is an SSH target only: the released controller needs glibc 2.34. Rocky Linux 8 and AlmaLinux 8 are verified as SSH targets; RHEL 8 is not verified.
- Plugin format 2 (external HTTPS APIs) cannot run in this release; it can be checked, signed, installed and removed, and may change until the first release that can run it.
- Third-party plugins are installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.
- `package-trust` judges the content that Sinter writes. It is not a guarantee about the packages of the whole system: removing a configuration file, commands and changes made outside Sinter are not judged.
- DNF 5, version pins in package names (`NAME-VERSION`) and APT foreign architectures are not supported.
- Tunnel Apply host lock: one machine written under two names with a different pinned host key for each is not seen as one host. Use one name per machine or pin the same key (see the Tunnel apply guide).
- Backups: a secret in a file with an ordinary name is not recognised (say `encrypt: true`); a directory is never encrypted as a whole; an encrypted copy is compared by the state of its source, so rewriting the same content keeps one more copy; runs that use one store wait for each other for up to 120 seconds, then the backup fails and nothing is changed.
- `sinter backup restore` puts back one file at a time. Account files must be restored as a set that fits together, which is not checked. The `visudo` and `sshd -t` checks cover the files in the usual places of these programs, not files included from elsewhere. When the host stops in the moment between the replacement of a sudoers file and the last check, the new file stays without the check of your own access (see the CLI reference for the way back).
- A repository's own `approval.mode: auto` applies to whoever runs Sinter in it. The mode and its source are shown before anything starts; read the project file of a foreign repository first, or use `--mode confirm`.
- `sinter apply` takes no lock on the target host: applies to one host must run one after the other, wherever they start.
- A changed configuration file whose service handler did not run (an apply that stopped, or a change made elsewhere) is found by `sinter audit` when the file is newer than the service, but the next `apply` does not restart the service by itself.
- `checks:` work with `sinter audit` in the CLI only. A check says what was observed at that moment; it is not monitoring, and nothing is reported about parts without a check.
- JUnit XML was checked for form and content; reading it with a real Jenkins server is not verified.
- Hosts of one run are applied one after the other. There is no built-in parallel, batch or canary mode; the guide on applying in stages shows the way with separate runs.
- Encrypted collection is refused on RHEL 8 / 9 / 10, the expiry fence on RHEL 8, and both on every other system that is not measured.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- A new file or directory gets the SELinux type the kernel gives it from its parent directory, as with manual work; `selinux_relabel` reports a difference from the policy default.
- The connection of ChatGPT through Secure MCP Tunnel has not completed its formal acceptance test (HOLD / NOT-RUN).

## [1.23.0] - 2026-12-25

### Added

- `sinter approve` can ask in four ways: `strict` (type 16 hex digits, the default, unchanged), `short` (type a 4-character code shown on its own line), `confirm` (`y`) and `auto` (no question). Chosen with `--mode` or in the approver's own `~/.config/sinter/config.toml` (`[approval] mode`), never by a recipe, project file, inventory, target or plugin. Requests that can cut the management connection or accept a risk always need at least the 4-character code. What an approval binds, its checks at `apply`, its expiry, single use and the ledger are unchanged; the ledger also records the mode. Tunnel approvals are not affected.
- `plan`, `apply` and `audit` end with a summary in text output: a table per host, lists of what changed, will change, may change, drifted, failed or was not reached, a `BACKUP SUMMARY`, and one overall result. JSON output and MCP are unchanged by it.
- `backup.timestamp` (recipe or project file): `true` keeps a dated directory per run below a directory named after the host; `false` keeps each state once below that directory, the newest copy under the original name and older ones with a date. Without it the layout is the one of v1.22.0. Existing backups are never moved or deleted. Older copies are never replaced; a failed or interrupted copy leaves the last good one.

- `checks:`, declared expectations of the running system that `sinter audit` verifies: `port` (listening, optionally by a given service), `process`, `mount`, `interface`, `dns`, `tcp` and `http`. Fixed read-only observations; no command of the recipe, no assumed port, traffic only to the declared destination. Results are `PASS`, `UNHEALTHY` (exit 7, told apart from drift in text and JSON), `NOT_CONFIRMED` (exit 0, or 8 with the strict policy) and `ERROR` (exit 6). A check that passed is only counted unless a detail level is asked for. Not available over MCP or the Tunnel.
- `sinter audit` reports `NOT_CONFIRMED <service> [loaded_config]` when a managed file was written after the last start or reload of the service it notifies: the service may still run its earlier configuration, for example after an apply that stopped before its handlers. With `--audit-policy strict` such a host now exits 8. **Known limit:** this only tells you. A handler that was lost is still not run by the next `apply`, which succeeds; restart or reload the service yourself. The times are no proof, so some cases are missed and some are reported without need (listed under "Reading audit output").
- `sinter audit --format junit` writes the result as JUnit XML for CI systems such as Jenkins: a suite per recipe and host, a case per resource and check. Verdicts and exit codes are those of the other formats, and nothing more is observed or shown than with JSON.
- `sinter audit --detail` (`-d`) shows one line per result with what was observed, `--full-detail` (`-dd`) also what was expected and the evidence. Without it the output is as before.

### Changed

- Text output: a plan prints `WILL CHANGE` (before: `CHANGED`) and `POSSIBLE` (before: `?`), and its `summary:` line counts them as possible; `CHANGED` and `WILL CHANGE` are yellow (before: green); `BACKUP` is cyan. Scripts that read the text of a plan must be adapted; JSON is unchanged.
- A plan that changes a file's content says when the mode, owner or group changes too (before, only the content was shown).
- `pending handlers` says whether `apply` will run them (plan) or whether they were left out by an apply that stopped, and that the next apply does not make up for those.
- Release acceptance: the standard targets are now Rocky Linux 9 and 10 and Ubuntu 24.04 and 26.04, with every check. AlmaLinux 9 and 10 and RHEL 9 and 10 stay supported; they are added when a change, a defect or a compatibility concern needs them, and are otherwise reported as not run, never as passed. No check was removed or relaxed.
- `sinter audit` text ends with a note on what an audit does not check (whether a service has loaded its present configuration, listens or answers, unless a check says so).

### Fixed

- A failed service handler or `service` resource says why: the exit status and first error line of `systemctl`, a missing or masked unit, or the state afterwards, and where to look on the target. Before, a handler said only that it failed. Sensitive ones stay redacted.
- Docs: `sinter apply` takes no lock on the host, so applies to one host must run one after the other, wherever they start; after a lost connection or exit 6 check the host before anything else, and do not repeat the apply automatically. This was true of every earlier version and is now said beside `apply`.
- Docs: the getting-started pages use `--sudo` in `plan` as in `apply`, no longer state a wrong number of resource types, and the troubleshooting page lists exit code 8.

### Known limitations

- The released artifact is x86_64 only. EL 8 is an SSH target only: the released controller needs glibc 2.34. Rocky Linux 8 and AlmaLinux 8 are verified as SSH targets; RHEL 8 is not verified.
- Plugin format 2 (external HTTPS APIs) cannot run in this release; it can be checked, signed, installed and removed, and may change until the first release that can run it.
- Third-party plugins are installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.
- `package-trust` judges the content that Sinter writes. It is not a guarantee about the packages of the whole system: removing a configuration file, commands and changes made outside Sinter are not judged.
- DNF 5, version pins in package names (`NAME-VERSION`) and APT foreign architectures are not supported.
- Tunnel Apply host lock: one machine written under two names with a different pinned host key for each is not seen as one host. Use one name per machine or pin the same key (see the Tunnel apply guide).
- `sinter apply` takes no lock on the target host: applies to one host must run one after the other, wherever they start.
- A changed configuration file whose service handler did not run (an apply that stopped, or a change made elsewhere) is found by `sinter audit` when the file is newer than the service, but the next `apply` does not restart the service by itself.
- `checks:` work with `sinter audit` in the CLI only. A check says what was observed at that moment; it is not monitoring, and nothing is reported about parts without a check.
- JUnit XML was checked for form and content; reading it with a real Jenkins server is not verified.
- Hosts of one run are applied one after the other. There is no built-in parallel, batch or canary mode; the guide on applying in stages shows the way with separate runs.
- Encrypted collection is refused on RHEL 8 / 9 / 10, the expiry fence on RHEL 8, and both on every other system that is not measured.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- A new file or directory gets the SELinux type the kernel gives it from its parent directory, as with manual work; `selinux_relabel` reports a difference from the policy default.
- The connection of ChatGPT through Secure MCP Tunnel has not completed its formal acceptance test (HOLD / NOT-RUN).

## [1.22.0] - 2026-12-24

Recipes that use `allow_weaker` or `allow_writable_parents` must be changed (see Removed); others keep working.

### Added

- `accept_risk`, one limited administrator allowance for a few safety rules (`package-trust`, `crypto-policy-weaker`, `writable-parent`). It takes two halves: the resource declares `accept_risk: [<rule>]` (beside `with`, a literal list, copied to loop items, not on handlers, only on the types the rule applies to) and the run passes `--accept-risk <rule>` to `sinter plan` and `sinter apply` (repeatable; a usage error on every other command; never a project default or an environment variable). With one half only, the rule refuses as before and says which half is missing; plan and apply add a note for a declaration the run does not enable and for a flag no resource declares. Every use is listed in plan and apply (text: `allowance <rule> on <id> (host <h>): …`; JSON: `allowances` and `allowance_notes`, present only when not empty). Declarations and enabled rules are bound into approved plans (`approved_plan_mismatch` when the flags or the declaration differ); a plan that uses no allowance keeps the digest it had before. MCP manifests and tunnel requests refuse any resource that declares it, and neither can pass the flag.
- `sinter convert ansible`: converts an Ansible playbook into a candidate recipe and a report, offline. Nothing is contacted, run or evaluated. A task is converted only where the meaning is the same; otherwise it is `partial` with the difference named, or unconverted with a reason, never dropped silently. The result is a draft to read, `validate` and `plan`. The outcome was compared with the results Ansible documents, not with a run of Ansible. Guide: "Convert an Ansible Playbook" (en and ja).
- `sinter convert ansible`, tasks it converts besides packages, services, users, groups, files and templates: `copy` with `src` (looked up beside the playbook as Ansible does, named relative to the recipe as `source`; directories, symbolic links and Ansible Vault files are refused) and with `validate` (plain `<absolute program> <args> %s` only); `file` with `state: touch` and `state: absent`; `lineinfile` and `blockinfile` as `file_merge` (exact lines, a regexp that names exactly one key, and blocks; Ansible's own block markers are partial, and the reason says that Sinter adds its own marked block while a block Ansible already wrote stays in the file, neither managed nor removed by Sinter, for the administrator to remove or migrate); `ini_file` options outside any section as `file_merge`; `sysctl` with `state: absent` or `sysctl_file` (partial); `hostname` (partial), `timezone`, `modprobe` and `kernel_blacklist` as `kernel_module`, `yum_repository` as `dnf_repository` (partial; `gpgcheck: false` and `repo_gpgcheck: false` stay unconverted with the reason `package_trust_allowance_required`, as for the other package trust writers) and `dnf` with `@module:stream` as `dnf_module` (partial). `cron` is reported as unconverted with its own reason.
- `sinter convert ansible`, options with a counterpart in this release: `dnf`/`yum` `install_weak_deps` to `package` `install_weak_deps` and `apt` `install_recommends` to `package` `install_recommends` (never one onto the other; left out for a removal), `systemd`/`systemd_service` `masked` to `service` `masked` (`masked: true` with `state: started` or `enabled: true`, or on an SSH unit, stays unconverted with its own reason), `user` `comment` to `user` `comment` (a comment Sinter cannot store, with `:`, non-ASCII or longer than 255 bytes, is unconverted) and `ansible.posix.seboolean` to `selinux_boolean` with `persist` always written (Ansible's `persistent` defaults to false). `ini_file` and the other file writers on DNF, RPM and APT trust configuration are checked with the `package-trust` rule: a change that would weaken package trust is unconverted with a reason saying that `accept_risk: [package-trust]` and `--accept-risk package-trust` are needed; the converter never declares an allowance itself. A `dnf`/`yum` install without `install_weak_deps` still gets no field (the host's `dnf.conf` decides) and now a note saying that Ansible's dnf passes `install_weak_deps=True` when it is omitted, so the result differs only where `dnf.conf` sets `install_weak_deps=False`; add `install_weak_deps: true` for Ansible's behaviour. A generic `package` install without either option gets a conditional note instead: if Ansible selects dnf on the target, weak dependencies are installed by default there, while Sinter follows the host's `dnf.conf`; on APT hosts this does not apply (the converter does not know the target's package manager).
- `sinter convert ansible`, package names: a dnf/yum name whose last part starts with a digit (`nginx-1.20.1`) is refused as a possible version; `java-17-openjdk` is a name.
- Plugin packages for external HTTPS APIs (plugin format 2, `compat.plugin_format = 2`, `transport = "https"`; ADR 0012, stage 1): `sinter plugin describe`, `install`, `update`, `list`, `verify` and `remove` read, check, show and store them. **No operation of such a plugin can run**: this Sinter has no HTTPS operations, contacts no host and reads no credential for them, and a recipe that enables one is refused with exit 2 before any contact. Installing one attests nothing and allows no mutate operation. Other plugins of the same root are not affected, also under an earlier Sinter, which refuses only the API plugin. Format-1 packages, records and digests are unchanged. A minimal package is in `examples/plugin-starter-api/`.
- The plugin ids `aws` and `cloudflare` are reserved for first-party plugins: a new installation or an update of a third-party or development plugin with one of them is refused. An installed one keeps working and can be verified and removed; `sinter plugin list` and `verify` print a notice.
- `package` takes `install_weak_deps: true|false` on DNF targets (EL 8, 9, 10) and `install_recommends: true|false` on APT targets (Ubuntu): install with or without weak dependencies (RPM `Recommends:` / `Supplements:`) or recommended packages. The value is passed only to the commands of that one install, as `--setopt=install_weak_deps=True|False` to the DNF dry run, payload download and install alike, or as `-o APT::Install-Recommends=true|false` to `apt-get install`; `dnf.conf` and `apt.conf` are not written. Only literal booleans are accepted; each option is refused on the other backend (Sinter never maps one onto the other), with `state: absent` and together with the other. Nothing already installed is removed, and `audit` does not compare them.
- `plan` and `apply` take `--install-weak-deps=<true|false>`, which applies to every built-in `package` resource of the run that installs on a DNF target and wins over its recipe value. It is not applied on APT targets or to packages of plugin types; plan and apply say so in one line per host and in the JSON document. `validate`, `audit` and `vars explain` refuse it instead of ignoring it. An approval binds the effective value and its source, and `sinter approve` shows the command-line value; an `apply --approval` with another value stops before any change. MCP and the tunnel have no such argument; the recipe fields reach them like any other `with` value. Without the option and the fields, commands, output and approval digests are unchanged.
- `package` installs report what else they change (side effects): other packages installed, version changes and removals (for example `chrony` removing `systemd-timesyncd` on Ubuntu 24.04), kept apart from the requested package, as text lines under the resource and as `package_side_effects` in the JSON report and MCP `sinter_plan`. `sinter plan` on apt shows the answer of a read-only `apt-get -s install` with the install's own `install_recommends` argv (no lock, nothing written; a plan over MCP, the tunnel or the operate runner runs no package manager and says apply shows the changes); `plan` on dnf says the changes are determined at apply (no refresh or resolution is added). `apply` records the preview right before the install (apt: the same simulation; dnf: the transaction the install already resolved), the actual changes from the installed-package list before and after, and a comparison of the two by kind, name, architecture, version before and version after, the requested package included: `match` only when every field was known on both sides and equal, `partial` (with `not_compared`) when nothing differs but a field was not known on one side (apt names no architecture for a removal, dnf no old version for an upgrade), `differs`, or `unknown`. The plan preview, the prediction made right before the change and the actual changes are labelled apart in text and JSON. Nothing is refused for it; anything that cannot be established is shown as not determined, never as none; after an install that did not finish nothing more is sent. Names of a sensitive resource are redacted, counts are shown. The report is not part of an approval digest. Already-installed packages, `state: absent` and `audit` are unchanged. Checked on development hosts; the release notes give the results of the acceptance; DNF 5 is not a supported backend.
- New resource type `selinux_boolean`: one SELinux boolean, `value: true|false`, set at runtime and, with `persist: true` (the default), persistently with `setsebool -P`; `persist: false` sets the running value only. The running value is observed with `getsebool -a`; the persistent value compared is the boolean's local customization in the policy store (`/var/lib/selinux/<SELINUXTYPE>/active/booleans.local`). The policy's own default is not read, so a boolean without a local customization counts as different and the first apply runs `setsebool -P` once. A host without SELinux (for example Ubuntu), SELinux disabled, an unknown boolean (including an old alias) and every unreadable or unexpected observation are errors in plan, apply and audit, never "already compliant"; Sinter never enables SELinux. An exit of zero from `setsebool` is checked by observing both values again. Changing a boolean needs root; with `persist: true` plan and audit read the policy store and need root as well. The type is refused through MCP manifests and the tunnel until it has its own review. Checked on development hosts; the release notes give the results of the acceptance. `selinux_port` and `selinux_fcontext` are not part of this change.
- `nm_connection` takes `mtu` (`802-3-ethernet.mtu`, 68–65535) and `zone` (`connection.zone`, a firewalld zone name or `""` for none). They are read only when declared, so recipes without them read, plan and approve exactly as before. A change of either on a profile of the management interface affects the management connection like any other setting: it needs an approval and `active: true` and runs inside the NetworkManager checkpoint, which rolls back when Sinter cannot reconnect. Checked on development hosts; the release notes give the results of the acceptance.
- `service` takes `masked: true|false` (a literal boolean): `true` runs `systemctl mask` after any stop and disable the resource declares, `false` runs `systemctl unmask` first and then decides enable and start on a fresh observation. Only the persistent mask (the link `/etc/systemd/system/<unit>` to `/dev/null`) is managed, and the service owns that path. A real file or another link there is never replaced or deleted (a plan error; apply changes nothing), and a mask elsewhere (for example in `/usr/lib/systemd/system`) or a runtime-only mask is refused. `masked: true` with `state: running` or `enabled: true`, and masking an SSH unit, are load errors. `audit` reports a `masked` dimension only when it is declared. Through the tunnel a service with `masked` is classed high and stays within the target's `services` allow-list. Recipes without `masked` behave as before (same plan text and approval digests).
- `user` takes `comment`, the GECOS field (`useradd -c` / `usermod -c`): printable ASCII without `:`, at most 255 bytes. It is compared and audited only when declared, and allowed through the tunnel wherever the `user` is.
- `sinter apply --require-target-tools`: for unattended runs, stop with exit 3 before the backup and the first change when a program the run needs is missing on a target and no earlier resource is sure to install it. With several hosts, every host is checked before any is changed. With `--approval` the approvals are spent before that check, so a stop needs a new plan and approval; the CLI reference says why and what to do. The default is unchanged. `plan` and `audit` refuse the option (exit 2); MCP, the tunnel, `sinter serve` and the runner do not have it.
- `dnf_repository` can write `gpgcheck: false` / `repo_gpgcheck: false` and enable or re-point a repository without `gpgcheck=1` with the allowance `package-trust` (an internal unsigned mirror). A literal `false` without the declaration is a load error.
- Account names (`user`, `group`) may contain `.` inside the name (`first.last`), never first.
- `sysctl` names may contain `/` inside a segment after the first, the dotted spelling of an interface name with a dot (`net.ipv4.conf.eth0/100.rp_filter`); Sinter's file then has `@` for the `/` (`90-sinter-net.ipv4.conf.eth0@100.rp_filter.conf`). The slash form and `*` stay refused.
- Docs: "Your First Plugin" (en and ja), a guide for plugin authors from a copy of the starter plugin in `examples/plugin-starter/` to a second version and the uninstall: give it your own id (`rename.sh`), check it without a server (`check.sh`), package and sign it (`package.sh`), install, permit, run, add an attribute in a new version, update and remove. A test runs every command of the page that needs no target. "Plugins for External HTTPS APIs" (en and ja) and a format 2 section of the plugin file reference explain what such a plugin can declare and how it is checked; this Sinter runs none of its operations. The start page links to the author guide.
- Docs: "Apply to Several Hosts in Stages" (en and ja): apply to one host first, check that its service works, then go on one host at a time, with the existing options and a short script; how a run stops and how to recover, and what happens to pending handlers, bundles and approvals. Serial execution alone does not prevent an outage of a whole service.
- Docs: the known limitation of the Tunnel Apply host lock is described (one machine under two names with a different pinned host key for each), with how to avoid and check it.

### Changed

- Documentation site: the build dependencies `domutils` (4.1.2) and `postcss-selector-parser` (7.2.1) are raised for advisories published on 2026-12-22 (GHSA-42h4-gpjh-8xhf and others). They are not part of the `sinter` binary; the built pages are unchanged.
- The content rule `package-trust`: every writer of DNF/YUM INI files (`dnf.conf`, `yum.conf`, `libdnf5.conf.d`, `*.repo` in `yum.repos.d`, `distro.repos.d` and `repos.override.d`), RPM macros, APT sources (one-line and deb822) and APT configuration (`apt.conf`, `apt.conf.d`) — `file`, `template`, `file_merge`, `ini_file` and the file `dnf_repository` generates — is checked in plan and again in apply on the content it publishes. A change that adds a setting switching package signature or transport checks off (`gpgcheck=0` and the other DNF check keys, removing one that was true, `%_pkgverify_level none|digest`, `[trusted=yes]` and the other APT options and fields, `Acquire::AllowInsecureRepositories` and the other APT keys, `Verify-Peer`/`Verify-Host` false), or a file of these formats that Sinter cannot read with certainty and that names such a setting, needs the allowance `package-trust`. Weak settings already in the file that the change does not touch never block it. The refusal names the file, the section, entry or key and the rule, never a value (a sensitive resource: no path either); plan exits 4 with "plan: Sinter's package trust check would refuse this change at apply".
- `password_locked` and `password_aging` no longer require `password_hash`. Without it they manage only the lock (`usermod -L`) and the named aging fields (`chage`; one or more of `min_days`, `max_days`, `warn_days`, `inactive_days`, `expire_date`), without the expiry fence, because no password is set and no step can make the account loginable. Everything else stays: Sinter never unlocks, the connection account, the `--sudo` invoker and uid 0 are refused, the measured platforms and root are required, and both fields are refused through the tunnel. With `password_hash` nothing changed.
- `password_locked` and `password_aging`, with or without `password_hash`, also work on RHEL 9 and RHEL 10 (x86_64), measured on RHEL 9.9 and 10.3 with SELinux enforcing and compared with Rocky Linux and AlmaLinux 9 and 10. Before, they were refused there as not measured. Encrypted collection (`discover --secrets`) stays refused on RHEL, and both stay refused on RHEL 8.
- A target without `/usr/bin/getfattr` (package `attr`; minimal and cloud images such as Rocky Linux 8 and Ubuntu often lack it) is now said once per target: when resources of the run need the program, `sinter plan` and `sinter apply` print one note on stderr before the run reaches its first resource, naming the target (the local host, or the SSH address with "install it on the managed host, not on the controller"), the program, the package, the install command for the detected family (`dnf install attr` / `apt install attr`) and the resources and features that need it (`file`, `template`, `directory`, `link`, `file_merge`, `ini_file`, `dnf_repository`, `dnf_module`, `systemd_timer`, `kernel_module`, `sysctl`, `tuned`, `locale`, `timezone`, `selinux_boolean`, `crypto_policy`, plugin configuration-file types, `backup.paths`). A run report repeats it at its top; the JSON document has `target_notices` (present only when not empty), and the MCP plan output carries it without the SSH address. Sinter never installs the package; resources that need no path run normally, and no inspection is skipped.
- The refusal of such a resource now says that the target lacks the program instead of "cannot inspect access metadata of parent path /; refusing unsafe path": `the target has no /usr/bin/getfattr, so the access metadata … cannot be inspected and Sinter refuses to read or change the path; this is a missing program on the target, not an unsafe path (install the 'attr' package on the managed host: …)`. The refusal itself, before any change, is unchanged, and so are the messages of an inspection that fails while the program is present.
- With `/usr/bin/getfattr` missing, plan no longer defers that refusal to apply after just any earlier `package`, `command`, `service` or `user` change ("parent path check deferred to apply"): only the installation of `attr` can change it, so without one the plan fails (exit 4) with the reason apply gives.
- A recipe can install `attr` and use it in the same run. When a `package` resource with `name: attr` (on DNF also `attr.<arch>`), `state: present`, runs earlier and plans a change (or cannot be decided), plan reports the later resources that need the program as `unknown`, with a reason that names that resource and does not promise success. After the resource succeeded, apply looks for `/usr/bin/getfattr` again, drops what it concluded without it and runs every ordinary check (parent directories, ACLs, extended attributes, SELinux labels) on the later resources; if the program is still missing or a path is not safe, they are refused. In a bundle, an earlier recipe counts for the later ones on the same host. Sinter still never installs the package on its own. `backup.paths` is copied before the first resource and is still refused, now with that reason. An approved plan cannot contain an `unknown` resource, so with approvals the package is installed by a run of its own.
- `sinter audit` prints the note as well (stderr, the text report, `target_notices` in the JSON document and in the MCP audit output, there without the SSH address). Results and exit codes are unchanged. Each `target_notices` entry has the new keys `installed_by` (`null`, or `resource` and `certain`), `deferred_resources` and `redetected` (`null`, or `after` and `found`).
- Docs: the target prerequisites (installation, platforms, Rocky Linux guide, troubleshooting; en and ja) list every resource type that needs `attr`, show the note and the new message, and explain how a recipe installs it. The inventory of the programs Sinter runs on targets and on the controller is in `docs/design/v1.22.0/target-dependencies.md`.
- `crypto_policy`: a change Sinter would refuse as possibly weakening cryptography now needs the allowance `crypto-policy-weaker` (declaration and run flag) instead of `allow_weaker: true`.
- Writing a whole file directly in a directory other accounts can write to now needs the allowance `writable-parent` on that resource (declaration and run flag) instead of the top-level list `allow_writable_parents`, and it is bound into approvals (the list was not). A backup never has the allowance.
- A whole `file` or `template` that writes `gpgcheck=0` into a `.repo` file, or a `file_merge` that adds `[trusted=yes]` to an APT source, was accepted without a check before; it is now refused by `package-trust` unless the allowance is in effect.
- Tunnel: `/etc/crypto-policies`, `/etc/tuned`, `/etc/distro.repos.d`, `/var/lib/rpm`, `/var/lib/dpkg`, `/proc` and `/sys` (and everything below them) are high-risk paths, and a `sysctl` name with a `/` inside a segment is also judged with the `/` read as `.` against the refused kernel parameters.
- Examples: the three repository files of `examples/openstack/components/repos.yaml` (unsigned packages, `gpgcheck=0`) declare `accept_risk: [package-trust]`, and `sinter plan` / `sinter apply` of `all-in-one.yaml` and `controller.yaml` take `--accept-risk package-trust`; `examples/recipes/repo/example.repo` no longer writes `repo_gpgcheck=0` (DNF's default applies).
- Docs: the OpenStack all-in-one tutorial (en/ja) follows the migrated recipes: it checks out the commit that added the allowance, its `sinter plan` / `sinter apply` commands pass `--accept-risk package-trust` with an explanation of why, it checks that the installed Sinter knows the option, and a troubleshooting entry covers the refusal. The 2026-10-17 real-host acceptance was made with an earlier Sinter; the tutorial has not been re-run on a real host with v1.22.0, and the pages say so.
- Docs: `on_conflict` in the recipe format reference said that `replace` replaces an object of a different type; it does not (a symbolic link where a `file` is declared, for example, is refused with either value).

### Fixed

- `package` on DNF targets accepts DNF's arch-qualified name `NAME.ARCH` again, for example `glibc.i686` or `libstdc++.i686` on an x86_64 host (a regression since v0.4.0: the observation failed with "named a different package" and an install was refused as a provides match). The resource manages exactly that architecture: with only `glibc.x86_64` installed, `glibc.i686` is absent (plan installs it, audit reports drift); with both installed it is present and idempotent; `state: absent` on `zlib.i686` removes only the i686 instance, and the removal checks refuse a removal that would also take another architecture of the name. The text after the last `.` is an architecture only when it is one of rpm's architecture names (`python3.11` stays a whole name). Sinter does not restrict which architecture may be installed: an architecture the enabled repositories do not provide fails with dnf's own no-match refusal, and a transaction that resolves to another architecture is refused before any change with its own reason. A bare name behaves as before; the name is bound to an approval as written (`glibc` and `glibc.i686` are different resources); the side-effect report treats the requested `NAME.ARCH` as the requested package. APT names are unchanged (verbatim; Debian's `pkg:arch` remains an invalid name). Version pinning and NEVRA selectors remain unsupported. Checked on development hosts; the release notes give the results of the acceptance.
- A service restarted or reloaded by a handler of a tunnel request must be in the target's `services` allow-list, like a `service` resource; before, only the resources were checked.
- Tunnel: a `command` resource is classed high. It is refused through the tunnel as before.
- Host lock: two pins of one host whose names differ only by a trailing dot (`db.example`, `db.example.`) are compared as one name, and an `executor.toml` host that can never be a connection name is refused when the file is read. One host pinned with different keys under its name and its IP address is still not recognised as one host.
- `--inventory`: a file larger than 16 MiB is refused before it is parsed; before, there was no limit.
- `sinter serve` judges mode, size, owner and links of the tunnel key file again on the opened file, so that a change between the check and the opening is seen.
- A remote command that reaches its time limit gives one message in every case; the outcome and the exit code (6) are unchanged.

### Removed

- The load-time refusal of `file_merge` on `/etc/yum.conf`, `/etc/yum.repos.d`, `/etc/distro.repos.d`, `/etc/dnf`, `/etc/yum`, `/etc/rpm` and `/etc/pki/rpm-gpg`, and of `ini_file` on those trees and on `/etc/NetworkManager` and `/usr/lib/NetworkManager`. Ordinary settings there (`install_weak_deps`, `max_parallel_downloads`, `automatic.conf`, plugin switches, `NetworkManager.conf`) are ordinary partial edits; only a change that weakens package trust needs the allowance. `dnf_repository`, `dnf_module` and `nm_connection` stay the recommended types.
- `crypto_policy` `allow_weaker` and the top-level `allow_writable_parents`, with no compatibility form. Migration: replace `with.allow_weaker: true` by `accept_risk: [crypto-policy-weaker]` on the resource; replace `allow_writable_parents: [dir, …]` by `accept_risk: [writable-parent]` on each resource that publishes a whole file directly in such a directory; run `sinter plan` and `sinter apply` with the matching `--accept-risk`. A recipe that still uses an old form fails to load with a message that names the new form (for `allow_weaker`: "allow_weaker was replaced in v1.22.0: declare accept_risk: [crypto-policy-weaker] on this resource and run with --accept-risk crypto-policy-weaker"). Recipes that use neither are unaffected. Before/after examples: recipe format reference, "Migrating to accept_risk".

### Known limitations

- The released artifact is x86_64 only. EL 8 is an SSH target only: the released controller needs glibc 2.34. Rocky Linux 8 and AlmaLinux 8 are verified as SSH targets; RHEL 8 is not verified.
- Plugin format 2 (external HTTPS APIs) cannot run in this release; it can be checked, signed, installed and removed, and may change until the first release that can run it.
- Third-party plugins are installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.
- `package-trust` judges the content that Sinter writes. It is not a guarantee about the packages of the whole system: removing a configuration file, commands and changes made outside Sinter are not judged.
- DNF 5, version pins in package names (`NAME-VERSION`) and APT foreign architectures are not supported.
- Tunnel Apply host lock: one machine written under two names with a different pinned host key for each is not seen as one host. Use one name per machine or pin the same key (see the Tunnel apply guide).
- Hosts of one run are applied one after the other. There is no built-in parallel, batch or canary mode; the guide on applying in stages shows the way with separate runs.
- Encrypted collection is refused on RHEL 8 / 9 / 10, the expiry fence on RHEL 8, and both on every other system that is not measured.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- A new file or directory gets the SELinux type the kernel gives it from its parent directory, as with manual work; `selinux_relabel` reports a difference from the policy default.
- The connection of ChatGPT through Secure MCP Tunnel has not completed its formal acceptance test (HOLD / NOT-RUN).

## [1.21.1] - 2026-12-21

### Changed

- Encrypted collection (`discover --secrets`) and the expiry fence of `password_locked` / `password_aging` work on Rocky Linux 8 and AlmaLinux 8 (x86_64) as SSH targets, measured on 8.10 with SELinux enforcing: collection, decryption, the restore recipe, restore, a second apply that changes nothing, owner, group, mode and labels, public certificates collected and private keys protected, abnormal termination, and lock and aging of synthetic accounts. Before, both were refused there as not measured. RHEL 8 is not measured and stays refused, and the released controller still needs glibc 2.34. EL 8 cannot make `$y$` (yescrypt) hashes, so that case was not run there.
- A tunnel refusal of a sensitive resource names its causes as attribute paths (for example `content is a secret reference`, `env.DB_PASSWORD reads a sensitive variable`, `when reads a sensitive variable`), never a value, a secret reference or a variable name. The refusal and its exit code are unchanged; MCP, the approver and the runner give the same text.

### Fixed

- On EL 8, a file below a directory on which `restorecon -R -D` had run was refused by `plan`, `apply` and `audit` ("carries extended access metadata"): libselinux 2.9 records its digest as `security.restorecon_last`, the older name of `security.sehash`. That exact name is now accepted like `security.sehash` (it grants no access and is not carried to a replaced file); ACLs, `trusted.*` and every other `security.*` attribute are still refused.
- Public certificates and public keys are ordinary configuration again. Since v1.18.0 a backup path named `*.pem` was refused as a possible secret whatever it held (a regression), and plain `discover` and snapshots (since v1.15.0), encrypted collection, `restore-recipe` and the Debian / RPM conffile comparison left `.pem` files out by their name. Now the content decides for `*.pem` and `*.der` names (and for `*.pub` in a backup): a file that holds only X.509 certificates (one or a chain), CRLs, public keys or SSH public keys, with LF or CRLF line ends, is managed, backed up, discovered and collected like any other file. A private key, an encrypted private key, a certificate together with its key, a certificate request, a corrupt or unknown block, and anything that cannot be read are still refused or left out, as before. The name still wins where it says secret: a `.pem` or `.der` file under `private/`, `.ssh/` or `.gnupg/` or named like `id_*` or an SSH host key, and every `*.key`, `*.p12` or `*.pfx`, is treated as a secret whatever it holds. A binary DER file is accepted only with the full structure of a certificate, CRL or public key and with no private key inside it at any depth. Sinter does not check trust, expiry or signatures of a certificate.
- A backup path named `*.pub` passed by its name alone; it is now checked by its content like `*.pem`, so a private key saved under a `.pub` name is refused.
- The unmaintained `basic-toml` crate (RUSTSEC-2026-0374) is gone from the build. The `i18n-config` crate that `age` uses at build time is patched to read its configuration with the `toml` crate already in the dependency tree (`vendor/i18n-config`); `age` and the encryption are unchanged, and artifacts written by earlier versions decrypt as before. The advisory exception for it is removed.
- Changelog of v1.21.0: the faster SSH runs are now described from what was measured instead of as a fixed 40 ms wait of every remote command (see that entry).

### Known limitations

- The released artifact is x86_64 only. Encrypted collection and the expiry fence are refused on RHEL 8 / 9 / 10 and on every other system that is not measured. Rocky Linux 8 and AlmaLinux 8 are SSH targets only: the released controller needs glibc 2.34.
- On EL 8, `password_aging` / `password_locked` with a `$y$` (yescrypt) hash were not measured: EL 8 cannot make such hashes.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- A new file or directory gets the SELinux type the kernel gives it from its parent directory, as with manual work; `selinux_relabel` reports a difference from the policy default.
- Third-party plugins: format 1 only, installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.

## [1.21.0] - 2026-12-20

### Added

- `file_merge` takes `validate`, the pre-publication check `file` and `template` already have: a command that reads the whole staged file, run in apply only when the content changes. Anything but exit 0 leaves the file (content, inode, owner, group, mode) as it was and notifies no handler; a timeout is indeterminate. Unlike `file`, the command's output is never shown, because it may quote lines the resource does not manage. Refused through the tunnel, as for `file`. Recipes without `validate` behave as before.

### Changed

- Runs over SSH are faster: small packets are sent at once (`TCP_NODELAY`). The network measurements showed waits consistent with Nagle's algorithm meeting the target's delayed acknowledgement; with `TCP_NODELAY` the waits and the run times went down in the measured environments (wording corrected in v1.21.1; the release measurements are in the v1.21.0 release notes). Measured during development as medians on aarch64 virtual machines against Enterprise Linux 9 and Ubuntu 24.04: 80–96 % shorter at under 1 ms of round-trip time, 48–57 % shorter with 20 ms added. The commands, their order and their number are the same.
- Official recipe `chrony-source.yaml`: on the Red Hat family the new `/etc/chrony.conf` is checked with `chronyd -p -f` before it is published, instead of by a separate command after it was already in place. The recipe now needs v1.21.0.
- Official recipe `journald-storage.yaml` uses `command` resources and `probes` now and is therefore for the plain CLI only: MCP and the tunnel refuse it, and it cannot be approved with `sinter approve`.
- The READMEs name no release, no "What's new" and no acceptance result of one version any more; they say how to find the version, the releases, the changelog and the acceptance evidence. `release/check_versions.py` refuses a pinned current version there.

### Fixed

- Official recipe `journald-storage.yaml`: on a host without `/var/log/journal` the journal stayed in `/run` after the apply, until a flush or a reboot. journald writes to disk only after a flush request, and a restart does not count as one. The recipe now creates the directory, applies the distribution's `systemd-tmpfiles` rules to it, restarts `systemd-journald`, flushes and checks that the messages of the restarted journald can be read from disk (older messages do not count). After a failed or interrupted step the same recipe, applied again, runs the steps again; until they are done `plan` shows them and `audit` reports drift. A finished host is not changed and journald is not restarted. Applying it repairs a host where the old recipe ran.
- Built-in skill `sinter-plugin-development`: it still said that a plugin you write yourself cannot be used. Signed third-party packages can be installed since v1.19.0.

### Known limitations

- The released artifact is x86_64 only. Encrypted collection and the expiry fence are refused on RHEL 9 / 10 and on every other system that is not measured.
- `journald-storage.yaml` is for the plain CLI only. If `/var/log/journal` is deleted by hand after a finished run, `audit` does not report it before the next boot.
- A new file or directory gets the SELinux type the kernel gives it from its parent directory, as with manual work; `selinux_relabel` reports a difference from the policy default.
- Third-party plugins: format 1 only, installed from a local file (no URL, GitHub or registry). A signature shows who published a package, not that it is safe, and plugin operations run without an OS sandbox.

## [1.20.0] - 2026-12-19

### Added

- `mode` of `file`, `directory`, `template`, `ini_file` and `file_merge` may be an expression of the loop item and of variables (`"{{ item.mode ?? '0644' }}"`). It is resolved and checked before connecting and bound to an approval. Through the tunnel only a literal mode is accepted, as before.
- `depends_on` may name a loop: the resource then depends on every instance, also with `allow_skipped`. A loop without items counts as satisfied and is reported in a warning. At most 65,536 dependencies may come from loop ids in one recipe.
- Encrypted collection (`discover --secrets`) and the `password_locked` / `password_aging` expiry fence work on x86_64 on Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 (each measured on a real host on 2026-12-19). RHEL stays refused, as does every other system that is not measured.
- Official recipes: many directories and services from one list (YAML and TOML), an additional time source for chrony, an rsyslog drop-in and a logrotate rule (existing resource types only; measured on Ubuntu 24.04 / 26.04 and Rocky Linux 9 / 10 x86_64, not on RHEL or AlmaLinux).
- First-party plugin nginx 0.1.1: 0.1.0 with Rocky Linux 10 x86_64 in its OS profile (measured on a real host with SELinux enforcing). Types and operations are the same; 0.1.0 is unchanged and stays available. The new files are pinned by hand, as for 0.1.0.

### Changed

- The values that loop items and variables give are checked when the recipe is loaded. A recipe with a misspelt `state`, a missing item key, an empty `owner` or a value of the wrong type is refused with exit 2 before any host is contacted, and up to 20 problems are listed together. Before, the run failed at that resource. A recipe that could run is not affected; a resource whose `when` is false in every run is not judged. A recipe too large for these checks is still accepted; `validate` then warns `static_checks_deferred` with the number of resources that only `plan` and `apply` check.
- A refusal of `--skip-resource` / `--skip-recipe` shows the first 20 broken dependencies and the number of the others in text; the JSON has all of them.

- The MCP tool `sinter_validate_manifest` returns the load warnings of `sinter validate` as `warnings` (and `warnings_omitted` beyond 50) when there are any; nothing else in its answer changed.

### Fixed

- Documentation: fields released in v1.18.0 and v1.19.0 were still marked "not released".

### Known limitations

- The released artifact is x86_64 only. Encrypted collection and the expiry fence are refused on RHEL 9 / 10 and on every other system that is not measured.
- Red Hat family `package-config` discovery and the package list of `discover` stay refused on every platform: when measured, the `dnf` queries they need changed files on the host.
- nginx 0.1.0 is still refused on x86_64; use 0.1.1 on Rocky Linux 10 x86_64. No other operating system is in its x86_64 profile.

## [1.19.0] - 2026-12-16

The verification state of each item is stated with it; the results of the release acceptance are in the release notes.

### Added

- `@all` selects every inventory host only when written; several selector arguments are joined; project file `defaults:` for `user`, `port`, `no_ssh_config`, `format`, `verbose`, `strict_vars` (explicit CLI options always win; approval, sudo, identity and secret options cannot be defaulted).
- `sinter approve` prints the 16-character confirmation value on its own line.
- `ini_file` resource: sets or removes named keys of an INI-style file, leaving every unmanaged byte as it was. `dnf_repository` gains `priority`, `cost`, `excludepkgs`, `includepkgs`, `module_hotfixes`, `skip_if_unavailable`, `metadata_expire`, `countme`, `timeout`, `retries` and `proxy` (credentials and proxy userinfo refused).
- discover: opt-in profiles `unit-config` (unit files and admin drop-ins) and `package-config` (Debian family: conffiles changed from the package; Red Hat family: implemented but disabled until the RPM forms are measured, and the run says so), `--inventory-candidate FILE`, and a summary of excluded files with the encrypted-collection options that would carry them over (no secret value is shown).
- `sinter snapshot verify|explain|render|diff`: offline checks, summary, candidate recipe and comparison of discover snapshots (never decrypts, never prints file content; `diff` exits 0 same, 7 different, 2 invalid).
- `sinter inventory list [SELECTOR]` shows inventory hosts and groups without connecting; a recipe argument that names no file says what to do next.
- Official recipes: strict kernel module load denial, a systemd timer job, and a persistent journal with disk usage limits (journald drop-in with a restart handler; existing resource types only, not yet measured on a real host).
- `user` gains `groups_absent`: supplementary groups the user must not be a member of. Only the listed groups are removed, one `gpasswd -d USER GROUP` per group the user is a member of, before any `usermod`; a non-member or nonexistent group is no change, `[]` removes nothing, and `groups` stays additive. Refused: the primary group (declared, or the current primary gid), a name also in `groups`, `state: absent`, protected accounts (root, uid 0, the run's and the session's account), NSS-only groups, and any `groups_absent` through the MCP tunnel. Removing a privileged group shows the typed warning `privileged_membership_removed`; a partial failure is a failure (no rollback, no retry, no re-add); after a failed removal, a later failed step of the same user, or an unverified result, the memberships are re-observed read-only and reported per group in the additive JSON field `groups_absent_observation` (`command` apart from `observed`; `unknown` when the re-observation fails, never "removed" from an exit code alone; the change is `changed` only for the run's own observed removal — `gpasswd -d` succeeded and the group still exists — and `possible` when a group vanished, a command failed or did not complete, or a succeeded removal could not be re-observed; an attribution rule, not a proof of cause); `audit` reports a membership as drift. Verified only against the scripted fake target, not on real hosts (gpasswd path, exit status for a non-member, `--` support, gshadow update and lock contention not verified).
- Third-party Resource Plugins (ADR 0011; v1.19.0 G-1 stages S0-S7; independent security review before the release candidate): `sinter plugin install` takes a local signed package (a directory, `.tar` or `.tar.gz`; `github:` and URLs stay refused) whose SSH signature (namespace `sinter-plugin@v1`) is by a key registered with `sinter plugin publisher add` (`--yes` needs `--fingerprint`). Publisher keys, pins, catalog approvals and mutate permissions are kept in one file, `third-party.toml`, written in one commit (`.prev`, generation counter) under the root's `.lock`; each approval is bound to id, version, catalog SHA-256 and signing key, and each mutate permission also to the operation's definition digest. `--yes` approves a third-party catalog only with `--catalog-sha256`; mutate operations only by `--allow-mutate`/`--allow-mutate-for` or `sinter plugin permit` (`unpermit` removes them). `update` installs beside the old version and carries permissions only with `--keep-mutate`, for unchanged definitions signed by the same key; `publisher revoke` stops the key's plugins from the next run; `publisher rotate [--retire-old]`; `remove` keeps a tombstone (`--forget`). A first-party id, a foreign catalog, format 2 and validators are refused. `--unsigned` installs into a development store of a root of its own (not an OS sandbox), loaded only with `--dev-plugins` on validate, plan, apply and audit (never by serve, the runner, MCP or the tunnel). `plugin list`/`verify` show the stores (`verify` re-checks stored signatures and reports orphan files). A valid signature shows who published the files, not that they are safe. `sinter plugin describe PACKAGE` shows a package (operations, programs, digests, Core-rules verdict) before it is installed; install and update apply the Core rules before writing. A sample third-party plugin with a build/sign script and a local end-to-end acceptance script is in `examples/third-party-plugin/` (local only, not published), and the developer guide covers authors and operators. R6 remediation: a store command that fails before its commit takes back what it placed while it still holds the root's `.lock`, and only files and directories that are provably its own (same inode, no link, one hard link, its bytes); anything else stays and the command is partial. `update --keep-mutate` carries only from a grant the loader admits and that agrees with the installed catalog, `permit` never rewrites an inconsistent grant, and install drops approval records no pin names. A tombstone records the stored signature's digest, so an interrupted remove run again removes it too. A temporary name that cannot be removed is reported (`orphan-temp`, also in package directories and beside the store files). `publisher add` never blocks on a FIFO. A plugin root's `.lock` with more than one hard link is refused before its mode is set back (also for first-party install and the Skills registry). R7 remediation: first-party `sinter plugin install` now takes back a failed run's files and directories while it still holds the root's `.lock`, and only those that are provably its own, like the third-party store; it never removes the root's lock file (a failed install into a new root keeps the root and its `.lock`), so a later install's committed files are never removed and two processes never hold separate lock files. On macOS, plugin roots, their ancestors below the checked range, store files, lock files and new temporary files are refused when an extended ACL entry lets anyone change them (an allow entry with write, append, add, delete, attribute, security or owner rights; deny entries and read entries are accepted); the ACL is never changed (D-R6-2; also for first-party install and the Skills registry). An ACL that cannot be read, or whose entries cannot be listed to their documented end, is refused as well (R8). A root, registry or store that worked with an earlier release is refused after the update when such an ACL entry is on it or on an ancestor; remove the entry (`chmod -a`), Sinter does not change it. New dependency: `flate2` (pure-Rust backend) for `.tar.gz`. Verified on macOS during development; Linux results are those of the release acceptance. Two `sinter plugin install` processes on one root: one commits, the other is refused (lock held or the plan is stale) and changes nothing.
- Release tooling: feature/platform report, planned-gate check against the gate ledger, npm lockfiles in the advisory scan (`release/osv-scan.sh`), and the public image check before the Pages artifact upload (fails closed on an unapproved image).

### Changed

- `user` and `group` names (and the account names they reference: primary and supplementary groups, `package.creates_accounts`, `postgresql_role.os_user`; discover and `snapshot` accounts; recipes from `restore-recipe`) accept ASCII upper case: `[A-Za-z_][A-Za-z0-9_-]*`, at most 32 bytes. The name is kept as written, never lowercased; names that differ only in case are different accounts; uid 0 and the privileged-group checks are unchanged. Whether the target OS accepts upper case is its own policy, reported as refused (Sinter never adds `--badname`). Not verified on real hosts yet.
- `sinter serve`: `[profile] service_user` and `serve init --service-user` accept the same upper-case account names (written to the unit's `User=`/`Group=` as given). Tunnel IDs, tool and profile names keep their own rules. Whether the target's systemd accepts an upper-case `User=` is not verified.
- An account name resolved through the name service (file `owner`/`group` and other name-to-id lookups) whose answer carries a different name (case only, or another form) keeps the id of that answer and now reports the typed warning `account_name_mismatch` (plan and apply; audit adds it to the reason). Names appear only in a note and are withheld for a sensitive resource; status, change and exit code are unchanged; such answers are not memoized (v1.19.0 OD-4 (c)). Not verified on real hosts.
- When the target's `useradd`/`usermod`/`groupadd` refuses a name as `invalid user name`/`invalid group name`, the failure says that the target OS name policy refused it (the tool's own message is kept; a sensitive resource gets the fixed sentence only).
- `sinter snapshot diff` reports `same` (exit 0) only when everything was compared; when no compared field differs but something cannot be compared (encrypted artifacts with another ciphertext or on one side only, not-taken-in entries, warnings, associations) the result is `not_determined` (exit 7), never "no differences".
- Encrypted collection checks the forbidden set (shadow family, configured host keys) with the connection's privilege and each collected file with the file's read identity, so a host key in a root-only directory no longer makes a user's file unreadable; a forbidden-set check that cannot be completed stops the run.
- Encrypted collection with `--allow-private-keys` refuses when the running sshd does not offer exactly the HostKey set of `sshd -T`; a HostKey path without a file is skipped as sshd skips it; when the keyscan gets no answer it waits 30 s and retries once, after checking that nothing changed meanwhile.
- `restore-recipe` no longer creates a uid-0 alias account; plan and apply warn about changes below privileged paths; a stop request during the collection preflight reads nothing.
- docs-site: `css-what` resolved to 8.1 (three moderate advisories).

### Documentation

- DESIGN, CLI reference (en, ja) and README describe the above with their verification state; new Japanese-first tutorial "Bring an existing server under Sinter".

### Known limitations

- The released artifact is x86_64 only. Encrypted collection (`discover --secrets`), the `password_locked` / `password_aging` expiry fence and the nginx 0.1.0 first-party plugin are measured only on Rocky Linux 10 aarch64, and the Red Hat family `package-config` forms are not measured, so with the released binary they are refused on every supported platform (unchanged from v1.18.x; measurement on x86_64 is future work).
- Third-party plugins: `observe` is not an OS sandbox; it relies on trusted publishers and plugins. A signature file left without its package is not loaded and is reported by `plugin verify`, never removed automatically. On macOS an extended ACL that lets anyone change a plugin path is refused and never changed; NFSv4, MDM-managed and Windows ACLs are not verified.
- Not verified: a Windows controller build, `F_FULLFSYNC` durability on macOS, and aarch64 hardware for the released artifact.

## [1.18.1] - 2026-12-13

### Changed

- MCP (2026-07-28 era): `server/discover` and `tools/list` now carry `ttlMs: 0` and
  `cacheScope: "private"` instead of one hour and `public` (v1.18.1 Phase 6-A, C1). A client treats
  them as immediately stale and re-fetches them after a server change, and no cache shares one
  authorization context's tool list with another. The tool definitions, annotations, the Skills and
  resources cache hints and the legacy era are unchanged. This is a cache policy change; it is not
  known to fix the ChatGPT connection problem of the v1.18.0 connection test.
- Documentation: the ChatGPT tunnel guide has a "Connect the app in ChatGPT" section (v1.18.1
  Phase 6-A, C4) with what OpenAI's pages said on 2026-12-13: the help article names Business and
  Enterprise/Edu and does not mention Plus or Pro (Plus is neither guaranteed nor ruled out), the
  Plugins flow needs no Developer Mode first, the tunnel must be associated with the workspace,
  Refresh and a new conversation after a server change, re-creating an app is not a reliable fix,
  and a connected tunnel or a listed tool does not show that a tool call reaches the server.

### Fixed

- `selinux_relabel` of `file` and `directory` is documented (v1.18.1 Phase 1, M-90-4). The field
  shipped in v1.18.0 but was missing from the built-in resource reference served over MCP, the
  WebMCP resource metadata and the resource reference pages, so `webmcp:check` failed and the
  documentation site was not deployed. The migration guide now describes what
  `restore-recipe --selinux-relabel` writes (the marking and one non-recursive
  `restorecon -v -- <paths>` per restored root, not `restorecon -R`). Documentation only; the
  behaviour is unchanged.
- Release tooling (v1.18.1 Phase 2; the `sinter` executable is unchanged):
  `release/local-gate/verify-artifact.sh` extracts the archive with GNU tar as well as bsdtar
  (`--no-recursion`, M-90-3) and refuses a version or ABI mismatch before anything is extracted
  (commit version, `version.txt`, `abi.txt`, and the executable read in memory: frozen SHA-256 and
  ELF class, machine, interpreter, DT_NEEDED, RPATH/RUNPATH, GLIBC and OpenSSL versions, M-87-1);
  `gate-record.py` records the execution environment the gate log observed instead of a fixed
  "emulated" text (M-90-5); `release/acceptance/lib/acceptance_summary.py` computes the overall
  verdict of a multi-target acceptance run, so a partial run is never reported as all passed
  (L-89-1); `gen_sbom.py verify-finalize` re-verifies a release SBOM against its candidate and
  detects a replaced verifier (M-87-2).
- Release tooling (v1.18.1 Phase 2-R1, audit remediation; the executable is unchanged):
  `gen_sbom.py verify-finalize` now reports transformation consistency only (`CONSISTENT`), and the
  new `verify-release` is the release verification: the approved candidate, release SBOM, tarball,
  executable and source-sums SHA-256 and the full verifier commit are mandatory, the verdict
  `RELEASE-VERIFIED` is printed after its never-overwritten record is saved, and `check-record`
  accepts only such a record (P2-M02). `acceptance_summary.py` reconciles the orchestrator's exit
  status with the rows (`--orchestrator-rc`, P2-M01), rejects malformed or repeated not-started rows
  (P2-L01) and prints its verdict only after its JSON is saved (P2-L02). `gate-record.py` records
  `unknown` for a repeated, incomplete, malformed or contradictory `== platform` section and does
  not assert the CPU execution mode (P2-L03).

- Linux gate evidence reuse is not used for the v1.18.1 release decision (Owner decision
  2026-12-13): the decision mechanism below is implemented and its refusal paths are tested, but a
  reuse between two real gate runs of the current Hyper-V gate kit has not been shown (the kit's
  per-run job wrapper is part of the `== harness` digest, so every pair of its runs is refused,
  P71R1-K01). The v1.18.1 release candidate runs all eight gate steps.
- Release tooling (v1.18.1 Phase 3; the executable is unchanged): Linux gate results can be reused
  per step instead of per commit (M-90-1, `release/local-gate/GATE-REUSE.md`).
  `release/local-gate/step_inputs.py` with `step-inputs.json` computes a fingerprint of each pinned
  step's actual inputs (files, modes, symlinks, the tool and specification) and decides, from gate
  logs whose SHA-256 values come from approved evidence, which steps of a candidate may be reused:
  only a passed step of an execution log with equal fingerprints, command and recorded environment;
  `checker-test` is never reused, and anything unknown is re-run. `linux-gate.sh` records the
  environment, harness and step inputs and can run selected steps (`PASS-SELECTED`);
  `check_acceptance_manifest.py` re-evaluates a `linux_validation_reuse` decision and needs
  `--gate-reuse-sha256`. `gen_sbom.py verify-record` checks a saved release-verification record
  against the approved record digest, values and tools commit, recomputing the tool digests with git;
  `check-record` is documented as a structure check only (P2R1-N02). `verify-artifact.sh` runs the
  commit's `gen_third_party.py`, not the working tree's (P2-N03).
- Release tooling (v1.18.1 Phase 3-R1, audit remediation; the executable is unchanged): a reuse
  decision checks the candidate's whole gate log before any step counts, so a log whose eight steps
  passed but whose run did not (another source commit, no or a repeated gate end, verdict `FAIL`, a
  changed checkout, forged step inputs, a malformed selection or step lines) is `FAIL` or
  `INDETERMINATE`, never `PASS` (P3-B01); origin logs meet the same rules (P3-M03). The gate records
  `== host-inputs` (allow-listed environment values compared inside the gate, Cargo / rustfmt /
  clippy / toolchain configuration outside the checkout, ignored and untracked files, Python site
  directories, SHA-256 of the selected tool binaries; no variable value is logged), and a step is
  reused only when it is clean and equal in both runs (P3-M01/M02). Tool configuration files of the
  checkout and the root `Cargo.toml` for the gateway steps are inputs, symbolic links bind their target
  content, only documented `systemd-detect-virt` identifiers count, and the decision record carries its
  `exit` and is read back before a verdict is printed. Schemas `sinter-step-inputs/2`,
  `sinter-gate-reuse/2`.
- Release tooling (v1.18.1 Phase 3-R2; the executable is unchanged): `== host-inputs` identifies the
  Rust tools `PATH` selects (`tool path/<name>`: a rustup proxy or wrapper by the file it resolves to,
  a wrapper script as `script`), not only the sysroot binaries; a missing required tool, a script or an
  unknown digest refuses reuse even when both runs agree (P3R1-M01). The package set is digested only
  from a successful, complete query; partial output of a failed `rpm` / `dpkg-query`, a failed sort or
  digest give `packages unknown` (P3R1-M02). Schemas `sinter-step-inputs/3`, `sinter-gate-reuse/3`.
- Release tooling (v1.18.1 Phase 6-A; the executable is unchanged): the Linux gate records a package set
  only when `grep` ran and found no malformed line; an error of `grep` itself (exit 2 or more) is
  `packages unknown`, never a digest, and the Linux-only suite list is `unknown grep-exit-<n>` instead
  of a partial list (P3R2-N01). The non-Rust tools (`cc`, `ld`, `pkg-config`, ...) are identified like
  the Rust tools: links are followed and a wrapper script is `script`, which refuses the reuse
  (P3R2-N03). `GATE-REUSE.md` states what the host inputs guarantee and what they do not.
- Release tooling (v1.18.1 Phase 6-A-R1, P6A-M02; the executable is unchanged): the Linux gate builds
  only into a build area it creates itself. It refuses a set `CARGO_TARGET_DIR` /
  `CARGO_BUILD_TARGET_DIR`, a cargo configuration that would build elsewhere and a `target` that already
  exists or is a link (never deleting it), records `== build-area` (run id, commit, `Cargo.lock` and
  `rustc -vV` digests) and writes `== root-binary` as schema `root-binary/2`: the same run id and commit,
  the binary a regular file in that area, which still has its identity and marker. A passed
  `gateway-test` needs both records; the earlier record form is not accepted as this guarantee. A
  failing `git rev-parse` / `git status` is no longer taken as a clean checkout, and the end of the gate
  compares HEAD with the commit.
- Release tooling (v1.18.1 Phase 6-A-R1, P6A-M01; the executable is unchanged):
  `release/acceptance/lib/acceptance_seal.py` seals the records of one acceptance orchestrator run (JSON,
  summary, exit record, log; SHA-256 of every file) after checking that they agree; formal adoption
  verifies the seal, and an ALL-PASS JSON without a seal that verifies is never adopted.
- Release tooling (v1.18.1 Phase 6-A, P4-N04; the executable is unchanged): the Linux gate binds
  `gateway-test` to the root binary `root-test` built in the same run. It refuses a set `SINTER_BIN`,
  checks before the step that `target/debug/sinter` has the SHA-256 it had after `root-test` and that
  cargo reports it fresh for this checkout, checks the digest again after the step, and writes
  `== root-binary`; a passed `gateway-test` without that record is a problem of the log.
- Gateway tests (v1.18.1 Phase 4, M-90-2; the gateway and the `sinter` executable are unchanged): the
  `real_process_chain` assembly test requires the root `sinter` binary of the checkout
  (`../target/debug/sinter` or `SINTER_BIN`) and fails at once with the precondition named. It used to
  fall back to a `sinter` on `PATH`; with none there the bridge exited at its child spawn, the gateway
  held the request inside the controller's online window and the HTTP client timed out after 30 s, the
  macOS failure recorded for v1.18.0. With the binary built from the same commit the test passes on
  macOS and Linux.
- `sinter mcp` (v1.18.1 Phase 5, P5-F01): with `--profile operate`, the `instructions` of
  `server/discover` (protocol 2026-07-28) no longer say that the tools are read-only and that there
  is no apply tool. The operate wording says that the request tools only record a request, a
  withdrawal or a cancellation wish, and that nothing is applied from MCP. Without the operate
  profile the response is unchanged, byte for byte. No tool, schema or permission changed.
- Release tests (v1.18.1 Phase 7-1, P6AR1-N05; the executable is unchanged): the
  `test_sbom` finalize test gives its `git commit-tree` an explicit identity, so it no longer fails
  on a host whose name has no domain.
- Release tooling (v1.18.1 Phase 7-1-R1, P71-M01; the executable is unchanged): `gen_sbom.py`
  writes no bytecode cache (`release/third-party/__pycache__/`), also when started with
  `python3 -I`, which ignores `PYTHONDONTWRITEBYTECODE`. A cache in the checkout made the Linux
  gate's unchanged-checkout check fail.

## [1.18.0] - 2026-12-12

### Added

- **Expression values and references (v1.18.0 E0, DESIGN §7.9).** References may read into
  structured values (`vars.cfg.vhosts[0].server_name`, `vars.limits["nofile"]`, `item.name`,
  `template.backends[1].addr`; `registers.r["stdout"]` is `registers.r.stdout`). New operators
  `in` / `not in` (list element, map key, substring), `??` (default for a missing key, a list
  index past the end, or null), `is null` / `is not null`, and the closed function list
  `defined`, `length`, `lower`, `upper`, `trim`, `starts_with`, `ends_with`, `version_compare`,
  `keys`, `values`, `items`. A missing key or index is an error (`missing_key`,
  `index_out_of_range`) unless read through `defined()` or `??`; Unknown stays Unknown through
  every operator; there is still no truthiness, no implicit type conversion and no arithmetic.
  Type errors the text shows (literal operands, function arity, the declared type of a whole
  variable given to `in` or a function) are load errors (exit 2). One evaluation is limited to
  10,000 steps, and all evaluation of one load, or of one run on one host, to a total of
  20,000,000 work units counting the size of the values compared, scanned, built or copied out
  (`evaluation_limit`); a reference no longer copies the value it reads. Plan and apply are
  budgeted separately and apply also charges register values that plan sees as Unknown, so a run
  that planned successfully can stop in apply with `evaluation_limit` (before changing the
  resource being evaluated; earlier resources stay applied). `outputs` and `resources` are reserved names and
  refused (`probes` was reserved until F3, below). Existing expressions keep their meaning; expressions that were refused before
  (`vars.a.b`, `item.name`) are now structured reads. Nothing new is reachable through the tunnel
  or local approval: a value with `{{ }}` is still not a literal for the operate policy.
- **Environments, command-line and bundle variables (v1.18.0 V1, DESIGN §19.6).** A project file
  may declare `environments` (`names`, optional `common`, `dir`, and a required
  `bind.<name>.inventory` for every name); plan, apply, audit, validate and the new
  `sinter vars explain` then require `--env <name>` (`environment_required`): there is no default
  environment and no fallback, only that environment's file and the common file are read, and the
  environment selects its bound inventory (`environment_inventory_mismatch`,
  `environment_host_refused`, `environment_unbound`, `environment_unknown`,
  `environment_not_configured`). Precedence: recipe default < bundle `vars` < environment common <
  environment < `vars_files` / `recipe_vars` < `--vars-file` < `--var`; a later file that overrides
  an environment value in any layer is exit 2 (`environment_value_shadowed`, OD-V8 b+). New
  `--var NAME=VALUE` (one YAML literal of exactly the declared type; undeclared, sensitive,
  repeated, null and empty values refused; at most 64 of 64 KiB; never shown) and bundle `vars:`
  (defaults for names the bundle's recipes declare). The built-in `vars.environment` holds the
  `--env` name and is absent without it. `sinter vars explain` shows every variable's value
  (sensitive redacted), layer, file with SHA-256 and overridden layers without contacting a host.
  With `--env`, `--var` or `--expect-vars-digest`, runs print
  `vars: environment <e>, <n> variable(s), digest sha256:<hex>` and add `variables` (layers and
  files, no values) to the JSON; `apply --expect-vars-digest` stops a different resolution before
  contact (`vars_digest_mismatch`). Runs without these options are unchanged.
- **Typed variable schemas (v1.18.0 V2, DESIGN §4.4.1).** A recipe variable may declare `type`
  (`string`, `int`, `float`, `bool`, `list`, `map`; no aliases, no implicit conversion) and
  constraints: `min`/`max`/`enum` (int), `enum`/`format` (string; `name`, `fqdn`, `ipv4`, `ipv6`,
  `ip`, `cidr`, `abs_path`, `port`, `duration`, judged by Sinter's own parsers), `items`/`max_items`
  (list), `fields` (closed keys, `optional: true` per field) or `values` (map). With `type`, a
  `required` variable may omit `value` (no value from any layer is exit 2 `required_missing`), and an
  `optional: true` variable without a value is Absent: only `defined()` and `??` read it, and an
  unguarded reference in a `when`, `changed_when`, interpolation or template body is exit 2
  `absent_unguarded` at load. The final value after every layer is checked in the static gate before
  anything connects (CLI, tunnel request tool, approver and runner): `schema_type_mismatch`,
  `schema_enum`, `schema_range`, `schema_format`, `schema_unknown_field`, `schema_missing_field`,
  `schema_limit` (typed values: depth 8, 1024 list elements or `max_items`, 1024 map keys, 64 KiB
  strings); messages show the variable, a schema path and the kind of constraint, never a value (a
  sensitive variable: the class only). Declarations without `type` behave as before. A reference
  rooted at an Absent value now stays Absent along its keys (`vars.opt.k ?? d`). A typed value is also
  bounded at 256 KiB of the shared typed canonical form (`schema_limit`). A local approval binds each
  typed variable's schema with its value and binds an Absent optional variable explicitly (never
  omitted), so giving it a value, or changing a schema, after approval is `approval_vars_mismatch`
  before any contact. The tunnel formats are unchanged.
- **More facts, with records (v1.18.0 F1 + F4, DESIGN §11).** New facts: `os.id`,
  `os.id_like`, `kernel.release`, `kernel.version`, `cpu.count`, `memory.total_bytes`,
  `swap.total_bytes`, `swap.free_bytes`, `virtualization.type`, `virtualization.container`,
  `boot.firmware`, `uptime_seconds` and `boot.id`. They are read with fixed, read-only commands (no
  shell, at most 64 KiB per answer), only when a resource references them, and batched with the
  other observations of a plan. A fact the target does not give (a missing tool, an unexpected
  answer) is `unavailable` with a cause code: the expression is Unknown (`fact_unavailable`), plan
  shows the resource as unknown, apply fails that resource before its change, audit reports an
  error for the resource whether the fact is read in `when`, in a `with` value or in a template
  body, and the connection goes on; it is never read as false or as a default (an expression
  stays Unknown while its result depends on the fact). `boot.firmware` does not follow a symbolic
  link at `/sys/firmware/efi` (a link is unavailable). The five
  required facts are unchanged (a failure is still exit 3). The plan, apply and audit JSON and the
  MCP plan carry `fact_records` (source, generation, status and the value or cause of each
  collected fact). A `hostname` resource that changes the name makes `facts.hostname` stale for
  the rest of the run (Unknown `fact_stale`; compatibility change: before, the old name was
  read). Each resource's evaluation records a keyed `inputs_digest` of the facts it read.
- **Probes: closed, read-only observations of the target (v1.18.0 F3, DESIGN §11).** A recipe
  may declare up to 64 `probes:` and read them in expressions as `probes.<name>.<field>`. The
  types are closed: `path`, `file`, `directory`, `symlink` (`kind`, `uid`, `gid`, `mode`, `size`,
  `mtime`, `empty`, `target`; `read: { max_bytes }` adds `content`, at most 64 KiB, and
  `digest: true` adds `sha256`), `package` (`installed`, `instances`), `service` (`exists`,
  `load_state`, `active_state`, `enabled`), `mount` (from `/proc/self/mountinfo`) and
  `free_space` (`stat -f`). There is no command, shell or argv type; each type is a fixed
  observation with the declared path or name as its only recipe value, links are never followed,
  and nothing is changed. Probes are taken once, with the facts, before any resource (30 s per
  observation; no probe starts after 120 s of collecting, and no `refresh: on_use` re-read after
  256 re-reads or 120 s of re-reading in a run; a probe already started finishes). A probe that cannot be taken is `unavailable` with a cause
  (`permission_denied`, `untrusted_parent`, `incomplete`, `too_large`, `not_utf8`,
  `changed_during_observation`, ...), never `absent`: the expression is Unknown
  (`probe_unavailable`). A resource that changes or may change something makes the probes it may
  affect stale (`probe_stale`, known after apply); `refresh: on_use` reads the probe again in
  apply right before the resource. `content` and `sha256` are sensitive, readable only in `when`,
  and never printed. The plan, apply and audit JSON carry `probe_records` when probes are
  declared. **Plain CLI only:** `plan --approval-request`, `apply --approval` and the tunnel's
  request tool, approver and runner refuse a recipe with probes before any contact
  (`refused_until_approved_plan_binding`; probe values are not bound to an approval yet). MCP
  `plan_host` / `audit_host` accept probes only inside the new target-profile field
  `probe_paths` (empty by default: no probe of any type; `package` / `service`, which have no
  path, are always refused there), only in `when`, without `read` / `digest`, and never return a
  probe value; `sinter_plan` refuses them. Reductions against the design: `package` has no
  versions or architectures, `service` no `sub_state`, path probes give `uid` / `gid` and no
  names.
- **PostgreSQL data directory probe; the PGDG examples no longer trust a missing `PG_VERSION`
  (v1.18.0 PG1a, DESIGN §11).** The probe type `postgresql_data_dir` (`path`, `major_version`,
  `owner` / `group`, default `postgres`) classifies a data directory without following links:
  `symlink`, `not_empty_unrecognized`, `absent`, `bad_ownership` (owner, group, or a mode other
  than `0700` / `0750`; contents not looked at), `running` (`postmaster.pid`), `empty`,
  `version_mismatch`, `initialized` (`PG_VERSION` is the major version and `global/pg_control` a
  regular file). Fields `state`, `initialized`, `pg_version`, `uid`, `gid`, `mode`. A directory
  that cannot be observed, a read that fails, an owner that does not resolve or a directory that
  changes while observed make the probe unavailable, so the condition is Unknown and never
  false. `examples/bundles/postgresql-pgdg17/04_initdb.yaml` and
  `examples/recipes/postgresql-pgdg17.yaml` now run `initdb` only when the state is `absent` or
  `empty`, keeping the `creates` guard (the single recipe reads the probe again right before
  `initdb` with `refresh: on_use`, since the package installed before it makes the first reading
  stale); the generic form is documented as weaker than a
  dedicated resource (no re-check right before initdb, an error state is a skip). Compatibility:
  a recipe that uses these examples can no longer be used on an approval path (probes are
  refused there). The dedicated `postgresql_cluster` resource (PG1b) is not implemented.
- **Plugin platform foundation (v1.18.0 P1).** Plugin file format 2 for first-party plugins:
  `requires_core` (a capability this Sinter does not provide refuses the plugin before any
  contact), first-party registry data resolved only from data compiled into Sinter, documented
  types and fields (`doc = { en, ja }`), new field kinds (`name`, `int`, `bool`, `size`,
  `path_under`, `list`, `secret`, `optional` with `default`), validated examples, and OS profiles
  (`family`, an allow list of os-release `ID` values, major version range, architecture): a
  resource whose type supports no profile that matches the target, or a target without an
  os-release `ID`, fails with `os_unsupported`, with no change and nothing run for it. A
  format-2 type either uses format-1 facets over a first-party catalog or expands, at load, into
  built-in `package` and `service` resources (`<id>/<part>`) that carry a Core-set origin record;
  a recipe cannot write that record (`plugin_origin` is refused at load), a part that would
  manage what another resource manages is refused (`nginx` and `nginx.service` are one unit), and
  a plugin resource id shared with any other resource, part or handler id is refused. New messages start with a stable reason code
  (`plugin_refused`, `schema_refused`, `os_unsupported`). `sinter plugin describe ID@VERSION
  [TYPE] [--lang en|ja] [--json]` shows a first-party plugin of this Sinter from its embedded
  files; `sinter plugin list --json` reports `plugin_format` and `types`. No format-2 plugin is
  registered in this release; format 1 (firewalld 0.1.0–0.3.0), the trust file and the catalog
  registry are unchanged.
- **Managed publication of plugin configuration files (v1.18.0 P2, not yet reachable from
  recipes).** The pipeline that later product plugins use to change configuration files: Sinter
  leftovers and include placements that could read a staging place are refused before anything
  is written; changed files are staged beside their destination with owner, mode and preserved
  attributes; with a staged tree, a private copy of the configuration is built by a third fixed
  script (`src/fsvtree.sh`: `make`, `put`, `discard`; constant, SHA-256 pinned, never renames to
  a live name, never follows a symbolic link, never reads a file) and checked by a new catalog
  operation class `validator` before anything is published; live files are re-checked, published
  included-first, then verified, including the SELinux label (a replaced file keeps its label, a
  new file has the policy default type; a check that cannot be made is reported as NOT VERIFIED).
  Pre-images stay in controller memory. A reload handler is judged by an effect probe
  (`worker_generation`: master unchanged, a new worker generation, the old one drained, no
  `[emerg]` line). New reason codes in this path: `path_refused`, `observe_failed`,
  `validation_failed`, `validation_unknown`, `publish_failed`, `publish_unknown`,
  `reload_failed`, `reload_not_effective`, `reload_unknown`. Validators are enabled only by a new
  optional trust-file list `attested_validator`; `sinter plugin install` never adds one and keeps
  an existing list. No product plugin uses the pipeline yet; plan, audit, the tunnel and MCP
  cannot reach it. After the independent audit of P2: the include scanner follows the Nginx
  backslash-escape rules and refuses any token it cannot classify (an escaped quote no longer
  hides an include); an Apache-family pattern that matches the staging directory or an ancestor
  of it counts as reaching it; the probe reads the new error-log bytes from the recorded offset
  to the end and checks the log's size and identity around the read, and a log it cannot read
  completely (rotated, truncated, more than 64 KiB new) never lets a reload count as effective;
  the staged tree no longer mirrors dot files the product's glob skips; a tree or staging
  directory left after success is listed as a leftover.
- **Nginx plugin 0.1.0 (v1.18.0 P3).** The first first-party plugin in file format 2 and the
  first config type (`[type.config]`, `publish@1`, core renderer `render.nginx@1`).
  `nginx.install` installs the distribution's `nginx` package and runs `nginx.service`; package
  and unit names come from the OS profile (`expand@2`, `{os.packages.*}`, `{os.units.*}`).
  `nginx.site` manages one Sinter-owned `server {}` file, `conf.d/sinter-<name>.conf`, through
  the P2 pipeline: `nginx -t` on a staged tree, atomic publication with the policy SELinux label,
  and a reload only when the file changed. The reload counts as successful only when the
  `worker_generation` probe sees the new configuration take effect. A site must notify a `plugin`
  handler of `reload`. `nginx.conf` and unmanaged files are never changed. A managed file with
  several hard links is refused. `path_under` roots are checked against the selected profile.
  After a reload that failed, did not take effect or could not be confirmed, Sinter restores the
  previous configuration (Owner decision OD-P4): every file the run published for that reload is
  checked to be unchanged since publication (a file someone else changed is never overwritten),
  the previous configuration is validated with `nginx -t`, the previous files are put back with
  their owner, mode and SELinux label (files the run created are removed), and nginx is reloaded
  once more and probed. The run still fails; the handler result adds `restored`,
  `restore_impossible`, `restore_failed` or `restore_unknown` (the middle two are new reason
  codes). When nothing was restored, later `plan`, `apply` and `audit` runs report the file as
  `reload pending` (audit: drift on `runtime`; also when nginx is not running) by comparing its
  modification time with the running worker generation on the target clock (Owner decision
  OD-C9). `apply` then re-validates the configuration without writing and reloads again. Supported only on Rocky
  Linux 10 aarch64, where it was measured; every other target is `os_unsupported`.
  `sinter plugin install` refuses format-2 plugins (the validator must be attested by hand),
  `sinter plugin list` and `describe` show them, and the pipeline and probe reason codes are now
  reported as emitted. The tunnel and MCP keep refusing every plugin operation. The
  `worker_generation` probe now counts a worker as new when its elapsed time is not larger than
  the time since the handler (both in whole seconds, read after the listing): the stricter P2
  rule reported real reloads in the same rounded second as `reload_not_effective`. Error-log
  lines written before the master's latest `reconfiguring` notice no longer count against a reload.
  After an incomplete restore Sinter no longer reloads again; publications whose reload never ran
  are restored without a reload only when every other step that ran after the publication is known
  not to start, restart or reload a service (fail closed); an unchanged file with nginx stopped is reported as not verified.
- **Apache plugin 0.2.0 (v1.18.0 P4, P4-R1).** `apache.install` installs the distribution's
  package (`httpd` on EL, `apache2` on Ubuntu) and runs its service; `apache.vhost` manages one
  Sinter-owned `<VirtualHost>` file, `sinter-<name>.conf` in `conf.d` (EL) or `sites-enabled`
  (Ubuntu), through the same pipeline as Nginx: `httpd -t -f` (or `apache2 -t -f`) on a staged
  tree, atomic publication with the policy SELinux label, a graceful reload only when the file
  changed, and the OD-P4 restore. Fields: `port`, `server_name`, `document_root` below `/var/www`,
  `indexes`, and since P4-R1 typed `redirect` (`Redirect <status> <path> <url>`), `proxy`
  (`ProxyPass`/`ProxyPassReverse` to an `http` backend), `listen` (`Listen <port>` after an
  SELinux `http_port_t` check on EL and an `ss` check that the port is free) and `enabled`. Values
  that could end a directive, open a section, quote, escape or expand a variable are refused;
  there is no free-form directive. Sinter never writes `Include`, `LoadModule`, `ServerRoot` or
  `PidFile`, never runs `a2enmod`, and never changes SELinux. OS profiles (P4-R1, measured):
  `el9` and `el10` (Rocky Linux and AlmaLinux x86_64; RHEL uses them but is not verified),
  `el10a` (Rocky Linux 10 aarch64), `ubuntu2404`, `ubuntu2604` (x86_64; `VERSION_ID` exactly 24.04
  or 26.04, so 24.10 and 26.10 are not supported); every other OS, version
  or architecture, Debian included, is `os_unsupported`. Each profile picks its catalog operation
  variants (`check`/`check_apache2`, `reload`/`reload_apache2`, `start`/`start_apache2`), checked
  at load. Before plan and apply use a host, a static runtime check (fixed `systemctl show`, no
  shell, no sourcing) refuses a unit with drop-ins or with `ExecStart`, `ExecReload`,
  `Environment`, `EnvironmentFile`, `RootDirectory` or `RootImage` other than the profile's,
  `OPTIONS` in `/etc/sysconfig/httpd`, an Ubuntu `envvars` other than the package's, an
  `apachectl` that is not the package's link, a pidfile that does not name systemd's main
  process, and a systemd manager environment (`systemctl show-environment`; values never shown)
  that sets `OPTIONS` (EL) or any `APACHE_*` variable (Ubuntu). The same checks run again just
  before the one-time start below. New core renderer `render.apache@1` and probe `child_generation`
  (`probe.child_generation@1`): the `worker_generation` criteria with the master checked by name,
  Apache's log format, an `emerg`/`alert` line that decides only after a 3-second settle, and a
  load check that also needs the pidfile to be written after the file. When the graceful restart
  makes the service exit (measured: a `Listen` that cannot be bound), the files are restored; the
  result is `restore_failed` with `restore_class=needs_start` and the service stays stopped,
  unless the trust file allows `start` and every safe-start condition holds (running before the
  apply, with no earlier resource of the run that may have touched the service, stopped by this reload as the unit's failure signature shows, an `emerg`/`alert` line,
  the whole live configuration validated, no other operation seen). Then Sinter starts it exactly
  once, confirms it within 30 seconds (`restore_class=started`) and never retries; the handler and
  the run stay failed. Since R0 (OD-6) the confirmation checks the restored files against the
  restore plan before the start (no start otherwise) and again after it (the same unchanged files),
  never skips a file it cannot observe, never treats an unreadable modification time as loaded, and
  names the files, service and load confirmations apart in the provenance
  (`safe_start_files=`, `safe_start_service=`, `safe_start_load=`); a started service not confirmed
  on the restored files is `restore_failed` with `restore_class=failed`, never `started`. A log that
  cannot be read after the start is noted on the resource row too. On Ubuntu the safe start is never attempted (measured: the error log below
  the `syslog`-writable `/var/log` is not read as trusted, so the `emerg` condition cannot be
  seen) and the class stays `needs_start`. Audit skips the port and module checks (a busy port is drift, not an audit
  error).
- **Restore results are easier to read (v1.18.0 P4, R-L1).** Handler results of a restore now carry
  `restore_class=` (`reload`, `needs_start`, `impossible`, `failed`, `unknown`; the resource reason
  names `no_reload` or `no_reload_blocked` when the reload never ran), and the `reason` of each config resource starts
  with `reverted: `, `reverted on disk: `, `reverted without a reload: ` or `not reverted: `; the
  handler provenance adds `service_after_restore=running|stopped|unknown` for every class, and a
  reason ends with `the service is not running (Sinter does not start it)` when it is stopped. JSON
  keys, enum values, statuses, reason codes and exit codes are unchanged; the reason and provenance
  strings are new text. A restore without a reload now says
  that a reload or restart by someone else in the meantime is outside what Sinter observes.
- **Template control structures (v1.18.0 T1, DESIGN §26.4.1).** A `template` resource may set
  `syntax: 2` to use `{% if %}` / `{% elif %}` / `{% else %}`, `{% for x in list %}` and
  `{% for k, v in items(map) %}` with `{% else %}` and `loop.index` / `index0` / `first` / `last` /
  `length`, `{# comments #}`, `{% raw %}`, the `-` whitespace control and the filters `default`,
  `join`, `length`, `lower`, `upper`, `trim`, `indent`, `sort`, `items`, `keys`, `values`, `quote`
  and `string`. It is Sinter's own implementation (no Jinja) on the E0 evaluator: conditions must
  be booleans, loops take lists, `{{ }}` output must be a scalar, and an undefined name or wrong
  type is an error, never empty text. `include`, `import`, `extends`, `macro`, `call`, `set` and
  the like are refused with the line and column; there is no file, environment, program or network
  access. Limits: body 1 MiB, nesting 16, 100,000 loop iterations, a fixed evaluation fuel,
  4 MiB output, 8 filters per output, plus a 2-second wall-clock safety net; nothing is truncated.
  Under `syntax: 2` the `with.vars` values are evaluated like other `with` values. Every branch is
  checked at load (undeclared variables, registers, unguarded optional variables, facts read), an
  Unknown value makes the content Unknown, and a sensitive value read anywhere makes the content
  sensitive (redacted diff; errors show only the code and position). `syntax` is part of the
  approved body, plan and apply use the same renderer, and templates stay refused through the
  tunnel and MCP. Templates without `syntax` (or with `syntax: 1`) behave as before, except below.
  Dynamic subscripts (`vars.m[vars.k]`) are still not available; loop over `items(vars.m)`.
- **Conditions on dependency results, `allow_skipped`, condition records (v1.18.0 W1, DESIGN §9.1;
  compatibility change).** `resources.<id>.status` / `.changed` / `.skipped_reason` read the result
  of a resource listed directly in `depends_on` (in `when`, `with` values and template bodies; not
  in `changed_when`); plan gives only what it can know (a predicted `changed`; `status` of a
  resource that runs, and everything about an unknown plan, is Unknown). A dependency may be
  written `{ id: x, allow_skipped: true }`: a skip by `x`'s own `when` then lets the dependent run
  (failures and blocks still block). Plan and apply JSON and the MCP plan record each evaluated
  `when` as `condition: { result: true|false|unknown|error, reason, inputs }` (inputs redacted when
  sensitive). A `when` that fails at run time in plan is now that resource's error: its dependents
  are blocked, the rest is planned and the plan exits 4 (it used to stop the plan); the run-wide
  evaluation budget still stops it. A `when` comparing values of incompatible known types, or using
  a non-boolean operand of `&&` / `||` / `!`, is now refused at load (exit 2) instead of failing
  when evaluated. Every approval path refuses `resources.*` and `allow_skipped` before any contact
  (`refused_until_approved_plan_binding`, also in `sinter approve`) and never approves a plan with
  an error; the approval formats are unchanged.
- **Registers on every Core resource type (v1.18.0 R1, DESIGN §10.5; compatibility change).**
  `with.register` may be written on every built-in type (not on plugin types or handlers; still
  not inside a loop, names unique, consumers list the producer directly in `depends_on`).
  `registers.<name>` has the closed fields `status`, `changed`, `skipped`, `reason`, and per type
  `observed.<field>` (taken right before the resource) and `result.<field>` (right after it):
  `file`/`template` `kind`, `sha256`; `directory` `kind`; `link` `kind`, `target`; `package`
  `installed`; `service` `active_state`; other types none. `command` keeps its fields and gains
  the common ones. Plan knows `observed.*` (Unknown when an earlier planned change may alter it),
  a predicted `changed` and a skip; `result.*`, the status of a resource that runs and command
  output are Unknown; audit knows only `observed.*`. A producer is observed only when some
  resource reads its register, with the read-only observations Core already uses; plan and audit
  never run a command for it. A field the producer's type does not have is now refused at load
  (exit 2), also for `command` (it used to fail only when evaluated in apply). `command` gains
  `register_limit_bytes` (1024..1048576, default 65536): output longer than the limit is null and
  incomplete in the register (it used to be kept up to the 1 MiB capture limit; set
  `register_limit_bytes: 1048576` for the old limit). The register of a producer its own `when`
  skipped is now defined (`status` `skipped`, for `command` `executed` false): reading it used to be
  an `undefined register` error that failed the reader in apply; now a reader with a plain
  `depends_on` is blocked by the skipped dependency and one with `allow_skipped` runs. A template body whose rendering is Unknown
  in plan now shows the resource as unknown instead of failing the plan. Every approval path
  refuses a resource that reads `registers.*` before any contact
  (`refused_until_approved_plan_binding`; `sinter approve` refuses the `unbound:registers.<name>`
  marker of the request); the approval formats and the tunnel's privileges are unchanged.
- **Existing-server migration: encrypted collection and safe restore (v1.18.0 MIG-E, design
  `docs/design/v1.18.0/migration-collect-restore.md`).** `sinter discover --secrets encrypt`
  collects the files and directories (walked recursively) named with `--include-secret`
  (`--exclude-secret` globs) and the password hashes and shadow aging fields of the local users
  named with `--include-password-hash` into one standard age file (`--secrets-output FILE.age`,
  `sinter-collect/1` inside, plus a plaintext sidecar with the ciphertext SHA-256 and no host,
  path or user name). Encryption runs on the controller to explicit recipients (1–16; a
  root-owned allow-list `/etc/sinter/discover-recipients` is mandatory; MIG-R1 made it so for
  every encrypted collection);
  the managed host needs no age and never receives an identity; no plaintext temporary file,
  no plaintext fallback; every run asks for a `/dev/tty` confirmation. The default is unchanged
  (`--secrets exclude`, nothing secret collected). SSH private keys need `--allow-private-keys`
  (individual files and whole `.ssh` directories); SSH host keys additionally need
  `--allow-host-keys`, `--secret-purpose restore` and an inventory host name, and are restored
  only onto the same host (`--confirm-source-host-key`, machine-id check), never for clones or
  purpose `deploy`. `/etc/shadow`, `/etc/gshadow`, their backups and `opasswd` are refused by
  name, by inode (also through hard links and bind mounts) and by content. Exit 4 marks a
  `partial` artifact. `--secrets preview` lists without reading content; `--snapshot` and
  `--procedure` write a snapshot JSON and a migration procedure. Red Hat family manual
  packages stay unsupported until the cache-only query is measured read-only.
  Decrypted metadata per artifact is bounded to 64 MiB (writer and reader); the shadow name
  rule also covers rotated and date-stamped copies; armour-less DER private keys (PKCS#1,
  PKCS#8 incl. PBES2/PKCS#12 PBE, SEC1) are detected by content (PBES1-encrypted PKCS#8 was a
  known limitation until MIG-R1). A write error during collection is fatal (exit 5, nothing published).
- **`security.sehash` is trusted like `security.selinux` in the ancestor check (v1.18.0
  MIG-E R3).** By exact name only, for apply, plan and encrypted collection: the
  `security.*` namespace needs CAP_SYS_ADMIN to write, and the attribute (written by
  `restorecon`) does not change labelling rights. Other `security.*`, `trusted.*` and ACL
  attributes are still refused (DESIGN §24.4).
- **`sinter secrets inspect` and `sinter secrets restore-recipe` (v1.18.0 MIG-E4).** Offline:
  `inspect` describes an artifact (with `--identity`: entry and account tables, never content or
  hashes); `restore-recipe` validates the whole artifact in a stream and writes a new directory
  with a candidate `restore.yaml`, `restore-report.json` and every carried secret re-encrypted to
  explicit recipients. A pin is mandatory (`--expect-sha256`, the defence against a forged
  artifact, or `--expect-artifact-id`, a mix-up check only); path, owner and group mapping,
  `--select`, `--users existing-only`, `--selinux-relabel`; setuid/setgid refused unless
  `--allow-setid`; privileged paths listed first. Attributes collected but not restored (mtime,
  hard links, ACLs, xattrs, SELinux labels, capabilities) are reported per entry.
- **`on_conflict` on `file`, `directory` and `link`, and `password_locked` / `password_aging` on
  `user` (v1.18.0 MIG-E3/E4).** `on_conflict: refuse` makes an existing, different object a plan
  conflict that apply never changes (default `replace`, existing recipes unchanged).
  `password_locked` and `password_aging` restore the lock state and shadow fields 3–8 under an
  expiry fence (`chage -E 1` first, the recorded expiry last); Sinter never unlocks an account;
  plan refuses the fence for the connection account, the `--sudo` invoker and uid 0 (their
  passwords cannot be restored by Sinter); applied only where measured (Rocky Linux 10). A
  `backup.paths` covering a secret file gives a validate/plan warning. Secret collection and
  restore are local CLI only: not MCP or WebMCP tools and not reachable through `sinter serve`,
  the tunnel or Tunnel apply. Real-host measurement so far: Rocky Linux 10 aarch64 only.
- **Migration safety corrections (v1.18.0 MIG-R1).** One classifier now serves collection and
  `restore-recipe` (source path, mapped target path, content and recorded class; the strictest
  wins). It also detects PBES1-encrypted PKCS#8, PKCS#12 / PFX in BER, JKS / JCEKS, PVK, PuTTY,
  ssh.com, SSH 1, NSS `key3.db` / `key4.db`, Kerberos keytabs, age plugin identities, keys with
  trailing data, UTF-16 text and base64-wrapped keys (kubeconfig `client-key-data`), plus more
  key-store names; unknown formats are a documented limitation. Every `HostKey` of `sshd -T`
  (read as root whenever `--allow-private-keys` is given; refused when unreadable), any private
  key under `/etc/ssh` and a key whose public half is the source host key are host identities;
  mapping a key onto a host-identity path is refused like remapping one. The recipient
  allow-list is mandatory for every encrypted collection and for `restore-recipe` (checked
  before anything is read or decrypted). Host-identity restore is strictly same-host (recorded
  host key and a matching machine id; a different key, a mismatch or an unavailable machine id
  refuses; collection refuses when `/etc/machine-id` is unreadable); a rebuilt machine uses the
  separate `restore-recipe --rebuilt-host-recovery SHA256:…` path (pinned new host key, machine
  id not compared, WARNING in plan). Encrypted collection and the `password_locked` /
  `password_aging` expiry fence refuse on any OS id, major version or architecture not measured
  (Rocky Linux 10 aarch64 only so far) or not determinable.
- **Public safety warnings in plan and apply (v1.18.0 MIG-R1-FINAL).** The rebuilt-host
  recovery warning is a typed warning built only from fixed wording and validated SSH
  fingerprints: shown without `--verbose`, never redacted, and listed in the JSON output under
  `warnings` (only when present). Free-form notes of a sensitive resource stay redacted
  whatever their text. The warning names the key the target presents (the pinned rebuilt key,
  or the source key once restored, with the pinned key shown separately). The backup
  plaintext-copy warning of the same stage was replaced by a refusal before release (see
  Security: backups that overlap known secrets are refused). Typed warnings of `systemd_timer`, `sysctl` and
  `kernel_module` results are no longer dropped when their parts are merged.

### Changed

- **`sinter_get_run` no longer returns `approval_digest` (v1.18.0, OD-C69-DIGEST-1).** The MCP
  response keeps the run id, state, progress, result and errors; the approval digest stays only in
  the controller's internal records (approval files, signatures, cancellation, runner ledger,
  `runs/<id>/public/state.json`). No shortened digest field is added. A client that read
  `approval_digest` tracks the run by `run.run_id` (ADR 0005 §12.3).

- **A list or map interpolated into a template is an error (v1.18.0 T1).** A template body
  that was a single `{{ }}` whose value is a list or a map used to publish an empty file; it now
  fails (`interpolated value must be a scalar`), like the same interpolation inside other text
  already did.

### Fixed

- **An SSH command killed by a signal, or one that reported no exit at all, is never a success
  (v1.18.0 A-D1).** When the SSH server named a signal Sinter does not recognise (OpenSSH sends
  `SIG@openssh.com` for signals outside its table, such as SIGBUS, SIGXFSZ, SIGSYS or SIGXCPU), or
  closed the channel without an exit status or exit signal, Sinter read libssh2's initial exit
  status 0 and recorded the command as succeeded: the resource was `changed`, its dependents and
  handlers ran and `apply` exited 0. Such a command is now `indeterminate` (never `success_codes`,
  never changed, dependents and handlers do not run, nothing is rerun). The bundled libssh2
  (`libssh2-sys` 0.3.4, vendored under `vendor/libssh2-sys` and applied with `[patch.crates-io]`)
  starts a channel's exit status at -1 so that "no exit status received" can be told from exit 0;
  see `vendor/libssh2-sys/SINTER-PATCH.md`. The same holds when the server reports two different
  exit statuses, a malformed exit status or exit signal, or a signal name that is not printable
  ASCII (the `ssh2` crate read a name that is not UTF-8 as "no signal", so `exit-status 0` next to
  it was a success), or when libssh2 cannot allocate the reported signal name (the reply to a
  request with `want_reply` set used to hide that error, so an `exit-status 0` from the same
  server read as success; D-85-1); the same rules apply to the probes Sinter runs while connecting. Sinter is
  built only with the bundled, patched libssh2: `LIBSSH2_SYS_USE_PKG_CONFIG` is a build error, the
  vcpkg lookup is gone, and Sinter refuses to connect unless the linked libssh2 carries the patch
  (level 3; an unpatched libssh2 cannot be linked). Affected: every earlier release (v0.1.0 to v1.17.1).
- **A signed cancellation of a tunnel apply is never lost to a storage failure (v1.18.0 B-D1).**
  The cancellation's nonce was marked used before the approval was spent and the run record and
  ledger were written; a write failure in between left the approval claimable and the resent
  cancellation ignored. The nonce is now marked last, every step is idempotent and retried on the
  next pass, and the runner claims nothing while a cancellation cannot be processed. The approval is
  spent with a used marker published from a complete temporary file, so a crash or a failed write
  can no longer leave an empty or partial marker that read as a claim (the cancellation was then
  recorded as ignored and the run as claimed without a run, although nothing had been claimed). A
  cancellation of a run that has already started still only requests a stop. Affected: v1.17.0,
  v1.17.1.
- **A refusal whose run record could not be written is completed later (v1.18.0).** The approval
  was never run, but it was shown as `approved` / `queued` with no `refused` ledger entry; the next
  runner pass now writes the record and the ledger entry.
- **A signature or cancellation that was published says so when only its ledger entry fails
  (v1.18.0).** `sinter approve` reported a plain failure although the approval was published and
  the runner would execute it; the error now says that it was published, that it will run unless
  cancelled, and not to sign again (the same for a second signature and a cancellation).
- **Files left on the target are reported without `--verbose` (v1.18.0).** A staging directory or
  validation tree a plugin publication could not remove was listed only in verbose output (the
  next apply still refused until it was removed); it is now always shown, with the paths redacted
  for a sensitive resource.
- **An unreadable run record is shown as unknown (v1.18.0 B-D2).** `sinter_get_request`,
  `sinter_list_runs`, `sinter runs list` and the approver's list showed a request whose run record
  could not be read as `queued` or `approved`; they now show it as unknown.
- **A staged-file discard whose exit code and cleanup report disagree is unknown (v1.18.0 C-06).**
- **`sinter secrets restore-recipe` reports a staging directory it could not remove (v1.18.0
  C-20).** The failure is added to the error with the directory's path; an interruption says the
  staging directory was removed only when it was.

### Security

- **Bundled libssh2 updated to the upstream snapshot with the 2026 security fixes (v1.18.0).**
  `libssh2-sys` 0.3.3 → 0.3.4: the bundled libssh2 moves from 1.11.1 plus four backports
  (`090f23d1`) to upstream master `373022ad` (`1.11.2_DEV`, no newer libssh2 release exists). This
  fixes, among others, CVE-2026-66033 (AES-GCM) and CVE-2026-66035 (encrypt-then-MAC), memory-safety
  bugs in the transport layer that a malicious SSH server, or a man in the middle before Sinter
  checks the host key, could reach in every earlier release. The other libssh2 fixes in the snapshot
  (password authentication, SFTP, the publickey subsystem and others) cover code Sinter does not
  use. Five later upstream fixes in code Sinter reaches are applied unchanged on top: pseudo key
  exchange methods offered by the server, packets with an empty payload, the known-hosts key
  comparison, the channel read window on a repeated flush, and a client crash when the server
  re-keys to another cipher (upstream `22bba2ef`, `441ca6df`, `44cd1c28` with `abd822ee`,
  `7be4b001`, `5a3462b1`). Sinter's exit-status patches and its build-only-the-bundled-libssh2 rule are re-applied
  unchanged in meaning (`vendor/libssh2-sys/SINTER-PATCH.md`). The algorithms Sinter allows are
  unchanged: the hybrid ML-KEM key exchanges the snapshot adds are not enabled. `ssh2` stays 0.9.6;
  no other dependency changed.
- **Dependency updates for RustSec advisories (v1.18.0).** `serde_json` 1.0.151 → 1.0.157
  (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), `p521` 0.14.0 → 0.14.1
  (RUSTSEC-2026-0662), and `serde` / `serde_core` / `serde_derive` 1.0.229 (yanked) → 1.0.230. No
  other dependency changed. Sinter does not enable `serde_json`'s `raw_value` feature, has no map
  with `bool` keys and does not sign with `p521` (it is only reachable through `age`'s HPKE, and
  `ecdsa` is not in the dependency tree), so the advisories were not reachable in Sinter.
- **Backups that overlap known secrets are refused (v1.18.0 MIG-BACKUP-SAFETY, DESIGN §4.12).** `plan` and `apply`
  refuse (exit 2, `backup_covers_secret`) a recipe whose `backup.paths` entry is, contains or lies
  inside a known secret, before anything is contacted and before any copy, secret read,
  observation or change: a file that a resource of the run writes as a secret (a sensitive,
  sensitive-variable or secret-content `file`, `template`, `file_merge`, `systemd_timer`,
  `sysctl`, `dnf_repository` or `kernel_module`, also when its value comes from the register or
  result of a sensitive resource; `/etc/shadow` for a `user` with `password_hash`; any path for a
  `postgresql_role` with `password_verifier` or a sensitive system configuration resource), and
  the host's own secrets (the shadow files, the SSH host private keys, a path named like a
  private key, a `.ssh` directory or a path in a directory named `private`). It holds on the first apply, on re-applies, for `state: absent`, for a resource
  left out by `when`, `--skip-resource` or `--skip-recipe`, and, per host, across the recipes of a
  bundle or inventory run (checked before any host is contacted). No override; nothing is
  excluded silently; `validate` warns, `audit` is unchanged (never refused). Before, a re-apply copied a secret
  restored by the first apply into the plaintext backup store. **Compatibility:** a backup of
  `/etc`, `/etc/ssh`, a shadow file, a key file, a `.ssh` directory or a `private` directory is
  now refused; list the configuration files instead. A public file named like a key (for
  example a CA bundle `*.pem`) is refused when named directly; declaring a wider directory
  instead is not a safe workaround (it is copied whole). This checks known secrets only and is
  not a secret detector; backups exist to keep the state before a change, are not encrypted, and Sinter offers no
  encrypted backup: make sure no declared path holds a secret, and keep secrets in an encrypted
  backup of your own. Not
  covered: secrets no resource of the run writes outside those classes (for example written by
  an earlier run, `command`, plugins or packages, or under other names), and hard links or bind
  mounts made outside Sinter.
- **Approvals bind the resolved variables (v1.18.0 V1, DESIGN §43.4, §24.6).** A local approval
  made with `--env`, `--var` or `--expect-vars-digest` binds the environment and a keyed digest of
  every resolved value of the host; `apply --approval` with another environment, other values (also
  ones no diff shows) or without the binding is exit 2 `approval_vars_mismatch` before contact and
  before the approval is spent. Tunnel apply: a target's environment comes from the operate policy
  (`[targets.<t>] environment`, `[operate] environment_common`); a request must name exactly it
  (`environment_required_by_target`, `environment_mismatch`, `environment_not_configured`), its
  files (`environment-<name>.yaml|yml|toml`, one per name) are derived from the policy and must
  equal the published ones, the static gate covers them (also `environment_value_shadowed` and
  `environment_reserved`), and each host's resolved-variables digest is bound; the request tool,
  the approver and the runner refuse before any contact. Request schema
  `sinter-operate-request/2` and approval schema `sinter-approval/3` (`environment`, per-host
  `resolved_vars_digest`, `vars_digest` over the file list); older requests and approvals are
  refused. Nothing like `--var` exists through the tunnel. A tunnel variables file that does not
  parse is now refused with `vars_refused` / `vars_parse` (Z0 LOW-2).
- **Every local approval binds the variables (v1.18.0 LOW-3 stage 1, DESIGN §43.4; compatibility
  change).** The binding no longer depends on `--env`, `--var` or `--expect-vars-digest`: every
  `plan --approval-request` binds the environment, every variable of the host's execution (recipe
  defaults, bundle `vars`, environment files, project `vars_files` and `recipe_vars`,
  `--vars-file`, `--var`; used or not; with its type, layer and file SHA-256) and the bytes of every
  variables file consulted, as HMAC digests with the controller key in a typed canonical form
  (`"1"`, `1`, `1.0`, `true`, `null`, `[]` and `{}` never share a digest, nested or not). An
  execution without variables binds the empty set. `apply --approval` with any other environment,
  value, layer or file (also a comment-only edit of a variables file, and values no diff shows,
  such as a variable that only builds a `path`) is exit 2 `approval_vars_mismatch` before any
  contact and without spending the approval; the message names the environments and the
  non-sensitive variables that differ, reports a sensitive one without its name, and never shows
  a value or a digest. Local request and record schemas are now `sinter-approval-request/2` and
  `sinter-approval/2` with the binding required; `/1` requests and records, and a missing or
  malformed binding, are refused with their own message (`sinter approvals list` shows older
  records as `unsupported (older format)`). Tunnel request `/2`, approval `/3` and signed approvals
  are unchanged. Known limit until AB1 (required before v1.18.0 is released): the evaluated
  content of a resource and the bytes of controller files (template bodies, `file` `source`) are
  bound only through the plan's diff (since SR1 the apply uses the controller files its re-plan read).
- **Approvals refuse the new facts until the apply reuses the plan's facts (v1.18.0 F1 + F4,
  DESIGN §11, §43.4).** The tunnel request tool, approver, co-sign and runner, and the local
  `plan --approval-request`, `sinter approve` and `apply --approval` refuse a recipe that
  references a fact added in v1.18.0 (`refused_until_snapshot_reuse`), and one that binds
  `uptime_seconds` or `swap.free_bytes` in `with`, a template body or `changed_when`
  (`refused_volatile_fact`, for good), before any contact. The facts of earlier versions stay
  usable. Local requests and records now bind `inputs_schema` and, per resource, the referenced
  fact names and the keyed `inputs_digest`; a request or record without them is refused (no
  compatibility path; the schema names stay `/2`). Comparing the digest at apply is AB1. Since SR1
  (next entry) the local path accepts the new facts.
- **The apply of an approval reuses its re-plan's snapshot (v1.18.0 SR1, DESIGN §11, §43.4).**
  `apply --approval` and the operate runner hand the facts and controller files of the read-only
  re-plan that was compared with the approval to the apply, which collects no fact and reads no
  file again. The re-plan always reads `boot.id` and stops when it cannot
  (`snapshot_host_unproven`); the apply reads only `hostname` and `boot.id` and stops before any
  change when the target rebooted or its hostname differs (`snapshot_host_changed`; locally the
  approval is spent and the ledger records `mismatch`, the runner reports the host `failed`). An
  approval-path apply built without the snapshot refuses to run (`snapshot_required`). With that,
  the local approval path accepts the facts F1 adds; `uptime_seconds` and `swap.free_bytes` are now
  refused anywhere in a resource, `when` included (`refused_volatile_fact`), and a name that is not
  a fact is `refused_unknown_fact`. Tunnel approvals kept `refused_until_snapshot_reuse` until AB1
  (next entries).
- **Controller files are read once, bounded (v1.18.0 SR1; compatibility change).** Template bodies
  and `file` `source` files are read at most once per load (templates when the recipe is loaded,
  sources when a run first needs them), at most 16 MiB per file and 64 MiB per load, never
  truncated, the last component opened without following a symbolic link, and refused when they
  change while read; the bytes stay in memory only. A template changed after the recipe was loaded
  no longer reaches the run (it used to be read again at render), and a file over the limit is now
  refused where it used to be read whole. Outside approvals a symbolic link is still followed; an
  approval path refuses it, and a file over a limit or changed while read, before contact
  (`refused_controller_file`). Content read from a `source` is now as sensitive as its resource
  (also when another field made it sensitive), so its diff is redacted.
- **Every approval binds what each resource will apply, checked right before its change (v1.18.0
  LOW-3 stage 2 AB1, DESIGN §43.4; compatibility change).** Local requests and records now carry
  `plan_schema` (`sinter-approved-plan/1`), a per-resource plan (disposition, execution, change,
  unknown, keyed `applied_digest`, `inputs_digest`) and the pending handlers; the applied digest
  covers the evaluated `with` with its types, every frozen identifier (path, names, units), the
  host, environment, condition, dependencies, variables binding, facts read, template text and
  output, `source` bytes and secret bytes. `apply --approval` keeps the host-wide comparison as an
  early stop and compares each resource with its entry right before changing it: any difference
  stops the run with `approved_plan_mismatch: <id>: <category>: ...` (exit 5, no values), a
  resource unknown when approved never runs, one that cannot be judged is refused, one approved
  without a change is not changed, and a handler runs only when approved. On a stop in the middle
  of a run the JSON lists the resources already changed apart from those not run (never shown as
  successful) and the ledger records `mismatch`. Local requests and records made before AB1 are
  refused as older (the schema names stay `/2`; v1.18.0 is unreleased). Tunnel: request schema
  `sinter-operate-request/3` and approval `sinter-approval/4`; each resource binds its applied and
  inputs digests inside its change digest, the resolved-variables digest is typed at every depth
  (`sinter-resolved-vars/2`; `[1.5]` and `["1.5"]` now differ), the approver refuses a resource
  whose applied content could not be determined, and the runner checks each resource before its
  change; requests `/1`, `/2` and approvals `/2`, `/3` are refused as made by an older Sinter. The
  tunnel now accepts the facts F1 adds (`refused_until_snapshot_reuse` lifted; volatile facts stay
  `refused_volatile_fact`). Secrets are read once per approval run and the apply uses only the
  re-plan's bytes. `boot.id` read only to prove the host is no longer listed in `fact_records`.
  Recipes over 16 MiB and YAML nested deeper than 128 levels (typed variables or not) are refused
  at load; controller-file buffers are never grown and all controller-file bytes alive together
  are limited to 256 MiB. A `--var` equal to the recipe default still needs a new approval; the
  message now says so.
- **Real-host MCP outputs withhold the value of `boot.id` (v1.18.0 R0, Owner decision OD-2 plan
  A).** In `sinter_plan_host` and the tunnel run result read by `sinter_get_run` (also a result
  stored before this change), the `fact_records` entry of a referenced `boot.id` keeps its name,
  source, generation and status and says `"value_withheld": true` instead of the value; no digest
  replaces it. The CLI documents, the offline `sinter_plan`, the facts the run evaluates with,
  SR1's host proof, the inputs and approval digests and the full (Owner-only) tunnel result are
  unchanged; `kernel.version` and `uptime_seconds` are shown as before. A `boot.id` read only to
  prove the host is never listed (regression tests added).
- **Resources no approval can let run are refused before anything is approved (v1.18.0 AB1,
  AUDIT-AB1-STAGE2 AB1-M1; compatibility change).** A resource the plan runs whose result is
  unknown, whose plan failed or whose applied content cannot be determined is refused as
  `approval_unusable: <id>: <category>: ...` (the message says approving again will not help)
  before `plan --approval-request` writes a request, by `sinter approve`, when a local approval is
  loaded (before it is spent) and by the tunnel approver, one rule for all four. Plan never runs a
  `command`, so a `command` that would run is unknown in every plan: a recipe with one can no
  longer be applied with `--approval` (before AB1 the command ran without being bound). The
  tunnel already refused `command` resources and unknown plans, so nothing changes there. A `command` whose `creates` / `removes` guard already holds when the request is made
  (it does nothing) or whose `when` is false is accepted; a resource that reads `registers.*` is
  refused likewise. Run such commands in a recipe applied without an approval.
- **Approval refusals tell a new approval from a recipe change (v1.18.0 R0, Owner decisions
  OD-1/OD-10; wording only, behaviour unchanged).** `approved_plan_mismatch` (per resource and in
  the run summary) and `approval_unusable` now say what is needed: a new plan and approval when
  the target or the recipe changed since the approval; a recipe change (approving again will not
  help) for `unknown_at_approval` and for `approval_unusable`; fixing the cause first for
  `plan_failed`; for `undeterminable` (determined when approved, not now) first fixing the value
  that became unreadable on the host, and a recipe change only for a value an approval path
  cannot bind.
  The `command` reference, the CLI reference, the tunnel apply guide and the `sinter-safe-apply`
  Skill (en/ja) describe splitting a recipe into an approved part and a part with commands
  applied without an approval. No new warning is added.
- **The variable name `environment` is reserved (v1.18.0 V1, OD-V9; compatibility change).** A
  recipe declaring it is refused at load (`reserved_variable_name`), with or without environments;
  a variables file or `--var` giving it is `environment_reserved`.
- **Tunnel apply refuses a variables file it cannot apply as written (finding Z-1).** Through the
  tunnel a published variables file's `groups` layer was left out and names the recipe does not
  declare were dropped, both silently, so a value written there was not applied and the plan
  could look unchanged to the person signing. A request now passes a static gate for all its
  targets before any host is contacted, at the request tool, the approver (prepare and co-sign)
  and the runner: a `groups` layer (also one with no variables), a `hosts` key that is not a
  target of the operate policy, an undeclared name (in `vars` or a requested target's entry; the
  terminal's warning-only tiers do not apply), a type mismatch or a sensitive override refuses
  the whole request with `vars_refused: variables file <name> cannot be used through the tunnel:`
  and a reason code per problem (`vars_groups_layer`, `vars_unknown_host`, `vars_undeclared`,
  `vars_type`, `vars_sensitive`), without values. Entries of policy targets the request does not
  name are ignored. A request or signed approval made before the fix is refused by an updated
  approver and runner; the runner records such an approval as used, so fix the variables file and
  send a new request. The terminal (`plan`, `apply`, `audit`, `validate` with `--vars-file`,
  `--inventory`, `--host`, `--strict-vars`) is unchanged.

- **Expression nesting and length are bounded (design finding Z-2).** The expression parser
  recursed once per `!` and per parenthesis without a limit, so a `when` (or a `{{ }}`) made of
  many `!` or `(` could exhaust the stack and abort the process; the read-only MCP tools reach the
  parser with an AI-supplied manifest of up to 4 MiB. Nesting of parentheses and `!` is now at most
  32 levels (`expression_too_deep`) and one expression is at most 4 KiB (`expression_too_long`),
  both refused at load (exit 2, `valid: false` from the MCP validate tool), and the parser counts
  before it recurses. `&&` and `||` chains are kept flat, so evaluating or dropping the parsed
  expression is bounded too. Expressions that load today are unchanged in meaning.
- **Finding the end of every `{{` is linear (E0 audit finding M-2, pre-existing).** The loader
  looked for the closing `}}` of each `{{` by scanning to the end of the text, so a value or a
  template with many unclosed `{{` took time quadratic in its length (tens of seconds for
  100 KB, hours for a 4 MiB manifest given to the read-only MCP tools). The closing positions
  are now computed in one pass. What counts as an interpolation is unchanged.
- **Loop expansion is bounded (E0 recheck finding R-3, pre-existing).** Each loop instance copied
  the whole `with`, so a large value looped over many items (both written in one manifest, for
  example one given to the read-only MCP validate tool) used memory far beyond the recipe's size
  (1 MB of content over 400 items: about 476 MB). The loops of one load may now expand to at most
  16 MiB (each instance counts 1,024 bytes plus the size of its `with` and item); more is the load
  error `loop_expansion_limit` (exit 2), raised before the loop is copied. Loop semantics are
  otherwise unchanged; no published example comes near the limit.
- **Resources expanded from a plugin are refused through the tunnel and MCP (audit condition
  C-3).** The operate policy refuses every resource that carries a plugin origin record, whatever
  its built-in type and also when the model no longer names plugins, at request, approver
  preparation and runner claim; its operate class is high and the origin record is part of its
  approval digest entry (digests of other resources are unchanged). Every MCP manifest tool also
  checks the loaded model and refuses plugins, plugin types and origin records. Plugin types
  stay refused through MCP and the tunnel in v1.18.0, also for read-only plan and audit.

### Release engineering

- **The release archive ships the third-party licenses (#86).** Next to
  `LICENSE-MIT` and `LICENSE-APACHE`, `sinter-v1.18.0-linux-x86_64.tar.gz`
  now contains `THIRD-PARTY-LICENSES` (the license texts and copyright
  notices of every Rust crate linked into the executable, of the vendored
  libssh2 and of the zlib that libz-sys builds statically) and
  `THIRD-PARTY-LICENSES-rust-std.html` (the Rust standard library's
  notices). Earlier releases shipped the same kinds of third-party code
  without these notices. The documents are generated from `Cargo.lock` by
  `release/third-party/gen_third_party.py`; `release/verify-local.sh` step
  `third-party` fails when they are stale, and the archive check accepts
  exactly the eight new entries. `install.sh` expects this layout from
  v1.18 on and the old five-file layout for earlier versions. A candidate
  CycloneDX SBOM can be generated with `release/third-party/gen_sbom.py`
  and finalized from the release builder's evidence.
- **Release packaging closure (#87).** The archive check refuses a malformed
  archive (bad checksum, unreadable listing, absolute or `..` path, extra,
  missing or duplicate member, link, special file, a directory or file of
  the wrong type) before anything is extracted. The candidate SBOM is read
  from `git archive` of the commit only, and the release SBOM is finalized
  only after the archive check accepted the frozen artifact and its own
  checks of the archive, the executable's ELF (dynamic libraries, GLIBC and
  OpenSSL versions, static libssh2 and zlib, libssh2 patch level) and the
  builder's source agree; it is published as the separate asset
  `sinter-v1.18.0-linux-x86_64.cdx.json`. The license generator no longer
  takes a file that only names a license for its text: `saphyr-parser`'s
  notice is now reproduced with both of its authors' MIT texts.
- **Built-in Skills no longer name a "current" release.** The built-in
  resource reference (`skills/builtin/sinter-resource-reference/references/resources.json`)
  is the documentation data without its `"version"` field, and the Skill
  texts state only stable facts ("since vX", "vX+", "fixed in vX"). The
  served Skill files therefore change: their bytes and SHA-256 digests in
  `skills/list` / `resources/read` differ from v1.17.0, the resource
  reference has no `version` key, and several Skill descriptions no longer
  end in a release number. The release a binary serves is still
  `serverInfo.version` and the Skill `origin`.
- **`release/check_versions.py`** with the table `release/version-points.toml`:
  `--stage rc` (the RC names the new version, embedded data none, the docs
  still the previous release), `--stage docs` (the docs commit is the only
  child of the RC, changes only its allow-list and names the new version),
  `--inventory` (every version-bearing file and every test that reads docs
  data is known) and `--skills` (allow-list check of version wording in the
  built-in Skills; both stages run it too). With `--rev` every check reads
  that commit instead of the working tree.
- **CI runs `release/verify-local.sh --only ...`**, so hosted and local
  verification use the same commands, steps and pass criteria; the root unit
  tests now also run in the hosted `checks` job. A contract test
  (`release/check_workflow_contract.py`) checks every script option used in
  the workflows, in `verify-local.sh` and in script headers; `verify-local.sh`
  rejects unknown step names.
- **Release unittest coverage is proved from records.** Each shard writes a
  record with its commit, shard count and index; `--verify-records` checks one
  complete set for the expected commit and fails on tests not run, run twice,
  failed, or skipped outside `release/expected-skips.txt`. The hosted CI has a
  `release-tests-coverage` job for this.
- **Impact table covers every tracked path**: `release/local-gate/` is
  classified by role (build inputs, artifact inspection and shared scripts
  select the full scope), `install.sh` is full scope, `.devcontainer/` and
  `.agents/` are documentation; a release test fails on any unmapped path.
- **RELEASE.md**: version check at step 2, a candidate docs commit `Dc` with
  the docs-dependent product tests before the RC is frozen (step 2c), the
  tier assessment at step 2 with a provisional executable, and the full
  Linux verification of `D` before approval (step 12b).
- **Intermittent `ETXTBSY` in tests that write and run stub programs**
  (`gateway/tests/assembly.rs::child_contract` and the same pattern in 26
  more test files): a process started by another test thread inherited the
  stub's write descriptor. Stubs are now written by a separate short-lived
  process (`tests/common/exec_stub.rs`), so the test process never holds one.
  Test code only; no retry, sleep or skip was added.

## [1.17.1] - 2026-12-04

### Security

- **Tunnel apply refuses `validate` (finding F-1).** In v1.17.0 the operate policy neither
  refused nor classified as high the `validate` block of a `file` or `template` resource,
  although its program and arguments are free: a published recipe (or a published variables
  file it interpolates) whose `validate` names a program could be requested through
  `sinter_request_apply`, was shown as class `low`, and after the Owner's signature the runner
  ran that program on the target with the write identity. Every resource whose `with` contains
  `validate` (any value, also `null` or built from variables) is now refused through the tunnel
  like a `command` resource, on the key's presence before any evaluation: by
  `sinter_request_apply` (before any host is contacted; no request is stored), by
  `sinter approve` (before anything is signable) and by the runner (after the claim, before any
  contact; an approval signed before the fix ends `refused`). Its operate class is high. No
  policy setting re-enables it. The reason reads `<id>: validate runs a program on the target and
  is refused through the tunnel like a command resource (ADR 0003 §5.3)`. `sinter apply` on the
  terminal and read-only plans are unchanged. On v1.17.0, until you upgrade, do not publish recipes
  containing the word `validate` (YAML or TOML, quoted or not) for tunnel apply, and do not sign
  requests whose recipe contains it (see the Tunnel Apply guide).
- **Tunnel apply refuses a non-empty `env` (audit A-1, same class as F-1).** The `env` of a
  `package` or `dnf_module` resource (and the recipe-wide `env:` merged into it) has free names
  and is set after `sudo` for the package manager run with the write identity; v1.17.0 accepted
  it through the tunnel as class `low`, so names such as `LD_PRELOAD`, `PYTHONPATH` or
  `APT_CONFIG` in a published recipe could make the package manager run code as root once the
  Owner signed. Every resource whose `env` is not empty is now refused through the tunnel at the
  same three points and before any contact, with `<id>: env sets environment variables of a
  program run with the write identity on the target (for example the package manager) and is
  refused through the tunnel like a command resource (ADR 0003 §5.3)`; its class is high. An
  empty `env` is accepted. `sinter apply` on the terminal is unchanged. On v1.17.0, until you
  upgrade, do not publish recipes with `env` for tunnel apply and do not sign requests whose
  recipe contains it.
- **Tunnel apply refuses values that escalate on the target (re-check S-1, S-3, S-4).** Through
  the tunnel, a setuid or setgid `mode` of a `file`, `template` or `directory` is refused (v1.17.0
  accepted it as class `low`, also for an existing file whose metadata only is managed); a mode
  others can write is high. A `user` in a root-equivalent group (`wheel`, `sudo`, `docker`,
  `libvirt`, `disk`, `shadow`, `adm`, `kmem`, `video` and others), with a login shell outside a fixed list, or a
  `user`/`group` named `root` is refused, and so are `sysctl` parameters that make the kernel run
  programs as root or weaken protections (`kernel.core_pattern`, `kernel.modprobe`,
  `kernel.hotplug`, `kernel.poweroff_cmd`, `kernel.usermodehelper.*`, `fs.suid_dumpable` and
  others). The refusals run at the same three points before any contact; `sinter apply` is
  unchanged.
- **More high-risk paths and a warning for broad path allow-lists (re-check S-2).** logrotate,
  tmpfiles.d, udev, polkit, NetworkManager dispatcher scripts, modules-load.d, `rc.local`,
  `init.d`, `update-motd.d`, shell start-up files, `sudo.conf` and other configuration that root
  runs or loads are classed high. A path glob that is very broad (such as `/etc/**`) or covers a
  high-risk path is warned about by the runner at start and by `sinter approve` before signing;
  the policy format is unchanged.
- **Tunnel apply refuses `dnf_repository` (re-check S-5).** Its `baseurl`, `mirrorlist`,
  `metalink` and `gpgkey` are free, so a published recipe could point the package manager at
  another repository and key whose packages run scripts as root. The type is now refused through
  the tunnel at the same three points before any contact, whatever the target allow-list says;
  `sinter apply` is unchanged. A per-target allow-list of repository URLs may come later.
- **Further refusals (re-check 2):** the groups `kmem` and `video` for a `user`, and the kernel
  parameters `fs.binfmt_misc.*` and `vm.unprivileged_userfaultfd`.
- **Upgrade note: some tunnel changes become high-risk.** The high-risk paths now also include
  anacron, at, rsyslog, D-Bus, xinetd, kernel install hooks, initramfs, acpi, `/etc/network`,
  NetworkManager, dhcp, ppp, openvpn, `resolv.conf`, `hosts`, NFS exports, firewall and AppArmor
  configuration, the trust stores (`/etc/pki`, `/etc/ssl`, CA certificates), `/usr/local/lib`
  and, from the earlier item, `/etc/sysconfig`, `/etc/default`, `/etc/dnf`, `/etc/selinux`,
  `/boot`, `/root`, system binary and library directories and more. A tunnel request that changes
  a file there was class `low` in v1.17.0 and is class `high` now: it needs the high-risk
  signature rules (by default an `sk-*` key with user verification, i.e. the PIN, and an expiry
  of at most `high_risk_max_expiry_minutes`). Prepare such keys before upgrading if your path
  allow-lists cover these places. Approvals signed with v1.17.0 are refused after the upgrade
  anyway (another Sinter version); request again.
- **The top directory of a high-risk tree is high-risk too (register item
  V118-L3-HIGHPATH-ROOT).** A high-risk path entry such as `/etc/systemd/**` matched only below
  the directory, so a `directory` or `file` resource whose path is the directory itself
  (`/etc/systemd`, `/root`, `/etc/pam.d`, `/usr/local/bin`, `/etc/yum.repos.d` and the other
  tree roots) was class `low` through the tunnel, although changing its owner or group lets the
  new owner replace the configuration root loads below it. Such a resource (also written with a
  trailing slash) is now class `high`; a sibling that only shares the prefix (`/etc/systemdX`)
  is unchanged. No refusal is added or removed and nothing that was high becomes low. A path
  allow-list that names such a directory is now warned about like one that covers a high-risk
  path. `sinter apply` on the terminal is unchanged. Parent directories such as `/etc` are not
  covered by this rule: keep them out of the path allow-lists.
- **Tunnel apply checks the path that is applied, not the path as written (independent audit
  H-1).** In v1.17.0 the path allow-list, the always-refused paths and the high-risk class read a
  resource's `path` as written in the recipe, before its variables were applied, while the runner
  wrote the path with the variables applied. A `path` such as `"/etc/app/{{ vars.s }}"` under an
  allow-list `/etc/app/**`, with a recipe default or a published variables file giving
  `.ssh/authorized_keys`, was accepted as class `low`, shown to the approver only as written,
  and written into the always-refused `.ssh` directory once signed; a high-risk path built this
  way was class `low`. The path rules and the class now read the path with the variables applied
  (the value the runner writes), at `sinter_request_apply`, `sinter approve` and the runner, before
  any contact; the change record carries that value under `desired.resolved` (with the applied
  `name` of a `package` or `service` written with variables) and `sinter approve` shows it as
  `applies to: path = …`. A `link` `target`, a `user` `home` and every `state` have no value before
  the engine runs and must now be literals through the tunnel; a `user` `home` is also under the
  path rules (allow-list and always-refused paths; audit L-5). Anything whose value is not
  available is refused. No refusal is removed and no class is lowered. `sinter apply` on the
  terminal is unchanged. On v1.17.0, until you upgrade, do not publish recipes or variables files
  in which a `path`, a `link` `target`, a `user` `home` or a `state` contains `{{`, and do not sign
  requests with a path built from variables.

### Documentation

- **Tunnel apply ignores the `groups:` layer of a variables file (Z-1, known limitation).**
  Through the tunnel a published variables file contributes only its common `vars:` and the
  target's `hosts:` entry; its `groups:` layer is not used and names the recipe does not declare
  are dropped, without a message. The Tunnel Apply guide and the `sinter-safe-apply` Skill now
  say so; put every value a tunnel apply needs in `vars:` or `hosts:` and check the values in the
  review before signing. The behaviour itself is unchanged in this release.
- The built-in Skills describe Tunnel apply and what it refuses (`sinter-safe-apply`,
  `sinter-overview`, `sinter-security`): by default `sinter mcp` still offers the eight
  read-only tools, and the opt-in `operate` profile adds the request tools.
- The built-in Skills no longer claim a current release ("Covers Sinter v1.16.0" and similar
  were stale in v1.17.0), and the built-in resource reference (`sinter-resource-reference`,
  `references/resources.json`) no longer carries a `"version"` field: `sinter --version` and the
  MCP `serverInfo.version` name the binary that serves it. In v1.17.0 that field still read
  `1.16.0`.

## [1.17.0] - 2026-12-02

### Added

- **MCP protocol 2026-07-28 alongside 2025-03-26.** `sinter mcp` now answers
  both eras in one process: `initialize`-based clients (including ChatGPT
  through the Secure MCP Tunnel) see exactly the previous behaviour; requests
  carrying the 2026-07-28 `_meta` get `server/discover`, `resultType`,
  `structuredContent`, cache hints, the specified error codes and coarse
  progress notifications. The tool list is unchanged: eight read-only tools.
- **MCP Skills extension (Beta) with `sinter mcp --skills local|tunnel`.**
  `skills/list`, `skills/get`, `resources/list`, `resources/read` and
  `resources/directory/read` serve 13 built-in Skills (English with Japanese
  references) and administrator registry namespaces, with per-file SHA-256
  digests computed from the served bytes. Skills are reference information
  and grant nothing.
- **`sinter skills`**: a local registry of external Skills. Imports from a
  local directory (copied) or one exact git commit over https into a
  quarantine (isolated git, no working tree, no hooks, submodules or
  credential helpers, time and size limits); path, link, size, text, secret
  and license checks; bundled scripts never run and are withheld by default;
  new namespaces start disabled with scope `none`; check-update shows a diff;
  update needs interactive confirmation; hash-chained ledger. Each
  namespace's manifest digest is recorded and checked on every read; a
  registry created by an earlier v1.17.0 development build is refused and must
  be re-imported.
- **Tunnel apply with Owner-signed approvals (ADR 0005 W1 + W2; Linux runner).**
  `sinter mcp --profile operate` adds request-only tools (off by default, runs
  only as the `sinter-mcp` account, read profiles must not use sudo): it can
  request an apply of an administrator-published recipe, never approve or
  start one. The Owner reviews an escaped, locally re-derived rendering and
  signs with `ssh-keygen -Y sign` (`sinter approve --sign`; FIDO2 `sk-*` keys
  by default). `sinter runner` (systemd, separate account and SSH identity)
  verifies the signature, claims the approval once before any contact,
  re-plans every host read-only and applies only the exact approved changes;
  drift is a mismatch with no change; restarts never re-execute. `sinter
  runs` lists runs, signs cancellations and exports the ledger head; `sinter
  runner init` sets up accounts, store and unit. `sinter serve` passes the
  profile only with `[operate] enabled = true`.
- **Named multi-tunnel profiles (ADR 0007).** `sinter serve --name <name>`
  runs `/etc/sinter/tunnels/<name>.toml` (root-owned, no symbolic link, one
  hard link; `--profiles-dir` for tests and personal setups) as its
  `[profile] service_user`, never as root, and only with `[profile] enabled =
  true` (new profiles start disabled). New: `serve list`, `serve check --all`
  (per-profile results; refuses duplicate tunnel IDs and shared key files,
  service users, operate stores, runner IDs, MCP accounts and run-view
  groups), `serve start|stop --name|--all` (via `/usr/bin/systemctl`;
  `--all` starts only enabled profiles that pass the checks), `serve status`
  (systemd process state; the connection is never reported as connected),
  and `--name` for `serve init` and `serve rotate-key`. Optional `[mcp] tools`
  is enforced by `sinter mcp --allow-tools` on `tools/list` and every
  `tools/call` of both protocol revisions; optional `[mcp] skills_namespaces`
  narrows the Skills catalog (shared snapshots, nothing copied). Operate per
  profile: one store each with `[operate] profile = "<name>"` in its policy,
  bound into approvals through the policy digest and the runner ID (no
  approval schema change); `sinter runner init --profile`. The runner takes
  a cross-store host lock keyed by the pinned host key before every claim
  (`executor.toml` `host_lock_dir`, default
  `/var/lib/sinter-apply-hostlocks`, owner the runner account, mode 0700,
  checked at start: the runner refuses to start without it); a busy host
  means no claim and a retry until the approval expires. The lock serialises
  one host's runs when every runner shares the lock directory (checked by
  `check --all` and at runner start), the runner's `known_hosts` holds
  exactly the pinned key for each target (checked before every claim) and
  every name of a host pins the same key type (administrator rule). As root,
  `check` runs `tunnel-client doctor` only for a root-controlled client, and
  `init --name` sets the key's ownership through descriptors. New template units
  `contrib/systemd/sinter-tunnel@.service` and `sinter-runner@.service`; the
  legacy `sinter-tunnel.service` and every legacy `serve` command and file
  are unchanged. Verified on macOS (unit/integration) and on Linux with a
  fixture tunnel client; not verified with the official client on a real
  tunnel.
- **MCP conformance suite** (`tests/mcp_conformance.rs`): the real `sinter
  mcp` process is driven as a 2025-03-26 client, a 2026-07-28 client and a
  dual-era probing client, including the Skills extension as a host uses it
  (every served file re-hashed against its manifest). The targeted
  revisions, the formal and extension (Beta) features and the error codes
  are listed in `docs/design/v1.17.0/mcp-conformance.md`. The official MCP
  conformance tooling was not run.
- `release/verify-local.sh` and `release/run_unittest_shard.py`: the CI
  checks as one local script, with the release unittest suite in parallel
  shards whose union is verified to be the whole suite.

- Documentation site guides (English and Japanese) for `sinter mcp` with
  both protocol revisions, Skills (enabling, importing, AWS official Skills,
  the screening boundary) and Tunnel Apply (setup, request, approval, run,
  cancel, reconnect, indeterminate runs, what is not supported), and
  Multiple tunnels (named profiles, small team and multiple environments,
  operations). Not deployed; published with the release.
- **`timeout_seconds` on `package`.** The time limit of the package mutation
  command itself (`apt-get`/`dnf` install, `dpkg --remove`, `rpm -e`,
  `dnf remove`) is configurable from 1 to 3600 seconds; the default stays 300.
  Plan, audit, package queries and the preparation steps keep their fixed
  limits. A mutation that runs out of time is still indeterminate and stops
  the run (fail-fast, never re-run); the result now notes that the command may
  still be running on the target. The value is covered by Tunnel Apply
  approval digests.

### Changed

- `sinter mcp` answers a message that is not a JSON object, or an object with
  an `id` but no string `method`, with `-32600` (Invalid Request) on both
  protocol eras; before, the first got no answer and the second `-32601`.
  A 2026-07-28 request with a `null` id is `-32600`. Valid requests are
  answered exactly as before.
- Skills import screening (new in this release) refuses credential-store file
  names (`.netrc`, `.pgpass`, `.git-credentials`, `.htpasswd`, SSH private
  key names, key stores), reads `.netrc` and `.pgpass` line syntax, applies
  its rules again after decoding `%XX` punctuation and `\uXXXX` / `\xXX`
  escapes, and screens the git source URL and path. The remaining
  false-negative and false-positive boundary is documented in the Skills
  guide.
- ADR 0004 records how the implementation differs from the approved design
  (§6: per-request era selection, `--skills`, Phase 1b, open items).

- **Packages with several installed versions (RA2-01 revision).** The rpm
  observation now reads one terminated `NAME|EPOCH|VERSION|RELEASE|ARCH`
  record per installed instance and validates every record (exact name, field
  shape, no duplicate, final terminator, clean stderr). An installonly package
  such as `kernel-core` with several versions installed, or a name installed
  for several architectures, now satisfies `state: present` instead of failing
  as "named a different package"; nothing is removed or upgraded.
  `state: absent` with more than one installed instance is refused before any
  command that changes the host (plan error, failed apply result); remove the
  extra versions first. A prefix match, a malformed, duplicate or unterminated
  record, a diagnostic or an rpm database error is still an observation error,
  and absence still needs rpm's exact `is not installed` answer. APT is
  unchanged.

### Changed

- **Faster `plan` and `audit` over SSH (observation batching).** Read-only runs
  batch the first query of package, service, user, group and sysctl resources
  and the `lstat` of file, template, directory and link paths into framed
  `/bin/sh` calls (each item is the unchanged command; its exit status, output
  and error output are rebuilt exactly and interpreted by the existing code),
  and ask `test -x` once per program. Any malformed, partial or failed batch
  falls back to the ordinary per-resource commands. Apply, local targets,
  sensitive or conditional resources and the re-observation of approved
  applies are never batched; `SINTER_OBSERVATION_BATCH=0` turns it off. On a
  local Rocky 10 VM, 1,000 mixed resources: plan p50 16.6 s → 8.9 s, audit
  10.2 s → 3.3 s (remote commands 1,759 → 767 and 1,009 → 17; DESIGN §69).

### Release process

- **Tier R acceptance (Owner decision 2026-12-01).** `RELEASE.md` adds Tier R
  (`acceptance_scope: representative`), the default for minor and major
  releases: all eight supported targets, Rocky Linux 9/10 and Ubuntu
  24.04/26.04 with every check, AlmaLinux 9/10 and RHEL 9/10 with the
  digest-pinned compatibility profile (`PASS_PROFILE`). Tier F (all eight
  targets, every check) stays for the full 8-OS triggers, including at least
  every third minor release; Tier P is unchanged. `tier_assess.py` takes the
  impact selection (`--impact`) and the last Tier F manifest
  (`--full8-manifest`) and answers `--request R`.
- The frozen `linux-x86_64` artifact runs on x86_64 on every required target;
  eligible local VMs come first (results under QEMU TCG are recorded
  `PASS-EMULATED`, never native), GCE only for native-only items. The Linux
  gate host and the Rocky Linux 9 builder may be local disposable x86_64 VMs
  under emulation with the same prerequisites (strict mode unchanged).
- The acceptance log records the guest's platform (`== observe platform`);
  the manifest records each target's level, profile and environment, and the
  checker refuses emulated evidence recorded as native, a Rocky Linux log for
  an AlmaLinux or RHEL label and a profile that is not the pinned one.
- A required target that did not run (for example RHEL without an approved
  subscription path) is never a pass: it is published only under a written
  Owner decision that names it, with the verdict `GO_WITH_OWNER_EXCEPTIONS`
  (checker exit 3), never `GO`.
- Approval set `sinter-approval-set/4` for Tier R and for Owner exceptions:
  the `/3` layout plus the approved acceptance record (scope, levels, pinned
  profile, per-target environment, NOT-RUN targets) and the Owner decision as
  a member. The verifier reports `PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS` and
  accepts an approved digest of such a set only together with the decision's
  SHA-256 (`--approved-owner-exceptions-sha256`); `/2` and `/3` sets verify
  unchanged.
- The local SSH target driver (`run-target-ssh.sh`) records the post-acceptance collector and its
  helpers in each run's runtime record, as the GCE driver does, so that a local Tier R or Tier F
  acceptance can be approved through an approval set `/4`.

### Security

- `age` is updated from 0.12.1 to 0.13.0 (released 2026-12-01). Its new dependencies use the
  fixed curve25519-dalek 5.1.0 (through x25519-dalek 3) and crypto-bigint 0.7.11 (through
  p256 0.14), so RUSTSEC-2026-0620 and RUSTSEC-2026-0387 no longer apply and their advisory
  exceptions are removed from `osv-scanner.toml`; the RUSTSEC-2026-0620 exception added after
  v1.16.0 is thereby closed. The RUSTSEC-2026-0374 exception (basic-toml, unmaintained, build
  time only through `age`'s localization macros) remains until 2027-01-31.
- Secrets keep the classic age X25519 recipients and the age v1 file format: identities, recipient
  files and secrets written with age 0.12.1 work unchanged with age 0.13.0 and the reverse
  (checked across both builds and with the Go-age test fixtures). age 0.13.0 parses keys more
  strictly: a recipient must be lowercase (`age1...`) and an identity uppercase
  (`AGE-SECRET-KEY-1...`), as `age-keygen` and `sinter secrets keygen` write them, and a key with
  nonzero trailing padding bits is refused (as age 0.11 did). A hand-edited key in the other case
  is now refused (`recipient #N is not a valid age recipient`, `no valid age identity was found`);
  restore its original case.

## [1.16.0] - 2026-11-28

### Added

- **Planning a bundle on a host nothing is applied to.** `plan` treats a
  bundle as one sequence per host: what an earlier recipe plans to change is
  taken into account when a later recipe is planned for the same host. A
  parent directory, an account or a service unit that an earlier recipe
  creates is reported as decided at apply instead of failing the plan. It
  applies only when the earlier resource is planned to change and the missing
  thing is confirmed missing; nothing is carried between hosts, into `apply`
  or into `audit`.
- **`creates_accounts` on `package`**: `{ users: [...], groups: [...] }` names
  the accounts installing the package creates. While the package is planned
  to be installed, a later `owner`, `group` or supplementary group that names
  one is deferred in `plan`. A declaration, never an inference; `apply` still
  looks the account up.
- **`parents: true` on `directory`** creates the missing parent directories
  (mode `0755`, owned by the account the change runs as), one checked `mkdir`
  at a time. Existing directories are never changed. `file`, `template` and
  `link` still never create a parent.
- **`file_merge` resource**: manages one declared part of an existing text
  file and keeps the rest byte for byte: an exact `line`, a marked `block`, or
  a `key_value` setting. For `authorized_keys`, `/etc/hosts` and simple
  configuration files.
- **`dnf_repository` resource**: one `[id]` section of a file in
  `/etc/yum.repos.d` (enable or disable an existing repository, define or
  remove one). Never writes `gpgcheck=0`, and refuses to enable a repository
  without an explicit `gpgcheck=1`. DNF 4 only.
- **`dnf_module` resource**: `enabled` (with a stream), `disabled` or `reset`
  for a DNF 4 module, observed from DNF's own state file and re-observed after
  every change. Refuses to switch an enabled stream. No profiles.
- **`crypto_policy` resource**: the system-wide cryptographic policy
  (`update-crypto-policies`) on the RHEL family, with rules against silently
  weakening it (`allow_weaker`). Never restarts a service.
- **`sysctl` resource**: one kernel parameter, as a running value and as a
  file of its own in `/etc/sysctl.d`.
- **`hostname` resource**: the static host name (`hostnamectl`).
- **`timezone` resource**: the system time zone (`timedatectl`); never
  touches the clock or NTP.
- **`locale` resource**: the system default locale (`LANG` and `LC_*`);
  refuses a locale that is not installed and never generates one.
- **`kernel_module` resource**: a kernel module loaded now and at boot from a
  file of its own, or blacklisted; never unloads a module.
- **Nested bundles**: a bundle may list other bundles. They are expanded
  when the bundle is loaded, before anything runs; cycles, duplicates and
  limits are refused then. A recipe of a nested bundle is named
  `<bundle>/<recipe>`.
- **`tuned` resource**: the selected TuneD profile (a named one, the
  recommended one, or off), with the selection and its application reported
  separately. Never installs TuneD or starts its service.
- **`allow_writable_parents`** (top level of a recipe): a directory other
  accounts can write to may be the direct parent of a `file`, `template` or
  `file_merge` that Sinter publishes or removes as root. Every other check
  stays; metadata-only changes, directories, links, `validate` and backups
  stay refused there. Each publication there leaves an empty staging
  directory behind.
- **Audit below a writable parent**: when the only reason a path cannot be
  changed is a directly enclosing directory other accounts can write to, audit
  observes it without following links and reports compliant or drift with a
  note, instead of an error.
- **Backups declared for resources**: a `backup.paths` entry may say
  `resources: [id, ...]`.
- `examples/bundles/postgresql-pgdg17`: PostgreSQL 17 as a bundle of seven
  recipes that plans and audits on a fresh host.
- **`sinter secrets keygen`**: creates an age X25519 identity in the
  age-keygen format (`-o OUT`, mode `0600`, never replacing an existing file;
  `--passphrase` protects it with a terminal passphrase) and prints only
  `Public key: age1...` on stderr. `-y IDENTITY` (or `-y -`) prints the
  recipient of each identity in a file, plaintext or passphrase-protected.
  A private key is never written to stdout; no `age-keygen` is needed. Not an
  MCP tool.

### Changed

- **Bundles may nest** (they could not before). A bundle may list at most 64
  entries.
- **`sysctl`** reports, as the audit dimension `boot`, the value the boot-time
  configuration files give the key, and notes another file that sets it after
  Sinter's own.
- **`--skip-resource` and declared backups.** In a recipe with excluded
  resources, a declared backup that nothing that runs can need is no longer
  taken, checked or prepared for; it is reported as `skipped`
  (`SKIPPED_BY_USER`). A run without exclusions takes every declared backup as
  before, and a backup that is still needed and fails still stops the apply.
- **Audit**: an existing file or directory whose declared `owner` or `group`
  names an account that does not exist is drift (exit 7) on that dimension,
  not an audit error (exit 6). A lookup that fails is still an error.
- **Templates**: a `{{ vars.<name> }}` the recipe does not declare, or a
  `{{ template.<name> }}` the resource's `vars` does not define, is refused by
  `validate` (exit 2) instead of when the template is rendered.
- A `directory` refused for a missing parent says how to have it created.

### Fixed

- **`locale` on Ubuntu 24.04 and later.** These releases ship
  `/etc/default/locale` as a link to `../locale.conf`, and `locale` refused
  every link, so plan, apply and audit failed there (found by the v1.16.0
  RC 2 acceptance). Sinter now follows exactly that link: owned by root, text
  `../locale.conf` or `/etc/locale.conf`, to a regular (or absent)
  `/etc/locale.conf`; it checks the link again after reading and fails the
  apply if `localectl` replaces it. Every other link is still refused, and
  `file` and the partial-edit types are unchanged.

- `systemd_timer` (released in v1.15.0) showed a value that came from a
  sensitive variable in the text diff of `plan` when the unit file differed;
  it is now redacted. The same applied to the new `sysctl`. JSON output,
  apply and audit were not affected. If you keep `plan` output of such a
  recipe (CI logs, saved terminal output) and a real secret was used there,
  treat it as exposed and replace it.
- `docs-site`: astro 7.4.13 (GHSA-mh32-jxcr-mh9f, GHSA-r3h5-4585-7x3w); the
  docs build needs Node.js 22.23.4 or later and CI uses Node.js 26.

- `release/verify_approval_set.py` reads the acceptance end line of the
  v1.15.0 harness (`... skipped=0 not_applicable=<n>`) in every check.
- The release acceptance harness (`release/acceptance-harness/`): the v1.16.0
  checks section runs in separate time windows (base checks, PostgreSQL, final
  reads) under one overall ceiling, so a slow base block no longer takes the
  time the PostgreSQL checks need, and it records the time of every block and
  of the commands it runs through its own wrappers;
  `target-prep.sh` asks a just-started firewalld for its state again, for a
  bounded time, before it stops the preparation. The pass and fail rules of
  the checks are unchanged.

## [1.15.0] - 2026-11-21

### Added

- **`systemd_timer` resource**: manages one system timer unit,
  `/etc/systemd/system/<name>.timer` (`on_calendar`, `on_boot_sec`, `on_unit_active_sec`,
  `persistent`, `accuracy_sec`, `randomized_delay_sec`, `unit`, `description`), whether it is
  `enabled`, and `state` `running`, `stopped` or `absent` (stop, disable, remove the unit file).
  The unit file is generated deterministically, a changed file triggers the daemon-reload, and an
  invalid `OnCalendar` expression fails in plan and apply without a change. Template units (`@`)
  and the `--user` manager are not supported.
- **Connection-risk control and approvals.** Changes that can cut the SSH connection Sinter manages
  a host through are classified before contact: R (always needs an approval), C (needs one when the
  change is on the management path) or N. After contact Sinter determines the management path
  (`SSH_CONNECTION`, the interfaces and routes, the firewalld zone) and judges each C or R resource
  at its turn as `clear`, `affects` or `unknown`; `unknown` is always refused, and on a local target
  every C or R resource is refused. New: `plan --approval-request`, `sinter approve` (reads a
  request and records a single-use approval bound to the plan digest; it needs a terminal, which is
  not proof that a person approved), `apply --approval`, `sinter approvals list`, and
  `--management-path loopback` (plan and apply) with the inventory host field `management_path:
  loopback` for a connection Sinter makes to the same host. Where an exact inverse exists, an
  approved change on the path runs runtime first and a new SSH connection is opened before the
  permanent change follows; recovery is never guaranteed.
- **firewalld 0.3.0** (first-party catalog and plugin, registered): adds `firewalld.interface`,
  `firewalld.source` and `firewalld.zone` to the service, port, port range and protocol types, and
  a `reload` operation used as a `plugin` handler (a new handler type). Interface and source changes
  and zone removal are R; service, port and protocol removals and the reload are C. The exit codes
  were measured on Rocky Linux 9.8 (firewalld 1.3.4), Rocky Linux 10.2 (2.4.3), Ubuntu 24.04
  (2.1.1) and Ubuntu 26.04 (2.3.1). A reload on a declared loopback path is accepted only for those
  four versions and only with the measured permanent configuration (on 2.4.3 further policies are
  accepted when they are disabled).
- **`nm_connection` resource**: one NetworkManager Ethernet connection profile (name, interface,
  autoconnect, IPv4 and IPv6 method, addresses, gateway, DNS, `state`, `active`), changed through
  fixed `nmcli` commands and identified by UUID. Every change is a connection-risk change (C); an
  approved change that takes effect now and affects the management path runs inside a
  NetworkManager checkpoint with rollback (flag `DELETE_NEW_CONNECTIONS`, for the management and
  the profile's devices; a rollback also removes other profiles created on the host meanwhile). A real-host measurement before release (Rocky Linux 9.8 with
  NetworkManager 1.54.3, Rocky Linux 10.2 with 1.56.0) found that NetworkManager refused the
  checkpoint flags first used and that profile settings with IPv6 values could not be read; both
  are fixed (the settings are read as NetworkManager prints them, without escaped colons). The
  release acceptance creates, changes and deletes an inactive profile; activation, deactivation,
  the checkpoint and its rollback with the fixed code are not part of the release acceptance and
  have not been verified on a real host.
- **`sinter discover`**: reads one host without changing it and writes a reviewable recipe and a
  provenance file (`<output>.discover.json`, mode 0600, never overwritten) from four collectors:
  manually installed packages (Debian family only), enabled services and timers, local users and
  groups within the `UID_MIN`–`UID_MAX` and `GID_MIN`–`GID_MAX` ranges of `/etc/login.defs`, and files named with `--include-path` (secret-looking files and
  content are excluded and listed). It is not an MCP tool and never runs plan or apply.

### Changed

- Plan and apply print the connection-risk class of firewalld 0.2.0 resources as a note; the
  control is not enforced for firewalld 0.2.0 in this release, which behaves as in v1.14.1 (a
  0.2.0 removal of a service, port or protocol on the management path is neither refused nor
  approved). Use firewalld 0.3.0 for changes that could cut the SSH connection; this is not a
  statement that firewalld 0.2.0 changes are safe. firewalld 0.1.0 resources are all N.
- A recipe using `systemd_timer`, `nm_connection`, a `plugin` handler or firewalld 0.3.0, and an
  inventory using `management_path`, is refused by older Sinter versions. No existing recipe
  field, JSON key or exit code changes meaning; the MCP tool list stays at eight tools.
- The Linux x86_64 binary now also needs `libm.so.6` (part of glibc; `sinter discover` uses it).
  The highest required glibc symbol stays `GLIBC_2.34`, so the supported targets do not change.

### Known limitations

- With a NetworkManager-managed management interface (the Rocky Linux images), every firewalld
  change with a permanent facet on a real management path, and a reload judged on that path's
  permanent configuration, is refused as unknown (`connection.zone` is not read).
- firewalld rich rules are not supported; DNF repository and module management is not included.
- `nm_connection` refuses a profile name with a backslash and a NetworkManager profile whose
  settings contain one, and reads two or more values of a field only when NetworkManager separates
  them with commas; both forms are not yet measured on a real host, so anything else fails closed.

## [1.14.1] - 2026-11-18

### Fixed

- **A backup path below a directory that does not exist yet no longer stops `apply`.** A
  `backup.paths` entry whose parent directory, or a directory above it, did not exist made the
  pre-apply backup fail, so `apply` stopped before any resource ran (exit 5, "backup failed; no
  resource was executed"), even when a `directory` resource of the same recipe created that
  directory. Such a path is now recorded as `absent`, as the CLI reference describes, and the
  resources run. A missing directory is accepted only when every directory above it passes the
  usual checks: a parent that cannot be read, a symbolic link, an access ACL or a directory others
  can write still stops the backup before any resource runs. Checked before this release on one
  temporary Ubuntu 24.04 x86_64 host, locally and over SSH: v1.14.0 stopped with exit 5, the fix
  recorded the path as absent and created the files, and an unreadable parent was still refused.

### Security

- **libz-sys 1.1.33** (from 1.1.31) for RUSTSEC-2026-0544 (CVE-2026-85091), a heap buffer
  overflow in `gz_vacate()` of the zlib 1.3.2 that libz-sys bundles. The `sinter` binary links that
  zlib statically through `libssh2-sys`; it now carries zlib 1.4. No other dependency changes.

## [1.14.0] - 2026-11-16

### Added

- **`sinter serve`**: connects the read-only `sinter mcp` to ChatGPT through the OpenAI Secure MCP
  Tunnel by starting the official `tunnel-client` in the foreground until it is stopped (Ctrl+C,
  `SIGTERM`, `SIGHUP` or `--max-duration`). Before anything starts it checks a TOML configuration
  file, the runtime key file (its content is never read), the client executable and the targets
  file (exit 2), and it gives the client a cleared environment with an allowlist, so no OpenAI key
  reaches the client or `sinter mcp` through the environment. Linux only; it opens no listener and
  restarts nothing. The MCP tools are unchanged. Verified once with a development build before this
  release, on one temporary Ubuntu 24.04 x86_64 controller with the official `tunnel-client`
  v0.0.21: ChatGPT called `sinter_get_version`, `sinter_list_targets`, `sinter_validate_manifest`,
  `sinter_inspect_manifest`, `sinter_plan_host` and `sinter_audit_host` against one real target,
  and Ctrl+C stopped it with exit 0 and no remaining process; other controller distributions were
  not run. Under systemd, the documented unit `contrib/systemd/sinter-tunnel.service` runs the
  official client directly, without `sinter serve`; that unit configuration was verified on a real
  host only earlier, with Sinter v1.5.2 and `tunnel-client` v0.0.16, and was not run again with
  `tunnel-client` v0.0.21 or this release.

- **`sinter serve init`, `check` and `rotate-key`**: set up an existing tunnel in one step. `init`
  asks for the tunnel ID and, with echo off, the Restricted key (Tunnels Read + Use), writes the key
  file and the configuration (both `0600`; nothing existing is replaced; a failure removes what it
  created) and runs the checks and `tunnel-client doctor`; `--check-online` also asks the official
  client whether the key can read the tunnel, and `--systemd` prints a filled unit with a
  root-owned key. `check` diagnoses without writing; `rotate-key` replaces the key file atomically.
  Creating the tunnel and the key, and adding the app in ChatGPT, stay manual. Checked once with a
  real Restricted key and a development build before this release (Ubuntu 24.04 x86_64,
  `tunnel-client` v0.0.21): `init --check-online`, `check --online` and `rotate-key --check-online`
  succeeded, and `check --online` with an unknown tunnel ID exited 3. Known limitations: with an
  invalid key, `init --check-online` exited 3 without showing key material, but its summary named
  the wrong HTTP status; that was corrected afterwards, and the correction has not been checked
  against the live service. `sinter serve` started and stopped with a configuration written by
  `init`, but no ChatGPT call was made with that configuration.

### Changed

- The help text of `sinter mcp` reads "Run a read-only MCP … endpoint on stdio" instead of
  "Serve …", so that "serve" has one meaning.

## [1.13.0] - 2026-11-14

### Changed

- **MCP `sinter_plan`: the scripted user of the built-in supplied-facts targets** (`ubuntu2404`,
  `ubuntu2604`, `rocky9`, `rocky10`) now has the home directory `/var/empty/fake` instead of
  `/home/fake`. Only planning against these canned snapshots is affected: home-derived paths in
  `sinter_plan` output (for example the default non-sudo backup store `~/.sinter` in a reason)
  now read `/var/empty/fake/...`, and a manifest that named the old `/home/fake` tree is planned
  as an ordinary path outside the scripted user's home. `sinter_plan_host`, the CLI and real
  targets are unaffected. The release binary no longer contains a `/home/...` literal from these
  snapshots.

### Security

- **Gateway: rsa 0.10.0** (from 0.9.10, a test-only dependency) for RUSTSEC-2023-0071; the
  gateway's advisory exception is removed. `rsa` stays out of the gateway's normal and build
  dependency graph.
- The advisory exception for RUSTSEC-2026-0387 (crypto-bigint 0.5.5 through `age` 0.12.1, the
  latest `age` release) is renewed until 2027-01-31 after re-evaluation; it is an accepted risk
  based on a static review, not a fix. The block-buffer exception (GHSA-qwgh-2vcv-g2f7) was
  removed: the locked versions are not affected.
- **Gateway: quinn-proto 0.11.19** (from 0.11.18) for RUSTSEC-2026-0523 and RUSTSEC-2026-0524,
  and **quinn-udp 0.5.16** (from 0.5.15) for RUSTSEC-2026-0538, updated in the gateway lockfile
  only. quinn is listed there only through reqwest's optional HTTP/3 support, which the gateway
  does not enable, so it is not compiled into the gateway.

## [1.12.0] - 2026-11-12

### Added

- **Variables files per recipe (`recipe_vars`).** A project file can give each recipe of a run its
  own variables files: `recipe_vars: { 20_web: [vars/common.yaml, vars/web.yaml] }`. A key is a
  recipe's label (its file name without the extension, as for `--skip-recipe`), for a recipe given
  alone or in a bundle. Each recipe gets exactly its files, merged in order, with the layer
  precedence unchanged; no file of one recipe reaches another, and a run no longer warns about
  variables that belong to other recipes. A recipe that is not listed keeps its defaults, and a key
  that names no recipe of the run is ignored and its files are not read. Only the run's recipes'
  files are checked against the project-file trust rules and read. `recipe_vars` is exit 2 together
  with `vars_files` or `--vars-file`, and when two recipes of a run share a label a key names. Each
  recipe's files are shown before anything runs; JSON adds `resolved.recipe_vars` only when it is
  used. Without `recipe_vars` nothing changes.
- **`sinter plugin list` and `sinter plugin verify`.** Sinter carries the exact bytes of its
  first-party plugins and catalogs. `list` shows them and what the plugin root holds; `verify`
  checks installed plugins against the trust file, the embedded files, the first-party registry and
  the loader. Both only read. `verify` with nothing to verify is exit 2.
- **`sinter plugin install` and `sinter plugin remove`.** `install ID@VERSION` writes one embedded
  first-party plugin and its catalog into the plugin root and appends their trust entries, after a
  plan and a confirmation (`yes` on a terminal, `--yes` otherwise) that attests the catalog's
  observe operations as read-only. No mutate operation is allowed unless named with
  `--allow-mutate` or `--allow-mutate-for TYPE`; `--yes` never allows one. Files are created with
  mode 0600 and directories with mode 0700, an existing file is never replaced, an existing trust
  entry is never widened or narrowed, and one writer at a time holds `<root>/.lock`. `remove` takes
  out only files that still have the pinned bytes and keeps `trust.toml.prev`. Exit 0, 2 (refused,
  no change left) or 5 (a failure after a change began). Neither command reads a recipe or contacts
  a target, and MCP has no plugin tool.
- **firewalld 0.2.0.** The second first-party plugin and catalog: `firewalld.service` (present or
  absent), `firewalld.port` (one port, present or absent), `firewalld.port_range` (present) and
  `firewalld.protocol` (present or absent), each in the runtime and the permanent configuration.
  Removing the `ssh` service or `22/tcp` is refused. Measured on Rocky Linux 9.8 (firewalld 1.3.4),
  Rocky Linux 10.2 (2.4.3) and Ubuntu 24.04 (2.1.1). firewalld 0.1.0 is unchanged.
- **Partial mutate permission.** A trust entry may allow only some of a plugin's mutate operations,
  or none. The plugin then loads and `audit` works; `plan` and `apply` refuse a run with exit 2
  before contacting any target when a resource could need an operation that is not allowed, and
  name it. Every observe operation a plugin's types use must still be attested.

### Security

- **Dependencies: rustix 1.1.6** (from 1.1.4, through tempfile) for RUSTSEC-2026-0486. Sinter does
  not call the affected functions; the update clears the advisory.
- **Gateway: rusqlite 0.41.1 and libsqlite3-sys 0.39.1** (bundled SQLite 3.54.1, from 3.53.2) for
  RUSTSEC-2026-0459. The gateway is not part of the release archive.

## [1.11.0] - 2026-11-10

### Added

- **Bundles by directory name.** `sinter plan 02_moge web01` runs the bundle in the
  directory `02_moge`, which holds exactly one `bundle.yaml`, `bundle.yml` or
  `bundle.toml` with top-level `recipes`. In the current directory this works without
  a project file. `02_moge.yaml` is never an alias for the directory; the bundle file
  can still be given as a path.
- **Recipe search below `recipe_paths`.** When the exact name of v1.10.0 finds nothing,
  the project's `recipe_paths` are searched below (at most 6 levels and 20,000 entries,
  no symbolic link followed): `ssh.yaml` finds `security/ssh.yaml`, and `security/ssh.yaml`
  or `common/02_moge` match the end of a path. A single recipe is still named with its
  extension and none is added. Two matches are exit 2 listing all; a deeper tree, too many
  entries or an unreadable directory stops the search. What is found, and every member of
  a bundle found by name, must be owned by you or root and not writable by group or others.
  The resolved file is shown (`recipe: ...`, JSON `resolved.recipe.match` and `query`).
- **`inventory.yaml`, `inventory.yml` and `inventory.toml`** are detected for a selector,
  besides `hosts.yaml`, `hosts.yml` and `hosts.toml`.

### Changed

- A `hosts.*` and an `inventory.*` file in the places detection looks at are now exit 2
  as ambiguous (until now only the `hosts.*` names were looked for). Name the inventory
  with `--inventory` or in `sinter.yaml`.
- With `recipe_paths`, an argument `dir/name` that does not exist is searched for instead
  of failing to load; a path that exists is used as given, as before.

## [1.10.0] - 2026-11-08

### Added

- **Selector argument.** `validate`, `plan`, `apply` and `audit` take an optional
  second argument naming inventory hosts and groups: `sinter apply nginx.yaml
  web01`, `web01 web02`, `@web`, `group:web`, `web01 group:db`, `web01,web02`. `NAME` and `host:NAME`
  are a host, `@NAME` and `group:NAME` a group, and a bare name that is both is refused.
  It narrows a recipe's `targets` and never widens them; one plain recipe without
  `targets` runs on exactly the hosts named. Unknown names, an empty selection and
  a selector with `--host` or `--limit` are exit 2 before any `ssh -G` or
  connection. JSON adds `selector`, `inventory_source` and `targets_declared`.
- **Inventory auto-detection, with a selector only.** Without `--inventory`,
  exactly one of `hosts.yaml`, `hosts.yml`, `hosts.toml` is taken from the current
  directory or the recipe's directory, and the path is shown. Several candidates,
  a symbolic link, a file or directory others can write to, `known_hosts`, and a
  relative `identity_files` entry are refused. Parents and the home directory are
  not searched.
- **Short options.** `-H` (`--host`), `-p` (`--port`), `-u` (`--user`), `-i`
  (`--identity`).

- **Project file.** `sinter.yaml`, `.yml` or `.toml` in the current directory, or
  `--config`, sets `recipe_paths`, `inventory`, `vars_files`, `backup.directory`, `default_target`
  and `strict_vars`; `--no-config` ignores it. A recipe already called `sinter.yaml` needs renaming or
  `--no-config`. From a subdirectory a project file above is not read, and a note says so. Parents are never searched, a found file must pass
  the rules of a detected inventory, the inventory it names may not set `known_hosts` or a relative
  `identity_files` (as a detected one may not), and what is in effect is shown first and in `resolved` in JSON.
  A bare recipe name is searched for only with `recipe_paths`; two files are refused, and no other
  recipe is tried. No failure falls back to the local target, and `apply` refuses `default_target`
  or through a project `inventory` for an `apply` naming no host, unless the file sets `allow_implicit_apply: true`.
- **Several variables files.** `--vars-file` may be repeated. A later file wins, layer by layer and
  variable by variable; a map or list value is replaced whole. `required: true` on a variable asks a
  variables file for its value.
- **Backup store.** `directory` on a backup path, or `backup.directory` of the recipe or the project file, names the store on the target, held to the
  checks of the default store. A recipe cannot name one.
- **A regular file in another account's directory is backed up.** Read as that account, written by
  root into the private run directory, keeping owner, mode, times and ACL. A directory, a symbolic
  link, a file of another owner or with several hard links, and anything directly in `/tmp` are
  refused. A file copy is not a database backup.
- **Partial runs.** `--skip-recipe` and `--skip-resource` on `validate`, `plan`, `apply` and `audit`.
  Refused before any contact: unknown or ambiguous names, a handler, a broken `depends_on`, nothing
  left to run, `--audit-policy strict`. Always shown (`SKIPPED_BY_USER`, `PARTIAL_APPLY`) and in
  `skips` in JSON.

### Changed

- **A declared backup directory owned by another account is now refused** (`cp -a` as root accepted it
  until v1.9.0): root does not walk a tree another account controls. List the files instead.
- **Backup paths that overlap are now refused** in every phase (`/srv` with `/srv/app`): a second copy
  could write through a link the first left in the run directory.
- **A variable no recipe of the run declares is now a warning**, not exit 2, because a file shared
  between recipes holds such names. `--strict-vars` or `strict_vars: true` restores the error. A name
  another recipe in `recipe_paths` declares is accepted silently; only a name that can only be a typo
  (swapped letters, a different case) is an error, and one or two edits away is a warning, since
  `db_port` and `db_host` are that close and real.

### Fixed

- **Output of a remote command over SSH could be lost.** Before sending the end of input, Sinter
  called a libssh2 function that discards output already received but not yet read, so a command
  could report exit 0 with empty or truncated stdout, most likely when its stderr was read first.
  The call is removed; end of input is sent as before, within the same deadline. Present since
  v0.1.0. New regression tests compare remote stdout and stderr exactly (content, length and
  SHA-256), including large and interleaved output.

### Security

- **An inventory named by a project file may not set `known_hosts` or a relative `identity_files`.**
  It is held to the rules of a detected inventory, whichever way the project file was found, and is
  refused with exit 2 otherwise. Earlier candidates of this release accepted those fields, so a
  project file in a cloned repository could bring its own host keys for strict verification.
  `--inventory` and `--known-hosts` on the command line are unchanged. The project file is new in
  this release; no earlier release is affected.

### Unchanged

- Every command without a selector or a project file: targets, output and exit codes, apart from the unknown-variable change above and the SSH output fix. The SSH key
  precedence, ssh-agent handling and strict host-key checking.

### Known limitations

- The detection checks do not stop a `hosts.yaml` or a project file from a repository you cloned, which
  you own: it can point `address` at any host, and only hosts your own `known_hosts` already trusts can
  be reached. Read the paths shown, run `plan` first, and name `--inventory` in CI and on important
  systems.
- A detected inventory or project file is refused when it or its directory is writable by group or
  others, which is what `umask 002` produces, so a first use on such a system can be refused.
- A file a project file names is checked just before it is read by path; the rule holds as long as the
  directories above it are. A recipe's own `include`s are not checked.
- The backup of a file in another account's directory keeps owner, group, mode, times and ACL as that
  account reports them. Other extended attributes and SELinux labels are not copied. A file copy is not a
  database backup.
- Executions still run one at a time: nothing here adds parallel execution.

### Release validation

- Selectors, inventory detection and short options were run on all eight targets with a build of the
  earlier source (299 checks each). The project file, several variables files, the backup store, the
  backup of a file in another account's directory and partial runs were tested with scripted targets
  on a development controller only, when this candidate was fixed. Real-target results belong to the
  release's acceptance, not to this entry.
- A test helper in `tests/cli_selector.rs` now creates fixture directories with mode 755 at every level,
  so that suite no longer fails under `umask 002`.

## [1.9.0] - 2026-11-01

### Added

- **Resource Plugins (data only, first-party catalogs).** A recipe can enable
  plugins with a top-level `plugins: [{ id, version }]` list (in the top-level
  recipe only; an included file that declares `plugins` is rejected). A
  plugin adds resource types named `<plugin>.<name>` as data: no code from a
  plugin runs in Sinter, and every program a plugin can run comes from a
  capability catalog that lists fixed programs, argument templates with
  checked operands and the meaning of each exit status.
  - The plugin root is a directory on the controller with `trust.toml`,
    `catalogs/` and `plugins/`, given with `--plugin-root DIR` (default
    `$XDG_CONFIG_HOME/sinter/plugins`, else `~/.config/sinter/plugins`). It is
    read only when a recipe enables plugins; a recipe without `plugins:`
    behaves exactly as before.
  - `trust.toml` pins every plugin and catalog by the SHA-256 of its exact
    bytes and lists which observe and mutate operations may be used. A catalog
    is used only when it is also one of the reviewed first-party catalogs
    compiled into this Sinter; any other catalog is refused, even when pinned.
  - The plugin root and every file in it must be owned by root or by the
    invoking user and not writable by group or others (directories above it
    may be sticky); symbolic links are refused. Any problem refuses the recipe
    (exit 2) before anything runs. On Linux a POSIX ACL entry that grants write
    to someone else is refused through the ACL mask; on macOS ACLs are not
    detected. Plugins are refused on non-Unix controllers.
  - `plan` and `audit` run only the observe operations; `apply` runs a mutate
    operation only for a part whose observed state differs, and observes it
    again afterwards. Results use the existing statuses and exit codes and no
    JSON key is added: each plugin resource carries one provenance line
    (plugin, catalog and their SHA-256) in its existing `notes` or `reason`.
  - `sinter mcp` refuses every manifest that declares `plugins`.
  - Sinter cannot prove that an operation a catalog classes as observe is
    read-only on the host; that classification rests on the catalog review.
- **First-party plugin `firewalld` 0.1.0: `firewalld.service`.** Makes a
  service present in a firewalld zone, separately in the runtime and the
  permanent configuration (`with: { zone, service, state: present }`). It
  never reloads, removes a service, or changes a zone or an interface, and it
  checks that the daemon runs and that the zone and the service exist before
  it queries the service. It needs root on the target (a root login or
  `--sudo`).
  - Its exit codes were measured, and the plugin was run through Sinter, on
    Rocky Linux 9.8 (firewalld 1.3.4), Rocky Linux 10.2 (2.4.3) and Ubuntu
    24.04 (2.1.1). Other OS and firewalld versions are not verified; Sinter
    does not check the version.
  - The catalog (`27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff`)
    and the plugin definition
    (`47f33f171d239103cbb97450d17b57c857ce22436620ddf809fdd2be94948544`) are
    kept in the source repository under `plugins/first-party/`, with a README
    and an example `trust.toml`. They are not part of the release archive.

### Changed

- **A failed package query no longer shows the query's output.** When
  `dpkg-query` or `rpm -q` exits with a status that no observation contract
  accepts, the error names the backend, the package and the exit status, and
  says how many bytes of output were withheld; the output itself is never
  copied into the message (it could carry anything). This matches failed dnf
  mutations since v1.5.1. A sensitive resource's message is unchanged.

### Security

- **libz-sys 1.1.31** (from 1.1.29) for RUSTSEC-2026-0418: its build script
  can write the whole build environment to the build output when it is built
  with `cc` 1.6.0 or later. Sinter's lockfile keeps `cc` 1.4.5, and the issue
  never affects a built binary at run time. Only the lockfile entry changes.

### Documentation

- SSH key selection and authentication are described as implemented: each
  inventory host can name its own keys (`identity_files`), `--identity`
  replaces them for every host, encrypted keys are used only through
  ssh-agent, and SSH password and keyboard-interactive authentication are not
  supported.

### Release validation

- The release acceptance on every target gains six checks (39 in all, from
  33): `audit --audit-policy strict` exits 8 for a not-auditable command and
  never runs it, the default policy is unchanged, and a package apply with
  `SINTER_PROGRESS=plain` writes only `progress:` lines to stderr, while
  `--format json` and a non-terminal stderr get no progress. Package progress
  detail words are recorded but not judged.
- The `ca_trust` and `command` handlers added in v1.8.0 were verified in
  pre-release testing on real hosts — Rocky Linux 9.8, Rocky Linux 10.2 and
  Ubuntu 24.04.5 — with a build of the v1.9.0 source before this release
  commit: normal runs, idempotence, notification merging, failures, a missing
  program, timeouts (indeterminate, never retried), plan and audit never
  running a handler, redaction, the order of service, `ca_trust` and
  `command` handlers, the root and `--sudo` boundaries, and cleanup. This is
  not release evidence; the release acceptance runs on the frozen artifact.

## [1.8.0] - 2026-10-30

### Added

- **Handlers have a type.** A handler may carry `type: service`; without a type
  it is a service handler exactly as before, so existing recipes are unchanged.
  The types are `service` (the original handler), `ca_trust` and `command`
  (below). A recipe that declares any unknown or non-string type is rejected
  at validation and is never ignored or reported as run. Notification, deduplication, declaration order,
  fail-fast and the pending report are unchanged. In JSON output each handler
  object gains a `type` field; its other keys are unchanged. A failed apply
  still loses the notifications of the handlers that did not run; the
  documentation now describes how to run them by hand.
- **`ca_trust` handler.** `type: ca_trust` refreshes the system CA trust store
  after a file that notified it changed: `/usr/sbin/update-ca-certificates` (no
  `--fresh`) on Debian/Ubuntu, `/usr/bin/update-ca-trust extract` on
  RHEL/Rocky/Alma. The command is fixed and runs without a shell; the OS is the
  detected OS family. The handler needs root (a root login, or `--sudo`) and
  never escalates by itself. On any other OS family a recipe whose resources
  notify it is rejected when the target is connected; a missing tool or a run
  without root fails the handler without running anything. Success means the
  tool exited 0, not that a given certificate is trusted. `plan` and `audit`
  never run it. In JSON output the handler has `type: "ca_trust"`, `action:
  "refresh"` and an empty `service`. Not yet verified on real hosts.
- **`command` handler.** `type: command` runs one program after a resource that
  notified it changed: `with: { program, args, timeout_seconds }`. `program` is
  an absolute path (never searched in `PATH`); `args` is an exact list of at most
  64 strings of at most 4096 bytes; `timeout_seconds` is 1–3600 (default 300).
  Values are static: `{{` is rejected. The program runs directly, without a
  shell, with the `command` resource's baseline environment, through the same
  executor and mutation permit, with the privilege of the run (it never
  escalates by itself). Exit status 0 is success, any other status or a signal
  is a failure, an unconfirmed completion is indeterminate and not retried, and
  a program that is not executable fails without running. The report shows
  `type: "command"`, action `run`, an empty `service`, and never the arguments;
  a sensitive handler is fully redacted. `plan` and `audit` never run it. The
  `command` resource keeps its existing limits. Not yet verified on real hosts.
- **Strict audit policy for CI.** `sinter audit --audit-policy strict` exits 8
  when the audit has at least one `not_auditable` resource and no error or
  drift. Error (exit 6) and drift (exit 7) keep their precedence, and
  `not_applicable` alone does not fail the policy. The audit itself is
  unchanged: it never runs `command` resources or handlers, and the observed
  statuses are not rewritten. Without the option, or with `--audit-policy
  default`, the output and exit codes are as before. In JSON a strict audit
  gains an `audit_policy` object (`mode`, `not_auditable_total`,
  `effective_exit_code`); with several executions the invocation exit code
  orders as 6, 5, 4, 3, 2, 7, 8, 0. The option exists for `audit` only; `plan`,
  `apply` and `validate` reject it. There is no waiver mechanism.
- **Package progress on apt and DNF 4 targets.** While `apply` installs a
  package, the progress line (and `SINTER_PROGRESS=plain` lines) can also show
  what apt or dnf is doing: the phase, the package name and the counts or
  percentages the package manager printed (`download N%` / `install N%` on
  apt; `downloading`, `file n/m` and `action n/m` on DNF 4). It is written to
  stderr only, never to stdout, the report, `--format json` or the exit code,
  and a `sensitive` resource or a secret `env` value shows none. Removal
  (`state: absent`) shows no package detail, only the stage line. DNF 4 can
  show `downloading` for payloads that are already cached; it names the step,
  not a transfer. DNF 5 (a `/usr/bin/dnf` that is dnf5, as on Fedora) is not
  supported and gets no package detail. Package detail is not a stable text
  contract: its words and fields may change in a minor release.

### Changed

- **`package` `state: absent` removes exactly the named package on apt and dnf
  targets.** Until now Sinter ran `apt-get -y remove NAME` / `dnf -y remove NAME`,
  and the package manager's resolver could remove reverse dependencies as well.
  Removal now uses `dpkg --remove` (after `dpkg --dry-run --remove`) on apt
  targets and `rpm -e NEVRA` (after `rpm -e --test`, under dnf's own process
  lock) on dnf targets, never `--force-*` / `--nodeps` / autoremove / purge.
  If other installed packages depend on the package, nothing is removed and the
  resource fails naming them; unneeded dependencies stay installed. Before
  removing, Sinter also refuses essential/protected packages (dpkg), DNF
  protected packages and the package that owns the running kernel, packages
  installed more than once, unreadable DNF configuration, a custom dnf
  `persistdir`, a held package-database lock and a running dnf transaction.
  After removing, it reads the package database back and fails if any other
  package is gone or a new dependency problem appeared. A recipe's `with.env`
  now only passes `DEBIAN_FRONTEND`, `DEBIAN_PRIORITY`, `NEEDRESTART_MODE` and
  `NEEDRESTART_SUSPEND` to the removal commands.
  - Not recorded in `dnf history` / `/var/log/apt/history.log`; apt/dnf hooks do
    not run.
  - dpkg records the removal request before it checks dependencies: a refusal or
    a failing maintainer script leaves `deinstall ok installed` /
    `half-installed`, which Sinter reports as a possible change with unknown
    verification.
  - dnf targets take seconds to minutes per removal on small hosts
    (`rpm -qa` and `rpm -Va --nofiles` before and after).
  - Not excluded: PackageKit, `microdnf`, a hand-run `rpm`, and a short window
    inside rpm itself; a dependent installed in that window is reported as a
    failure afterwards only if its commit came before Sinter read the package
    database, and is never repaired.
  - A `dpkg.cfg` `ignore-depends=` line cannot be cancelled from the command
    line; a removal that package manager scripts turn into a `dnf`/`yum` call
    waits for Sinter's lock and is killed after 300 seconds.
  - On apt, a failed `dpkg --remove` is reported as "nothing was changed" only
    when dpkg printed no `Removing` line and its own refusal is on stderr as a
    whole line; words in a maintainer script's output are not evidence. A
    started or unexplained failure is a (possible) change.
  - On apt, another architecture's instance that only keeps configuration
    files (or is not installed) no longer makes the package unobservable;
    two installed architectures are still refused.
  - Verified on real hosts: Ubuntu 24.04, Rocky Linux 9.8 and 10.2. Not verified
    for removal: Ubuntu 26.04, RHEL, AlmaLinux, Oracle Linux, Rocky Linux 8.
    Fedora is not supported.

### Security

- **Gateway: tokio 1.53.3** (from 1.53.1) for RUSTSEC-2026-0386
  (`AsyncFd::new` and related constructors violate I/O safety), in
  `gateway/Cargo.lock` only. The `sinter` binary is unaffected.
- **Gateway: sha2 0.11** (block-buffer 0.12.1) for GHSA-qwgh-2vcv-g2f7, in
  `gateway/Cargo.lock` only. The gateway computes the same SHA-256 values with
  the same API; its credential verification is unchanged.
- **block-buffer 0.10.4 (GHSA-qwgh-2vcv-g2f7) and crypto-bigint 0.5.5
  (RUSTSEC-2026-0387) remain in the `sinter` dependency graph and are
  accepted until 2026-12-21, not fixed.** Both come from `age` 0.12.1, the
  latest `age` release, which requires the crate lines that carry them; no
  patched release exists on those lines. Sinter uses `age` only for x25519
  recipients and identities, scrypt and armor: the crypto-bigint code is used
  by `age`'s P-256 tag recipients, which Sinter never references, and the
  block-buffer issue needs a caught panic inside a hash computation, which
  Sinter does not do. This is a static review of the call paths, not a
  dynamic proof that the code is unreachable. The dependency check excepts
  these two IDs for the root lockfile only, until 2026-12-21; they are
  re-evaluated by 2026-12-14, when a new `age` release appears, or when a new
  advisory appears.

## [1.7.0] - 2026-10-21

### Added

- **`--limit` narrows a run to some hosts of an inventory.** `plan`, `apply`,
  `audit` and `validate --vars-file` take `--limit <ITEMS>` with `--inventory`:
  a comma-separated list of host names, group names, `host:<name>`,
  `group:<name>` and patterns (`*`, `?`, matching host names), for example
  `--limit web01`, `--limit web01,web02` or `--limit 'web-*'`. Only hosts a
  recipe's `targets` select and `--limit` names run; the others get no
  `ssh -G`, no connection, no command and no file change, and their
  host-specific variable errors do not stop the run (structure, shared
  definitions and the ban on overriding a sensitive variable still apply to
  the whole file). A `--limit` that names nothing, is ambiguous (a name that
  is both a host and a group), or would run nothing is exit 2. Without
  `--limit`, nothing changes. Text output adds a `limit:` line; JSON adds
  `limit` and `excluded_by` on the hosts left out; with `validate --vars-file`
  it also adds `variables.targeted_executions`. A recipe of a bundle that
  `--limit` leaves without a host is skipped: no value from the variables
  file or a host is applied to it and no model is built for running it, so a
  placeholder default or a value the variables file does not give it no longer
  stops the hosts that run. It is still read as a document and its structure is
  checked (unknown resource types and fields, duplicate ids,
  `depends_on`/`notify`, secret references, undeclared variables, literal
  fields such as `owner` or `content` with `source`); only what a variable's
  value decides is left to the time a host runs the recipe: a field that
  references a variable the recipe declares and fails its static check with
  the recipe's defaults (a path built from a placeholder, say), and a conflict
  over a path or a name that such a variable takes part in. The other checks
  of that resource, and of the other resources, are made, and so is a field
  that fails whatever the variables hold (an undeclared variable next to a
  declared one, a fact, a sensitive value). Known limit: the check evaluates
  each variable with a neutral value of its declared type (and every
  combination of the booleans a field names, up to 8), so a field whose short
  circuit is decided by a comparison, such as `vars.x == 'a' || vars.s` (an
  operand of `||` must be a boolean), can be refused although another value of
  `x` would make it valid. This applies only to a recipe that already fails
  with its own defaults; a recipe that freezes with them is never refused, and
  no value is ever printed. Text shows `SKIP   recipe not run: --limit leaves no host for it`,
  JSON `excluded_by: "limit"` on its `resolution` entry, and `validate` a
  `skip` line. `validate` checks an explicit `--limit` with or without
  `--vars-file` (the inventory, the recipes' `targets` and the selection; JSON
  adds `limit`, `selected_executions`, `targeted_executions`). For library users,
  `inventory::HostMatch` gains a private field (build it with `resolve`, not a
  struct literal) and `Resolution::selected()` now means "targeted and not left
  out by `--limit`"; `targeted()` is the selection before `--limit`.
  `bundle::RecipeUnit` gains a public `unfrozen` field (a recipe no host runs;
  its `model` is then `Model::unfrozen_stub`, which has only `targets`), so
  struct literals need it; `PreparedSource::into_source_partial` and
  `Prepared::check_structure` are new.

### Changed

- **`validate --vars-file` now checks the variables file.** Until now
  `validate` accepted the option and ignored it. With `--vars-file`, `validate`
  checks the recipes with the values that file gives, by the same code and with
  the same diagnostics as the static checks `plan`, `apply` and `audit` run
  before they contact a host (the file's syntax, schema and types, undeclared
  and sensitive variables, the precedence of `vars`, `groups` and `hosts`,
  group conflicts, the inventory's groups and hosts, and every execution's
  static checks). It contacts no host, runs no `ssh -G` and writes nothing, and
  no message shows a value from the file. The success output adds one line
  (text) or a `variables` object (`file`, `executions`) and, over all checked
  executions, each warning once, at most 50 per recipe (`warnings_omitted`).
  What changes for a command line that already passes `--vars-file` to
  `validate`: (1) a missing, broken or ill-typed variables file is now exit 2;
  (2) a file with `groups` is exit 2 without `--inventory`, as with `plan`;
  (3) `--host` together with `--inventory` is exit 2; (4) with `--inventory`
  every recipe must declare `targets`; (5) a missing or broken `--inventory`
  is exit 2; (6) a variable the recipe does not declare is exit 2 (a file
  shared by several recipes must be given with the bundle); (7) an invalid
  `--host` value (a space, `user@host`) is exit 2, as with `plan`. Without
  `--vars-file`, `validate` is unchanged. For library users, `--limit` also adds
  public items without changing existing ones: `varsfile::Scope`,
  `varsfile::freeze_executions_in`,
  `parse_limit`, `match_limit`, `ParsedLimit`, `LimitItem` and constants.

### Security

- **Gateway: rustls-webpki 0.103.16 and webpki-roots 1.0.10** for
  RUSTSEC-2026-0382 and RUSTSEC-2026-0381 (CVE-2026-111943), in
  `gateway/Cargo.lock` only: certificate paths through distrusted emSign G3
  intermediates are rejected and the distrusted root is removed from the
  bundled trust store. The `sinter` binary does not use rustls and is
  unaffected. The gateway's API, configuration and TLS client settings are
  unchanged.
- **`basic-toml` 0.1.10 (RUSTSEC-2026-0374, unmaintained)** is reached only at
  build time through `age`'s i18n proc-macros and is not linked into the
  `sinter` binary. The dependency check excepts this one ID for the root
  lockfile until 2027-01-31 and re-evaluates it when `i18n-config` or `age`
  updates, a new advisory appears, or the exception expires.

## [1.6.0] - 2026-10-20

### Added

- **Host and group variables: `--vars-file`.** `plan`, `apply` and `audit`
  take a variables file (YAML or TOML, `version: 1`) that gives the variables
  the recipes declare other values for the whole run (`vars`), for the hosts
  of an inventory group (`groups`, needs `--inventory`) or for one host
  (`hosts`). Precedence is the recipe's value < `vars` < `groups` < `hosts`;
  two groups of a host that disagree are an error unless the host sets the
  variable. Every variable must be declared by a recipe of the run and keep
  its type; a sensitive variable cannot be set; with a bundle, a value applies
  to the recipes that declare the variable. Every selected host is checked
  before any host is contacted: a problem exits 2, nothing connects, and the
  messages name the file position (when the parser gives one), layer,
  variable and field but never show a value from the file. The file is plain
  text and its values appear in normal output like recipe values; `validate`
  accepts the option and ignores it. A
  file with only `version: 1` changes no value or result (only how some
  static recipe errors are reported). See
  [Host and group variables](https://sinter.fulltrust.co.jp/en/reference/cli/#host-and-group-variables).

## [1.5.2] - 2026-10-18

### Added

- **OpenStack 2026.1 all-in-one recipes for Rocky Linux 10.2** in
  `examples/openstack/` (example recipes, not a Sinter feature): a builder
  recipe that builds the OpenStack RPMs from the upstream sources (no RPM is
  distributed), the all-in-one recipe (Keystone, Glance, Placement, Nova,
  Neutron with OVN, Horizon) and helper scripts. A verification and demo
  setup, not hardened for production (SELinux permissive, unsigned RPMs,
  `gpgcheck=0`). Accepted on a real GCE host on 2026-10-17 with an earlier
  revision of the recipes: two later changes (the Keystone key steps' output
  handling and `tools/gen-secrets.sh`) are covered by tests but have not run on
  a real host. `tools/gen-secrets.sh` needs `openssl`, checks every value,
  writes no file when a value cannot be generated and never replaces an
  existing one.
- **OpenStack tutorial** on the documentation site, in English and Japanese,
  linked from the home page.

### Fixed

- **A lost wait is reported as unknown, not as "failed, nothing changed".**
  When a local run could start a command but the wait for it then failed, the
  result said the command failed and nothing changed, although the command may
  have run. It is now indeterminate with a possible change (exit 6, like a
  timeout after dispatch), the command is not retried and nothing after it
  runs. The command is not killed after a failed wait, so it may still be
  running when Sinter reports. Normal exits, failing exit codes, signals and timeouts are reported as
  before.
- **Backup directories are created private.** The backup store and run
  directories are created with `mkdir -m 0700` instead of a plain `mkdir` that
  left them with the umask's mode until the following `chmod 0700`. With GNU
  coreutils they never exist with a wider mode; the `chmod 0700` is kept (for a
  `mkdir` that applies the mode only after creating the directory), so the
  commands and checks are otherwise unchanged.

### Changed

- **`needs root` is shown in the default plan output.** The plan note that a
  change needs root (a run that is neither root nor `--sudo`) used to appear
  only with `--verbose` and in JSON. Other notes stay verbose-only; a sensitive
  resource shows `needs root (details redacted)`; JSON is unchanged.
- **"Permission denied" while inspecting a path is said in words.** A `stat`
  refused with exactly the coreutils "Permission denied" record was reported as
  "the capture carried an unrecognized diagnostic". It is still an error
  (nothing is assumed about the path), now `permission denied`, with a hint to
  connect as root or use `--sudo` only when the run is not root.

## [1.5.1] - 2026-10-17

### Added

- **`postgresql_role`: manage a role of a local PostgreSQL server.** Existence,
  the declared attributes only (`login`, `superuser`, `createdb`,
  `createrole`, `inherit`, `replication`, `bypassrls`, `connection_limit`) and
  a SCRAM-SHA-256 verifier read from an encrypted secret
  (`password_verifier: { secret: … }`; plaintext and md5 are refused). `psql`
  runs as the cluster owner (peer authentication, root required); the
  verifier travels only on standard input, and the change runs only after the
  session's statement logging (`log_statement`, `log_min_error_statement`,
  `log_min_messages`, duration/sampling/debug logging, `pg_stat_statements`,
  `pgaudit`) has been silenced and read back. Nothing is granted implicitly;
  `absent` is `DROP ROLE` without `CASCADE`. Planned from observation and
  audited per dimension without values. Verified on PostgreSQL 10, 13, 16 and
  17.
- **`validate.args` can place the staged file inside an argument** with
  `{{ staged }}` (`--config-file={{ staged }}` for `postgres -C`,
  `Include {{ staged }}` for `httpd -t -c`). Without a placeholder the staged
  path is still appended last.
- **`facts.os.version_major`**: the integer major release (`8.10` → `8`), for
  branching recipes per EL release; only a plain numeric `VERSION_ID` yields a
  value.
- **RHEL-family recipes** in `examples/recipes/`: Python on EL8, PostgreSQL 16
  from the OS and 17 from PGDG (pinned key, repository files), EPEL +
  CRB/PowerTools, any signed RPM repository, Apache with htpasswd.

- **`validate` warns about `{{ … }}` in `template.vars`.** Template vars are
  passed as written, so such text was rendered literally; the behavior is
  unchanged, and the warning (stderr, and `warnings` in JSON) points to
  `vars.*` / `facts.*` in the template body.

### Fixed

- **A failed package mutation no longer echoes raw package-manager output that
  could contain repository credentials.** dnf: a recognized cause (`GPG check
  FAILED`, an unreachable repository) is named, otherwise only the size of the
  withheld output is shown. apt: the message is kept, single-line and bounded,
  with `scheme://user:pass@` credentials redacted.
- **A name dnf only reaches through provides is refused before installing.**
  `name: python3` on EL8 used to install `python36`, then report Failed and
  never converge. Sinter now checks that the dry-run transaction installs the
  requested name itself (or that dnf's "nothing to do" is not caused by
  another installed package) and otherwise fails with no change, naming the
  real package (`name: python36`).
- **dnf refusals name their cause** instead of "repository metadata not
  locally complete": no such package, a missing dependency (with the
  capability), `GPG check FAILED`, an unreachable repository (by id), a failed
  download. Only fixed text and validated names are shown; unknown output is
  reported by size and still fails closed.
- **Plan explains package-created accounts.** An owner/group that a package's
  scriptlet will create is still unknown in plan; the error now says to
  declare the account (with the package's attributes) before the package,
  which makes plan defer instead of fail.

### Release validation

- The acceptance harness (`release/acceptance-harness/`) takes every
  environment- and release-specific value from the environment and stops
  before any cloud call when one is missing. It records each target's boot
  image, verifies the tarball before upload, and stops a target on a raw-log
  hash mismatch, a stale or failed preparation step or a failed metadata
  refresh. Target preparation waits for a package manager that is already
  running (a timer-started `dnf makecache` on a fresh RHEL-family VM) instead
  of letting the acceptance race it. GO needs all eight targets.
- The approval-set tools are in the repository:
  `release/make_approval_set.py` assembles the set and
  `release/verify_approval_set.py` checks it against the acceptance assets,
  the collector record, the release candidate and the recorded evidence
  (layout `sinter-approval-set/2`).
- CI validates every example recipe and every complete recipe in the docs,
  and guards the public tree against committed local work products.

### Security

- **Gateway: rustls 0.23.46** (from 0.23.45) for RUSTSEC-2026-0346,
  RUSTSEC-2026-0347, RUSTSEC-2026-0348 and RUSTSEC-2026-0349, in
  `gateway/Cargo.lock` only; the yanked `yoke-derive` 0.8.3 is replaced by
  0.8.4. The `sinter` binary does not use rustls and is unaffected. The
  gateway's API, configuration and TLS client settings are unchanged.

## [1.5.0] - 2026-10-16

### Changed

- **A cold dnf metadata cache no longer blocks an install.** On RHEL-family
  targets an install still runs cache-only against a private snapshot of the
  target's dnf metadata, but when an enabled repository has no cached
  metadata — a fresh image, or a repository added since the last refresh — the
  install no longer fails with "repository metadata not locally complete" and
  no longer needs a manual `dnf makecache` first. Sinter refreshes the
  target's own metadata cache once, exactly as `dnf makecache` does (only
  absent metadata is fetched, `metadata_expire=-1`; no package payload is
  downloaded by that step), then rebuilds and re-verifies the private
  snapshot. It is attempted once and bounded: a refresh that cannot make the
  cache complete fails the resource closed before any package mutation, and
  later packages in the same run reuse the warmed cache. The private snapshot
  still never removes or copies the live cache.

### Added

- **`file` / `template` can validate the new content before it is published.**
  A `validate` block (`program`, `args`, optional `timeout_seconds`) runs a
  command against the **staged** file — `program args... <staged-file>`,
  argv-only, as the operation's identity — and publishes only if it exits 0.
  On a non-zero exit, a signal, a timeout or a lost response nothing is
  published and the destination is left unchanged (a timeout is reported as
  indeterminate). Use a tool's non-applying syntax check: `sshd -t -f`,
  `visudo -cf`, `rsyslogd -N1 -f`, `testparm -s`. The command never sees the
  production path, and a sensitive resource's validator output is never shown.

- **A recipe-wide default environment for `package` and `command`.** A
  top-level `env` map is applied to every `package`/`command` resource, so a
  common HTTP(S) proxy is written once. A resource's own `env` overrides it per
  name; the default never reaches a connection step, a package query, a
  service, or a file operation. Names are case-sensitive (Sinter does not fold
  `HTTP_PROXY`/`http_proxy`), `PATH`/`LANG`/`LC_ALL`/`HOME` are reserved, and a
  value derived from a `sensitive` variable is redacted. `env` is allowed only
  in the recipe that is run.

- **DNF module-stream transactions are recognized.** A transaction table that
  dnf prints with an `Enabling module streams:` section (measured on Rocky
  Linux 8 when a default module stream is enabled during resolution) is parsed:
  the `<module> <stream>` pairs name no payload and are validated and skipped,
  while the package rows are handled exactly as before. No stream is chosen and
  no module is enabled by Sinter — dnf enables the default stream in its own
  transaction; only the output is understood. Any other module/profile section
  still fails closed.

- Quick, single-behaviour example recipes under `examples/quick/` (packages,
  dnf metadata, a DNF module stream, a proxy, accounts/paths, a
  package/user/service recipe, config validation).

## [1.4.0] - 2026-10-14

### Added

- **Root can manage files and directories inside an unprivileged user's
  directory, without `--sudo`.** When Sinter runs as root (a root login, or
  `--sudo`), a path such as `/home/alice/page` is accepted when the first
  untrusted ancestor is a plain directory of an unprivileged account (not
  group- or other-writable, no ACL, nothing below it owned by a third account,
  no symlink). Sinter's file operations on that path then run as that account
  (`setpriv`; capabilities dropped), so the account's tree cannot be used to
  make root write elsewhere. A new entry without `owner` belongs to the
  account (except directly in `/tmp`, see the shared-directory entry below); an `owner` other than the account, an account without an
  account-database entry, a backup of such a path, and a non-root login stay
  refused. `setpriv` (util-linux) is required on the target for this case.

- **Shared directories (`/tmp`, `/var/tmp`) work without any option.** A
  directory that others can write is now accepted as a parent when it is owned
  by root (without `--sudo` also by the connecting user) and has the sticky bit.
  In such a directory Sinter manages only entries owned by root: an entry of
  another account is not read, changed or removed (plan refuses it, apply fails
  without touching it, audit reports an observation error), a regular file with
  more than one hard link is refused, and an `owner` other than root is
  refused. A new file or template is created exclusively — the content, owner,
  mode and extended attributes are fixed on a private staging file, which is
  then hard-linked at the final path (`ln -T`) — so a name another account took
  first is never replaced; the resource fails and a rerun converges. An existing
  file of root is still replaced by a rename. A converged file in `/tmp` plans
  as unchanged and audits as compliant again. Directories that others can write
  without the sticky bit, shared directories owned by another account, and
  shared directories inside another account's tree stay refused. Below a
  directory of another account in `/tmp` (for example `/tmp/alice/file`) the
  operations still run as that account, but only when the recipe sets `owner`
  (to that account): any local account can make `/tmp/app` before the recipe's
  author does, and a `file`, `template` or `directory` there that would be
  created, replaced or changed without an `owner` is refused in `plan` and
  `apply` (before anything is written, even when the entry exists), because
  what Sinter wrote would belong to that account, which could read it and
  replace it. An `owner` of anyone else is refused too. A directory made by a
  `directory` resource (root's), a root-owned directory such as `/opt/app`, and
  `/home/<user>` are not affected; neither are links and `state: absent`
  (no content, no owner). A refusal for a `sensitive` resource names no path and
  no uid. What plan and audit report about such
  an entry is the metadata the check itself saw (no second look that another
  account could have changed), and apply confirms the entry is the observed
  object before it changes or removes it. A `backup` of a directory directly in
  a shared directory is refused (the recursive copy would read what other
  accounts put there); files and links there, and directories elsewhere, are
  backed up as before.

### Fixed

- **Packages signed with a key that is not installed no longer fail the
  payload check.** The `rpm -qp` query that identifies a downloaded package
  (name, version, architecture) now runs with `--nosignature`. Before, rpm's
  `NOKEY` warning on stderr (a payload from a CentOS SIG, RDO or another
  third-party repository whose key is not in the rpm database) made the stderr
  guard refuse the whole transaction. Only the identity query changed:
  whether a signature is trusted is still decided by dnf (`gpgcheck`) and the
  payload digest.

- **dnf install tables with a wrapped long package name are parsed.** dnf puts
  a name that is wider than its column on a line of its own and the remaining
  columns, indented, on the next. Sinter now joins a lone name token with the
  following indented line of 4 or 5 columns into one row, which goes through
  the same validation as any other row; anything else still fails closed.
  Before, such a transaction (for example `openstack-neutron-periodic-workers`)
  stopped with `cannot establish the install transaction set`.

- **Package install works again on hosts whose dnf cache contains downloaded
  packages, and no longer touches the live cache.** A metadata snapshot made
  from the live dnf cache copied every `.rpm` already lying in the cache, and
  the payload check then treated those files as unexpected downloads, so the
  install failed closed on hosts with cached packages — for example right
  after a kernel update. The copied payload is now removed from the private
  snapshot in checked batches of at most 128 operands before the download
  step, and the snapshot payload parser accepts only `.rpm` paths recorded
  inside the private snapshot, so the live cache stays out of the removal
  path. Snapshot-scoped dnf calls now run with
  `--disableplugin=generate_completion_cache`: that plugin writes
  `/var/cache/dnf/packages.db` even under a private cachedir, which changed
  the live cache during an install. Other plugins keep running, a host
  without the plugin still works (the exact one-line warning is tolerated),
  and an unchanged live cache is a hard requirement again on every target.

- **`plan` no longer fails a recipe that `apply` accepts when an account is
  created by a resource that simply runs earlier (F-3).** A `file`, `directory`
  or `template` whose `owner`/`group`, and a `user` whose `group`/`groups`, name
  an account created by a `user`/`group` resource that comes earlier in the
  execution order was a plan error (rc 4) unless the creator was listed in
  `depends_on`, while `apply` succeeded. `plan` now defers such a resource
  (unknown until apply), as it does for a listed dependency. Nothing else
  changes: no dependency is added, the execution order and the blocking and
  fail-fast rules are as before, and a creator that runs later, is `absent`,
  is skipped by a false `when` or is blocked by a skipped dependency still
  leaves the plan error (and `apply` fails
  the same way). A `user` without `group` whose same-named group certainly runs
  earlier is now refused in `plan`, as `apply` refuses it.
- **A new link is created with `ln -sT`.** A directory symlink that someone had
  put at the link path no longer makes the link appear inside the directory it
  points to; an existing name is an error.
- **A root login needs no `sudo`.** When the target user is already root
  (effective UID 0 on the target), Sinter runs target operations directly, with
  or without `--sudo`: no `sudo` executable is needed, and the environment and
  working directory contract is the same as under `--sudo`. `--sudo` stays
  accepted and changes nothing else; the backup store location still follows
  the flag.
- **`password_hash` follows the effective privilege.** A `user` resource with
  `password_hash` is accepted for a root login as well as with `--sudo`, and
  refused for a non-root user without `--sudo`, as before.
- **A failing `sudo -n` is no longer reported as a non-Linux target.** The
  connect error now says which it is: sudo not installed, a password required,
  sudoers refusing the user, or a cause that was not identified. A cause is
  named only when sudo's own sentence names it; otherwise one read check runs
  without sudo, only on that failure path, to tell a sudo failure from an
  unreadable `/etc/os-release`. What a command printed is never copied into the
  message. A target whose `/etc/os-release` is unreadable is still reported as
  a non-Linux target.
- **`--sudo` asks sudo for root explicitly.** Commands are sent as
  `sudo -n -u root -- …`, over SSH and locally. Before, they were sent as
  `sudo -n -- …`, which sudo runs as the sudoers `runas_default` user: root
  unless a site sets another user, while Sinter treated the run as root. Now
  sudo runs the command as root or refuses it; a refusal of the first command
  is reported at connect. A rule that allows root for some commands only is
  refused at connect when it does not cover that first command, and otherwise
  makes a later command fail like any other command failure. Sinter still does
  not measure the uid of a wrapped command; it relies on sudo honouring
  `-u root`. No command is added, and a root login and a run without `--sudo`
  are unchanged; a root login needs no sudo. For a user who goes through sudo,
  the sudoers rule must allow running commands as root: `(root)`, `(ALL)`,
  `(ALL:ALL)` or `(#0)`, or no Runas_Spec when `runas_default` is root (its
  default). With NOPASSWD, `targetpw` and `rootpw` were checked only in
  `(ALL) NOPASSWD: ALL`, on sudo 1.9 and sudo-rs: commands still ran as root
  with either set.
  **Compatibility:** this matters only where sudoers sets `runas_default` to
  another user (sudo 1.9; sudo-rs has no `runas_default`). A rule that allows
  root, such as `(ALL) NOPASSWD: ALL`, is not refused: commands now run as root
  instead of as that user. The old wrapper ran them as that user, so they
  failed wherever that user could not enter `/root`, Sinter's default working
  directory under `--sudo`. A rule that allows only that user, or has no
  Runas_Spec, is now refused at connect and nothing is applied. sudo 1.9 words
  every such refusal as "a password is required" (it does the same for a user
  with no rule), so Sinter's connect error mentions a password although the
  rule has NOPASSWD. sudo-rs, which has no `runas_default`, words a rule that
  allows another user only as a refusal, and the error then says that sudoers
  does not allow the user. Allow root in the rule.

### Changed

- **A managed path is observed only through a parent path the trust check
  accepted (`plan`, `apply` and `audit`).** The parent walk now comes first and
  `stat`, link target and content digest of the path are read only after it;
  inside another account's directory they are read as that account. A planted
  symlink in a directory another account controls can no longer make root look
  at a file only root can read, and nothing of such a file (mode, owner, size,
  link text, whether a digest matched) can reach the output. `audit` reports
  an observation error, never drift, for a path whose parent is refused. A path
  below a parent that does not exist yet still plans as a creation. A refused
  parent is now reported even for a resource that would have been unchanged.
  Cost: one walk (a batched `stat` and `getfattr`) per directory of managed
  paths in `plan` and `audit`, and one more walk per changed path in `apply`.
- `plan` adds a `needs root: …` note (in the existing `notes`) to a package,
  user or group change, and to creating, replacing or removing an entry in a
  directory the target user cannot write, when the target user is not root and
  `--sudo` was not given. Information only: no new status, field, exit code or
  command.
- With `--sudo` over SSH, connecting costs one more command (`id -u`, run
  without sudo) to learn whether the user is root.

- **Staging, publication and cleanup of a file or link are steps of one fixed
  script (FS-2, I4/I5).** The private staging directory beside a file or link
  was reached by separate commands (`mktemp`, `chown`, `chmod`, `dd`, `mv`,
  `rm`, `rmdir`) that each named it again, so an account that can rename
  entries in the parent could redirect a later command (measured on a real
  host: 114 of 1500 runs with separate commands). They are now two calls of one
  constant shell script that is part of the Sinter binary (`stage`, then
  `publish`; `discard` when nothing is published), which opens the directory
  once and keeps working on it. This is a limited exception to the argv-only
  rule: the script is a constant, never built at run time, every value is an
  argument, and its SHA-256 is pinned by a test (DESIGN §20, §23.5). Staging
  and publishing a new file take two target commands instead of seven
  (`mktemp`, `chown`, `chmod` twice, `dd`, `mv`, `rmdir` before; on the
  scripted target, creating a file three directories deep costs 21 commands in
  all, 25 before, including the observation walk described below). As root the
  staging directory is identified by a
  random group it was created with (`setpriv --regid`), so `setpriv` (util-linux)
  is required on the target for a file or link that goes through staging; a
  plain user needs a parent directory nobody else can rename entries in. The
  script needs a POSIX `sh` and GNU-style `stat -c`, `mktemp -d -p`, `mv -T`,
  `ln -T`, `find -P` and `readlink`, and a mounted `/proc` (run against dash and bash with GNU
  coreutils; busybox and uutils coreutils are not tested). The
  empty staging directory is removed by name only in such a directory;
  elsewhere it is left and its path is reported. What is published and what
  became of the staging directory are reported separately: an empty directory
  left behind is a note and the publication stands, a second name of the file
  left behind (or an unknown state) is a failed resource with `change:
  changed` that names the path.
  A publication step that ends with an exit code the script does not define is
  reported as indeterminate (the file may have been published), never as "not
  published"; a failed resource that blocks later ones through fail-fast, or a
  failed dependency, no longer copies its reason into them when it is
  sensitive.
- **A directory with the setgid bit refuses the staging of a file or link.** A
  directory made in it would inherit its group, so Sinter could not prove it is
  its own. The resource fails before anything is written (`change: none`) and
  names the reason. Nothing else changes for setgid directories: directories,
  links that are new, metadata-only changes and removals there are managed as
  before. Remove the setgid bit, or manage the file below another directory.

### Known limitations

- **A failed apply drops pending handler notifications.** Handlers run only
  after every resource has succeeded; if an apply fails after a resource already
  changed a file that notifies a handler, the handler does not run and the next
  apply, finding the file correct, notifies nobody. Restart or reload the
  affected services by hand after a failed apply.
- **`package` cannot install from a `file://` repository.** dnf uses such a
  repository in place and its payloads are not in the download snapshot, so the
  install fails with `expected payload missing from snapshot`. Serve the
  repository over HTTP(S).

## [1.3.0] - 2026-10-11

Progress output for `plan`, `apply` and `audit`, on standard error only.
Progress changes no recipe, command line, `--format json` document, standard
output, exit code or output of a non-interactive run unless `SINTER_PROGRESS` is
set. Separately, `plan` now reports refusals that `apply` would make, and
validation refuses Jinja template tags (see Changed), and dnf packages whose
version contains `~` or `^` can be installed (see Fixed).

### Added

- **Transient progress line on interactive terminals.** When stderr is a
  terminal, `TERM` is not `dumb` and the output format is text, `plan`, `apply`
  and `audit` show one line that names the stage, the count of finished items
  (`17/42`, never a percentage or an estimate), the resource type and `id` in
  flight, and, after a quiet spell, the time since Sinter last moved on to a new
  item. The line is erased when the run ends, so the output that remains is what
  it was without progress.
- **Opt-in persistent progress lines: `SINTER_PROGRESS=plain`.** Writes
  `progress: ...` lines to stderr for logs and CI: run, stage and count
  milestones, and heartbeat lines (`30s since last progress`) after 30 seconds of
  silence, backing off to one per 300 seconds. The number of lines depends on the
  stages and on waiting time, not on the number of resources. It applies on a
  terminal too, where it replaces the transient line, and even with
  `TERM=dumb`. Only the exact value `plain` has an effect; any other value is
  ignored. There is no command-line flag or configuration setting.
- **No progress where it could interfere.** `--format json` never produces
  progress on any stream, and neither does a recipe that references an encrypted
  secret, whatever `SINTER_PROGRESS` says. By default a non-terminal stderr gets
  no progress, so scripted and CI output is byte-for-byte unchanged.
- Progress contains only the stage, counts, the resource type and `id` of the
  item and fixed outcome words: no host, address, user, command, file content,
  diff, secret reference or error text. Progress text is informational and, like
  other stderr text, not part of the stable 1.x interface. See
  [Progress output](https://sinter.fulltrust.co.jp/en/reference/cli/#progress-output).

### Changed

- **`plan` reports what `apply` would refuse.** For a `file`, `directory`,
  `link` or `template` change, `plan` now runs the same read-only checks as
  `apply`: the parent path check (an ancestor owned by another user, writable by
  group or other, a symlink, an ACL, or missing), the security metadata check of
  a file whose content is replaced, and, for `directory` with `state: absent`,
  whether the directory is empty. When no earlier change in the run can affect
  the path, a refusal is a plan error (exit 4) with `apply`'s reason; previously
  `plan` showed a change and `apply` failed. When an earlier change can (a
  directory this run creates, a package, a command), the change is shown with a
  note (`--verbose`, JSON `notes`) and `apply` decides. `plan` still changes
  nothing. Plans of a `directory` with `state: absent` run one more read-only
  command (`find <dir> -mindepth 1 -maxdepth 1 -print -quit`).
  A recipe with `backup:` paths also counts the backup store directory that
  `apply` creates first (`/var/lib/sinter[/backups]` with `--sudo`,
  `~/.sinter[/backups]` otherwise) as such an earlier change, and `plan` reads
  that directory (one `stat`) to see whether it exists.
  A `command` skipped because its `creates`/`removes` guard holds is treated the
  same way when an earlier change can flip the guard, including a guard whose
  path has a symlinked ancestor (observed through the symlink, so a lexical
  comparison cannot tell).
- **Parent path refusals say what to do**, for example: with `--sudo` only
  root-owned parents are trusted, so connect as that user without `--sudo` or
  use a root-owned location such as `/opt` or `/srv`.
- **Jinja tags in a template are an error.** Templates render only
  `{{ expression }}`. A `{% ... %}` statement or `{# ... #}` comment tag used to
  be written to the target unchanged; `validate`, `plan` and `apply` now refuse
  it (exit 2) and name the resource, the source file, and the line and column.
  Write `{{ "{%" }}` for a literal `{%`. Only an opener followed by its own
  closer is a tag; an opener with no closer (such as an Elixir `{%{...}`), a
  closer written inside `{{ ... }}`, and a `{#` right after `$` (shell
  `${#var}`) are plain text and are published as written.

### Fixed

- **dnf packages whose version or release contains `~` or `^`** (rpm pre-release
  and snapshot versions, such as `1.0~rc1`) can be installed. The transaction
  used to be refused as uninterpretable. Other characters outside rpm version
  text are still refused.

### Notes

- If Sinter is interrupted or stops because of an internal error, the plain
  progress stream ends without a closing `run: ... completed` or `failed` line.
- A stalled terminal cannot change a run's exit code; at the end of each
  progress scope (each execution that runs, and target resolution in an
  inventory run or a bundle run with `--host`) Sinter waits at most half a
  second for the progress writer. The wait applies to each scope, not to the run
  as a whole.

## [1.2.0] - 2026-10-06

Local account management (`group` and `user` resources), encrypted secrets, and
fewer remote commands per run on some targets. Recipes, command lines and
`--format json` documents that do not use the new features are unchanged: the
additions are new resource types, a new command group (`sinter secrets`), new
optional fields, and internal changes to how a run observes the target. This
release is a new capability release, not only a performance release.

### Added

- `group` and `user` resource types for **local** Linux accounts.
  - `group`: `name`, `state` (`present`/`absent`, default `present`), `gid`,
    `system` (create-time only).
  - `user`: `name`, `state`, `uid`, `group` (primary, by name), `groups`
    (supplementary, by name, **additive**), `shell`, `home` (record only),
    `create_home` and `system` (create-time only).
  - Only declared dimensions are managed and audited. Observation uses
    `getent -s files`; an account that only another identity source (NSS)
    provides is an error, never a create. Every command is a fixed executable
    with explicit argv (`groupadd`, `groupdel`, `useradd`, `usermod`,
    `userdel`), never a shell.
  - An existing account is never renumbered (a `uid`/`gid` mismatch is
    refused in `plan`/`apply` and reported as `DRIFT` by `audit`) or renamed,
    and its home is never moved. Supplementary membership is never removed.
    `absent` runs `userdel`/`groupdel` without `-r`/`-f`; the home directory
    and mail spool are kept. Refused for root/uid 0, the account this run
    executes as, the session account, and a group that is some user's primary
    group.
  - Dependencies stay explicit. In `plan`, a `user` whose group is created by a
    `group` listed in its `depends_on`, and a `file`/`directory`/`template`
    whose `owner`/`group` names an account created by a `user`/`group` listed
    in its `depends_on`, are deferred (unknown until apply) instead of failing
    the plan. Without `depends_on` the plan error for an unknown account is
    unchanged.
  - Unit tests use a scripted fake target. A real-host `group` → `user` →
    `directory` → `file` lifecycle scenario (create, converge, update, drift and
    audit, refusals, removal) on the eight supported targets is part of the
    v1.2.0 release acceptance; its result is recorded in the acceptance
    evidence published with the release.

- `sinter secrets encrypt | decrypt | list`: encrypt and
  decrypt secret files in the standard age format, built on the encrypted-secret
  core. The command itself works on files; recipes use secrets through the
  entries below (`file.content`, `user.password_hash`, `list --recipe`), and
  MCP never does: MCP manifest tools refuse secret references.
  - `encrypt` takes recipients (`-r`, or the nearest `recipients.txt` up to the
    repository root) or a passphrase (`--passphrase`, terminal only, echo off);
    input is opaque bytes up to 16 MiB; the output is written atomically
    (0600, synced), never replaces an existing file silently (`--force` replaces
    only an age file) and never writes through a symbolic link; the original is
    never changed or deleted.
  - `decrypt` writes plaintext to stdout only and refuses a terminal. Identities
    are found in this order: `--identity`, `SINTER_IDENTITY` (a path), the
    default `~/.config/sinter/identity` (outside any repository), then a
    passphrase-protected `identity.age` in the repository (explicit opt-in; a
    plaintext identity is never discovered in a repository). Plaintext identities
    must be mode 0600 and owned by the user.
  - `list` derives status, method and recipient count from age headers; it
    decrypts nothing.
  - Passphrases are accepted only on the terminal: never from argv, the
    environment or stdin. Automation uses recipients and identities.

- `file.content: { secret: <path> }`: a `file` resource can
  take its bytes from an encrypted secret (age). The reference is a static path
  relative to the recipe that names it (no absolute path, `..`, interpolation or
  symbolic link). `validate` checks the reference and that an age file is there,
  and never decrypts; `plan`, `apply` and `audit` decrypt through the same
  identity discovery as `sinter secrets decrypt` without `--identity` (on
  plan/apply/audit `--identity` stays the SSH key): `SINTER_IDENTITY`, the
  default identity, then a passphrase-protected repository `identity.age`.
  - A resource that holds a secret is always sensitive (redacted diff, 0600
    default, redacted report text). An unavailable key fails that resource in
    `plan` and `apply` and is `ERROR` in `audit` (when the target file exists),
    never `COMPLIANT`; the cause is printed once on standard error.
  - Content is exact bytes, published through the unchanged file pipeline; the
    plaintext is held in buffers Sinter zeroizes, never printed, and
    `ExecRequest` standard input is zeroized when the request is dropped.
  - MCP manifest tools refuse `content: { secret: … }`.
  - Real-Linux acceptance of the secrets features on all eight supported
    targets was completed on 2026-10-04 on a pre-release build, not on the
    v1.2.0 release artifact; see
    [Supported Platforms](https://sinter.fulltrust.co.jp/en/compatibility/platforms/#real-host-acceptance-of-the-unreleased-secrets-features).

- `sinter secrets list --recipe FILE` (repeatable): adds
  what the recipes you name say about the listed secrets, and still never
  decrypts, prompts or looks for an identity.
  - Each recipe (or bundle) is loaded by the `validate` loader; only the state
    of the referenced file is observed instead of required. Output adds
    `referenced_by` (`type:id` and the recipe argument as written), the
    `missing` status (a valid reference whose file is absent; exit 0, while
    `validate` still rejects it) and a "not referenced by the N recipe(s) given"
    conclusion that is withheld unless every recipe loaded, the file is a parsed
    age file whose identity could be matched (device and inode), and it is not a
    possible `identity.age`. Links, directories, unreadable and non-age
    references are never called `missing`.
  - Any recipe that fails to load makes the command exit 2 with every failing
    recipe named on standard error and nothing on standard output. Without
    `--recipe` the output is exactly as before.
  - Also in this change: a canary-in-all-outputs test suite across the secrets
    surfaces, `Debug` hygiene tests for secret carriers, and threat-model tests.

- `user.password_hash: { secret: <path> }`: set a local
  user's password from a pre-generated hash kept as an encrypted secret. There
  is no plaintext `password` field.
  - The secret is one `$y$` (yescrypt) or `$6$` (sha512crypt) hash; anything
    else is refused without echoing it; `$y$` is refused on RHEL-family 9.
  - Applied with `sudo -n /usr/sbin/chpasswd -e` reading `name:hash` on standard
    input (never argv, never `usermod -p`), only on a mismatch. The stored field
    is read with `getent -s files shadow` under sudo and compared in memory; a
    leading `!` is ignored, and an account locked with a different hash is
    refused rather than silently unlocked.
  - Always sensitive; `--sudo` is required (plan, apply and audit error without
    it, never "no change"); `validate` never decrypts; audit names each
    drifting dimension of the user but shows both sides of every one as
    `[redacted]` (the whole resource is sensitive); MCP manifest tools refuse
    the reference.
  - Real-host acceptance on all eight supported targets was completed on
    2026-10-04 on a pre-release build, not on the v1.2.0 release artifact,
    including `sudo-rs` on Ubuntu 26.04 and the `$y$` refusal on
    RHEL-family 9; see
    [Supported Platforms](https://sinter.fulltrust.co.jp/en/compatibility/platforms/#real-host-acceptance-of-the-unreleased-secrets-features).
  - Not yet: a lock field, `on_create` mode.

- New dependencies: `age` 0.12.1 (exact pin, default features off: standard age
  format only, no plugins) and `zeroize`, with their transitive crates.

### Changed

- Fewer remote commands per run in two situations. Both are internal: output,
  `--format json` documents and the safety checks are unchanged, apart from the
  refusal wording noted below. Remote commands are also counted internally for
  tests and measurement (program name, resource-type label, duration and
  outcome; never arguments, environment, input or output; the program name is
  `[redacted]` for a sensitive request); the counts are never printed or sent
  anywhere.
  - Repeated lookups of the same owner, group or primary group within one run
    on one target are answered once and reused until the run changes the
    target (any command, file, directory, link or account change clears them).
    A lookup for a sensitive resource is never reused, and only a numeric id is
    ever kept.
  - On targets that do not have `getfacl` (in pre-release testing on real hosts:
    Ubuntu 24.04 and 26.04, and Rocky Linux, RHEL and AlmaLinux 10), the trusted-parent check
    before a write observes every ancestor directory with one `stat` command
    and, only when every ancestor passes that check, one `getfattr` command,
    instead of separate commands for each ancestor. Every trusted-parent check
    is a fresh observation (nothing is carried from one check to the next), a
    failed `stat` check ends the walk before `getfattr` is run, and a dispatched
    batch is never retried through the per-ancestor path. Targets that have `getfacl` (Rocky Linux,
    RHEL and AlmaLinux 9) keep the per-ancestor check, unchanged. A path whose
    batch command would be unusually long, or that contains control characters other
    than tab and newline, also uses the per-ancestor check, decided before anything is sent.
    Example, measured on real hosts without `getfacl` with a pre-release
    build: applying three resources
    (a new file, a new directory and a replaced file) under a seven-directory
    path took 149–150 remote commands before and 65–66 after; the trusted-parent
    checks alone went from 98 to 14 commands. These are command counts, not
    timings. For a missing ancestor directory the refusal message says that
    `stat` failed and a parent directory may be missing or inaccessible,
    instead of naming the missing ancestor; the operation is refused either
    way.

### Documentation

- English and Japanese reference pages for the `group` and `user` resources and
  for `sinter secrets`, the secrets sections of the `file` and `user` pages,
  the CLI, MCP and recipe-format references, and a Supported Platforms section
  recording the pre-release real-host acceptance of the secrets features.

## [1.1.3] - 2026-10-03

systemd manager synchronization and a service-stop fix. There is no new resource
type, handler action, recipe option or command-line flag; `--format json`
documents gain one additive key.

### Changed

- systemd manager synchronization. Sinter now runs `systemctl daemon-reload`
  itself when a `file`, `template` or `link` resource really changes systemd
  manager input (a unit file, a drop-in, an alias/mask/`.wants` link, or
  `system.conf` and its drop-ins) or when a fresh observation reports
  `NeedDaemonReload=yes`: before a `service` resource decides, before each
  notified handler runs, and at the end of a successful apply. A `service`
  or handler decision is always made on a fresh observation of the unit taken
  after the manager has been synchronized. The final reload at the end of an
  apply has no `service` or handler consumer, but it re-observes the managed
  units it identified; only a manager-only flush with no corresponding
  identifiable unit reports unit verification as not applicable. This is not
  a proof of global systemd consistency. `plan` and `audit` never reload, and
  an unchanged second apply performs none. A manual `daemon-reload` command
  resource is normally no longer needed. There is no new resource type,
  handler action or recipe option.
- Service observation now requests four properties
  (`LoadState,ActiveState,UnitFileState,NeedDaemonReload`) and rejects an
  answer that is missing, duplicating or malforming any of them. `audit`
  gains an independent `manager_reload` drift dimension.
- `--format json` plan/apply documents gain an additive top-level
  `manager_reloads` array. Existing keys and value sets are unchanged. The
  text output and the MCP plan tools report the reloads in the same way. A
  `plan` is still read-only: a `service` that depends on a pending manager
  input is reported as unknown (deferred until apply) instead of unchanged.
- Scope: the synchronization covers the system manager only (not
  `systemctl --user`), is local to one run, and keeps no persistent journal,
  rollback or retry. A reload that fails is reported as a failure, and the
  dependent `service` or handler does nothing.

### Fixed

- A `service` with `state: stopped` no longer fails after a successful stop of
  a unit that systemd has already unloaded (a running unit that is neither
  enabled nor referenced by another unit). `systemctl reset-failed` answering
  "Unit … not loaded." is accepted only when a fresh observation then shows the
  unit inactive; every other `reset-failed` failure is still a failure. A
  unit that is missing is still not treated as stopped.

### Documentation

- English and Japanese pages for the `service`, `file`, `template` and `link`
  resources, the execution model, the CLI and MCP references and
  troubleshooting describe the manager synchronization, its `plan` and
  `audit` behavior, its failure modes and its limits, with a unit → service →
  handler recipe example.

### Contributors

- [hagix9](https://github.com/hagix9)

## [1.1.2] - 2026-09-30

SSH security hardening, plus a stricter release validation gate. The only
change to the `sinter` runtime is the SSH algorithm policy below. Recipes,
command lines, and `--format json` documents are unchanged.

### Security

- SSH connections negotiate only modern algorithms. Key exchange, host key,
  cipher and MAC negotiation are restricted to explicit allowlists:
  curve25519, ECDH and SHA-2 Diffie-Hellman key exchange (group exchange
  with at least 2048-bit groups); Ed25519, ECDSA and RSA host keys with
  SHA-2 signatures; ChaCha20-Poly1305, AES-GCM and AES-CTR; HMAC-SHA2.
  The legacy fallbacks that the bundled libssh2 offered by default can no
  longer be negotiated: 1024-bit and SHA-1 key exchange, SHA-1 `ssh-rsa`
  host key signatures, CBC, RC4, Blowfish, CAST and 3DES ciphers, and MD5,
  SHA-1 and RIPEMD-160 MACs. Host certificate key types are no longer
  offered either, because `known_hosts` verification cannot validate them.
  There is no option to re-enable any of this. A server that offers only
  legacy algorithms is refused at the handshake (`Unable to exchange
  encryption keys`); current OpenSSH releases offer the allowed algorithms
  by default. RSA host keys keep working through `rsa-sha2-256` and
  `rsa-sha2-512`, and host key types already recorded in `known_hosts` are
  still tried first. The policy is installed before every handshake, and a
  failure to install it fails the connection.
- The public Gateway (`gateway/`, deployed separately and not part of the
  release artifact) validates JWTs with `jsonwebtoken` 10 (`aws_lc_rs`
  backend), with regression tests for `nbf` handling and the 2048-bit RSA
  key floor.

### Release validation

- The Linux validation gate runs the root test suite as `env
  SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked
  --all-targets --all-features`, and the acceptance checker requires exactly
  that command for every release after v1.1.1. In strict mode a test whose
  prerequisite is missing fails instead of being skipped and counted as
  passed; strict mode now also covers the throwaway-`sshd` suites and the
  extended-attribute and `script(1)` tests, which used to skip silently. The
  gate host is documented as Ubuntu 24.04 x86_64 with its prerequisites.
- The checker derives the root test harnesses and Linux-only suites from the
  candidate commit itself and requires the gate log to show every harness
  passing, adding up to the recorded counts, instead of trusting
  operator-supplied lists.
- Integration tests now prove the state they depend on before running:
  fixture setup steps that could fail silently (unit removal, private
  directory creation, seeded file contents, extended-attribute setup) are
  checked, and regression tests cover each.
- Per-commit CI builds (but does not run) the root test binaries and runs the
  gateway, installer and checker tests; a separate workflow scans
  dependencies for known advisories. The privileged root suite runs only in
  the release gate.

### Documentation

- Added `SECURITY.md` (private vulnerability reporting) and a contributing
  guide, and linked them from the README.

## [1.1.1] - 2026-09-29

Fail-closed validation fixes. Valid recipes, command lines, and `--format
json` documents are unchanged; recipes that could never run correctly are
now rejected by `validate` (exit 2) before anything connects, or fail
before any change is made.

### Fixed

- A `template` whose `state` resolved to a value other than `present` or
  `absent` was written as if it were `present`. It now fails before
  anything is observed or changed: `plan` exits 4 and `apply` reports the
  resource as failed.
- A `link` `state` other than `present` or `absent` was applied as
  `present`. It is now rejected.
- `validate` now rejects: a `file`, `directory`, `link`, or `template`
  `state` other than `present` or `absent`; a `link` whose `state` is
  `present` (or omitted) without a `target`; a literal string as a
  `service` `enabled` value; and a handler with an empty `service`.
  Previously these were accepted and failed only when the resource ran. An
  interpolated value is still checked when it is resolved.
- Mutating `systemctl` calls (`start`, `stop`, `enable`, `disable`,
  `reset-failed`, and handler `restart`/`reload`) now pass the unit name
  after `--`, as service observation already did, so a unit name beginning
  with `-` can never be read as a `systemctl` option.
- Documentation: corrected stale statements (the current release in
  `llms.txt`, the `validate` summary in the CLI reference, the WebMCP page's
  description of Sinter's own MCP server, hashed `known_hosts` and inventory
  on the supported-platforms page, `link` `target` requiredness in the
  resource metadata, and the agent skill's top-level recipe fields and
  target-option defaults) and four GitHub links missing the repository
  name.

## [1.1.0] - 2026-09-28

A small, fail-closed foundation for managing several hosts, plus SSH that
follows the operator's OpenSSH setup. Existing single-host command lines,
recipes, and `--format json` documents are unchanged.

### Added

- Inventory (`--inventory <file>`, alias `--hosts`): hosts and flat host
  groups in YAML or TOML. A host in the inventory is never a target by
  itself.
- Recipe `targets` (`hosts` / `groups`, union). With `--inventory`, a recipe
  without `targets`, an unknown host or group name, or a selection of zero
  hosts is an error before anything connects. Plan/apply/audit print the
  target resolution (MATCH/SKIP per host).
- Recipe bundles (`version: 1`, `recipes: [...]`): several recipes in one
  invocation, each resolved against its own `targets`; no nesting.
- Multi-host execution: (recipe, host) pairs run one at a time; `plan` and
  `audit` visit every selected host, `apply` stops at the first execution
  that exits non-zero (later executions are `not_run`); the
  exit code is the most severe execution code, so a partial failure is never
  0. JSON output is one document per invocation.
- Recipe `backup.paths`: copied on each selected target before `apply`
  changes anything (`~/.sinter/backups/<run-id>/` or, with `--sudo`,
  `/var/lib/sinter/backups/<run-id>/`), preserving mode, ACLs, ownership and
  timestamps. A failed backup stops the apply before any resource runs.
  Backups are not a rollback.
- OpenSSH client configuration inheritance for `--host` and inventory hosts
  through `ssh -G`: HostName, User, Port, IdentityFile, IdentitiesOnly,
  IdentityAgent, HostKeyAlias, UserKnownHostsFile. `--no-ssh-config`
  disables it. ProxyJump/ProxyCommand fail closed.
- Structured multi-host evidence: with `--inventory` or a bundle, `--format
  json` prints one document per invocation with the target resolution
  (selected/excluded hosts and why) and, per execution, the recipe, the
  target identity (inventory name, address, port, user), status, exit code,
  the single-target document or error, and a backup record (`planned`,
  `completed`, `failed`, `not_started`, `not_run`, or `null`). File content
  never appears in it. Single-target documents are unchanged.
- Colored status words on terminals only (respects `NO_COLOR`, `TERM=dumb`;
  never in pipes or JSON).

### Changed

- `validate` accepts every target option (`--host`, `--inventory`, SSH
  options) and ignores it; it reads no inventory, key or known_hosts file.
  Unknown options are still rejected.
- `--port` no longer defaults to 22 on the command line; the default comes
  from the inventory or OpenSSH configuration, then 22.
- Default identity files are `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa`
  (`id_ecdsa` was not tried before).
- SSH authentication failures now say what was tried (agent, key files) and
  that passphrase-protected keys need ssh-agent.

### Fixed

- A host enrolled in `known_hosts` with only its Ed25519 or RSA key was
  refused as a "host key mismatch" when the server also offered ECDSA:
  known key types are now negotiated first.
- Hashed (`|1|...`) `known_hosts` entries are supported.
- Keys on `@revoked` lines in `known_hosts` are refused (they were ignored).
- Landing page: on narrow screens the audit pulse of the architecture
  diagram moved sideways across the vertical SSH line; it now travels along
  it like the other pulses.

### Not included

ProxyJump/ProxyCommand (such hosts fail closed), dynamic inventory, nested
groups, host or group variables, host patterns, parallel execution,
rollback or restore, and backup retention are not part of this release.

## [1.0.0] - 2026-09-27

First stable release. It declares the 1.x compatibility contract for the
`--format json` output and puts every release from here on behind a
mandatory Linux validation gate and published, independently verifiable
acceptance evidence. The `sinter` source is unchanged from 0.5.1 apart from
the version; configuration management behavior is unchanged.

### Added

- Documented the v1 machine-readable output contract for `--format json` on
  `validate`, `plan`, `apply`, and `audit`, with 1.x compatibility rules, and
  added contract tests for it. Output is unchanged.
- Acceptance evidence retention for v1.0.0 candidates onward
  (`release/ACCEPTANCE_EVIDENCE.md`): an Evidence Manifest, a published
  evidence bundle, acceptance checksums, and a checker
  (`release/check_acceptance_manifest.py`) with offline threat-model tests
  (`release/tests/`). The checker verifies the bundle archive in memory
  (containment, completeness, no links or special files), the artifact and
  executable hashes, the acceptance checksums, all eight required targets,
  the Linux validation gate record, and a sensitive-data scan.
- `RELEASE.md` is now a single ordered release state machine: source
  candidate, metadata, source validation, a mandatory Linux x86_64
  validation gate, one build and freeze, acceptance of that exact artifact,
  evidence and checker, human review, then tag and publish, with explicit
  invalidation rules.

### Fixed

- Documentation now attributes the current support claim to the v0.5.1
  release artifact (eight hosts, 344 checks passed, 0 failed); the v0.4.1
  acceptance is kept as history.
- The documentation site no longer defines each legacy redirect twice, which
  removes the route-collision warnings from the docs build. The generated
  site is unchanged.

## [0.5.1] - 2026-09-27

MCP tool annotations for the read-only `sinter mcp` interface, plus ChatGPT
Plugin documentation and public Gateway operator tooling. No change to
configuration management behavior.

### Added

- MCP tool annotations: every `sinter mcp` tool now declares
  `readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`,
  making the existing read-only guarantee explicit to MCP clients (required
  for ChatGPT plugin directory review). Tool behavior is unchanged.
- Documentation: ChatGPT Plugin guide (English and Japanese) covering the
  public Gateway / `sinter-bridge` architecture, setup, troubleshooting, and
  security/privacy, plus a README section.
- Gateway operator onboarding: `gateway/scripts/sinter-gw-admin` wraps the
  existing `sinter-gateway` operator CLI with account validation, an
  existing-controller pre-check, confirmation, `--dry-run`, and read-only
  `list`/`status`; `gateway/scripts/sinter-gw-admin-selftest` checks the
  issue → register → revoke path against a throwaway local Gateway;
  `gateway/docs/OPERATOR_ONBOARDING.md` is the operator runbook.
- `gateway/contrib/systemd/`: user unit and environment template for running
  `sinter-bridge` on Linux.

### Fixed

- `gateway/docs/PRODUCTION_DEPLOYMENT.md`: the bridge bootstrap ran
  `sinter-bridge register` twice; the first run consumed the single-use
  registration token. It now runs once and writes the credential file.

### Changed

- Gateway operator docs: administrative SSH to the Gateway host goes through
  IAP (`gcloud compute ssh --tunnel-through-iap`); the onboarding example sets
  `SINTER_GW_ADMIN_GCE_IAP=1`, and the break-glass path is documented.

## [0.5.0] - 2026-09-22

Core MCP: a read-only Model Context Protocol interface over stdio.

### Added

- `sinter mcp`: a strictly read-only MCP server speaking newline-delimited
  JSON-RPC 2.0 (protocol revision `2025-03-26`) over stdio. It is a thin
  adapter over the authoritative parser, planner, and audit engine — no
  validation or planning rule is reimplemented. stdout carries protocol
  frames only; diagnostics go to stderr.
- Eight read-only tools: `sinter_get_version`, `sinter_classify_platform`,
  `sinter_validate_manifest`, `sinter_inspect_manifest`, `sinter_plan`
  (supplied-facts in-process targets — no SSH), `sinter_list_targets`,
  `sinter_plan_host`, and `sinter_audit_host`. There is intentionally no
  apply, exec, or shell tool, and no mutation capability is exposed.
- Named target profiles via `sinter mcp --targets-file targets.toml`: an
  immutable, startup-loaded registry of administrator-owned SSH profiles.
  MCP callers reference targets by opaque name only — host, port, user,
  known_hosts, identity files, and sudo policy can never be supplied or
  overridden through tool arguments. `sinter_plan_host` and
  `sinter_audit_host` observe real hosts through the production `Mode::Plan`
  and `run_audit` paths; strict `known_hosts` verification and the existing
  bounded SSH behavior are unchanged.

### Security

- Read-only is enforced structurally, not by convention: host tools run on a
  `Mode::Plan` `TargetFs` that cannot produce a mutation permit, and
  `run_audit` independently refuses any mutation-capable engine. Command
  resources are never executed and audit as `NOT_AUDITABLE`.
- MCP manifests accept inline content only. `include:` and `source:` are
  rejected on the parsed structure before loading, so an MCP manifest grants
  no controller-local filesystem read authority. Staging uses a private
  0700 directory and a `create_new` 0600 manifest file.
- Profile internals (host, user, key paths) and staged paths are redacted
  from tool-facing diagnostics; host-plan file/template content diffs are
  always redacted regardless of manifest sensitivity flags.

### Changed

- Remote `systemctl show` observation now terminates option parsing with
  `--` before the unit name, so a manifest-controlled unit name can never
  be interpreted as a systemctl option.
- The documentation site gained a refreshed landing page, sidebar
  containment fixes, and a README terminal demo.

## [0.4.1] - 2026-09-21

Expanded acceptance-tested Linux x86_64 platform coverage and a more robust
DNF package path.

### Added

- RHEL 9 and RHEL 10 x86_64 as supported, acceptance-tested targets (`dnf`
  backend).
- AlmaLinux 9 and AlmaLinux 10 x86_64 as supported, acceptance-tested
  targets (`dnf` backend).
- DNF transaction-table parsing now accepts the wrapped header DNF emits
  when a repository ID is too long to fit on one line.

### Changed

- RPM payload acquisition now uses the native `dnf`/librepo download
  transport instead of direct URL fetching, so repository authentication —
  including authenticated cloud repository services — works without any
  Sinter-specific credential handling. Each downloaded RPM's identity is
  verified against the frozen transaction set before the final cache-only
  `dnf` install; if completeness or identity cannot be proven, the
  operation fails closed before mutation.

### Acceptance

- Sinter v0.4.1 was acceptance-tested on eight real x86_64 Linux hosts —
  Ubuntu 24.04.5 LTS, Ubuntu 26.04.1 LTS, Rocky Linux 9.8, Rocky Linux
  10.2, RHEL 9.8, RHEL 10.2, AlmaLinux 9.8, and AlmaLinux 10.2 — running
  the same frozen candidate binary and the same logical acceptance
  scenario: 344/344 checks passed, including the previously accepted
  Ubuntu and Rocky targets without regression.

## [0.4.0] - 2026-09-20

Read-only audit workflow, a verified Linux x86_64 installer, and Ubuntu
26.04 coreutils compatibility.

### Added

- `sinter audit <recipe>`: read-only audit mode answering whether the
  target currently matches the recipe. Reports `PASS`/`DRIFT`/
  `NOT_AUDITABLE`/`NOT_APPLICABLE`/`ERROR` per resource — `command`
  resources are always `NOT_AUDITABLE` and never executed, `when`-skipped
  resources are `NOT_APPLICABLE` — with deterministic dependency order,
  text and JSON output, and sensitive-value redaction. Exit codes: 0 when
  clean (non-auditable/skipped resources may still be present), 7 on drift,
  6 when one or more observation errors dominate.
- Hardened remote observation contracts in `src/targetfs.rs`: `stat`
  diagnostics are accepted only on exact program identity, exact quoted
  path, and whole-field message text on a single newline-terminated line
  with empty stdout; truncation, multiline output, wrong errno suffixes,
  and unrelated diagnostics remain ambiguous and fail closed.
- `install.sh`: verified Linux x86_64 installer that selects the latest
  stable GitHub release (or a `SINTER_VERSION` pin), verifies SHA256SUMS
  before extraction, and installs into `$HOME/.local/bin` (or
  `SINTER_INSTALL_DIR`) without sudo — atomically replacing an existing
  user-owned executable and refusing symlinks and non-regular objects.
  Covered by `tests/installer/test_install.py` against a mocked release
  server, including rejection of traversal, `;`, and multiline versions.

### Fixed

- Ubuntu 26.04 Rust coreutils emit errno-suffixed `stat` diagnostics
  (`No such file or directory (os error 2)`); the absence classifier now
  accepts the exact `No such file or directory`/errno-2 and
  `Not a directory`/errno-20 pairs and stays fail-closed for any other
  suffix, message, or shape.
- The installer rejects multiline destination values before any mutation.

### Changed

- Documentation integrates `audit` into the validate → plan → apply →
  audit workflow across README EN/JA and the documentation site, and
  improves first-recipe guidance.

## [0.3.0] - 2026-09-19

Platform extension: Ubuntu 26.04 LTS and Rocky Linux 10 support, plus a
unified Linux x86_64 release artifact.

### Added

- **Ubuntu 26.04 LTS amd64** managed-target support. Detection is unchanged
  in substance: `src/facts.rs` derives the family from `/etc/os-release`
  `ID`/`ID_LIKE` with no version gate, so 26.04 resolves to `debian` and the
  `apt` backend exactly like 24.04. Real-host acceptance on Ubuntu 26.04.1
  x86_64 passed for command, file, template, package, and service resources,
  plan/apply idempotency, and converge-back purge idempotency.
- **Rocky Linux 10 x86_64** managed-target support (family resolves to
  `redhat`, `dnf` backend). The dnf snapshot-install contract built for dnf
  4.14 on Rocky 9 holds unchanged on dnf 4.20 / rpm 4.19, verified by
  on-target output captures (`repolist -v`, `install --assumeno`,
  `repoquery --location`) and a full real-host acceptance matrix on
  Rocky Linux 10.2 x86_64.
- Actionable error when the target lacks `/usr/bin/getfattr`: filesystem
  resources still fail closed (DESIGN §24.4), but the refusal now names the
  missing program and the `attr` package that provides it. Stock Ubuntu
  cloud images ship no `attr` package, so this is a documented target
  prerequisite.
- `tests/platform_next.rs`: backend selection, apt argv, dnf snapshot
  contract, and rpm 4.19 absent-marker classification for the two new
  targets, plus real `/etc/os-release` parser fixtures for both.
- Integration suites are now family- and unit-name-agnostic (they discover
  the controller's `ssh`/`sshd` unit and OS family), so they execute
  truthfully on both Debian- and RHEL-family controllers.

### Changed

- Linux x86_64 release artifacts are unified into one
  `sinter-v${VERSION}-linux-x86_64.tar.gz` built on the oldest supported
  baseline (Rocky Linux 9 x86_64, glibc 2.34) and verified, byte-identical,
  on Ubuntu 24.04, Ubuntu 26.04, Rocky Linux 9, and Rocky Linux 10. The
  previous per-target `ubuntu24.04-amd64` and `rocky9-x86_64` artifacts are
  superseded for future releases; published v0.2.0/v0.2.1 assets are not
  renamed or re-released. See `RELEASE.md` Phase D for the required
  per-target extraction/run verification.

### Validation

- Linux-native `cargo test` executed on Ubuntu 26.04.1 x86_64, Ubuntu 24.04.4
  x86_64, and Rocky Linux 9.8 x86_64, including the previously compile-only
  Linux-gated integration suites and the SSH suite against a real loopback
  target. `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`
  clean.
- Exact-binary experiment: one Rocky-9-built binary (SHA-256
  `af6b3384025c7033b16b26a664e11b73dd527156cd5e1d81d79d835a92f73fc2`)
  executed on all four supported Linux x86_64 platforms with identical
  checksums, `ldd` resolution, and a non-mutating `plan` on each.

- Frozen unified candidate from source `acbca6f8c726b4aed94c0b0b87c8a5506a4795af`
  passed the full four-real-host matrix on Ubuntu 24.04.5 LTS, Ubuntu 26.04.1
  LTS, Rocky Linux 9.8, and Rocky Linux 10.2 (all x86_64), including xattrs,
  applicable SELinux preservation, guard/refusal/redaction, idempotency and
  cleanup. This qualifies the candidate, not an already-published unified asset.

## [0.2.1] - 2026-09-17

Maintenance release adding explicit per-operation environment variables to
package resources.

### Added

- Optional `with.env` maps for package resources. Variables are passed to the
  selected `apt` or `dnf` operation, including privileged execution, without
  changing the host-wide environment.
- Environment variable names are validated and values are handled through the
  existing structured command and sensitive-value redaction paths.

### Validation

- Ubuntu 24.04.4 x86_64 / apt and Rocky Linux 9.8 x86_64 / dnf real-host
  acceptance passed, including plan safety, sudo propagation, idempotency,
  and sensitive-output checks.
- Forced-proxy/Squid connectivity was not part of this release acceptance.

## [0.2.0] - 2026-09-16

Second release of Sinter: RHEL-family platform support while preserving the
v0.1 contract on Ubuntu.

### Added

- RHEL-family platform detection from `/etc/os-release`.
- Rocky Linux 9 x86_64 support (`dnf` package backend, `systemd`).
- DNF package observation, install, and removal through the same
  platform-neutral `type: package` recipe contract; the backend (`apt` or
  `dnf`) is selected from the detected platform.

### Changed / improved

- Package installation on RHEL-family targets runs through a private snapshot
  of the DNF metadata cache: cache-only metadata validation and transaction
  resolution, validated RPM payload prefetch, then the final cache-only `dnf`
  mutation.
- DNF output is parsed under strict per-command grammars compatible with
  native DNF 4.14 streams, including real `repolist -v` preambles, benign
  informational stderr lines, and `--assumeno` transaction trailers.

### Security and safety

- DNF output parsing fails closed on malformed, ambiguous, or unexpected
  output.
- The private metadata snapshot is created with 0700 permissions and removed
  after the operation, including on failure.
- Mutation, cleanup, and verification outcomes are reported truthfully,
  including failure-after-mutation.
- Sensitive and derived-sensitive values remain redacted in output,
  diagnostics, and errors.
- Ubuntu 24.04 LTS behavior is unchanged.

### Supported environment

- Ubuntu 24.04 LTS amd64 — apt, systemd, OpenSSH, `/bin/sh`, passwordless
  `sudo -n` when privilege escalation is required (existing target).
- Rocky Linux 9 x86_64 — dnf, systemd, OpenSSH, `/bin/sh`, passwordless
  `sudo -n` when privilege escalation is required (new in v0.2.0).

Rocky Linux 9 acceptance reference: Rocky Linux 9.8 x86_64, DNF 4.14.0.
Other Rocky 9 minor releases share the same interfaces; 9.8 is the verified
reference.

### Validation

- Rocky Linux 9.8 x86_64 final acceptance: real SSH, `sudo -n`, package
  install/remove/idempotency, file/service/command resources, sensitive-output
  redaction, and failure-truth verification against DNF 4.14.0.
- Automated test suite green; fmt/clippy/diff-check clean.

### Known limitations

- No inventory, roles, plugins, orchestration, or embedded scripting.
- Hashed `known_hosts` entries are not supported.
- Managed hosts require no Sinter agent or runtime.

## [0.1.0] - 2026-09-13

First public release of Sinter.

### Added

- Agentless configuration management over SSH.
- `validate`, `plan`, and `apply` workflows.
- YAML and TOML recipe frontends.
- File, directory, template, link, command, package, and service resources.
- Resource dependencies, loops, variables, and delayed service handlers.
- Idempotent stateful resource management.
- Ubuntu 24.04 LTS amd64 support.
- `apt` package management.
- `systemd` service management.
- OpenSSH transport with strict `known_hosts` verification.
- Non-interactive privilege escalation through `sudo -n`.
- Text and JSON output.
- Sensitive-value redaction.
- Fail-fast execution and explicit failed/indeterminate result reporting.
- Atomic file publication and filesystem parent-path safety checks.

### Security and safety

- Plan mode performs observation only and does not mutate target state.
- Apply re-observes resources immediately before mutation decisions.
- Unknown or changed SSH host keys are rejected.
- Non-default SSH ports require an explicit `[host]:port` identity.
- Unexpected symlinks and unsafe parent paths are rejected.
- Indeterminate mutations are not automatically retried.
- Verification failures are promoted to failed execution where appropriate.

### Supported environment

The v0.1 reference target is:

- Ubuntu 24.04 LTS
- amd64
- OpenSSH
- apt
- systemd
- `/bin/sh`
- passwordless `sudo -n` when privilege escalation is required

### Known limitations

- RHEL-family distributions are not supported in v0.1.
- Hashed `known_hosts` entries are not supported.
- Sinter does not provide inventory, roles, plugins, orchestration, or embedded scripting.
- Managed hosts require no Sinter agent or runtime.
