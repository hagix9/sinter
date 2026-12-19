# Sinter

**English** | [日本語](README.ja.md)

**Documentation:** <https://sinter.fulltrust.co.jp/> ([日本語](https://sinter.fulltrust.co.jp/ja/))

**Small enough to understand, strong enough to trust.**

[![Release](https://img.shields.io/github/v/release/hagix9/sinter?label=release)](https://github.com/hagix9/sinter/releases/latest) [![CI](https://github.com/hagix9/sinter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hagix9/sinter/actions/workflows/ci.yml) [![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/hagix9/sinter?quickstart=1)

Try Sinter v1.20.0 in a disposable Ubuntu container in your browser — nothing to
install locally, no SSH, no servers. See the [start guide](examples/start/README.md).

Sinter is a lightweight, agentless configuration-management tool inspired by Itamae.
It describes and applies operating-system configuration from a single Rust binary
without requiring an agent, Ruby, Python, or a Sinter runtime on the managed host.

<p align="center">
  <img src="assets/demo/sinter-demo.svg" alt="Sinter terminal demo: plan, apply, audit" width="720">
</p>

## Why Sinter?

- **Agentless, single-binary controller**
  Managed hosts do not need a Sinter agent or runtime, nor a Ruby or Python runtime.

- **`plan` means observation only**
  `sinter plan` observes target state without uploading staging data, changing
  permissions or ownership, installing or removing packages, changing services,
  or executing command resources.

- **`apply` re-observes before mutation**
  A previous plan is never treated as authoritative current state. Stateful
  resources are observed again immediately before Sinter decides whether to mutate them.

- **Fail closed rather than guessing**
  Unsafe parent paths, unexpected symlinks, unknown or changed SSH host keys,
  failed verification, and indeterminate state do not silently continue as success.

- **Truthful result reporting**
  Sinter keeps execution, change, verification, and disposition distinct where
  necessary, preserving states such as changed, failed, indeterminate, possible,
  verified, and blocked instead of flattening everything into a boolean result.

- **Strict SSH identity checking**
  The selected `known_hosts` file is authoritative. Sinter does not automatically
  enroll unknown hosts or fall back to insecure verification. Non-default SSH ports
  require an explicit `[host]:port` identity.

- **Idempotent by design**
  When a stateful resource already matches the desired state, applying the same
  recipe again performs zero mutations for that resource.

## Quick example

```yaml
version: 1

resources:
  - id: tree
    type: package
    with:
      name: tree
      state: present
```

```sh
sinter validate recipe.yaml
sinter plan --host server.example.com recipe.yaml
sinter apply --host server.example.com --sudo recipe.yaml
sinter audit --host server.example.com --sudo recipe.yaml
```

This repository implements Sinter as specified by [`GOALS.md`](GOALS.md) and [`DESIGN.md`](DESIGN.md),
which are the authoritative specification. It manages Ubuntu (`apt`) and
RHEL-family (Rocky Linux, RHEL, AlmaLinux — `dnf`) targets. The
implementation still adds no roles, plugin code, orchestration, or embedded
scripting; [Resource Plugins](docs-site/src/content/docs/en/reference/resource-plugins.md)
are data only. Multiple hosts are handled by a deliberately small, fail-closed
inventory (hosts, flat groups, explicit per-recipe `targets`) — see
[Multiple hosts](#multiple-hosts-bundles-and-backups).

## Install

Sinter **v1.20.0** is the current release, published as one
`sinter-v1.20.0-linux-x86_64.tar.gz` artifact covering every supported Linux
x86_64 platform line: Ubuntu 24.04 / 26.04 LTS, Rocky Linux 9 / 10,
RHEL 9 / 10, and AlmaLinux 9 / 10.

```sh
curl -fsSL https://sinter.fulltrust.co.jp/install.sh | sh
$HOME/.local/bin/sinter --version
```

Acceptance-tested point releases (v1.20.0 release artifact, full scope):
Ubuntu 24.04.5, Ubuntu 26.04.1, Rocky Linux 9.9, Rocky Linux 10.3, RHEL 9.9,
RHEL 10.3, AlmaLinux 9.9 and AlmaLinux 10.3, all x86_64. The release
acceptance ran 112 checks on each of all eight targets: 896 checks in total,
877 passed, 19 not applicable, 0 failed, 0 skipped and 0 not run. Not
applicable is never counted as passed; each not-applicable check is recorded
in the acceptance manifest with its reason and proof line. RHEL 9.9 and
RHEL 10.3 x86_64 were accepted in this release; other RHEL 9/10 minor
releases were not individually tested. Other point releases have not each
been independently accepted. See [Supported platforms](#supported-platforms).

The installer selects the latest stable official GitHub release, verifies
SHA256SUMS before extraction, and installs without sudo into `$HOME/.local/bin`.
If needed, add that directory to PATH yourself; shell profiles are not edited.
For inspect-before-run and manual downloads, see
[Installation](https://sinter.fulltrust.co.jp/en/getting-started/installation/).

## What's new in v1.20.0

See [`CHANGELOG.md`](CHANGELOG.md) for the complete list.

- **Shorter recipes:** `mode` may be an expression of the loop item and of
  variables (`"{{ item.mode ?? '0644' }}"`), and `depends_on` may name a whole
  loop. Common values are written once, exceptions only where they differ, in
  YAML and in TOML.
- **Earlier errors:** the values that items and variables give are checked when
  the recipe is loaded. A misspelt `state`, a missing key or a wrong `mode` is
  refused with exit 2 before any host is contacted, with up to 20 problems in
  one list.
- **Encrypted collection on x86_64:** `discover --secrets` and the
  `password_locked` / `password_aging` expiry fence work on Rocky Linux 9 / 10,
  AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 (measured on 2026-12-19).
- **Official recipes:** many directories and services from one list, an
  additional chrony time source, an rsyslog drop-in and a logrotate rule.
- **nginx plugin 0.1.1** adds Rocky Linux 10 x86_64; 0.1.0 is unchanged.

### Known limitations

- **Platform:** the released artifact is Linux x86_64 only. aarch64 is not
  released and was not tested for this version, and Hyper-V was
  not used either.
- **Official recipe `journald-storage.yaml`:** on AlmaLinux 9 / 10 and RHEL 9 / 10
  the journal was **not** persistent right after `apply` (that check failed on
  all four; `apply`, the second run and `audit` passed). Until it is, log
  messages can be lost in a crash. Run `sudo journalctl --flush` after the
  first `apply` and check that `/var/log/journal/*/system.journal` exists: a
  clean `audit` is not proof. The flush was measured on AlmaLinux 10 only. The
  same can happen on Rocky Linux and Ubuntu. Details: [recipe overview](https://sinter.fulltrust.co.jp/en/recipes/overview/#known-limitation-journald-storageyaml).
- **Encrypted collection** (`discover --secrets`) and the `password_locked` /
  `password_aging` expiry fence work on x86_64 on Rocky Linux 9 / 10,
  AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04. They are **refused on RHEL 9 / 10**,
  which is not measured. On Ubuntu 26.04 a collection with `--sudo` is refused.
- **Red Hat family package queries:** `package-config` and the package list of
  `discover` stay refused on every platform.
- **nginx plugin 0.1.1** is measured on x86_64 on Rocky Linux 10 only and
  refuses every other x86_64 system.
- **New recipe forms and official recipes** were measured with the release
  artifact on RHEL and AlmaLinux 9 / 10; on Ubuntu and Rocky Linux only with a
  development build.
- **ChatGPT through Secure MCP Tunnel** did not complete its formal acceptance
  test (HOLD / NOT-RUN; not a PASS) and is not verified end to end. Treat it as
  a preview in an isolated, single-owner setup.
- **Third-party plugins** rely on trusted publishers: a valid signature shows
  who published the files, not that they are safe, and `observe` is not an OS
  sandbox. NFSv4, MDM-managed and Windows ACLs are not verified.
- **Integrity:** the release files carry no electronic signature. `SHA256SUMS`
  shows that a file is intact when the checksum itself comes from a trusted
  place; alone it does not prove who made it. A reproducible build has not been
  confirmed.
- **Not run or not verified:** the complete macOS integration tests on this
  release candidate, a Windows controller build, `F_FULLFSYNC` durability on
  macOS, and the upper-case `User=`/`Group=` path of `sinter serve`.

## Build

```sh
cargo build --release
# binary: target/release/sinter
```

## Workflow

```sh
sinter validate recipe.yaml
sinter plan --host host.example recipe.yaml
sinter apply --host host.example recipe.yaml
sinter audit --host host.example recipe.yaml
```

- `validate` checks recipe structure and semantics without connecting to a target.
- `plan` performs observation only and produces a non-authoritative preview
  of what `apply` would change. It never writes files, uploads staging data,
  changes permissions/ownership, changes packages or services, or executes
  command resources.
- `apply` re-observes every stateful resource immediately before deciding
  whether to mutate it.
- `audit` is also read-only, but answers a different question: whether the
  target currently matches the recipe. It reports `PASS`/`DRIFT`/
  `NOT_AUDITABLE`/`NOT_APPLICABLE`/`ERROR` per resource — `command`
  resources are always `NOT_AUDITABLE` and never executed — and exits 7 on
  drift or 6 on observation errors.

Local targets are used when `--host` is omitted. SSH and passwordless `sudo -n`
are supported with `--host … --sudo`. From v1.1.0, if `ssh <host>` works,
`--host <host>` uses the same `~/.ssh/config` settings (HostName, User, Port, IdentityFile,
ssh-agent); host keys must still already be in `known_hosts`.

From v1.1.0, `validate` checks only the recipe: `--host`, `--inventory` and SSH options are
accepted on every command and ignored by `validate`, so one command line works
for every phase. (Since v1.7.0, `validate --vars-file <file>` also checks the recipes
with the values of that variables file, exactly as `plan` does before it contacts a host,
and still contacts nothing.) Status words are colored on a terminal only (never in pipes,
with `NO_COLOR`, or in `--format json`).

*Available since v1.3.0.*

While `plan`, `apply` and `audit` run, an interactive terminal shows a transient
progress line on stderr that disappears when the run ends. `SINTER_PROGRESS=plain`
writes persistent `progress:` lines to stderr instead, for logs and CI. There is
no progress in `--format json`, for recipes that reference encrypted secrets, or
by default when stderr is not a terminal. Details:
[Progress output](https://sinter.fulltrust.co.jp/en/reference/cli/#progress-output);
design record: [ADR 0001](docs/adr/0001-progress-output.md).

### Multiple hosts, bundles and backups

Available from Sinter v1.1.0. Existing single-host recipes and `--host`
command lines work unchanged.

```yaml
# hosts.yaml — which hosts exist
hosts:
  web01: { address: 10.0.0.11, user: ubuntu }
  db01:  { address: 10.0.0.21, user: rocky }
groups:
  web: { hosts: [web01] }
```

```yaml
# nginx.yaml — where this recipe may run, and what to save first
version: 1
targets:
  groups: [web]
backup:
  paths: [/etc/nginx/nginx.conf]
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

```sh
sinter plan  nginx.yaml --inventory hosts.yaml   # shows MATCH/SKIP per host
sinter apply nginx.yaml --inventory hosts.yaml
```

- A host in the inventory is never a target by itself: with `--inventory`, a
  recipe without `targets` is an error, and hosts no recipe selects are never
  contacted.
- `--limit web01` (or `web01,web02`, `group:web`, `'web-*'`) runs only those of
  the selected hosts; the rest are never contacted.
- Since v1.10.0: a project file, `sinter.yaml` in the current directory or
  `--config`, can set `recipe_paths`, `inventory`, `vars_files`, `backup.directory` and a
  `default_target`, so `sinter apply moge.yaml web01` finds the recipe wherever it is kept.
  `--vars-file` may be repeated, `backup.directory` in a recipe names the store on the target, and
  `--skip-recipe` and `--skip-resource` leave things out, always visibly (`PARTIAL_APPLY`) and
  never past a dependency. As root a regular file in another account's directory, such as
  `/var/lib/pgsql/data/postgresql.conf`, is backed up read as that account; a live data directory is not, and
  a file copy is not a database backup.
- Since v1.10.0: `sinter apply nginx.yaml web01` (or `@web`,
  `web01,@db`) names the hosts directly and finds `hosts.yaml`, `hosts.yml` or
  `hosts.toml` in the current or the recipe's directory. A recipe without
  `targets` then runs on exactly those hosts. Without that argument nothing is
  detected and the target stays `--host` or the local host. A detected file is
  refused when it or its directory is writable by group or others (as after
  `umask 002`); `--inventory` still uses it. The checks do not stop a `hosts.yaml`
  from a repository you cloned, so read the path shown, run `plan` first, and
  name `--inventory` in CI and on important systems.
- A bundle (`version: 1` + `recipes: [common.yaml, nginx.yaml]`) runs several
  recipes; each is resolved against its own `targets`.
- Since v1.11.0: names for recipes, bundles and inventories.

  ```sh
  sinter plan nginx.yaml web01           # a single recipe: always with its extension
  sinter plan security/ssh.yaml web01    # more of its path, when one name is not enough
  sinter plan 02_moge web01              # a bundle: the name of its directory
  ```

  A single recipe is named with its extension (`.yaml`, `.yml` or `.toml`);
  `nginx` never means `nginx.yaml`. A bundle may be named by its directory, which
  holds one `bundle.yaml`, `bundle.yml` or `bundle.toml`; `02_moge.yaml` is not
  another name for it (the bundle file can still be given as a path). Without a
  project file a bundle directory is looked for in the current directory only; with
  `recipe_paths` those directories are also searched below (at most 6 levels and
  20,000 entries), and `security/ssh.yaml` or `common/02_moge` matches the end of a
  path. Two matches are an error listing both, never a choice, and the file used is
  shown before anything runs. A path that exists is used as given, as before.
- Since v1.11.0: with a selector, the inventory is `--inventory`, else
  the project file's `inventory`, else the one file found in the current or the
  recipe's directory among `hosts.yaml`, `hosts.yml`, `hosts.toml`,
  `inventory.yaml`, `inventory.yml` and `inventory.toml`. No `sinter.yaml` is
  needed for an `inventory.yaml`. Two of them in those places (a `hosts.yaml` next
  to an `inventory.yaml` too, or an Ansible `inventory.yml`) are an error: name the
  one to use with `--inventory` or in `sinter.yaml`.
- Since v1.19.0: `sinter apply site.yaml @all` selects every inventory host;
  only the literal `@all` does (no selector, `all` or `@ALL` never means every
  host), and it is refused when the inventory has a group named `all`. A
  project file's `defaults` can set `user`, `port`, `no_ssh_config`, `format`,
  `verbose` and `strict_vars`; an option on the command line wins, and an
  inventory host's own `user` and `port` win over `defaults`. `--sudo`,
  approvals, keys and host selection cannot be defaults.
- Since v1.12.0: `recipe_vars` in the project file gives each recipe
  its own variables files, so a recipe gets only the values written for it and a run
  no longer warns about variables of other recipes.

  ```yaml
  # sinter.yaml
  version: 1
  recipe_paths: [./recipes]
  recipe_vars:
    10_firewall: [vars/firewall.yaml]
    20_web: [vars/common.yaml, vars/web.yaml]   # merged in order
  ```

  A key is a recipe's file name without the extension. A recipe that is not listed
  keeps its defaults. `recipe_vars` is refused together with `vars_files` or
  `--vars-file`. Without `recipe_vars` nothing changes.
- Since v1.12.0: `sinter plugin list`, `verify`, `install` and `remove`
  manage the first-party Resource Plugins this Sinter carries (firewalld 0.1.0 and
  0.2.0, and 0.3.0 from v1.15.0) in the plugin root, without downloading anything. Installing allows no
  mutate operation unless you name it (`--allow-mutate`, `--allow-mutate-for`), and
  with an observe-only trust entry `plan` and `apply` are refused before any target
  is contacted while `audit` works. See
  [Resource Plugins](docs-site/src/content/docs/en/reference/resource-plugins.md).
- Since v1.19.0: `sinter plugin publisher`, `describe`, `install`, `update`,
  `permit`, `unpermit`, `remove`, `list` and `verify` also manage local signed
  third-party packages in a separate store (`third-party.toml`); `--unsigned`
  uses a development store loaded only with `--dev-plugins`. A valid signature
  shows who published the files, not that they are safe; `observe` is not an OS
  sandbox. See [Resource Plugins](docs-site/src/content/docs/en/reference/resource-plugins.md).
- From v1.18.0: typed recipe variables and environments, expressions with
  `in`, `??`, `is null` and a fixed set of functions, more facts, read-only
  probes in `when`, conditions on the results of earlier resources
  (`resources.<id>.*`, `allow_skipped`), registers on every resource type
  (`observed` / `result`; command registers keep 64 KiB by default), template syntax 2 (`{% if %}`, `{% for %}`, `{% raw %}`),
  approvals bound to the applied content, and the first-party nginx 0.1.0 and
  apache 0.2.0 plugins (plugin file format 2, set up by hand; `sinter plugin
  install` keeps to format 1). The plain CLI supports all of them; approved
  execution, MCP and the tunnel refuse some (probes, resource results,
  registers, templates, plugins, volatile facts) before anything on a host is changed. See
  [where each v1.18.0 feature can be used](docs-site/src/content/docs/en/reference/recipe-format.md#where-each-v1180-feature-can-be-used).
  Not in v1.18.0: a PostgreSQL cluster resource, Samba, Squid, MariaDB and
  Caddy plugins, and AWS or KVM providers.
- `apply` stops at the first execution that exits non-zero (for any reason)
  and reports the rest `not_run`; `plan`/`audit` visit every selected host;
  a partial failure never exits 0.
- `backup.paths` are copied on each selected host before `apply` changes
  anything (under `~/.sinter/backups/<run-id>/`, or
  `/var/lib/sinter/backups/<run-id>/` with `--sudo`); a failed backup stops
  the apply. Backups are not a rollback.

Details: [CLI reference](https://sinter.fulltrust.co.jp/en/reference/cli/).

### CLI exit codes

| Code | Meaning |
|------|---------|
| 0 | invocation completed successfully (plan differences still exit 0; audit: no DRIFT and no ERROR — `NOT_AUDITABLE`/`NOT_APPLICABLE` resources may still be present) |
| 2 | validation/schema error |
| 3 | target connection/capability/security error |
| 4 | plan could not be completed safely |
| 5 | apply failed |
| 6 | apply became indeterminate; audit recorded one or more ERROR results (errors dominate DRIFT) |
| 7 | audit detected DRIFT with no ERROR results |
| 8 | strict audit policy found NOT_AUDITABLE, with no DRIFT or ERROR |

## Recipe model

YAML and TOML are frontends for one common semantic IR. Equivalent recipes in
either format produce equivalent typed values, resource identities, ordering,
desired state, ChangeSets, and execution behavior.

Top-level fields: `version`, `vars`, `include`, `resources`, `handlers`,
`targets` and `backup` (v1.1.0), and `env`.

Resource types: `file`, `directory`, `template`, `link`, `command`,
`package`, `service`. Handlers are delayed `restart`/`reload` service actions.
Since v1.2.0 Sinter also has two local
account types, `group` and `user`: order by declaration and `depends_on`, local database only,
no renumbering, additive supplementary groups (removal only of the groups named in
`groups_absent`, since v1.19.0), `absent` without `-r`/`-f`.
v1.5.1 adds `postgresql_role`, and `systemd_timer` manages a systemd timer
unit and its enablement (since v1.15.0). `nm_connection` declares a
NetworkManager Ethernet profile, protected by connection-risk control and a
NetworkManager checkpoint (since v1.15.0; activation, deactivation and the
checkpoint rollback are not verified on a real host). v1.16.0 adds `file_merge`,
`dnf_repository`, `dnf_module`, `crypto_policy`, `sysctl`, `hostname`, `tuned`,
`timezone`, `locale` and `kernel_module`, and bundles may nest. Since v1.17.0
`package` takes `timeout_seconds` (the time limit of the package command, 1 to
3600 seconds, default 300) and accepts several installed versions of one RPM
package for `state: present`, and read-only `plan` and `audit` over SSH batch
their first observations (`SINTER_OBSERVATION_BATCH=0` turns it off). See the
resource reference.

`sinter discover` (since v1.15.0) reads one host read-only into a
candidate recipe and a provenance file: manually installed packages, enabled
units, local accounts and explicitly named files, with secret-looking file
content excluded (a heuristic: review the candidate before use). It never
plans, applies or overwrites anything.

Migration and recovery (since v1.18.0):
`sinter discover --secrets encrypt` collects the files, directories and
local users' password hashes you name from an existing server into one
age-encrypted artifact, encrypted on the controller (the managed host needs
no age and never receives a key; no plaintext temporary files).
`sinter secrets inspect` and `sinter secrets restore-recipe` read it offline
and write a candidate restore recipe (`on_conflict: refuse` by default) for
`plan`, `apply` and `audit`. Nothing secret is collected by default; SSH
private keys need `--allow-private-keys`, SSH host keys additionally
`--allow-host-keys` and are for same-server recovery only; `/etc/shadow` is
never collected as a file. Local CLI only: not available through MCP,
WebMCP, `sinter serve` or the tunnel. It is not a backup or a
point-in-time snapshot; it is measured on real hosts on
Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64. Encrypted collection and the `password_locked` / `password_aging`
expiry fence refuse every OS and architecture that is not measured, and the
released x86_64 binaries up to v1.19.0 refuse them on every supported platform
(`inspect` and `restore-recipe` run offline). See `examples/migration/` and the "Migration and recovery"
guide.

Since v1.19.0: `sinter snapshot verify|explain|render` checks, summarizes and
turns a `discover --snapshot` file into a candidate recipe without contacting
any host, and `discover` gains the opt-in profiles `unit-config` (unit files
and administrator drop-ins) and `package-config` (Debian and Ubuntu: conffiles
changed from their package) and `--inventory-candidate`. On the Red Hat family
no package list is collected and `package-config` is unsupported. The tutorial
"Bring an existing server under Sinter" walks through discover, review, plan,
apply and audit.

Also since v1.2.0: `sinter secrets encrypt | decrypt | list`
encrypts secret files in the standard age format (recipients or a terminal-only
passphrase; identities outside the repository by default). `sinter secrets
keygen -o FILE` (since v1.16.0) creates the age identity itself, so no
separate `age-keygen` is needed. A `file` resource can
take its content from such a secret with `content: { secret: <path> }`, and a
`user` can take its password hash from one with `password_hash: { secret: <path> }`
(`validate` never decrypts; `plan`, `apply` and `audit` do; the hash needs `--sudo`).
`sinter secrets list --recipe FILE` shows which recipes' resources use each secret
and which listed secrets none of those recipes reference. See the
`sinter secrets` reference.

A minimal recipe:

```yaml
version: 1
vars:
  greeting:
    value: hello
    sensitive: false
resources:
  - id: motd
    type: template
    with:
      path: /etc/motd
      source: templates/motd
      mode: "0644"
    notify:
      - restart_motd
handlers:
  - id: restart_motd
    service: motd
    action: restart
```

## Security and safety properties

- Plan performs observation only and cannot mutate state.
- Apply re-observes state immediately before every mutation decision; a plan is
  never reused as current state.
- Stateful resources are idempotent: a second apply performs zero mutations.
- SSH accepts only hosts already present in the selected `known_hosts` file.
  Unknown or changed keys are connection failures; there is no insecure
  fallback or automatic enrollment.
- Remote commands preserve exact argv with no unintended shell evaluation.
  NUL bytes are rejected.
- `--sudo` asks non-interactive sudo to run every target-side operation as root
  (`sudo -n -u root`): sudo runs the command as root or refuses it, and Sinter
  does not measure the effective UID of a wrapped command. Without `--sudo`,
  everything runs as the target user. Sinter never retries a permission failure
  with sudo.
- Command resources use a fixed baseline environment (`PATH`, `LANG`, `LC_ALL`,
  `HOME`); controller, SSH-session, sudo, and login-shell environment variables
  are not inherited. Reserved names cannot be overridden by recipes.
- Filesystem mutations enforce a parent-path trust boundary, reject unexpected
  symlinks, preserve existing metadata when omitted, refuse to discard
  unsupported security metadata, and publish content atomically (by rename, or
  by hard-linking a private staging file in a sticky shared directory such as
  `/tmp`). Sticky, root-owned shared directories are trusted, and when running
  as root a path inside an unprivileged account's own directory is managed as
  that account (`setpriv`).
- Indeterminate mutations (timeout after dispatch, lost response, signal
  uncertainty) are never retried automatically.
- Fail-fast: the first failed or indeterminate resource stops further execution
  and reports remaining resources as blocked.
- Sensitive values never appear in normal, verbose, diff, registered-result,
  diagnostics, or structured output. For sensitive content, hashes and sizes are
  hidden.
- Failed, indeterminate, verification-failure, and possible-change outcomes are
  reported truthfully.

## Supported platforms

Managed targets:

| Platform | Architecture | Package backend | Status |
|----------|--------------|-----------------|--------|
| Ubuntu 24.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Ubuntu 26.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Rocky Linux 9 | x86_64 | dnf | Supported, acceptance-tested |
| Rocky Linux 10 | x86_64 | dnf | Supported, acceptance-tested |
| RHEL 9 | x86_64 | dnf | Supported, acceptance-tested (RHEL 9.9 x86_64 in v1.20.0) |
| RHEL 10 | x86_64 | dnf | Supported, acceptance-tested (RHEL 10.3 x86_64 in v1.20.0) |
| AlmaLinux 9 | x86_64 | dnf | Supported, acceptance-tested |
| AlmaLinux 10 | x86_64 | dnf | Supported, acceptance-tested |
| Oracle Linux | x86_64 | dnf | Expected compatible — not acceptance-tested |

Package recipes are platform-neutral: the same `type: package` / `state:
present` resource is handled by `apt` on Ubuntu and `dnf` on RHEL-family
targets, selected from the detected `/etc/os-release` identity.

Oracle Linux is recognized as a Red Hat-family platform and uses Sinter's
DNF backend. It is expected to be compatible with the corresponding Red
Hat-family implementation, but it is not currently part of Sinter's
real-host acceptance matrix.

### Package removal (`state: absent`)

Since v1.8.0, `state: absent` on
apt and dnf targets removes **exactly the named package** with `dpkg --remove`
or `rpm -e`, never through `apt-get remove` / `dnf remove`. If other installed
packages depend on it, nothing is removed and the resource fails naming them;
dependencies it pulled in stay installed; afterwards Sinter reads the package
database back and fails if any other package disappeared or a new dependency
problem appeared (a race with a writer that does not use dnf's lock is
reported only if its commit came before that read). Removals are not recorded in `dnf history` /
`/var/log/apt/history.log`. Locking is exact for apt (dpkg's locks) and covers dnf,
dnf-automatic and yum on dnf targets, but **not** PackageKit, `microdnf` or a
hand-run `rpm`. Exercised on real hosts, including dependency refusal, lock
contention and failures: Ubuntu 24.04, Rocky Linux 9.8 and 10.2. The v1.20.0
release acceptance removed one package on all eight targets (Ubuntu 24.04/26.04,
Rocky Linux 9/10, RHEL 9/10 and AlmaLinux 9/10) and confirmed it with the native
package tool. **Not** verified: Oracle Linux, Rocky Linux 8. On dnf targets a removal takes seconds to a couple of minutes on small
VMs. Details, failure modes and the dpkg `deinstall ok installed` caveat:
[package reference](docs-site/src/content/docs/en/reference/resources/package.md).

## Validation and acceptance

Each release from v1.0.0 on is acceptance-tested as its exact release
artifact before it is published, and its acceptance evidence (manifest, raw
logs, checksums) is published with the release. From v1.17.0 the scope follows
the change impact ([release runbook](RELEASE.md)): the full scope (every check
on every supported target) or, when no full-scope trigger applies, a
representative scope with a compatibility profile on AlmaLinux and RHEL.

The v1.20.0 release passed the Linux x86_64 validation gate and was then
acceptance-tested as its exact release artifact
(`sinter-v1.20.0-linux-x86_64.tar.gz`) with the **full scope**: 112 checks on
each of all eight supported targets, each on a fresh local x86_64 KVM virtual
machine (native hardware virtualization, not emulation). The artifact and
executable SHA-256 were re-verified on every target. Totals: **896 checks,
877 passed, 19 not applicable, 0 failed, 0 skipped and 0 not run. Not
applicable is never counted as passed**; each not-applicable check is recorded
in the acceptance manifest with its pinned reason and proof line.

| Target | Checks passed / total | Not applicable | Verdict |
|--------|-----------------------|----------------|---------|
| Ubuntu 24.04.5 LTS x86_64 | 106 / 112 | 6 | PASS |
| Ubuntu 26.04.1 LTS x86_64 | 106 / 112 | 6 | PASS |
| Rocky Linux 9.9 x86_64 | 111 / 112 | 1 | PASS |
| Rocky Linux 10.3 x86_64 | 111 / 112 | 1 | PASS |
| RHEL 9.9 x86_64 | 111 / 112 | 1 | PASS |
| RHEL 10.3 x86_64 | 110 / 112 | 2 | PASS |
| AlmaLinux 9.9 x86_64 | 111 / 112 | 1 | PASS |
| AlmaLinux 10.3 x86_64 | 111 / 112 | 1 | PASS |

The 19 not-applicable checks are the recorded applicability-table entries
(single installed `kernel-core` version on EL9; no DNF module streams on
EL10; NetworkManager not installed and not a DNF host for the PostgreSQL
checks on Ubuntu). RHEL results are limited to RHEL 9.9 and RHEL 10.3 x86_64;
other RHEL 9/10 minor releases were not individually tested.

On every target the tarball and extracted binary were verified byte-identical
(SHA-256) and ran the 112-check release acceptance scenario: the scenario of
v1.16.0 (artifact identity, platform detection, SSH command execution,
`package` install and remove with independent native verification and
idempotency, package progress output, `file`, `service`, `command` guards, a
pre-mutation failure, secret redaction, `audit` including the strict and
default audit policies, the plugin commands, `recipe_vars`, `systemd_timer`,
the connection-risk refusal and an approved apply, firewalld 0.3.0 on
disposable objects, an inactive `nm_connection` profile, `sinter discover`, the
v1.16.0 resource and bundle checks) plus the v1.17.0 checks: `sinter mcp` over
stdio with the `2025-03-26` and `2026-07-28` protocols and the built-in Skills,
the `timeout_seconds` value of `package` (validation only), several installed
`kernel-core` versions, and SSH observation batching in `plan` and `audit`.
The per-target results, with the checks that were not applicable and why, are
in the [v1.20.0 acceptance evidence](https://github.com/hagix9/sinter/releases/tag/v1.20.0)
and its [manifest](release/evidence/v1.20.0/acceptance-manifest.json).

The release acceptance does not verify: a real ChatGPT connection or the
official Secure MCP Tunnel client, Tunnel Apply (`sinter runner`, signed
approvals, FIDO2 hardware keys), named multi-tunnel profiles, Skills import,
a package command that runs longer than 300 seconds, or any aarch64 hardware
(the released artifact is x86_64 only). It applies firewalld 0.3.0 only to
disposable objects (a zone, a dummy interface, a source network) over a
declared loopback management path; it installs, verifies and removes the
firewalld 0.2.0 plugin without applying its rules, and it does not exercise
`nm_connection` activation, deactivation or the NetworkManager checkpoint,
`sinter serve` (new in v1.14.0) or the features new in v1.11.0 (bundles by directory name, the recipe search below
`recipe_paths`, the `inventory.*` names) or in v1.10.0 (selectors, inventory
detection, the project file, several variables files, the backup store, partial
runs); see the
[v1.20.0 release notes](https://github.com/hagix9/sinter/releases/tag/v1.20.0).
The v1.20.0 limits are listed in [What's new in v1.20.0](#whats-new-in-v1200)
and [Supported platforms](#supported-platforms).

Historical results: v1.19.0 passed the same eight-target full-scope
acceptance with the same counts (877 of 896 checks passed, 0 failed, 19 not applicable;
[v1.19.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.19.0) and its
[manifest](release/evidence/v1.19.0/acceptance-manifest.json)).
v1.18.1 ran the same 112-check scenario on six targets
(656 of 672 checks passed, 0 failed, 16 not applicable); RHEL 9 and RHEL 10
were not run (Owner exception limited to that release), and its ChatGPT
connection through Secure MCP Tunnel did not complete its formal acceptance
test. v1.18.0 and v1.17.1 (a security fix release for Tunnel Apply) passed it
with the same counts. The v1.18.0 release evidence has a known limitation of
its own: its Linux x86_64 validation gate ran on an earlier release-candidate
commit with identical product inputs (source, dependencies and Rust tests), so
its published manifest fails the release checker on the gate commit (recorded
as a scoped Owner exception).
Sinter v1.18.0 passed the same six-target full-scope acceptance (656 of 672 checks, 0 failed, 16 not applicable;
[v1.18.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.18.0) and its
[manifest](release/evidence/v1.18.0/acceptance-manifest.json)).
Sinter v1.17.1 passed the same six-target full-scope acceptance (656 of 672 checks, 0 failed, 16 not applicable;
[v1.17.1 evidence](https://github.com/hagix9/sinter/releases/tag/v1.17.1) and its
[manifest](release/evidence/v1.17.1/acceptance-manifest.json)).
Sinter v1.17.0 passed the same six-target full-scope acceptance (656 of 672 checks, 0 failed, 16 not applicable;
[v1.17.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.17.0) and its
[manifest](release/evidence/v1.17.0/acceptance-manifest.json)).
Sinter v1.16.0 passed the earlier eight-host acceptance (827 of 840 checks, 0 failed, 13 not applicable;
[v1.16.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.16.0) and its
[manifest](release/evidence/v1.16.0/acceptance-manifest.json)).
Sinter v1.15.0 passed the earlier eight-host acceptance (606 of 608 checks, 0 failed, 2 not applicable;
[v1.15.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.15.0) and its
[manifest](release/evidence/v1.15.0/acceptance-manifest.json)).
Sinter v1.14.1 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.14.1 evidence](https://github.com/hagix9/sinter/releases/tag/v1.14.1) and its
[manifest](release/evidence/v1.14.1/acceptance-manifest.json)).
Sinter v1.14.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.14.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.14.0) and its
[manifest](release/evidence/v1.14.0/acceptance-manifest.json)).
Sinter v1.13.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.13.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.13.0) and its
[manifest](release/evidence/v1.13.0/acceptance-manifest.json)).
Sinter v1.12.0 passed the earlier eight-host acceptance (480 checks, 0 failed;
[v1.12.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.12.0) and its
[manifest](release/evidence/v1.12.0/acceptance-manifest.json)).
Sinter v1.11.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.11.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.11.0) and its
[manifest](release/evidence/v1.11.0/acceptance-manifest.json)).
Sinter v1.10.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.10.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.10.0) and its
[manifest](release/evidence/v1.10.0/acceptance-manifest.json)).
Sinter v1.9.0 passed the earlier eight-host acceptance (312 checks, 0 failed;
[v1.9.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.9.0) and its
[manifest](release/evidence/v1.9.0/acceptance-manifest.json)).
Sinter v1.8.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.8.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.8.0)).
Sinter v1.7.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.7.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.7.0)).
Sinter v1.5.2 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.2 evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.2)).
Sinter v1.5.1 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.1 evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.1)).
Sinter v1.5.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.5.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.5.0)).
Sinter v1.4.0 passed the earlier eight-host acceptance (264 checks, 0 failed;
[v1.4.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.4.0)).
Sinter v1.2.0 passed the earlier eight-host acceptance (1240 checks, 0 failed;
[v1.2.0 evidence](https://github.com/hagix9/sinter/releases/tag/v1.2.0)).
Sinter v1.1.3, v1.1.2, v1.1.1, v1.1.0 and v1.0.0 each passed the earlier eight-host acceptance (408/408), and v0.5.1
and v0.4.1 each passed the earlier one (344/344); those records and earlier VM and release evidence remain
historical.

All managed targets require systemd, an OpenSSH server, `/bin/sh`, the `attr`
package (`/usr/bin/getfattr`, used to inspect extended attributes and POSIX
ACLs before any write — check `test -x /usr/bin/getfattr` on each target;
install `attr` with apt or dnf if missing), and passwordless `sudo -n` when privilege escalation
is required. The controller reference environments are macOS, Ubuntu 24.04
LTS, Ubuntu 26.04 LTS, Rocky Linux 9, Rocky Linux 10, RHEL 9, RHEL 10,
AlmaLinux 9, AlmaLinux 10, and other x86_64 Linux environments where the
binary builds.

## Testing

The test suite is split into unit tests (in `src/`) and integration/acceptance
tests (in `tests/`):

| Suite | Scope |
|-------|-------|
| lib unit tests | value model, frontends, expressions/Unknown, paths, argv quoting, package states |
| `frontends` | YAML/TOML equivalence and IR fixtures, schema rejection, includes |
| `engine` | file/directory/link/template, plan safety, idempotency, fail-fast, static identifiers |
| `commands` | guards, registers, changed_when, environment baseline, exit codes |
| `handlers` | delayed handlers, dedup, fail-fast, verification gating |
| `package_service` | apt install/remove/idempotency, systemd state/enabled combinations |
| `file_safety` | trust boundary, symlink rejection, metadata preservation, atomic publication, failure injection |
| `truthfulness` | result-dimension matrix, ordering, dependency blocks |
| `cli` | exit codes, JSON output, sensitive-output redaction |
| `ssh` | real SSH integration (known_hosts, sudo, argv exactness, timeouts, signals) |

Run the full suite on the reference target:

```sh
cargo test
```

SSH integration tests are enabled by environment variables pointing at a
disposable Ubuntu target:

```sh
export SINTER_TEST_SSH_HOST=127.0.0.1
export SINTER_TEST_SSH_PORT=22
export SINTER_TEST_SSH_USER=ubuntu
export SINTER_TEST_SSH_KNOWN_HOSTS=/path/to/known_hosts
export SINTER_TEST_SSH_IDENTITY=/path/to/test_key
cargo test --test ssh
```

External observation and an instrumented command log are both used to verify
plan performs no mutation and that idempotent second applies issue no mutation
operations.

## Repository layout

```text
src/
  value.rs         common semantic value model
  yaml.rs          YAML frontend (rejects aliases/anchors/merge/dupes/non-finite)
  toml_front.rs    TOML frontend (rejects datetimes/non-finite)
  document.rs      schema validation of parsed documents
  ir.rs            intermediate representation constants
  model.rs         include expansion, loops, static identifiers, graph validation
  expressions.rs   expression language, interpolation, Unknown semantics
  facts.rs         target fact model
  executor.rs      local/SSH execution, known_hosts, sudo, exact argv
  targetfs.rs      target filesystem trust checks and atomic publication
  resources.rs     resource implementations
  engine.rs        plan/apply engine, ordering, dependencies, handlers, fail-fast
  audit.rs         read-only audit engine (per-resource compliance/drift)
  result.rs        result dimensions (execution/change/verification/disposition)
  diff.rs          truthful, sanitized diff rendering
  output.rs        human and JSON rendering with sensitive redaction
  error.rs         error kinds and exit codes
  progress.rs      internal progress events (stage, count, item kind and id only)
  progress_session.rs  progress mode decision, session worker, bounded teardown
  progress_tty.rs  transient terminal progress line (stderr)
  progress_plain.rs  opt-in persistent progress lines (SINTER_PROGRESS=plain)
  mcp.rs           read-only MCP stdio adapter
  targets.rs       administrator-owned named SSH target profiles for MCP
  main.rs          CLI
tests/             acceptance and integration test suites
```

## MCP interface

**Status:** released in v0.5.0.

`sinter mcp` serves a minimal, strictly **read-only** MCP (Model Context
Protocol) endpoint over stdio (newline-delimited JSON-RPC 2.0). It is a thin
adapter over the authoritative core — no validation, platform, or planning
rule is reimplemented.

Tools (all read-only; there is intentionally no apply/execute/install tool):

| Tool | Purpose |
|------|---------|
| `sinter_get_version` | Crate version and read-only capability statement. |
| `sinter_classify_platform` | Classify a target from `/etc/os-release` content (family, package backend) via the real platform model. |
| `sinter_validate_manifest` | Validate recipe text with the real `load_model` parser; structured diagnostics, and `warnings` when the recipe has any. |
| `sinter_inspect_manifest` | Structural recipe summary: resource identities, types, dependencies, sensitivity flags. Values are never returned. |
| `sinter_plan` | Plan a recipe against a **supplied-facts** target snapshot (`ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10`) using the in-process scripted target — production planning code, no SSH, no real host, `Mode::Plan` only. |
| `sinter_list_targets` | List the opaque names of administrator-configured SSH target profiles (names only — never connection details). |
| `sinter_plan_host` | Plan a recipe against a **named** SSH target profile: real-host read-only observation via the production `Mode::Plan` path. |
| `sinter_audit_host` | Audit whether a named SSH target satisfies a recipe via the production `run_audit` path. Read-only. |

Not available: apply, arbitrary command execution, or any mutation. Remote
access is possible **only** through administrator-configured named targets —
see below.

Since v1.17.0, `sinter mcp` answers both the `2025-03-26` and the
`2026-07-28` protocol revisions in one process, can serve Skills (Beta,
reference information that grants nothing) with `--skills`, and has an
optional operate profile, off by default, whose tools can only *request* an
apply of an administrator-published recipe: the Owner approves it with an
`ssh-keygen` signature outside MCP and a separate `sinter runner` applies
exactly what was signed. `sinter serve --name` runs several named tunnel
profiles. See the documentation site guides *Using sinter mcp*, *Skills over
MCP*, *Tunnel Apply* and *Multiple tunnels*; none of these was verified with
a real ChatGPT connection or the official tunnel client.

MCP manifests accept inline content only: `include:` and `source:` are
rejected on the parsed structure before loading in every manifest-consuming
tool, so a manifest never grants controller-local filesystem read authority.
This restriction is MCP-specific — ordinary CLI recipes keep full
`include:`/`source:` support.

Client configuration example (stdio servers):

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp"] } } }
```

### Named targets (`--targets-file`)

`sinter mcp --targets-file targets.toml` enables real-host read-only
observation through an immutable, startup-loaded registry of named SSH
profiles. The MCP client may reference a target **only by its opaque name** —
it cannot supply host, port, user, known_hosts, identity files, sudo, or any
other connection parameter. Those are exclusively administrator-owned profile
policy.

```toml
[targets.web01]
host = "web01.example.com"
port = 22                    # optional, default 22
user = "deploy"
known_hosts = "/secure/path/known_hosts"
identity_files = ["/secure/path/id_ed25519"]  # optional
sudo = false                 # optional: profile-owned privilege policy

[targets.db01]
host = "10.0.0.20"
user = "ops"
known_hosts = "/secure/path/known_hosts"
sudo = true
```

- Profile names: `[A-Za-z0-9_-]`, start alphanumeric, max 64 chars.
- The file is parsed once at startup; a missing, unreadable, malformed, or
  structurally invalid file aborts `sinter mcp` with an error. No implicit
  default locations, no environment-variable discovery.
- Without `--targets-file`, the host tools are registered but fail closed:
  `sinter_list_targets` returns an empty list and plan/audit calls report
  `unknown target`.
- Host tools reuse the production Plan/Audit paths: `Mode::Plan` on a
  read-only `TargetFs` (mutation permits are unobtainable), command
  resources never execute, and `run_audit` additionally refuses any engine
  that could produce a permit.
- `sinter_list_targets` returns names only; underlying diagnostics are
  sanitized so profile internals (host, user, key paths) do not reach MCP
  output.
- An omitted or empty `identity_files` follows the existing Sinter SSH
  authentication behavior and may use default identity resolution; it does
  not disable authentication.
- Host plan output never returns file or template bodies: content diffs are
  redacted at the MCP boundary regardless of the manifest's `sensitive`
  flags.

This is unrelated to the documentation site's WebMCP surface (browser-side,
documentation lookup only); Core MCP exposes Sinter's own operations.

## ChatGPT Plugin (paused)

> **Paused.** The public ChatGPT plugin / remote MCP publication path is
> currently paused while the project focuses on the core Sinter experience,
> and access requests are on hold. This does not affect the Sinter CLI,
> `sinter mcp`, or WebMCP. The section below describes the architecture as
> built.

The Sinter ChatGPT plugin lets ChatGPT call the read-only `sinter mcp` tools on
**your own** Sinter installation:

```text
ChatGPT → Sinter plugin → public Gateway (https://gateway.fulltrust.co.jp/mcp)
        → your account's controller → your sinter-bridge → your local `sinter mcp`
```

- The public Gateway (`gateway/` crate) authenticates ChatGPT with OAuth and
  relays MCP requests; it is not your Sinter host and never connects to your
  servers.
- `sinter-bridge` runs on your machine (outbound HTTPS only) and forwards each
  request to a local `sinter mcp` child. All tools are read-only and annotated
  `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`.
- Sinter for ChatGPT is currently available by invitation. To request
  access, contact us through the [Fulltrust contact form](https://fulltrust.co.jp/contact/index.html) and
  mention "Sinter" in your inquiry (do not include server details,
  credentials, or tokens). The Gateway operator then sets up your sign-in
  account and issues a one-time registration token for your bridge.

Setup, troubleshooting, and security/privacy details:
[ChatGPT Plugin guide](https://sinter.fulltrust.co.jp/en/guides/chatgpt-plugin/).

## Reporting bugs and vulnerabilities

- Bugs: open an issue in the
  [issue tracker](https://github.com/hagix9/sinter/issues).
- Suspected security vulnerabilities: do not open a public issue; report
  privately as described in [SECURITY.md](SECURITY.md).
- Contributing: see the
  [contributing guide](https://sinter.fulltrust.co.jp/en/contributing/).

## License

Sinter is licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

The release archive also contains `THIRD-PARTY-LICENSES` and
`THIRD-PARTY-LICENSES-rust-std.html`: the licenses and notices of the
third-party code compiled into the `sinter` executable (generated from
`Cargo.lock`; see [`release/third-party/README.md`](release/third-party/README.md)).
